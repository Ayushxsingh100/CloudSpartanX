"""Multi-region and multi-account scan set index (``cloudspartanx-scan-set-1``).

Global services (S3, IAM) are scanned only in one home region per account. All other
regions mark those reads ``not_asked`` so bucket/IAM findings appear once.
At most 4 regions run concurrently, each with its own session and clients.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import boto3
from botocore.exceptions import ClientError

from cloudspartanx import clock
from cloudspartanx.aws_session import error_code, install_read_only_guard
from cloudspartanx.checks_ext import ExtendedFinding
from cloudspartanx.connections import (
    DEFAULT_BOTO_CONFIG,
    REGION_RE,
    Connection,
    ConnectionError,
    connection_reason,
    ensure_unique_accounts,
    open_connection_session,
)
from cloudspartanx.connections import session_factory as connection_sessions
from cloudspartanx.identity import AccountRef, make_account_ref
from cloudspartanx.scan import Finding, ScanResult, scan_aws
from cloudspartanx.snapshot import (
    OPTIONAL_COVERAGE,
    SNAPSHOT_TAGS,
    build_snapshot,
    load_snapshot,
    observed_findings,
    write_snapshot,
)

SCAN_SET_SCHEMA: Final = "cloudspartanx-scan-set-1"
MAX_REGION_WORKERS: Final = 4
SCAN_SET_STATES: Final[frozenset[str]] = frozenset({"complete", "partial", "failed", "off"})


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def discover_regions(session: boto3.Session) -> tuple[list[str], list[str], str | None]:
    """Ask ``ec2:DescribeRegions`` for enabled and opted-out regions.

    Returns ``(enabled_regions, off_regions, error_message)``. If the call is refused
    or fails, never guesses: returns ``([], [], reason)``.
    """
    install_read_only_guard(session)
    try:
        ec2 = session.client("ec2", config=DEFAULT_BOTO_CONFIG)
        resp = ec2.describe_regions(AllRegions=True)
    except ClientError as exc:
        return [], [], f"ec2:DescribeRegions refused ({error_code(exc)})"
    except Exception as exc:
        return [], [], f"ec2:DescribeRegions failed ({error_code(exc)})"

    enabled: list[str] = []
    off: list[str] = []
    for item in resp.get("Regions") or []:
        name = str(item.get("RegionName") or "").strip()
        if not name:
            continue
        status = str(item.get("OptInStatus") or "")
        if status == "not-opted-in":
            off.append(name)
        else:
            enabled.append(name)
    return sorted(set(enabled)), sorted(set(off)), None


def _snapshot_state(coverage: dict[str, str]) -> str:
    needed = {name: state for name, state in coverage.items() if name not in OPTIONAL_COVERAGE}
    vals = set(needed.values()) - {"not_asked"}
    if not vals:
        return "failed"
    if "failed" in vals:
        return "partial" if "complete" in vals else "failed"
    if "partial" in vals:
        return "partial"
    return "complete"


def _judge_cloudtrail(
    results: dict[str, ScanResult], failed: list[str], home: str
) -> tuple[bool, list[str]]:
    """Judge CloudTrail once for the whole account, and put each finding into one region.

    Every region reports the trails of all regions, so the findings of the single regions are
    taken out. Returns (one trail covers all regions, what could not be checked).
    """
    trails: dict[str, dict[str, Any]] = {}
    empty: list[str] = []
    unread = list(failed)
    for region, res in sorted(results.items()):
        state = res.coverage.get("cloudtrail:trails")
        if state is None:  # CloudTrail was not asked in this scan
            return False, []
        if state != "complete":
            unread.append(region)
        elif not res.inventory.cloudtrails:
            empty.append(region)
        for trail in res.inventory.cloudtrails:
            trails.setdefault(str(trail.get("TrailARN") or trail.get("Name")), trail)
        res.findings = [f for f in res.findings if not f.finding_type.startswith("CLOUDTRAIL_")]
        res.extended_findings = [
            f for f in res.extended_findings if not f.finding_type.startswith("CLOUDTRAIL_")
        ]
    if not results:
        return False, []
    fallback = home if home in results else sorted(results)[0]

    def _report(region: str, found: ExtendedFinding) -> None:
        res = results.get(region) or results[fallback]
        res.extended_findings.append(found)
        res.findings.append(
            Finding(
                finding_type=found.finding_type,
                severity=found.severity,
                rule_id=found.aws_id,
                group_id=found.aws_id,
                instances=(),
                can_reach_db=False,
                description=found.description,
            )
        )

    covered = False
    for arn, trail in sorted(trails.items()):
        name = str(trail.get("Name"))
        made_in = arn.split(":")[3] if arn.count(":") >= 5 else fallback
        multi = trail.get("IsMultiRegionTrail") is True
        covered = covered or (multi and trail.get("IsLogging") is True)
        if trail.get("IsLogging") is False:
            text = f"CloudTrail trail {name} is not logging"
            _report(made_in, _trail_finding("CLOUDTRAIL_NOT_LOGGING", "High", name, text))
        if not multi:
            text = f"CloudTrail trail {name} is not multi-region"
            _report(made_in, _trail_finding("CLOUDTRAIL_NOT_MULTI_REGION", "Medium", name, text))
    if covered:
        return True, []
    # A trail whose logging could not be asked may or may not cover the account.
    unread += [
        "trail status"
        for trail in trails.values()
        if trail.get("IsMultiRegionTrail") and trail.get("IsLogging") is None
    ]
    if unread:
        return False, [
            "cloudtrail: missing multi-region trail is not checked because these were not "
            f"read: {', '.join(sorted(set(unread)))}"
        ]
    if empty:
        text = f"No CloudTrail trail records the regions {', '.join(empty)}"
        _report(fallback, _trail_finding("CLOUDTRAIL_MISSING", "High", "account", text))
    return False, []


def _trail_finding(kind: str, severity: str, name: str, text: str) -> ExtendedFinding:
    cause = {
        "CLOUDTRAIL_MISSING": "cloudtrail=missing",
        "CLOUDTRAIL_NOT_LOGGING": "is_logging=false",
        "CLOUDTRAIL_NOT_MULTI_REGION": "is_multi_region_trail=false",
    }[kind]
    return ExtendedFinding(
        finding_type=kind,
        severity=severity,
        service="cloudtrail",
        resource_type="trail",
        aws_id=name,
        cause=cause,
        description=text,
        required_reads=("cloudtrail:trails",),
        internet_reachable=False,
        reaches_db=False,
        sensitive_data=False,
    )


def missing_parts(index: dict[str, Any]) -> list[str]:
    """The accounts and regions of a set that are not completely in it. Empty when all are."""
    entries = index.get("entries") or []
    if all(e.get("state") == "off" for e in entries):
        return ["no account or region of this set was read"]
    return [
        part_label(e.get("account_last4", "????"), str(e.get("region")), str(e.get("state")))
        for e in entries
        if e.get("state") in ("partial", "failed")
    ]


def part_label(account_last4: str, region: str, message: str) -> str:
    return f"account ...{account_last4}, {region}: {message}"


def format_scan_set(index: dict[str, Any], path: Path) -> str:
    """What the scan command prints."""
    entries = index.get("entries") or []
    lines = [f"Wrote scan set index to {path} ({len(entries)} entries)."]
    for e in entries:
        name = f" {e['connection']}" if e.get("connection") else ""
        what = {"azure": "Azure subscription", "gcp": "Google Cloud project"}
        kind = what.get(e.get("cloud", ""), "account")
        line = f"  {kind} ...{e['account_last4']}{name}, {e['region']}: {e['state']}"
        lines.append(f"{line} ({e['error']})" if e.get("error") else line)
    found = index.get("findings") or []
    count = f"at least {len(found)}" if missing_parts(index) else str(len(found))
    lines.append(f"Findings ({count}):")
    lines += [finding_line(f) for f in found]
    if index.get("not_checked"):
        lines.append("Not checked:")
        lines += [f"  - {m}" for m in index["not_checked"]]
    return "\n".join(lines)


def scan_exit_code(index: dict[str, Any]) -> int:
    """2 when something was not read or could not be judged."""
    gap = any(e.get("state") in ("partial", "failed") for e in index.get("entries") or [])
    return 2 if gap or index.get("not_checked") else 0


def _listed(
    observed: list[dict[str, Any]], snapshot: dict[str, Any], account: AccountRef, region: str
) -> list[dict[str, Any]]:
    """The findings of one part, with what a person needs to read them."""
    names = {r["key"]: r.get("name") or r.get("aws_id") for r in snapshot["resources"]}
    out = []
    for f in observed:
        key = f["resource_key"]
        out.append(
            {
                "account_last4": account.account_last4,
                "account_hash": account.account_hash,
                "region": "global" if key.split(":")[2] == "global" else region,
                "resource_key": key,
                "name": str(names.get(key) or key.split(":", 5)[-1]),
                "finding_type": f["rule"],
                "cause": f["cause"],
                "severity": f["severity"],
                "description": f["description"],
            }
        )
    return out


_SEVERITY_ORDER: Final = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _finding_order(f: dict[str, Any]) -> tuple[Any, ...]:
    return (
        _SEVERITY_ORDER.get(str(f.get("severity")), 4),
        str(f.get("finding_type")),
        str(f.get("resource_key")),
        str(f.get("cause")),
    )


def finding_line(f: dict[str, Any]) -> str:
    where = f"account ...{f.get('account_last4')}, {f.get('region')}"
    return f"  - [{f.get('severity')}] {f.get('finding_type')}: {f.get('description')} ({where})"


def scan_account_regions(
    *,
    session_factory: Callable[[str], boto3.Session],
    account_id: str,
    regions: list[str],
    off_regions: list[str] = (),
    out_dir: Path,
    home_region: str | None = None,
    allow_real_aws: bool = False,
    include_extended: bool = True,
    extended_checks: bool = True,
    now: datetime | None = None,
    max_workers: int = MAX_REGION_WORKERS,
    account_ref: AccountRef | None = None,
    tag_names: tuple[str, ...] = SNAPSHOT_TAGS,
) -> tuple[dict[str, Any], dict[str, ScanResult]]:
    """Scan all ``regions`` for one account (up to 4 workers) and write snapshots + index."""
    ts = (now or clock.utc_now()).astimezone(UTC)
    acct_ref = account_ref or make_account_ref(account_id)
    sorted_regions = sorted(set(regions))
    home = home_region or ("us-east-1" if "us-east-1" in sorted_regions else None)
    home = home or (sorted_regions[0] if sorted_regions else "us-east-1")
    workers = max(1, min(int(max_workers), MAX_REGION_WORKERS))
    out_dir.mkdir(parents=True, exist_ok=True)

    region_results: dict[str, ScanResult] = {}
    region_errors: dict[str, str] = {}

    def _run_one(reg: str) -> tuple[str, ScanResult]:
        sess = session_factory(reg)
        return reg, scan_aws(
            sess,
            allow_real_aws=allow_real_aws,
            include_extended=include_extended,
            extended_checks=extended_checks,
            global_services=reg == home,
        )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_run_one, reg): reg for reg in sorted_regions}
        for fut in as_completed(futures):
            reg = futures[fut]
            try:
                _, res = fut.result()
                region_results[reg] = res
            except Exception as exc:
                # Only the kind of error: a message can hold names, numbers or secrets.
                region_errors[reg] = error_code(exc)

    region_states: dict[str, str] = {}
    entries: list[dict[str, Any]] = []
    problems: list[str] = []
    listed: list[dict[str, Any]] = []

    # CloudTrail is judged over all regions together; it is one of the extended checks.
    covered, ct_nc = (
        _judge_cloudtrail(region_results, sorted(region_errors), home)
        if extended_checks
        else (False, [])
    )

    for reg in sorted_regions:
        if reg in region_errors:
            region_states[reg] = "failed"
            entries.append(
                {
                    "account_hash": acct_ref.account_hash,
                    "account_last4": acct_ref.account_last4,
                    "region": reg,
                    "state": "failed",
                    "snapshot_file": None,
                    "sha256": None,
                    "error": region_errors[reg],
                }
            )
            continue

        res = region_results[reg]
        snap = build_snapshot(
            res.inventory,
            account_ref=acct_ref,
            region=reg,
            coverage=res.coverage,
            captured_at=ts,
            not_checked=res.not_checked,
            tag_names=tag_names,
        )
        snap["findings"] = observed_findings(res, account_ref=acct_ref, region=reg)
        listed += _listed(
            observed_findings(res, account_ref=acct_ref, region=reg, describe=True),
            snap,
            acct_ref,
            reg,
        )
        rel_name = f"snapshots/{acct_ref.account_hash[:12]}-{reg}.json"
        snap_path = out_dir / rel_name
        write_snapshot(snap, snap_path)
        problems += [part_label(acct_ref.account_last4, reg, m) for m in snap["not_checked"]]
        st = _snapshot_state(res.coverage)
        region_states[reg] = st
        entries.append(
            {
                "account_hash": acct_ref.account_hash,
                "account_last4": acct_ref.account_last4,
                "region": reg,
                "state": st,
                "snapshot_file": rel_name,
                "sha256": _sha256_file(snap_path),
                "is_home_region": reg == home,
            }
        )

    for reg in sorted(set(off_regions)):
        entries.append(
            {
                "account_hash": acct_ref.account_hash,
                "account_last4": acct_ref.account_last4,
                "region": reg,
                "state": "off",
                "snapshot_file": None,
                "sha256": None,
            }
        )

    entries.sort(key=lambda e: (e["account_hash"], e["region"]))

    index = {
        "schema": SCAN_SET_SCHEMA,
        "captured_at": ts.isoformat(),
        "cloudtrail_multi_region_active": covered,
        "not_checked": sorted(set(problems + ct_nc)),
        "findings": sorted(listed, key=_finding_order),
        "entries": entries,
    }
    return index, region_results


def write_scan_set(index: dict[str, Any], out_dir: Path) -> Path:
    path = out_dir / "scan-set.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _require_region(region: str) -> None:
    if not REGION_RE.match(region):
        raise ValueError(f"scan set: {region[:40]!r} is not a region name")


def load_scan_set(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Load a scan set index, verifying relative paths and SHA-256 digests."""
    index_path = path / "scan-set.json" if path.is_dir() else path
    base = index_path.parent.resolve()
    data = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != SCAN_SET_SCHEMA:
        raise ValueError(f"expected {SCAN_SET_SCHEMA} JSON object")

    snapshots: list[dict[str, Any]] = []
    entries = data.get("entries") or []
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise ValueError("scan set: the entries are not a list of parts")
    for entry in entries:
        rel = entry.get("snapshot_file")
        region = str(entry.get("region") or "")
        if not rel:
            # A connection that does not work and lists no region is written as "all".
            if region != "all":
                _require_region(region)
            continue
        rel_path = Path(str(rel))
        if rel_path.is_absolute() or ".." in rel_path.parts:
            raise ValueError(f"scan set path escapes folder: {rel}")
        resolved = (base / rel_path).resolve()
        try:
            resolved.relative_to(base)
        except ValueError as exc:
            raise ValueError(f"scan set path escapes folder: {rel}") from exc
        if not resolved.is_file():
            raise ValueError(f"scan set snapshot file missing: {rel}")
        expected_sha = entry.get("sha256")
        if not expected_sha:
            raise ValueError(f"scan set snapshot has no SHA-256: {rel}")
        if _sha256_file(resolved) != expected_sha:
            raise ValueError(f"scan set snapshot hash mismatch: {rel}")
        snapshot = load_snapshot(resolved)
        if not (region == "all" and snapshot.get("cloud") in ("azure", "gcp")):  # all in one
            _require_region(region)
        if snapshot.get("region") != region:
            raise ValueError(f"scan set snapshot is of another region than its entry: {rel}")
        snapshots.append(snapshot)
    return data, snapshots


def summarize_scan_set(index: dict[str, Any], snapshots: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize total resources across a scan set; says ``at_least=True`` if any gap."""
    total_resources = sum(len(s.get("resources") or []) for s in snapshots)
    entries = index.get("entries") or []
    incomplete = any(e.get("state") in ("partial", "failed") for e in entries) or bool(
        index.get("not_checked")
    )
    prefix = "at least " if incomplete else ""
    return {
        "total_resources": total_resources,
        "total_label": f"{prefix}{total_resources}",
        "at_least": incomplete,
        "entries": len(entries),
        "failed_regions": [e["region"] for e in entries if e.get("state") == "failed"],
        "off_regions": [e["region"] for e in entries if e.get("state") == "off"],
    }


def merge_scan_sets(
    indices: list[dict[str, Any]], *, now: datetime | None = None
) -> dict[str, Any]:
    """Combine multiple account scan-set indices into one sorted index."""
    ts = (now or clock.utc_now()).astimezone(UTC)
    entries: list[dict[str, Any]] = []
    not_checked: list[str] = []
    findings: list[dict[str, Any]] = []
    for idx in indices:
        entries.extend(idx.get("entries") or [])
        not_checked.extend(idx.get("not_checked") or [])
        findings.extend(idx.get("findings") or [])
    entries.sort(key=lambda e: (e.get("account_hash", ""), e.get("region", "")))
    return {
        "schema": SCAN_SET_SCHEMA,
        "captured_at": ts.isoformat(),
        "not_checked": sorted(set(not_checked)),
        "entries": entries,
        "findings": sorted(findings, key=_finding_order),
    }


def _broken_entries(conn: Connection, regions: list[str], reason: str) -> list[dict[str, Any]]:
    """A connection that does not work is in the set as failed, never left out."""
    account = make_account_ref(conn.expected_account_id) if conn.expected_account_id else None
    return [
        {
            "account_hash": account.account_hash if account else "",
            "account_last4": account.account_last4 if account else "????",
            "connection": conn.name,
            "region": region,
            "state": "failed",
            "snapshot_file": None,
            "sha256": None,
            "error": reason,
        }
        for region in regions or ["all"]
    ]


def scan_connections(
    conns: list[Connection],
    *,
    out_dir: Path,
    regions: list[str],
    all_regions: bool = False,
    allow_real_aws: bool = False,
    tag_names: tuple[str, ...] = SNAPSHOT_TAGS,
) -> dict[str, Any]:
    """Scan every enabled connection into one set.

    All logins are opened and compared before anything is read.
    """
    opened: list[tuple[Connection, boto3.Session, str]] = []
    broken: list[tuple[Connection, str]] = []
    others = [conn for conn in conns if conn.enabled and conn.cloud != "aws"]
    for conn in conns:
        if not conn.enabled or conn.cloud != "aws":
            continue
        probe = (list(conn.regions) or regions or ["us-east-1"])[0]
        try:
            session, account_id = open_connection_session(
                conn, region=probe, allow_real_aws=allow_real_aws
            )
        except Exception as exc:
            broken.append((conn, connection_reason(exc)))
            continue
        opened.append((conn, session, account_id))
    if not opened and not broken and not others:
        raise ConnectionError("the connections file has no enabled connection")
    ensure_unique_accounts([(conn, account_id) for conn, _, account_id in opened])

    out_dir.mkdir(parents=True, exist_ok=True)
    indices: list[dict[str, Any]] = []
    for conn, session, account_id in opened:
        make = connection_sessions(conn, session)
        wanted, off = list(conn.regions) or regions, []
        if all_regions:
            enabled, switched_off, problem = discover_regions(session)
            if problem:
                broken.append((conn, problem))
                continue
            wanted = sorted(set(conn.regions) & set(enabled)) if conn.regions else enabled
            off = sorted(set(conn.regions) & set(switched_off)) if conn.regions else switched_off
        if not wanted:
            broken.append((conn, "no regions: name them, or give --region or --all-regions"))
            continue
        index, _ = scan_account_regions(
            session_factory=make,
            account_id=account_id,
            regions=wanted,
            off_regions=off,
            out_dir=out_dir,
            allow_real_aws=allow_real_aws,
            tag_names=tag_names,
        )
        for entry in index["entries"]:
            entry["connection"] = conn.name
        indices.append(index)

    if others:  # one after the other; one that fails is a part all the same
        from cloudspartanx.cloud_sets import scan_set_of

        indices += [scan_set_of(conn, out_dir, fake=not allow_real_aws) for conn in others]

    merged = merge_scan_sets(indices)
    for conn, reason in broken:
        merged["entries"] += _broken_entries(conn, list(conn.regions) or regions, reason)
    merged["entries"].sort(key=lambda e: (e["account_hash"], e["connection"], e["region"]))
    return merged
