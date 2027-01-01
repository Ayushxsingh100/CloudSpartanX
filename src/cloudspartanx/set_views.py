"""What the other commands see in a scan set.

A set has one snapshot for each account and region. Only the same account and region are ever
compared. When a part is missing, every total says "at least".
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from cloudspartanx.identity import GLOBAL_SERVICES, hide_accounts
from cloudspartanx.scan_set import load_scan_set, missing_parts, part_label

_WORST = {"not_asked": 0, "complete": 1, "partial": 2, "failed": 3, "off": 3}


class ScanSet:
    def __init__(self, path: Path) -> None:
        self.index, self.snapshots = load_scan_set(path)
        self.gaps = missing_parts(self.index)

    def count(self, number: int) -> str:
        return f"at least {number}" if self.gaps else str(number)

    def findings(self) -> list[dict[str, Any]]:
        found = self.index.get("findings") or []
        return [{**f, "rule": f.get("finding_type")} for f in found]


def is_scan_set(path: Path) -> bool:
    """A folder, or a file that says it is a scan set."""
    if path.is_dir():
        return True
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and data.get("schema") == "cloudspartanx-scan-set-1"


def _global_elsewhere(read: str, state: Any) -> bool:
    return state == "not_asked" and read.split(":")[0] in GLOBAL_SERVICES


# --- guard rules -------------------------------------------------------------------------------


def check_rule(policy: dict[str, Any], scan: ScanSet, *, now: datetime) -> dict[str, Any]:
    """One guard rule on every part that can answer it."""
    from cloudspartanx.guard_inputs import check_policy_on_snapshot

    breaches: list[dict[str, Any]] = []
    parts: list[dict[str, Any]] = []
    for snap in scan.snapshots:
        result = check_policy_on_snapshot(policy, snap, now=now)
        coverage = snap.get("coverage") or {}
        if all(_global_elsewhere(read, coverage.get(read)) for read in result["reads"]):
            continue  # S3 and IAM are answered by the region that read them
        breaches += result["breaches"]
        parts.append(
            {
                "account_last4": snap.get("account_last4"),
                "region": snap.get("region"),
                "status": result["status"],
                "breaches": len(result["breaches"]),
                "not_checked": len(result["not_checked"]),
            }
        )
    unsure = scan.gaps or not parts or any(p["status"] == "not_checked" for p in parts)
    status = "breach" if breaches else "not_checked" if unsure else "clean"
    return {
        "status": status,
        "breaches": sorted(str(b.get("ResourceKey")) for b in breaches),
        "not_judged": sum(p["not_checked"] for p in parts),
        "parts": parts,
        "missing": scan.gaps,
        "at_least": bool(scan.gaps) or any(p["status"] == "not_checked" for p in parts),
    }


def format_rule_result(name: str, result: dict[str, Any]) -> str:
    found = len(result["breaches"])
    count = f"at least {found}" if result["at_least"] else str(found)
    lines = [
        f"{name}: {result['status']}: {count} breaking resource(s), "
        f"{result['not_judged']} not judged"
    ]
    lines += [f"  - {key}" for key in result["breaches"]]
    for p in result["parts"]:
        if p["status"] == "not_checked":
            lines.append(f"  Not checked: account ...{p['account_last4']}, {p['region']}")
    lines += [f"  Not read: {gap}" for gap in result["missing"]]
    return "\n".join(lines)


# --- impact ------------------------------------------------------------------------------------


def _merge(base: dict[str, Any], others: list[dict[str, Any]], *, only_global: bool) -> dict:
    """``base`` with resources and reads of other parts of the same account."""
    coverage = dict(base.get("coverage") or {})
    resources = {r["key"]: r for r in base.get("resources") or [] if r.get("key")}
    for other in others:
        if other is base:
            continue
        for read, state in (other.get("coverage") or {}).items():
            if only_global and read.split(":")[0] not in GLOBAL_SERVICES:
                continue
            if _WORST.get(state, 3) > _WORST.get(coverage.get(read, "not_asked"), 3):
                coverage[read] = state
        for record in other.get("resources") or []:
            if record.get("key") and (not only_global or record["service"] in GLOBAL_SERVICES):
                resources.setdefault(record["key"], record)
    return {**base, "coverage": coverage, "resources": list(resources.values())}


def impact_in_set(scan: ScanSet, name: str, *, now: datetime) -> dict[str, Any]:
    """Who uses one resource, named by its key, AWS ID or name. Raises ValueError."""
    from cloudspartanx.dep_graph import build_graph, compute_impact

    keys: set[str] = set()
    for snap in scan.snapshots:
        # Account numbers are hidden in a snapshot, and the user may type the real name.
        asked = (name, hide_accounts(name, str(snap.get("account_hash") or "")))
        keys |= {
            str(r["key"])
            for r in snap.get("resources") or []
            if r.get("key") and {r["key"], r.get("aws_id"), r.get("name")} & set(asked)
        }
    if not keys:
        missing = f", and parts are missing: {'; '.join(scan.gaps)}" if scan.gaps else ""
        raise ValueError(f"this resource is not in the scan set{missing}")
    if len(keys) > 1:
        raise ValueError("more than one resource has this name. Use its key or AWS ID")
    key = keys.pop()
    account, region = key.split(":")[1:3]
    parts = [s for s in scan.snapshots if s.get("account_hash") == account]
    if region == "global":
        # Users of a role or a bucket can be in any region.
        view = _merge(parts[0], parts, only_global=False)
    else:
        base = next(s for s in parts if s.get("region") == region)
        view = _merge(base, parts, only_global=True)
    impact = compute_impact(build_graph(view), key, snapshot=view, now=now)
    if scan.gaps:
        impact["complete"] = False
        impact["incomplete_reasons"].append(f"parts are missing: {'; '.join(scan.gaps)}")
        level = impact["impact_level"]
        if level in ("limited", "wide"):
            impact["impact_level"] = f"at least {level}"
        elif level.startswith("none found"):
            impact["impact_level"] = "unknown"
    return impact


# --- snapshot diff -----------------------------------------------------------------------------


def diff_sets(old: ScanSet, new: ScanSet, *, now: datetime) -> dict[str, Any]:
    """Compare two sets, part by part. A part that only one of them has is not compared."""
    from cloudspartanx.snapshot import diff_snapshots

    def _by_part(scan: ScanSet) -> dict[tuple[str, str], dict[str, Any]]:
        return {(str(s["account_hash"]), str(s["region"])): s for s in scan.snapshots}

    before, after = _by_part(old), _by_part(new)
    counts = dict.fromkeys(("added", "removed", "changed", "unchanged", "unknown"), 0)
    parts = []
    for part in sorted(set(before) & set(after)):
        diff = diff_snapshots(before[part], after[part], now=now).to_dict()
        for name in counts:
            counts[name] += diff["counts"][name]
        parts.append({**diff, "account_last4": after[part]["account_last4"], "region": part[1]})
    alone = []
    for part in sorted(set(before) ^ set(after)):
        snap = before.get(part) or after[part]
        alone.append(part_label(str(snap["account_last4"]), part[1], "not compared"))
    gaps = sorted(set(old.gaps + new.gaps))
    return {
        "counts": counts,
        "at_least": bool(gaps or alone),
        "not_compared": alone,
        "missing": gaps,
        "parts": parts,
    }


def format_set_diff(diff: dict[str, Any]) -> str:
    counts = " ".join(f"{name}={number}" for name, number in diff["counts"].items())
    start = "at least: " if diff["at_least"] else ""
    lines = [f"Scan sets: {start}{counts}"]
    lines += [f"  {line}" for line in diff["not_compared"]]
    lines += [f"  Not read: {gap}" for gap in diff["missing"]]
    return "\n".join(lines)


# --- guardian ----------------------------------------------------------------------------------


def guardian_on_set(scan: ScanSet) -> dict[str, Any]:
    from cloudspartanx.guardian_checks import run_all_checks

    findings: dict[str, dict[str, Any]] = {}
    not_checked: list[dict[str, str]] = []
    for snap in scan.snapshots:
        result = run_all_checks(snap)
        for item in result["findings"]:
            findings.setdefault(json.dumps(item, sort_keys=True), item)
        where = f"account ...{snap.get('account_last4')}, {snap.get('region')}"
        not_checked += [{**item, "where": where} for item in result["not_checked"]]
    return {
        "total": scan.count(len(findings)),
        "findings": list(findings.values()),
        "not_checked": not_checked,
        "missing": scan.gaps,
    }
