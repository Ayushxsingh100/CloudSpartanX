"""Helpers for the scheduled GitHub Actions scan and fix workflow (Part B).

Keeps findings files minimal and masked, enforces strict validation before fixing,
cleans up downloaded S3 state files even on error, checks repository visibility via
the GitHub API (defaulting to public on failure), and runs up to 3 fixable findings
independently.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from cloudspartanx.aws_session import mask_accounts

FINDINGS_SCHEMA: Final = "cloudspartanx-findings-1"
MAX_FINDINGS_BYTES: Final = 200_000
MAX_FIXES_PER_RUN: Final = 3
FIXABLE_TYPES: Final[frozenset[str]] = frozenset(
    {
        "SSH_OPEN_TO_INTERNET",
        "S3_PUBLIC_ACCESS_NOT_BLOCKED",
        "RDS_PUBLICLY_ACCESSIBLE",
        "RDS_NO_BACKUPS",
        "RDS_NO_DELETION_PROTECTION",
        "KMS_ROTATION_DISABLED",
        "CLOUDTRAIL_NOT_LOGGING",
        "S3_DEFAULT_ENCRYPTION_MISSING",
        "RDP_OPEN_TO_INTERNET",
        "DATABASE_PORT_OPEN_TO_INTERNET",
        "PORT_OPEN_TO_INTERNET",
    }
)
_ALLOWED_TOP_KEYS: Final[frozenset[str]] = frozenset(
    {"schema", "is_private", "not_checked_count", "findings"}
)
_ALLOWED_FINDING_KEYS: Final[frozenset[str]] = frozenset(
    {"address", "type", "severity", "file", "line"}
)


class FindingsValidationError(ValueError):
    """Raised when a findings file is malformed, tampered with, or oversized."""


def detect_repo_private(
    repo: str,
    token: str,
    *,
    api_url: str = "https://api.github.com",
    requester: Any | None = None,
) -> bool:
    """Return True only when the GitHub API explicitly reports ``private: true``."""
    if not repo or not token:
        return False
    url = f"{api_url.rstrip('/')}/repos/{repo}"
    if requester is not None:
        try:
            data = requester(url, token)
            return bool(data.get("private") is True)
        except Exception:
            return False
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "CloudSpartanX-Action",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
        return bool(data.get("private") is True)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return False


def build_findings_file(
    matched: list[Any],
    not_checked: list[str],
    *,
    is_private: bool | None,
) -> dict[str, Any]:
    """Build a minimal masked findings document. Unknown visibility is treated as public."""
    private = is_private is True
    items: list[dict[str, Any]] = []
    for m in matched:
        f = m.finding
        items.append(
            {
                "address": mask_accounts(str(m.address or "")),
                "type": str(f.finding_type),
                "severity": str(f.severity),
                "file": mask_accounts(str(m.file or "")),
                "line": int(m.line or 0),
            }
        )
    return {
        "schema": FINDINGS_SCHEMA,
        "is_private": private,
        "not_checked_count": len(not_checked),
        "findings": items,
    }


def guard_finding_item(rule: dict[str, Any], resource_key: str) -> dict[str, Any]:
    """A broken guard rule as a finding. The alert shows it, and no fixer takes it."""
    resource = ":".join(resource_key.split(":")[3:])  # without the account part
    return {
        "address": mask_accounts(f"{rule['policy']['name']}: {resource}"),
        "type": "GUARD_RULE",
        "severity": str(rule["severity"]),
        "file": "",
        "line": 0,
    }


def write_findings_file(doc: dict[str, Any], path: Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return target


def load_and_validate_findings_file(path: Path) -> dict[str, Any]:
    """Strictly validate a findings JSON file before handing it to the fixer."""
    target = Path(path)
    raw = target.read_bytes()
    if len(raw) > MAX_FINDINGS_BYTES:
        raise FindingsValidationError(f"findings file exceeds {MAX_FINDINGS_BYTES} bytes")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise FindingsValidationError(f"findings file is not valid JSON: {exc}") from exc

    if not isinstance(doc, dict) or set(doc.keys()) != _ALLOWED_TOP_KEYS:
        raise FindingsValidationError("findings file has unexpected or missing top-level keys")
    if doc["schema"] != FINDINGS_SCHEMA:
        raise FindingsValidationError(f"unexpected findings schema: {doc['schema']!r}")
    if not isinstance(doc["is_private"], bool):
        raise FindingsValidationError("is_private must be a boolean")
    if not isinstance(doc["not_checked_count"], int) or isinstance(doc["not_checked_count"], bool):
        raise FindingsValidationError("not_checked_count must be an integer")
    if not isinstance(doc["findings"], list):
        raise FindingsValidationError("findings must be a list")

    for entry in doc["findings"]:
        if not isinstance(entry, dict) or set(entry.keys()) != _ALLOWED_FINDING_KEYS:
            raise FindingsValidationError("finding entry has unexpected or missing keys")
        for key in ("address", "type", "severity", "file"):
            if not isinstance(entry[key], str):
                raise FindingsValidationError(f"finding.{key} must be a string")
        if not isinstance(entry["line"], int) or isinstance(entry["line"], bool):
            raise FindingsValidationError("finding.line must be an integer")
    return doc


def format_scan_summary(doc: dict[str, Any], *, is_private: bool | None) -> str:
    """Format scan output. Public or unknown-visibility repositories show counts only."""
    findings = doc.get("findings", [])
    not_checked_count = int(doc.get("not_checked_count", 0))
    if is_private is not True:
        return (
            "Public repository (or unknown visibility): showing counts only to avoid exposing "
            "resource addresses.\n"
            f"- Findings: {len(findings)}\n"
            f"- Not checked items: {not_checked_count}\n"
        )
    lines = [
        f"Findings: {len(findings)}",
        f"Not checked items: {not_checked_count}",
    ]
    for item in findings:
        loc = f"{item['file']}:{item['line']}" if item["file"] else "unmatched"
        lines.append(f"- [{item['severity']}] {item['type']}: {item['address']} ({loc})")
    return "\n".join(lines) + "\n"


def fixed_branch_name(address: str) -> str:
    """Return a deterministic branch name for one Terraform address."""
    digest = hashlib.sha256(address.encode("utf-8")).hexdigest()[:12]
    return f"cloudspartanx/auto-fix-{digest}"


def has_open_pr_for_branch(gh_bin: str, branch: str, repo_root: Path) -> bool | None:
    """Check if an open PR exists for ``branch`` or ``branch-<random end>``.

    Returns ``True`` if open PR exists, ``False`` if confirmed none, or ``None`` if
    ``gh`` errored (callers must skip rather than risk duplicate PRs).
    """
    try:
        proc = subprocess.run(
            [
                *(gh_bin, "pr", "list", "--state", "open", "--limit", "1000"),
                *("--json", "headRefName,isCrossRepository"),
            ],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    try:
        items = json.loads(proc.stdout)
    except ValueError:
        return None
    if not isinstance(items, list):
        return None
    # A pull request from a fork can use any branch name, so it does not count.
    return any(
        str(i.get("headRefName", "")).startswith(branch) and not i.get("isCrossRepository")
        for i in items
    )


def select_ssh_findings(
    doc: dict[str, Any], *, limit: int = MAX_FIXES_PER_RUN
) -> list[dict[str, Any]]:
    """Select up to ``limit`` matched open-SSH findings from a validated findings document."""
    selected: list[dict[str, Any]] = []
    for item in doc.get("findings", []):
        if item.get("type") == "SSH_OPEN_TO_INTERNET" and item.get("address"):
            selected.append(item)
        if len(selected) >= limit:
            break
    return selected


def select_fixable_findings(
    doc: dict[str, Any], *, limit: int = MAX_FIXES_PER_RUN
) -> list[dict[str, Any]]:
    """Select up to ``limit`` matched SSH or S3 findings from a validated findings document."""
    from cloudspartanx import cloud_fix

    selected: list[dict[str, Any]] = []
    for item in doc.get("findings", []):
        address = str(item.get("address") or "")
        kinds = cloud_fix.TYPES if cloud_fix.is_other_cloud(address) else FIXABLE_TYPES
        if item.get("type") in kinds and address:
            selected.append(item)
        if len(selected) >= limit:
            break
    return selected


def parse_s3_uri(uri: str) -> tuple[str, str]:
    if not uri.startswith("s3://"):
        raise ValueError(f"state-s3 must start with s3://, got {uri!r}")
    rest = uri[len("s3://") :]
    if "/" not in rest:
        raise ValueError(f"state-s3 must be s3://bucket/key, got {uri!r}")
    bucket, key = rest.split("/", 1)
    if not bucket or not key:
        raise ValueError(f"state-s3 must include bucket and key, got {uri!r}")
    return bucket, key


@contextmanager
def download_s3_state(s3_client: Any, s3_uri: str, dest_path: Path) -> Iterator[Path]:
    """Download an S3 state file to ``dest_path`` and always delete it on exit."""
    bucket, key = parse_s3_uri(s3_uri)
    target = Path(dest_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        # One plain GetObject: download_file also asks for HeadObject, which the guard refuses.
        with s3_client.get_object(Bucket=bucket, Key=key)["Body"] as body, target.open("wb") as out:
            shutil.copyfileobj(body, out)
        yield target
    finally:
        if target.exists():
            target.unlink()


@dataclass
class FixFindingsOutcome:
    attempted: int = 0
    opened_prs: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    plans: list[str] = field(default_factory=list)  # for a person: never a pull request
    notes: list[str] = field(default_factory=list)

    def format_summary(self, *, is_private: bool | None) -> str:
        if is_private is not True:
            return (
                f"Attempted: {self.attempted}\n"
                f"Pull requests opened: {len(self.opened_prs)}\n"
                f"Skipped: {len(self.skipped)}\n"
                f"Failed: {len(self.failed)}\n"
                + (f"Plans for a person: {len(self.plans)}\n" if self.plans else "")
            )
        lines = [
            f"Attempted: {self.attempted}",
            f"Pull requests opened: {len(self.opened_prs)}",
        ]
        for url in self.opened_prs:
            lines.append(f"  - PR: {url}")
        for reason in self.skipped:
            lines.append(f"  - Skipped: {reason}")
        for reason in self.failed:
            lines.append(f"  - Failed: {reason}")
        for plan in self.plans:
            lines.append(f"Plan for a person (no pull request): {plan}")
        lines.extend(self.notes)
        return "\n".join(lines) + "\n"


def _plan_text(result: Any) -> str:
    steps = " ".join(f"{n}. {step}" for n, step in enumerate(result.plan, 1))
    where = result.address or "a resource with no known address in the code"
    return f"{result.finding_type} on {where}: {'; '.join(result.reasons)}. {steps}"


def _repair_text(code_path: Path, result: Any) -> tuple[str, str]:
    """Title and text of the pull request of a repair by a rule."""
    from cloudspartanx.propose import _unified_diff
    from cloudspartanx.source_copy import source_dirs

    diff = _unified_diff(code_path, result.fixed_dir, source_dirs(code_path, code_path))
    proven = "\n".join(f"- `{r.invariant_id}`: {r.outcome} {r.reason}" for r in result.report.rules)
    link = f"\n\nProvider documentation: {result.doc_url}" if result.doc_url else ""
    body = (
        f"## What was wrong\n\n{result.finding_type} on {result.address}\n\n"
        f"## Risk before you merge\n\n{result.risk}{link}\n\n"
        f"## What changes\n\n```diff\n{diff.strip()}\n```\n\n"
        f"## What was proven\n\nCheck result: **{result.report.outcome}**\n\n{proven}\n\n"
        "Made by a rule, not by AI.\n\n"
        "> A person must review, merge, and deploy this pull request. "
        "The finding is fixed only after a later complete scan no longer finds it.\n"
    )
    return f"Fix {result.finding_type} on {result.address}", body


def run_fix_findings(
    findings_path: Path,
    code_dir: Path,
    *,
    model_spec: str,
    mirror_dir: Path | None = None,
    base_branch: str = "main",
    repo_root: Path | None = None,
    open_github_pr: bool = True,
    gh_bin: str | None = None,
    limit: int = MAX_FIXES_PER_RUN,
    terraform_validate: Any | None = None,
    allowed_range: str | None = None,
    out_dir: Path | None = None,
    data_dir: Path | None = None,
) -> FixFindingsOutcome:
    """Fix up to ``limit`` findings independently; only PASS opens a pull request."""
    from cloudspartanx import attr_fix, cloud_fix
    from cloudspartanx.checker import PASS
    from cloudspartanx.fixer import FixResult, run_fix_loop, save_fix_artifact
    from cloudspartanx.propose import propose_fix
    from cloudspartanx.rag import RAG_DEFAULT
    from cloudspartanx.s3_fix import S3_FIX_LABEL, fix_s3_public_access

    doc = load_and_validate_findings_file(Path(findings_path))
    is_private = doc.get("is_private") is True
    selected = select_fixable_findings(doc, limit=limit)
    root = (repo_root or Path.cwd()).resolve()
    code_path = Path(code_dir).resolve()
    try:
        target_subdir = code_path.relative_to(root).as_posix()
    except ValueError:
        target_subdir = "."

    gh = gh_bin or shutil.which("gh") or "gh"
    out = FixFindingsOutcome()
    store = None
    if data_dir is not None:
        from cloudspartanx.finding_states import Store

        store = Store(data_dir)

    # What has no automatic fix at all gets its plan, and does not use up the limit.
    for item in doc.get("findings", []):
        address = str(item.get("address") or "")
        # Of Azure and Google, what has no repair by a rule goes to a person.
        unrepaired = cloud_fix.is_other_cloud(address) and item.get("type") not in (cloud_fix.TYPES)
        if item.get("type") in attr_fix.PLAN_ONLY or unrepaired:
            res = attr_fix.repair(code_path, str(item["address"]), str(item["type"]))
            out.plans.append(_plan_text(res))

    for item in selected:
        addr = str(item["address"])
        ftype = str(item["type"])
        branch = fixed_branch_name(addr)
        out.attempted += 1

        if open_github_pr:
            pr_state = has_open_pr_for_branch(gh, branch, root)
            if pr_state is None:
                out.skipped.append(f"{addr} (gh error checking open PRs)")
                continue
            if pr_state is True:
                out.skipped.append(f"{addr} (open PR already exists on {branch})")
                continue

        try:
            change_text = None
            if ftype in attr_fix.REPAIR_TYPES or cloud_fix.is_other_cloud(addr):
                repaired = attr_fix.repair(code_path, addr, ftype, allowed_range=allowed_range)
                if repaired.outcome == attr_fix.NEEDS_PERSON:
                    out.plans.append(_plan_text(repaired))
                    continue
                if repaired.outcome == attr_fix.NOTHING:
                    out.skipped.append(f"{addr} ({ftype}: the code is already safe)")
                    continue
                if repaired.outcome != PASS or repaired.fixed_dir is None:
                    why = "; ".join(repaired.reasons[:2])
                    out.failed.append(f"{addr} ({repaired.outcome}: {why})")
                    continue
                new_dir = repaired.fixed_dir
                change_text = _repair_text(code_path, repaired)
                fix_result = None
            elif ftype == "S3_PUBLIC_ACCESS_NOT_BLOCKED":
                s3_res = fix_s3_public_access(code_path, addr)
                if s3_res.outcome != PASS or s3_res.fixed_dir is None:
                    out.failed.append(f"{addr} ({s3_res.outcome})")
                    continue
                fix_result = FixResult(
                    outcome=PASS,
                    model="rule",
                    model_notice=S3_FIX_LABEL,
                    target_sg_address=s3_res.bucket_address,
                    winning_dir=s3_res.fixed_dir,
                    winning_report=s3_res.report,
                    allowed_scope=(s3_res.bucket_address,),
                )
                new_dir = s3_res.fixed_dir
            else:
                fix_result = run_fix_loop(
                    code_path,
                    addr,
                    model_spec=model_spec,
                    mirror_dir=mirror_dir,
                    rag=RAG_DEFAULT,
                    terraform_validate=terraform_validate,
                )
                if fix_result.outcome != PASS or fix_result.winning_dir is None:
                    out.failed.append(f"{addr} ({fix_result.outcome})")
                    continue
                new_dir = fix_result.winning_dir

            if fix_result is not None:
                save_fix_artifact(fix_result, code_path, address=addr)
            proposal = propose_fix(
                code_path,
                new_dir,
                fix_result,
                problem_summary=f"{ftype} finding",
                change_text=change_text,
                output_dir=Path(out_dir) / f"{ftype.lower()}-{branch[-12:]}" if out_dir else None,
                github=open_github_pr,
                repo_root=root,
                target_subdir=target_subdir,
                branch_name=branch,
                base_branch=base_branch,
                is_demo=False,
                code_subdir=fix_result.code_subdir if fix_result else ".",
            )
            if store is not None:
                fix_id = hashlib.sha256(proposal.diff.encode("utf-8")).hexdigest()[:12]
                if not store.register_fix(ftype, addr, fix_id):
                    out.notes.append(f"Not tracked: no open finding of {ftype} for {addr}")
                store.save()
            if proposal.pr_url:
                out.opened_prs.append(proposal.pr_url)
            elif not open_github_pr:
                out.opened_prs.append(f"dry-run:{branch}")
        except Exception as exc:
            out.failed.append(
                f"{addr} ({type(exc).__name__})" if is_private else type(exc).__name__
            )
            continue

    return out
