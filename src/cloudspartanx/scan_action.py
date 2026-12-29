"""Helpers for the scheduled GitHub Actions scan and fix workflow (Part B).

Keeps findings files minimal and masked, enforces strict validation before fixing,
cleans up downloaded S3 state files even on error, checks repository visibility via
the GitHub API (defaulting to public on failure), and runs up to 3 fixable findings
independently.
"""

from __future__ import annotations

import hashlib
import json
import os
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
    {"SSH_OPEN_TO_INTERNET", "S3_PUBLIC_ACCESS_NOT_BLOCKED"}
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
    selected: list[dict[str, Any]] = []
    for item in doc.get("findings", []):
        if item.get("type") in FIXABLE_TYPES and item.get("address"):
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

    def format_summary(self, *, is_private: bool | None) -> str:
        if is_private is not True:
            return (
                f"Attempted: {self.attempted}\n"
                f"Pull requests opened: {len(self.opened_prs)}\n"
                f"Skipped: {len(self.skipped)}\n"
                f"Failed: {len(self.failed)}\n"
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
        return "\n".join(lines) + "\n"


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
) -> FixFindingsOutcome:
    """Fix up to ``limit`` findings independently; only PASS opens a pull request."""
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
            if ftype == "S3_PUBLIC_ACCESS_NOT_BLOCKED":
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

            save_fix_artifact(fix_result, code_path, address=addr)
            proposal = propose_fix(
                code_path,
                new_dir,
                fix_result,
                problem_summary=f"{ftype} finding",
                github=open_github_pr,
                repo_root=root,
                target_subdir=target_subdir,
                branch_name=branch,
                base_branch=base_branch,
                is_demo=False,
                code_subdir=fix_result.code_subdir,
            )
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


def clear_aws_env() -> dict[str, str]:
    """Return a copy of ``os.environ`` with all ``AWS_*`` variables removed."""
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("AWS_")}
