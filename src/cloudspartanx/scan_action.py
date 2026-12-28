"""Helpers for the scheduled GitHub Actions scan and fix workflow (Part B).

Keeps findings files minimal and masked, enforces strict validation before fixing,
cleans up downloaded S3 state files even on error, and hides addresses on public
(or unknown-visibility) repositories.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Final

from cloudspartanx.aws_session import mask_accounts

FINDINGS_SCHEMA: Final = "cloudspartanx-findings-1"
MAX_FINDINGS_BYTES: Final = 200_000
MAX_FIXES_PER_RUN: Final = 3
_ALLOWED_TOP_KEYS: Final[frozenset[str]] = frozenset(
    {"schema", "is_private", "not_checked_count", "findings"}
)
_ALLOWED_FINDING_KEYS: Final[frozenset[str]] = frozenset(
    {"address", "type", "severity", "file", "line"}
)


class FindingsValidationError(ValueError):
    """Raised when a findings file is malformed, tampered with, or oversized."""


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


def has_open_pr_for_branch(gh_bin: str, branch: str, repo_root: Path) -> bool:
    """Return True if an open pull request already exists for ``branch``."""
    proc = subprocess.run(
        [gh_bin, "pr", "list", "--head", branch, "--state", "open", "--json", "number"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return False
    try:
        items = json.loads(proc.stdout)
    except ValueError:
        return False
    return isinstance(items, list) and len(items) > 0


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
        s3_client.download_file(bucket, key, str(target))
        yield target
    finally:
        if target.exists():
            target.unlink()
