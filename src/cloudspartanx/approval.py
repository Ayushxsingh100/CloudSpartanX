"""Fix versioning, approval state machine, pre-use verify, and Trusted rule (Phase 12A-C, 12E)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

APPROVAL_STATES: Final[frozenset[str]] = frozenset(
    {"waiting", "approved", "rejected", "expired", "replaced"}
)
DEFAULT_APPROVAL_DAYS: Final = 7
_SKIP_DIRS: Final[frozenset[str]] = frozenset({".git", ".terraform", ".venv", "__pycache__"})


def folder_content_hash(folder: Path) -> str:
    """Hash every relevant file in ``folder`` (including .tfvars & local modules).

    Line endings are normalized (CRLF -> LF) so Windows and Linux produce the
    exact same hash, while any single changed byte produces a new hash.
    """
    root = Path(folder).resolve()
    h = hashlib.sha256()
    files: list[Path] = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        # Downloaded modules are code that Terraform runs, so they count.
        inside = rel_parts[2:] if rel_parts[:2] == (".terraform", "modules") else rel_parts
        if any(part in _SKIP_DIRS for part in inside):
            continue
        # State and plan files change with every run and are not code.
        if p.name.endswith((".tfstate", ".tfplan")) or ".tfstate." in p.name:
            continue
        files.append(p)
    files.sort(key=lambda p: p.relative_to(root).as_posix())
    for p in files:
        rel = p.relative_to(root).as_posix()
        raw = p.read_bytes().replace(b"\r\n", b"\n")
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(hashlib.sha256(raw).digest())
    return h.hexdigest()


def compute_fix_version(
    *,
    before_hash: str,
    after_hash: str,
    resource: str,
    change_kind: str,
    pr_url: str,
    server_check_id: str,
) -> str:
    """Compute one SHA-256 version hash covering the fix record metadata (no code stored)."""
    material = "\n".join(
        [
            before_hash.strip().lower(),
            after_hash.strip().lower(),
            resource.strip(),
            change_kind.strip(),
            pr_url.strip(),
            server_check_id.strip(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class FixApprovalRecord:
    version_hash: str
    before_hash: str
    after_hash: str
    author_id: str
    check_source: str  # "server_check" | "uploaded"
    check_status: str  # "pass" | "block" | "not_checked"
    state: str = "waiting"
    approver_id: str | None = None
    reason: str = ""
    decided_at: datetime | None = None
    expires_at: datetime | None = None
    self_approved: bool = False
    note: str = ""


def decide_approval(
    record: FixApprovalRecord,
    *,
    actor_id: str,
    actor_role: str,
    decision: str,  # "approved" | "rejected"
    reason: str,
    member_count: int,
    now: datetime,
    ttl_days: int = DEFAULT_APPROVAL_DAYS,
) -> FixApprovalRecord:
    """Apply an approval or rejection decision with strict rules."""
    if record.state != "waiting":
        raise ValueError(f"conflict: approval is already {record.state}")
    if actor_role not in ("owner", "approver"):
        raise PermissionError("only an owner or approver can decide an approval")
    cleaned_reason = str(reason or "").strip()
    if not cleaned_reason:
        raise ValueError("a reason is required for every decision")
    if decision not in ("approved", "rejected"):
        raise ValueError(f"invalid decision: {decision}")

    now_utc = now.astimezone(UTC)
    if decision == "approved":
        if record.check_source != "server_check" or record.check_status != "pass":
            raise ValueError("only a server check with Pass can be approved (claims are refused)")
        self_approved = actor_id == record.author_id
        if self_approved and member_count > 1:
            raise PermissionError("author cannot approve their own change in a shared project")
        note = "approved by the same person" if self_approved else ""
        return replace(
            record,
            state="approved",
            approver_id=actor_id,
            reason=cleaned_reason,
            decided_at=now_utc,
            expires_at=now_utc + timedelta(days=ttl_days),
            self_approved=self_approved,
            note=note,
        )
    return replace(
        record,
        state="rejected",
        approver_id=actor_id,
        reason=cleaned_reason,
        decided_at=now_utc,
        expires_at=None,
    )


def verify_before_use(
    record: FixApprovalRecord | None,
    *,
    current_version_hash: str,
    approver_still_authorized: bool,
    now: datetime,
) -> tuple[bool, str]:
    """Return ``(True, 'ok')`` ONLY if version, approval, expiry, role, and check are all valid."""
    if record is None:
        return False, "no approval record (server unreachable or missing)"
    if record.version_hash != current_version_hash:
        return False, "version hash mismatch: code or check changed after approval"
    if record.check_source != "server_check" or record.check_status != "pass":
        return False, "missing passing server check"
    if record.state != "approved":
        return False, f"approval state is {record.state}, not approved"
    if not approver_still_authorized:
        return False, "approver no longer holds owner/approver role"
    if record.expires_at is None or now.astimezone(UTC) >= record.expires_at.astimezone(UTC):
        return False, "approval has expired"
    return True, "ok"


def is_fix_trusted(
    *,
    merged: bool,
    post_merge_snapshot_complete: bool,
    post_merge_scan_time: datetime | None,
    merged_at: datetime | None,
    problem_still_present: bool,
    new_problems_introduced: bool,
) -> tuple[bool, str]:
    """A fix is Trusted ONLY after a complete post-merge snapshot confirms it is gone."""
    if not merged or merged_at is None:
        return False, "fix is not merged"
    if not post_merge_snapshot_complete:
        return False, "post-merge snapshot is not complete"
    if post_merge_scan_time is None or post_merge_scan_time <= merged_at:
        return False, "no snapshot taken after merge"
    if problem_still_present:
        return False, "problem is still present in post-merge scan"
    if new_problems_introduced:
        return False, "post-merge scan found new problems"
    return True, "trusted"
