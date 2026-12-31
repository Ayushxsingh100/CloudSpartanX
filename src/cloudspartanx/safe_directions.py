"""Phase 17 safe-direction table, deterministic auto-fix plans, and repair state rules.

Auto-fixes are deterministic code edits (never AI), verified by the real checker.
Changes that force AWS replacement (for example ``storage_encrypted`` on an existing DB
or ``encrypted`` on an existing EBS volume) ONLY produce a human plan, never a PR.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final


@dataclass(frozen=True)
class SafeDirection:
    resource_type: str
    attribute: str
    safe_value: bool | int
    replaces: bool
    restarts: bool
    warning: str
    doc_url: str
    default: bool | int | None = None  # provider default; None: not certain


SAFE_DIRECTIONS: Final[dict[tuple[str, str], SafeDirection]] = {
    ("aws_db_instance", "publicly_accessible"): SafeDirection(
        resource_type="aws_db_instance",
        attribute="publicly_accessible",
        safe_value=False,
        replaces=False,
        restarts=False,
        warning="Making a database non-public can cut off users connecting from outside the VPC.",
        doc_url="https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance#publicly_accessible",
        default=False,
    ),
    ("aws_db_instance", "backup_retention_period"): SafeDirection(
        resource_type="aws_db_instance",
        attribute="backup_retention_period",
        safe_value=7,
        replaces=False,
        restarts=True,
        warning="Turning on automated backups (from 0 to 7 days) can restart the database.",
        doc_url="https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance#backup_retention_period",
        default=0,
    ),
    ("aws_db_instance", "deletion_protection"): SafeDirection(
        resource_type="aws_db_instance",
        attribute="deletion_protection",
        safe_value=True,
        replaces=False,
        restarts=False,
        warning="",
        doc_url="https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance#deletion_protection",
        default=False,
    ),
    ("aws_kms_key", "enable_key_rotation"): SafeDirection(
        resource_type="aws_kms_key",
        attribute="enable_key_rotation",
        safe_value=True,
        replaces=False,
        restarts=False,
        warning="",
        doc_url="https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/kms_key#enable_key_rotation",
        default=False,
    ),
    ("aws_cloudtrail", "enable_logging"): SafeDirection(
        resource_type="aws_cloudtrail",
        attribute="enable_logging",
        safe_value=True,
        replaces=False,
        restarts=False,
        warning="",
        doc_url="https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudtrail#enable_logging",
        default=True,
    ),
    ("aws_db_instance", "storage_encrypted"): SafeDirection(
        resource_type="aws_db_instance",
        attribute="storage_encrypted",
        safe_value=True,
        replaces=True,
        restarts=True,
        warning="Forces replacement of the existing database; plan only, never an auto PR.",
        doc_url="https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance#storage_encrypted",
        default=False,
    ),
    ("aws_ebs_volume", "encrypted"): SafeDirection(
        resource_type="aws_ebs_volume",
        attribute="encrypted",
        safe_value=True,
        replaces=True,
        restarts=False,
        warning="Forces replacement of the existing disk; plan only, never an auto PR.",
        doc_url="https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ebs_volume#encrypted",
    ),
}


def judge_direction(
    resource_type: str,
    attribute: str,
    old_val: Any,
    new_val: Any,
) -> str:
    """Return ``PASS``, ``BLOCK``, or ``NOT_CHECKED`` for a single attribute change."""
    spec = SAFE_DIRECTIONS.get((resource_type, attribute))
    if spec is None:
        return "NOT_CHECKED"
    if isinstance(spec.safe_value, bool):
        if old_val is not spec.safe_value and new_val is spec.safe_value:
            return "PASS"
        if old_val is spec.safe_value and new_val is not spec.safe_value:
            return "BLOCK"
        return "NOT_CHECKED"
    if (
        isinstance(old_val, int)
        and not isinstance(old_val, bool)
        and isinstance(new_val, int)
        and not isinstance(new_val, bool)
    ):
        if old_val < spec.safe_value <= new_val:
            return "PASS"
        if new_val < old_val:
            return "BLOCK"
    return "NOT_CHECKED"


def plan_or_fix_attribute(
    resource_type: str,
    attribute: str,
    tf_text: str,
    *,
    source_is_dynamic: bool = False,
    name: str = "",
) -> dict[str, Any]:
    """Return either a deterministic ``auto_fix`` patch or a ``plan_only`` response."""
    spec = SAFE_DIRECTIONS.get((resource_type, attribute))
    if spec is None:
        return {
            "mode": "plan_only",
            "reason": f"attribute {resource_type}.{attribute} is not in the safe-direction table",
            "allow_pr": False,
        }
    if spec.replaces or source_is_dynamic:
        why = (
            "forces AWS resource replacement"
            if spec.replaces
            else "value comes from a variable, module, or loop"
        )
        return {
            "mode": "plan_only",
            "reason": why,
            "warning": spec.warning,
            "doc_url": spec.doc_url,
            "allow_pr": False,
            "steps": [
                "Take a snapshot/backup of the existing resource.",
                f"Create a replacement with {attribute} = {str(spec.safe_value).lower()}.",
                "Switch traffic and verify before removing the old resource.",
            ],
        }

    rendered = (
        str(spec.safe_value).lower() if isinstance(spec.safe_value, bool) else str(spec.safe_value)
    )
    from cloudspartanx.attr_fix import NeedsPersonError, set_in_text

    try:
        new_text = set_in_text(tf_text, resource_type, name, attribute, rendered)
    except NeedsPersonError as exc:
        return {
            "mode": "plan_only",
            "reason": str(exc),
            "warning": spec.warning,
            "doc_url": spec.doc_url,
            "allow_pr": False,
        }
    changed = new_text != tf_text
    return {
        "mode": "auto_fix",
        "changed": changed,
        "updated_text": new_text,
        "warning": spec.warning,
        "doc_url": spec.doc_url,
        "allow_pr": changed,
    }


def apply_finding_repair_state(
    records: list[dict[str, Any]],
    *,
    finding_id: str,
    action: str,  # "acknowledge" | "register_fix" | "refuse_fix" | "complete_scan_clean"
    fix_id: str | None = None,
) -> dict[str, Any]:
    """Manage ``acknowledged`` and ``in_repair`` lifecycle rules cleanly.

    - ``acknowledged`` hides nothing (stays active).
    - ``in_repair`` requires a registered fix; a newer fix supersedes the older approval.
    - ``refuse_fix`` reopens the finding.
    - Only ``complete_scan_clean`` marks a finding ``fixed``.
    """
    rec = next((r for r in records if r.get("finding_id") == finding_id), None)
    if rec is None:
        raise ValueError(f"finding not found: {finding_id}")

    if action == "acknowledge":
        rec["state"] = "acknowledged"
        rec["hidden"] = False
    elif action == "register_fix":
        if not fix_id:
            raise ValueError("in_repair requires a registered fix_id")
        prev_fix = rec.get("active_fix_id")
        if prev_fix and prev_fix != fix_id:
            rec.setdefault("superseded_fixes", []).append(prev_fix)
            rec["approval_valid"] = False
        rec["active_fix_id"] = fix_id
        rec["state"] = "in_repair"
    elif action == "refuse_fix":
        rec["state"] = "open"
        rec["active_fix_id"] = None
        rec["approval_valid"] = False
    elif action == "complete_scan_clean":
        rec["state"] = "fixed"
        rec["active_fix_id"] = None
    else:
        raise ValueError(f"unknown lifecycle action: {action}")
    return rec
