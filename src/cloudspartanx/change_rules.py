"""Safe EC2 change rules (count, instance_type, storage) for Phase 10A.

Unknown values stay NOT_CHECKED. Security group, IAM, deletion, or shrinking
storage changes are NEVER hidden and always produce the worst verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Final

from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS

DEFAULT_MAX_NEW_SERVERS: Final = 5
DEFAULT_MAX_STORAGE_GB: Final = 500
DEFAULT_ALLOWED_INSTANCE_TYPES: Final[frozenset[str]] = frozenset(
    {
        "t3.nano",
        "t3.micro",
        "t3.small",
        "t3.medium",
        "t3.large",
        "t3.xlarge",
        "t3a.micro",
        "t3a.small",
        "t3a.medium",
        "m6i.large",
        "m6i.xlarge",
        "c6i.large",
        "c6i.xlarge",
    }
)

_SAFE_MUTABLE_FIELDS: Final[frozenset[str]] = frozenset(
    {"count", "instance_type", "root_volume_size_gb"}
)


@dataclass(frozen=True)
class ChangeLimits:
    max_new_servers: int = DEFAULT_MAX_NEW_SERVERS
    max_storage_gb: int = DEFAULT_MAX_STORAGE_GB
    allowed_types: frozenset[str] = DEFAULT_ALLOWED_INSTANCE_TYPES


@dataclass(frozen=True)
class InstanceChangeVerdict:
    outcome: str  # PASS | BLOCK | NOT_CHECKED
    reasons: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)


def evaluate_ec2_change(
    old_instance: dict[str, Any],
    new_instance: dict[str, Any],
    *,
    limits: ChangeLimits | None = None,
) -> InstanceChangeVerdict:
    """Evaluate a change to one ``aws_instance`` configuration."""
    lim = limits or ChangeLimits()
    reasons: list[str] = []
    warnings: list[str] = []
    outcome = PASS

    def _set_worst(next_out: str, reason: str) -> None:
        nonlocal outcome
        reasons.append(reason)
        order = {PASS: 0, NOT_CHECKED: 1, BLOCK: 2}
        if order[next_out] > order[outcome]:
            outcome = next_out

    # Any change outside the 3 allowed fields (e.g., subnet, SG, IAM role, ami, encryption)
    all_keys = set(old_instance) | set(new_instance)
    other_keys = sorted(k for k in all_keys if k not in _SAFE_MUTABLE_FIELDS)
    for k in other_keys:
        if old_instance.get(k) != new_instance.get(k):
            if k == "encrypted" and old_instance.get(k) is True and new_instance.get(k) is not True:
                _set_worst(BLOCK, f"encryption removed on {k}")
            else:
                _set_worst(BLOCK, f"unapproved attribute changed alongside EC2 change: {k}")

    # 1. Count change (plain integer only; unknown -> NOT_CHECKED)
    old_c = old_instance.get("count", 1)
    new_c = new_instance.get("count", 1)
    if old_c != new_c:
        if (
            not isinstance(old_c, int)
            or not isinstance(new_c, int)
            or isinstance(old_c, bool)
            or isinstance(new_c, bool)
        ):
            _set_worst(NOT_CHECKED, "count value is unknown or not a plain integer")
        elif new_c < old_c:
            _set_worst(BLOCK, f"count reduced from {old_c} to {new_c} (deletes instances)")
        elif new_c - old_c > lim.max_new_servers:
            _set_worst(
                BLOCK,
                f"adding {new_c - old_c} servers exceeds limit of {lim.max_new_servers}",
            )

    # 2. Instance type change (warns about restart)
    old_t = old_instance.get("instance_type")
    new_t = new_instance.get("instance_type")
    if old_t != new_t:
        if not isinstance(new_t, str) or not new_t:
            _set_worst(NOT_CHECKED, "new instance_type is unknown")
        elif new_t not in lim.allowed_types:
            _set_worst(BLOCK, f"instance_type {new_t} is not in allowed types")
        else:
            warnings.append(f"changing instance_type from {old_t} to {new_t} requires a restart")

    # 3. Storage size change (shrinking -> BLOCK + lost data warning)
    old_s = old_instance.get("root_volume_size_gb")
    new_s = new_instance.get("root_volume_size_gb")
    if old_s != new_s:
        if not isinstance(old_s, int) or not isinstance(new_s, int):
            _set_worst(NOT_CHECKED, "storage size is unknown")
        elif new_s < old_s:
            warnings.append("shrinking storage can cause data loss")
            _set_worst(BLOCK, f"storage shrunk from {old_s} GB to {new_s} GB")
        elif new_s > lim.max_storage_gb:
            _set_worst(BLOCK, f"storage {new_s} GB exceeds limit of {lim.max_storage_gb} GB")

    return InstanceChangeVerdict(
        outcome=outcome,
        reasons=tuple(reasons),
        warnings=tuple(warnings),
        details={"old_count": old_c, "new_count": new_c, "old_type": old_t, "new_type": new_t},
    )
