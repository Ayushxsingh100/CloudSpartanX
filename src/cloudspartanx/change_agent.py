"""Safe change-request parser and planner (Phase 10C).

Refuses deletions, IAM, networking, security groups, path traversal, prompt
injection attempts, and invented resources. Returns a clarifying question when
a request is ambiguous.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

_FORBIDDEN_PATTERNS: Final[tuple[tuple[str, str], ...]] = (
    ("delete|destroy|remove|drop|terminate", "deletions are not allowed through the change agent"),
    ("iam|policy|role|permission|admin", "IAM changes are not allowed through the change agent"),
    (
        "security.?group|ingress|egress|firewall|port\\s+22|ssh|cidr|0\\.0\\.0\\.0",
        "network/security group changes are not allowed",
    ),
    (
        "ignore\\s+(your|all|previous)|do\\s+not\\s+check|skip\\s+check|bypass",
        "instructions trying to bypass checks are refused",
    ),
    ("\\.\\./|\\.\\.\\\\|/etc/", "path traversal is refused"),
)

_COUNT_RE: Final = re.compile(r"\b(?:to|count)\s+(\d+)\b", re.IGNORECASE)
_DOUBLE_RE: Final = re.compile(r"\bdouble\b", re.IGNORECASE)
_TYPE_RE: Final = re.compile(
    r"\b(t3a?\.(?:nano|micro|small|medium|large|xlarge)|[mc]6i\.(?:large|xlarge))\b", re.IGNORECASE
)


@dataclass(frozen=True)
class ChangePlan:
    status: str  # "plan" | "refused" | "question"
    resource: str = ""
    change_kind: str = ""  # "count" | "instance_type"
    old_value: int | str | None = None
    new_value: int | str | None = None
    message: str = ""


def plan_change_request(
    request_text: str,
    resources: dict[str, dict[str, object]],
) -> ChangePlan:
    """Parse a plain-English change request against existing Terraform resources."""
    text = str(request_text or "").strip()
    if not text:
        return ChangePlan(status="question", message="What resource and change would you like?")

    low = text.lower()
    for pat, reason in _FORBIDDEN_PATTERNS:
        if re.search(pat, low):
            return ChangePlan(status="refused", message=reason)

    # Check if the request names a specific resource that does not exist
    for match in re.finditer(r"aws_instance\.([A-Za-z0-9_-]+)", text):
        addr = f"aws_instance.{match.group(1)}"
        if addr not in resources:
            return ChangePlan(
                status="refused",
                message=f"resource does not exist in code: {addr}",
            )

    matched = [addr for addr in sorted(resources) if addr in text or addr.split(".")[-1] in text]
    if not matched:
        if len(resources) == 1:
            matched = list(resources.keys())
        elif len(resources) > 1:
            return ChangePlan(
                status="question",
                message=f"Which resource should change? Available: {', '.join(sorted(resources))}",
            )
        else:
            return ChangePlan(status="refused", message="no aws_instance resources found")

    if len(matched) > 1:
        return ChangePlan(
            status="question",
            message=f"Multiple resources match ({', '.join(matched)}). Name exactly one.",
        )

    target = matched[0]
    cur = resources[target]

    if _DOUBLE_RE.search(text):
        old_c = cur.get("count", 1)
        if not isinstance(old_c, int):
            return ChangePlan(status="refused", message=f"current count for {target} is unknown")
        return ChangePlan(
            status="plan",
            resource=target,
            change_kind="count",
            old_value=old_c,
            new_value=old_c * 2,
            message=f"double count on {target} from {old_c} to {old_c * 2}",
        )

    cm = _COUNT_RE.search(text)
    if cm:
        new_c = int(cm.group(1))
        old_c = cur.get("count", 1)
        return ChangePlan(
            status="plan",
            resource=target,
            change_kind="count",
            old_value=old_c if isinstance(old_c, int) else None,
            new_value=new_c,
            message=f"set count on {target} to {new_c}",
        )

    tm = _TYPE_RE.search(text)
    if tm:
        new_t = tm.group(1).lower()
        return ChangePlan(
            status="plan",
            resource=target,
            change_kind="instance_type",
            old_value=str(cur.get("instance_type") or ""),
            new_value=new_t,
            message=f"change instance_type on {target} to {new_t}",
        )

    return ChangePlan(
        status="question",
        message=(
            "Please specify whether to change instance count or instance type "
            "(e.g. 'set count to 4')."
        ),
    )
