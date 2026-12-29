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

_NEGATION_RE: Final = re.compile(
    r"\b(?:don'?t|do\s+not|never|not|no|without|undo|cancel|stop|instead\s+of|unless|if)\b",
    re.IGNORECASE,
)
_OTHER_THING_RE: Final = re.compile(
    r"\b(?:databases?|rds|db|buckets?|s3|lambdas?|functions?|vpc|subnets?|clusters?)\b",
    re.IGNORECASE,
)
_SERVERS: Final = r"(?:servers?|instances?|machines?|copies|replicas)"
_COUNT_WORD_RE: Final = re.compile(rf"\b(?:count|number|how\s+many|{_SERVERS})\b", re.IGNORECASE)
_STORAGE_WORD_RE: Final = re.compile(
    r"\b(?:storage|disks?|volumes?|root\s+volume|gb|gib|gigabytes?)\b", re.IGNORECASE
)
_SIZE_WORD_RE: Final = re.compile(
    r"\b(?:size|bigger|larger|smaller|faster|stronger|memory|ram|v?cpus?|cores?|type|power)\b",
    re.IGNORECASE,
)
_UNIT_RE: Final = re.compile(r"\b(?:tb|tib|mb|mib|terabytes?|percent)\b|%", re.IGNORECASE)
_DOUBLE_RE: Final = re.compile(r"\b(?:double|twice)\b", re.IGNORECASE)
_NUMBER_RE: Final = re.compile(
    r"(?<![\w.-])(\d{1,6})(?=\s*(?:gb|gib)\b|(?![\w.-]*\w))", re.IGNORECASE
)
_TARGET_NUMBER_RE: Final = re.compile(
    rf"\b(?:to|=|be)\s*\d|\bcount\s*(?:of|=|:)?\s*\d|\b(?:have|run|want|need)\s+\d+\s+{_SERVERS}",
    re.IGNORECASE,
)
_TYPE_RE: Final = re.compile(
    r"(?<![\w.])([a-z][a-z0-9-]{0,12}\.(?:nano|micro|small|medium|large|metal|\d{0,2}xlarge))(?![\w])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ChangePlan:
    status: str  # "plan" | "refused" | "question"
    resource: str = ""
    change_kind: str = ""  # "count" | "instance_type" | "root_volume_size_gb"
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

    def _named(name: str) -> bool:
        return bool(re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", text))

    matched = [a for a in sorted(resources) if _named(a)] or [
        a for a in sorted(resources) if _named(a.split(".")[-1])
    ]
    if not matched:
        if _OTHER_THING_RE.search(text):
            return ChangePlan(
                status="refused", message="only servers (aws_instance) can be changed"
            )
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

    # Judge the words without the resource name, so a server called "web-2" adds no number.
    words = text
    for name in (target, target.split(".")[-1]):
        words = re.sub(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", " ", words)
    types = {t.lower() for t in _TYPE_RE.findall(words)}
    words = _TYPE_RE.sub(" ", words)
    numbers = [int(n) for n in _NUMBER_RE.findall(words)]
    doubled = bool(_DOUBLE_RE.search(words))
    about_storage = bool(_STORAGE_WORD_RE.search(words))
    about_count = bool(_COUNT_WORD_RE.search(words))
    about_size = bool(_SIZE_WORD_RE.search(words))

    if (
        _NEGATION_RE.search(words)
        or len(types) > 1
        or len(numbers) > 1
        or _UNIT_RE.search(words)
        or [bool(types), doubled, bool(numbers)].count(True) > 1
        or (about_storage and about_count)
        or len(re.findall(r"\d", words)) != sum(len(str(n)) for n in numbers)
    ):
        return _unclear(target)

    if types:
        if about_storage:
            return _unclear(target)
        new_t = types.pop()
        return ChangePlan(
            status="plan",
            resource=target,
            change_kind="instance_type",
            old_value=str(cur.get("instance_type") or ""),
            new_value=new_t,
            message=f"change instance_type on {target} to {new_t}",
        )

    if about_storage:
        if about_size and not (doubled or numbers):
            return _unclear(target)
        kind, label = "root_volume_size_gb", "root disk size (GB)"
        old: object = cur.get(kind)
    elif about_size:
        # "Twice as big" can mean another server type, and there is no rule to pick one.
        return _unclear(target)
    else:
        kind, label = "count", "count"
        old = cur.get("count", 1)

    if doubled:
        if kind == "count" and not about_count and re.search(r"\btwice\b", words, re.IGNORECASE):
            return _unclear(target)
        if not isinstance(old, int) or isinstance(old, bool):
            return ChangePlan(status="refused", message=f"current {label} of {target} is unknown")
        new_value = old * 2
    elif numbers and _TARGET_NUMBER_RE.search(words) and (about_count or about_storage):
        new_value = numbers[0]
    else:
        return _unclear(target)

    return ChangePlan(
        status="plan",
        resource=target,
        change_kind=kind,
        old_value=old if isinstance(old, int) else None,
        new_value=new_value,
        message=f"change {label} of {target} from {old} to {new_value}",
    )


def _unclear(target: str) -> ChangePlan:
    return ChangePlan(
        status="question",
        message=(
            f"What exactly should change on {target}? Name one change, for example "
            "'set count to 4', 'change the type to t3.small' or 'set the disk to 50 GB'."
        ),
    )
