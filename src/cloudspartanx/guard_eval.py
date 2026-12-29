"""Pure-Python guard policy evaluator for local checks and verifier (Phase 9D/9E)."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from cloudspartanx.guard_policy import ID_FIELDS, partition_missing_fields, validate_policy
from cloudspartanx.rules import _is_wide_public_cidr


def _parse_iso(val: Any) -> datetime | None:
    if not isinstance(val, str):
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        return None


def _compare(actual: Any, op: str, expected: Any) -> bool | None:
    """Compare two values. ``None`` means that the comparison is not possible."""
    if op == "absent":
        return actual is None
    if op == "present":
        return actual is not None
    if op in ("equal", "eq"):
        return actual == expected
    if op in ("not-equal", "ne"):
        return actual != expected
    if op == "in":
        return actual in expected
    if op == "not-in":
        return actual not in expected
    if op == "regex":
        return bool(re.search(str(expected), str(actual)))
    if op == "glob":
        return fnmatch.fnmatchcase(str(actual), str(expected))
    if isinstance(actual, bool) or not isinstance(actual, int | float):
        return None
    if op in ("gt", "greater-than"):
        return actual > expected
    if op in ("gte", "greater-than-or-equal"):
        return actual >= expected
    if op in ("lt", "less-than"):
        return actual < expected
    if op in ("lte", "less-than-or-equal"):
        return actual <= expected
    return None


def _all(answers: list[bool | None]) -> bool | None:
    if False in answers:
        return False
    return None if None in answers else True


def _any(answers: list[bool | None]) -> bool | None:
    if True in answers:
        return True
    return None if None in answers else False


def _source_hit(sources: list[Any], wanted: str) -> bool | None:
    """Do these source ranges together cover ``wanted``?

    ``0.0.0.0/0`` and ``::/0`` stand for "the internet", so any very wide public
    range counts, also when it is split into parts.
    """
    nets = []
    for src in sources:
        try:
            nets.append(ipaddress.ip_network(str(src), strict=False))
        except ValueError:
            return None
    if not nets:
        return False
    joined = [str(n) for n in ipaddress.collapse_addresses(nets)]
    if wanted in ("0.0.0.0/0", "::/0"):
        return any(_is_wide_public_cidr(n) for n in joined)
    want = ipaddress.ip_network(wanted, strict=False)
    return any(want.subnet_of(ipaddress.ip_network(n)) for n in joined)


def _match_ingress(flt: dict[str, Any], res: dict[str, Any]) -> bool | None:
    perms = res.get("IpPermissions")
    if not isinstance(perms, list):
        return None
    v4, v6 = flt.get("Cidr"), flt.get("CidrV6")
    answers: list[bool | None] = []
    # Each port is judged with all rules that open it, so split ranges are seen.
    for port in flt.get("Ports") or [None]:
        hits = []
        for p in perms:
            proto = str(p.get("IpProtocol", "")).lower()
            fp, tp = p.get("FromPort"), p.get("ToPort")
            if proto in ("icmp", "icmpv6", "1", "58") and port is not None:
                continue
            whole = port is None or proto in ("-1", "all") or None in (fp, tp) or int(fp) == -1
            if whole or int(fp) <= port <= int(tp):
                hits.append(p)
        if v4 is None and v6 is None:
            answers.append(bool(hits))
            continue
        parts: list[bool | None] = []
        if v4 is not None:
            cidrs = [c.get("CidrIp") for p in hits for c in (p.get("IpRanges") or [])]
            parts.append(_source_hit(cidrs, v4))
        if v6 is not None:
            cidrs = [c.get("CidrIpv6") for p in hits for c in (p.get("Ipv6Ranges") or [])]
            parts.append(_source_hit(cidrs, v6))
        answer = _any(parts)
        if answer is False and any(p.get("PrefixListIds") for p in hits):
            answer = None  # The addresses in a prefix list are not in the snapshot.
        answers.append(answer)
    return _any(answers)


def _match_filter(flt: dict[str, Any], res: dict[str, Any], *, now: datetime) -> bool | None:
    if "and" in flt:
        return _all([_match_filter(sub, res, now=now) for sub in flt["and"]])
    if "or" in flt:
        return _any([_match_filter(sub, res, now=now) for sub in flt["or"]])
    if "not" in flt:
        inner = _all([_match_filter(sub, res, now=now) for sub in flt["not"]])
        return None if inner is None else not inner

    ftype = flt.get("type")
    if ftype == "instance-age":
        launched = _parse_iso(res.get("LaunchTime"))
        if launched is None or launched > now.astimezone(UTC):
            return None
        age_hours = (now.astimezone(UTC) - launched).total_seconds() / 3600.0
        threshold = float(flt["hours"]) if "hours" in flt else float(flt["days"]) * 24.0
        return _compare(age_hours, str(flt.get("op", "gt")), threshold)

    if ftype == "ingress":
        return _match_ingress(flt, res)

    if "key" in flt:
        return _compare(res.get(str(flt["key"])), str(flt.get("op", "equal")), flt.get("value"))

    field_name, expected = next(iter(flt.items()))
    return res.get(field_name) == expected


def evaluate_guard_policy(
    policy: dict[str, Any],
    resources: list[dict[str, Any]],
    *,
    now: datetime,
    snapshot_state: str = "fresh",
) -> dict[str, Any]:
    """Evaluate a validated guard policy against normalized resources.

    - Missing fields are ALWAYS reported as ``not_checked`` (even inside ``not``).
    - A stale or partial snapshot NEVER returns ``clean``.
    """
    required_fields = validate_policy(policy)
    only = _scope_ids(policy)
    if only is not None:
        id_field = ID_FIELDS[policy["resource"]]
        resources = [r for r in resources if r.get(id_field) is None or r[id_field] in only]
    checkable, missing = partition_missing_fields(resources, required_fields)

    breaches: list[dict[str, Any]] = []
    for res in checkable:
        answer = _all([_match_filter(flt, res, now=now) for flt in policy["filters"]])
        if answer is None:
            missing.append({"resource": res, "missing_fields": [], "reason": "cannot be judged"})
        elif answer:
            breaches.append(res)

    if breaches:
        status = "breach"
    elif missing or snapshot_state != "fresh":
        status = "not_checked"
    else:
        status = "clean"

    return {
        "status": status,
        "policy_name": policy["name"],
        "snapshot_state": snapshot_state,
        "required_fields": required_fields,
        "breaches": breaches,
        "not_checked": missing,
    }


_KINDS = {
    "aws.ec2": "servers",
    "aws.security-group": "security groups",
    "aws.rds": "databases",
    "aws.ebs": "disks",
    "aws.s3": "buckets",
}
_OP_WORDS = {
    "equal": "is",
    "eq": "is",
    "not-equal": "is not",
    "ne": "is not",
    "in": "is one of",
    "not-in": "is not one of",
    "regex": "matches the pattern",
    "glob": "matches",
    "gt": "is more than",
    "greater-than": "is more than",
    "gte": "is at least",
    "greater-than-or-equal": "is at least",
    "lt": "is less than",
    "less-than": "is less than",
    "lte": "is at most",
    "less-than-or-equal": "is at most",
}


def _scope_ids(policy: dict[str, Any]) -> list[Any] | None:
    """IDs that a rule is limited to by its first filter, or None when it is about all."""
    first = policy["filters"][0]
    if first.get("key") == ID_FIELDS[policy["resource"]] and first.get("op") == "in":
        return list(first["value"])
    return None


def _say(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value).lower() if isinstance(value, bool) else str(value)


def _filter_words(flt: dict[str, Any]) -> str:
    for word, joiner in (("and", " and "), ("or", " or ")):
        if word in flt:
            return "(" + joiner.join(_filter_words(f) for f in flt[word]) + ")"
    if "not" in flt:
        return "not (" + " and ".join(_filter_words(f) for f in flt["not"]) + ")"
    if flt.get("type") == "instance-age":
        amount = f"{flt['hours']:g} hours" if "hours" in flt else f"{flt['days']:g} days"
        return f"the time since the start {_OP_WORDS[str(flt.get('op', 'gt'))]} {amount}"
    if flt.get("type") == "ingress":
        ports = _say(flt["Ports"]) if flt.get("Ports") else "any"
        sources = [str(flt[k]) for k in ("Cidr", "CidrV6") if k in flt]
        places = ["the whole internet" if s in ("0.0.0.0/0", "::/0") else s for s in sources]
        kind = " (IPv6)" if sources == ["::/0"] else ""
        return f"port {ports} is open to {' or '.join(places) or 'anybody'}{kind}"
    if "key" in flt:
        op = str(flt.get("op", "equal"))
        if op in ("absent", "present"):
            return f"{flt['key']} is {op}"
        return f"{flt['key']} {_OP_WORDS[op]} {_say(flt['value'])}"
    field_name, expected = next(iter(flt.items()))
    return f"{field_name} is {_say(expected)}"


def describe_policy_plain(policy: dict[str, Any]) -> str:
    """Say in plain English what a policy really checks. Made from its filters, never by AI."""
    kind = _KINDS.get(str(policy.get("resource")), str(policy.get("resource")))
    where = " and ".join(_filter_words(f) for f in policy.get("filters") or [])
    return f"Finds {kind} where {where}. A value that was not read gives Not checked."
