"""Pure-Python guard policy evaluator for local checks and verifier (Phase 9D/9E)."""

from __future__ import annotations

import fnmatch
import re
from datetime import UTC, datetime
from typing import Any

from cloudspartanx.guard_policy import partition_missing_fields, validate_policy


def _parse_iso(val: Any) -> datetime | None:
    if not isinstance(val, str):
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        return None


def _compare(actual: Any, op: str, expected: Any) -> bool:
    if op in ("equal", "eq"):
        return actual == expected
    if op in ("not-equal", "ne"):
        return actual != expected
    if op in ("gt", "greater-than"):
        return actual > expected
    if op in ("gte", "greater-than-or-equal"):
        return actual >= expected
    if op in ("lt", "less-than"):
        return actual < expected
    if op in ("lte", "less-than-or-equal"):
        return actual <= expected
    if op == "in":
        return actual in expected
    if op == "not-in":
        return actual not in expected
    if op == "regex":
        return bool(re.search(str(expected), str(actual)))
    if op == "glob":
        return fnmatch.fnmatch(str(actual), str(expected))
    if op == "absent":
        return actual is None
    if op == "present":
        return actual is not None
    return False


def _match_filter(flt: dict[str, Any], res: dict[str, Any], *, now: datetime) -> bool:
    if "and" in flt:
        return all(_match_filter(sub, res, now=now) for sub in flt["and"])
    if "or" in flt:
        return any(_match_filter(sub, res, now=now) for sub in flt["or"])
    if "not" in flt:
        return not all(_match_filter(sub, res, now=now) for sub in flt["not"])

    ftype = flt.get("type")
    if ftype == "instance-age":
        launched = _parse_iso(res.get("LaunchTime"))
        if launched is None:
            return False
        age_hours = (now.astimezone(UTC) - launched).total_seconds() / 3600.0
        threshold = float(flt["hours"]) if "hours" in flt else float(flt.get("days", 0)) * 24.0
        return _compare(age_hours, str(flt.get("op", "gt")), threshold)

    if ftype == "ingress":
        perms = res.get("IpPermissions") or []
        wanted_ports = [int(p) for p in (flt.get("Ports") or [])]
        wanted_cidr = flt.get("Cidr")
        for p in perms:
            fp = p.get("FromPort")
            tp = p.get("ToPort")
            proto = str(p.get("IpProtocol", "")).lower()
            cidrs = [c.get("CidrIp") for c in (p.get("IpRanges") or [])]
            if proto in ("-1", "all") or fp is None or tp is None:
                port_hit = True  # fail closed when protocol is ALL or ports are absent
            else:
                port_hit = not wanted_ports or any(int(fp) <= w <= int(tp) for w in wanted_ports)
            cidr_hit = not wanted_cidr or wanted_cidr in cidrs
            if port_hit and cidr_hit:
                return True
        return False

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
    checkable, missing = partition_missing_fields(resources, required_fields)

    breaches: list[dict[str, Any]] = []
    for res in checkable:
        if all(_match_filter(flt, res, now=now) for flt in policy["filters"]):
            breaches.append(res)

    if breaches:
        status = "breach"
    elif missing or snapshot_state in ("stale", "partial", "unknown"):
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


def describe_policy_plain(policy: dict[str, Any]) -> str:
    """Generate a plain-English summary directly from the policy (never by AI)."""
    parts = [f"Checks `{policy.get('resource')}`"]
    for flt in policy.get("filters") or []:
        parts.append(str(flt))
    return "; ".join(parts)
