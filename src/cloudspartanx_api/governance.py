"""Environments, rules for approvals and the times when nothing may be approved (Phase 22)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, Final
from zoneinfo import ZoneInfo

import psycopg

from cloudspartanx.clock import utc_now

ENVIRONMENTS: Final = ("development", "test", "staging", "production")  # strictest last
DAYS: Final = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
SMALL_KINDS: Final = ("description", "tags")
EMERGENCY_REVIEW: Final = timedelta(hours=24)
_CLOCK: Final = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d")

DEFAULT_RULE: Final[dict[str, Any]] = {
    "approvals": 1,
    "roles": ["approver", "owner"],
    "frozen": [],
    "fresh_scan": False,
    "version": 0,
}


def stricter(first: str, second: str) -> str:
    return max(first, second, key=ENVIRONMENTS.index)


def check_windows(windows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Times when nothing may be approved. Raises ``ValueError`` for one that cannot be kept."""
    out = []
    for window in windows:
        if set(window) != {"days", "from", "to", "timezone"}:
            raise ValueError("a frozen time has days, from, to and timezone")
        days = window["days"]
        if not isinstance(days, list) or not days or not set(days) <= set(DAYS):
            raise ValueError("days are a list such as sat, sun")
        for name in ("from", "to"):
            if not isinstance(window[name], str) or not _CLOCK.fullmatch(window[name]):
                raise ValueError("a time is written like 18:00")
        try:
            ZoneInfo(str(window["timezone"]))
        except (KeyError, ValueError, OSError) as exc:
            raise ValueError("this time zone is not known") from exc
        out.append({**window, "days": sorted(set(days), key=DAYS.index)})
    return out


def is_frozen(windows: Sequence[Mapping[str, Any]], now: datetime) -> bool:
    """A window that ends before it starts goes over midnight and belongs to its first day.
    A window with the same start and end is the whole day."""
    for window in windows:
        local = now.astimezone(ZoneInfo(window["timezone"]))
        clock, today = f"{local:%H:%M}", DAYS[local.weekday()]
        start, end = window["from"], window["to"]
        if start == end:
            inside = today in window["days"]
        elif start < end:
            inside = today in window["days"] and start <= clock < end
        else:
            before = DAYS[(local.weekday() - 1) % 7]
            inside = (today in window["days"] and clock >= start) or (
                before in window["days"] and clock < end
            )
        if inside:
            return True
    return False


def rule_of(cur: psycopg.Cursor[Any], pid: str, environment: str) -> dict[str, Any]:
    cur.execute(
        "SELECT approvals, roles, frozen, fresh_scan, version FROM approval_rules "
        "WHERE project_id = %s AND environment = %s",
        (pid, environment),
    )
    row = cur.fetchone()
    return dict(row) if row else {**DEFAULT_RULE}


def environment_of(
    cur: psycopg.Cursor[Any], pid: str, account_hash: str | None, said: str | None
) -> str:
    """The environment of a fix. Only an owner can make it less strict than production, by giving
    the account an environment. What a request says can only make it stricter."""
    found = None
    if account_hash:
        cur.execute(
            "SELECT environment FROM account_environments "
            "WHERE project_id = %s AND account_hash = %s",
            (pid, account_hash),
        )
        row = cur.fetchone()
        found = row["environment"] if row else None
    if found is None:
        return "production"
    return stricter(found, said) if said else found


def has_fresh_scan(cur: psycopg.Cursor[Any], pid: str, account_hash: str | None) -> bool:
    cur.execute(
        """
        SELECT 1 FROM snapshots WHERE project_id = %s AND is_complete
          AND captured_at > %s AND (%s::text IS NULL OR account_hash = %s) LIMIT 1
        """,
        (pid, utc_now() - timedelta(hours=24), account_hash, account_hash),
    )
    return cur.fetchone() is not None


def valid_approvals(cur: psycopg.Cursor[Any], fix_id: str, roles: Sequence[str]) -> list[str]:
    """The people whose approval counts now: still allowed to decide, by the rule of now."""
    cur.execute(
        """
        SELECT DISTINCT a.user_id FROM fix_approvals a
        WHERE a.fix_id = %s AND NOT a.ended
          AND csx_roles_of(a.project_id, a.user_id) && %s::text[]
        ORDER BY a.user_id
        """,
        (fix_id, list(roles)),
    )
    return [str(r["user_id"]) for r in cur.fetchall()]


def as_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True)
