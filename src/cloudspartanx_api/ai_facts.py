"""The facts that each AI task may see, read with the rights of the person who asks (Phase 21)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from typing import Any
from zoneinfo import ZoneInfo

import psycopg

from cloudspartanx.clock import utc_now
from cloudspartanx.dep_graph import build_graph, compute_impact
from cloudspartanx.guard_rules import RULE_PREFIX
from cloudspartanx.money_history import make_history, q2, usage
from cloudspartanx.snapshot import snapshot_freshness

OPEN_STATES = ("open", "reopened", "acknowledged", "in_repair", "suppressed")
_FINDING = """id, resource_key, rule, cause, severity, state, risk_score, risk_at_least,
    risk_details, first_seen_at, last_seen_at"""


class UnknownThingError(Exception):
    """This project has no such finding, resource or rule."""


def zone_of(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (KeyError, ValueError, OSError) as exc:
        raise ValueError("this time zone is not known") from exc


def _finding_fact(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    out["id"] = str(row["id"])
    out["risk_score"] = int(row["risk_score"])
    for name in ("first_seen_at", "last_seen_at"):
        out[name] = row[name].isoformat()
    return out


def finding(cur: psycopg.Cursor[Any], pid: str, finding_id: str) -> dict[str, Any]:
    cur.execute(
        f"SELECT {_FINDING} FROM findings WHERE project_id = %s AND id = %s", (pid, finding_id)
    )
    row = cur.fetchone()
    if row is None:
        raise UnknownThingError("finding")
    return _finding_fact(row)


def latest_snapshots(cur: psycopg.Cursor[Any], pid: str) -> list[dict[str, Any]]:
    """The newest snapshot of every account and region."""
    cur.execute(
        """
        SELECT DISTINCT ON (account_hash, region) id, account_hash, region, captured_at, payload,
          not_checked, coverage
        FROM snapshots WHERE project_id = %s
        ORDER BY account_hash, region, captured_at DESC, id DESC
        """,
        (pid,),
    )
    return cur.fetchall()


def not_read(snapshots: Sequence[dict[str, Any]]) -> list[str]:
    gaps = set()
    for snap in snapshots:
        for name, state in (snap["coverage"] or {}).items():
            if state != "complete":
                gaps.add(f"{name} in {snap['region']}")
    return sorted(gaps)


def find_resource(
    snapshots: Sequence[dict[str, Any]], name: str
) -> tuple[dict[str, Any], str] | None:
    """(snapshot, resource key) of a resource named by its key, AWS ID or name."""
    hits = [
        (snap, str(r["key"]))
        for snap in snapshots
        for r in snap["payload"].get("resources") or []
        if r.get("key") and name in (r["key"], r.get("aws_id"), r.get("name"))
    ]
    exact = [h for h in hits if h[1] == name]
    found = exact or hits
    return found[0] if len({h[1] for h in found}) == 1 else None


def impact(cur: psycopg.Cursor[Any], pid: str, name: str) -> dict[str, Any]:
    snapshots = latest_snapshots(cur, pid)
    if not snapshots:
        return {"resource_key": name, "impact": None}
    hit = find_resource(snapshots, name)
    if hit is None:
        raise UnknownThingError("resource")
    snap, key = hit
    now = utc_now()
    payload = snap["payload"]
    return {
        "resource_key": key,
        "snapshot_id": str(snap["id"]),
        "scan_state": snapshot_freshness(payload, now=now),
        "impact": compute_impact(build_graph(payload), key, snapshot=payload, now=now),
    }


def _money(cur: psycopg.Cursor[Any], pid: str, start: datetime, end: datetime) -> dict[str, Any]:
    cur.execute(
        """
        SELECT captured_at, account_hash, region, payload FROM snapshots
        WHERE project_id = %s AND captured_at >= %s AND captured_at < %s
        ORDER BY captured_at, id
        """,
        (pid, start - timedelta(days=2), end + timedelta(days=2)),
    )
    rows = [
        (r["captured_at"].isoformat(), r["account_hash"], r["region"], json.dumps(r["payload"]), "")
        for r in cur.fetchall()
    ]
    used, hours = usage(make_history(rows), start, end)
    if not hours:
        return {"cost_usd": None, "at_least": True, "hours": "0"}
    parts = len({(r[1], r[2]) for r in rows}) or 1
    wanted = Decimal((end - start).total_seconds()) / Decimal(3600) * parts
    return {
        "cost_usd": str(q2(sum((u.cost for u in used.values()), Decimal(0)))),
        "at_least": hours < wanted - Decimal("0.001") or any(u.unknown for u in used.values()),
        "hours": str(q2(hours)),
    }


def _changes(cur: psycopg.Cursor[Any], pid: str, start: datetime, end: datetime) -> dict[str, Any]:
    cur.execute(
        """
        SELECT finding_id, from_state, to_state FROM finding_events
        WHERE project_id = %s AND created_at >= %s AND created_at < %s ORDER BY seq
        """,
        (pid, start, end),
    )
    new, solved, returned = [], [], []
    for event in cur.fetchall():
        key = str(event["finding_id"])
        if event["from_state"] is None:
            new.append(key)
        elif event["to_state"] == "fixed" and event["from_state"] != "fixed":
            solved.append(key)
        elif event["to_state"] == "reopened" and event["from_state"] != "reopened":
            returned.append(key)
    return {
        "new": list(dict.fromkeys(new)),
        "solved": list(dict.fromkeys(solved)),
        "returned": list(dict.fromkeys(returned)),
    }


def _open_at(cur: psycopg.Cursor[Any], pid: str, moment: datetime) -> list[dict[str, Any]]:
    """The findings that were a problem at this moment, with their rule and severity."""
    cur.execute(
        """
        SELECT f.id, f.rule, f.severity, e.to_state
        FROM findings f JOIN LATERAL (
          SELECT to_state FROM finding_events e
          WHERE e.finding_id = f.id AND e.created_at < %s ORDER BY e.seq DESC LIMIT 1
        ) e ON true
        WHERE f.project_id = %s ORDER BY f.id
        """,
        (moment, pid),
    )
    return [r for r in cur.fetchall() if r["to_state"] in OPEN_STATES]


def period(cur: psycopg.Cursor[Any], pid: str, start: datetime, end: datetime) -> dict[str, Any]:
    """What happened between two moments."""
    cur.execute(
        """
        SELECT id, coverage, region FROM snapshots
        WHERE project_id = %s AND captured_at >= %s AND captured_at < %s
        ORDER BY captured_at, id
        """,
        (pid, start, end),
    )
    scans = cur.fetchall()
    broken = sorted(
        {
            r["rule"][len(RULE_PREFIX) :]
            for r in _open_at(cur, pid, end)
            if r["rule"].startswith(RULE_PREFIX)
        }
    )
    cur.execute(
        """
        SELECT id FROM fixes WHERE project_id = %s AND created_at < %s
          AND (decided_at IS NULL OR decided_at >= %s) AND state NOT IN ('expired', 'replaced')
        ORDER BY created_at, id
        """,
        (pid, end, end),
    )
    return {
        "scans": [str(s["id"]) for s in scans],
        "not_read": not_read(scans),
        "broken_rules": broken,
        "waiting_fixes": [str(r["id"]) for r in cur.fetchall()],
        "money": _money(cur, pid, start, end),
        **_changes(cur, pid, start, end),
    }


def day_bounds(day: date, zone: ZoneInfo) -> tuple[datetime, datetime]:
    start = datetime.combine(day, time(), zone)
    end = datetime.combine(day + timedelta(days=1), time(), zone)
    return start.astimezone(UTC), end.astimezone(UTC)


def daily(cur: psycopg.Cursor[Any], pid: str, day: str | None, timezone: str) -> dict[str, Any]:
    zone = zone_of(timezone)
    on = date.fromisoformat(day) if day else utc_now().astimezone(zone).date()
    return {
        "day": on.isoformat(),
        "timezone": timezone,
        **period(cur, pid, *day_bounds(on, zone)),
    }


def _month_start(text: str) -> date:
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", text):
        raise ValueError("a month is written like 2026-12")
    return date(int(text[:4]), int(text[5:]), 1)


def month(cur: psycopg.Cursor[Any], pid: str, text: str, timezone: str) -> dict[str, Any]:
    zone = zone_of(timezone)
    first = _month_start(text)
    after = date(first.year + first.month // 12, first.month % 12 + 1, 1)
    start = day_bounds(first, zone)[0]
    end = day_bounds(after, zone)[0]
    found = period(cur, pid, start, end)
    cur.execute(
        """
        SELECT captured_at FROM snapshots
        WHERE project_id = %s AND captured_at >= %s AND captured_at < %s
        """,
        (pid, start, end),
    )
    seen = {r["captured_at"].astimezone(zone).date() for r in cur.fetchall()}
    last = min(after - timedelta(days=1), utc_now().astimezone(zone).date())
    missing = []
    day = first
    while day <= last:
        if day not in seen:
            missing.append(day.isoformat())
        day += timedelta(days=1)
    by_severity: dict[str, int] = {}
    open_now = _open_at(cur, pid, end)
    for row in open_now:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    counts = {}
    for name, column, extra in (
        ("fixes_registered", "created_at", ""),
        ("fixes_approved", "decided_at", "AND state = 'approved'"),
        ("fixes_trusted", "trusted_at", ""),
    ):
        cur.execute(
            f"SELECT count(*) AS n FROM fixes WHERE project_id = %s AND {column} >= %s "
            f"AND {column} < %s {extra}",
            (pid, start, end),
        )
        counts[name] = cur.fetchone()["n"]
    return {
        "month": text,
        "scans": len(found["scans"]),
        "snapshot_ids": found["scans"],
        "new": len(found["new"]),
        "solved": len(found["solved"]),
        "returned": len(found["returned"]),
        "open_at_end": len(open_now),
        "by_severity": by_severity,
        "money": found["money"],
        "missing_days": missing,
        **counts,
    }


def report(
    cur: psycopg.Cursor[Any], pid: str, text: str | None, compare: str | None, timezone: str
) -> dict[str, Any]:
    wanted = text or utc_now().astimezone(zone_of(timezone)).strftime("%Y-%m")
    months = [month(cur, pid, wanted, timezone)]
    if compare:
        months.append(month(cur, pid, compare, timezone))
    return {"project_id": pid, "months": months}


def rule(cur: psycopg.Cursor[Any], pid: str, rule_id: str) -> dict[str, Any]:
    from cloudspartanx.guard_verifier import example_cases

    cur.execute(
        "SELECT id, template, params, plain FROM guard_rules WHERE project_id = %s AND id = %s",
        (pid, rule_id),
    )
    row = cur.fetchone()
    if row is None:
        raise UnknownThingError("rule")
    return {
        "rule": {"id": str(row["id"]), "template": row["template"], "plain": row["plain"]},
        "examples": example_cases({"template": row["template"], **row["params"]}),
    }


def investigation(cur: psycopg.Cursor[Any], pid: str, finding_id: str) -> dict[str, Any]:
    return {
        "finding": finding(cur, pid, finding_id),
        "not_read": not_read(latest_snapshots(cur, pid)),
    }
