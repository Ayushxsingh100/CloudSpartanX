"""Reports: the same numbers for the website, and the planned ones made by the worker."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta
from typing import Any, Final

from cloudspartanx.clock import utc_now
from cloudspartanx_api import ai_facts
from cloudspartanx_api.db import connect

MOST_PERIODS: Final = 24  # after a very long break only the newest ones are made


def periods(every: str, timezone: str, since: datetime, now: datetime) -> list[tuple[date, date]]:
    """(first day, day after the last) of every whole period from ``since`` that has ended."""
    zone = ai_facts.zone_of(timezone)
    first = since.astimezone(zone).date()
    monday = first - timedelta(days=first.weekday())
    start = monday if every == "weekly" else first.replace(day=1)
    out: list[tuple[date, date]] = []
    while True:
        if every == "weekly":
            after = start + timedelta(days=7)
        else:
            after = (start + timedelta(days=32)).replace(day=1)
        if ai_facts.day_bounds(after, zone)[0] > now:
            return out[-MOST_PERIODS:]
        out.append((start, after))
        start = after


def make_due_reports(database_url: str) -> int:
    """Make every report that is due and not there yet. Each period of a plan is made once."""
    made = 0
    now = utc_now()
    with connect(database_url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT id, project_id, every, timezone, created_at FROM report_plans")
        for plan in cur.fetchall():
            zone = ai_facts.zone_of(plan["timezone"])
            cur.execute("SELECT period_start FROM reports WHERE plan_id = %s", (plan["id"],))
            done = {row["period_start"] for row in cur.fetchall()}
            for first, after in periods(plan["every"], plan["timezone"], plan["created_at"], now):
                start = ai_facts.day_bounds(first, zone)[0]
                end = ai_facts.day_bounds(after, zone)[0]
                if start in done:
                    continue
                payload = ai_facts.period(cur, str(plan["project_id"]), start, end)
                cur.execute(
                    """
                    INSERT INTO reports (project_id, plan_id, every, timezone, period_start,
                      period_end, payload)
                    VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                    ON CONFLICT (plan_id, period_start) DO NOTHING
                    """,
                    (
                        plan["project_id"],
                        plan["id"],
                        plan["every"],
                        plan["timezone"],
                        start,
                        end,
                        json.dumps(payload),
                    ),
                )
                made += cur.rowcount
    return made


__all__: Any = ["make_due_reports", "periods"]
