"""Habits found in the snapshots that ``watch`` saved, each with a guard rule against it.

A time without data is neither quiet nor busy.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, datetime, timedelta
from typing import Any, Final
from zoneinfo import ZoneInfo

from cloudspartanx.guard_rules import prepare_rule, run_rule
from cloudspartanx.money_history import History

_WEEKENDS: Final = 4  # the last so many weekends are looked at
_WEEKENDS_NEEDED: Final = 3
_NIGHTS: Final = 14
_NIGHTS_NEEDED: Final = 7
_FORGOTTEN_DISK: Final = timedelta(days=7)
_FORGOTTEN_SERVER: Final = timedelta(days=14)
_GROWING: Final = timedelta(days=14)

Seen = list[tuple[datetime, dict[str, Any]]]  # one resource: (local time, its record)


def _night_of(at: datetime) -> date | None:
    """The evening a night began on, for times from 22:00 to 06:00."""
    if at.hour >= 22:
        return at.date()
    return at.date() - timedelta(days=1) if at.hour < 6 else None


def _resources(history: History, zone: ZoneInfo) -> tuple[dict[str, Seen], list[datetime]]:
    things: dict[str, Seen] = {}
    times: list[datetime] = []
    for points in history.parts.values():
        for point in points:
            at = point.at.astimezone(zone)
            times.append(at)
            for rec in point.snapshot.get("resources") or []:
                things.setdefault(str(rec.get("key")), []).append((at, rec))
    return things, sorted(times)


def _attr(rec: dict[str, Any], name: str) -> Any:
    return (rec.get("attributes") or {}).get(name)


def _running(rec: dict[str, Any]) -> bool:
    return _attr(rec, "state") == "running"


def _weekends(times: list[datetime]) -> list[date]:
    """The Saturdays of the last weekends for which both days have data."""
    days = {t.date() for t in times}
    saturdays = sorted(d for d in days if d.weekday() == 5 and d + timedelta(days=1) in days)
    last = times[-1].date()
    return [d for d in saturdays if last - d < timedelta(weeks=_WEEKENDS)]


def _nights(times: list[datetime]) -> list[date]:
    nights = sorted({n for t in times if (n := _night_of(t)) is not None})
    last = times[-1].date()
    return [n for n in nights if last - n <= timedelta(days=_NIGHTS)]


def find_habits(history: History, timezone: str) -> dict[str, Any]:
    zone = ZoneInfo(timezone)
    things, times = _resources(history, zone)
    if not times:
        return {"status": "not enough data", "habits": [], "not_judged": ["no saved snapshot"]}
    weekends, nights, span = _weekends(times), _nights(times), times[-1] - times[0]
    not_judged = []
    if len(weekends) < _WEEKENDS_NEEDED:
        not_judged.append(f"weekends: {len(weekends)} with data, {_WEEKENDS_NEEDED} are needed")
    if len(nights) < _NIGHTS_NEEDED:
        not_judged.append(f"nights: {len(nights)} with data, {_NIGHTS_NEEDED} are needed")
    if span < _FORGOTTEN_DISK:
        not_judged.append("made and forgotten: less than 7 days of data")
    if span < _GROWING:
        not_judged.append("only growing: less than 14 days of data")

    found: dict[str, list[tuple[str, Seen]]] = {}

    def add(habit: str, seen: Seen) -> None:
        found.setdefault(habit, []).append((str(seen[-1][1].get("name") or ""), seen))

    latest = times[-1]
    for _key, seen in sorted(things.items()):
        rec = seen[-1][1]
        kind = rec.get("resource_type")
        age = seen[-1][0] - seen[0][0]
        still = latest - seen[-1][0] < timedelta(days=1)
        if rec.get("service") == "ec2" and kind == "instance" and still:
            running = [t for t, r in seen if _running(r)]
            busy_weekends = [
                w for w in weekends if any(t.date() - w in _WEEKEND_DAYS for t in running)
            ]
            if len(weekends) >= _WEEKENDS_NEEDED and len(busy_weekends) >= _WEEKENDS_NEEDED:
                add("on at weekends", seen)
            busy_nights = {_night_of(t) for t in running} & set(nights)
            if len(nights) >= _NIGHTS_NEEDED and len(busy_nights) * 5 >= len(nights) * 4:
                add("on at night", seen)
            tags = rec.get("tags")
            if (
                age >= _FORGOTTEN_SERVER
                and isinstance(tags, dict)
                and not tags.get("Owner")
                and all(_running(r) for _, r in seen)
            ):
                add("made and forgotten: server without an owner", seen)
        unused = all(_attr(r, "state") == "available" for _, r in seen)
        if kind == "volume" and still and age >= _FORGOTTEN_DISK and unused:
            add("made and forgotten: unused disk", seen)

    # Unused disks: the number at the end of each day never fell, and rose twice or more.
    per_day: dict[date, dict[str, Seen]] = {}
    for key, seen in things.items():
        for t, rec in seen:
            if rec.get("resource_type") == "volume" and _attr(rec, "state") == "available":
                per_day.setdefault(t.date(), {})[key] = seen
    counts = [len(per_day.get(d, {})) for d in sorted({t.date() for t in times})]
    steps = list(zip(counts, counts[1:], strict=False))
    never_fell = bool(steps) and all(b >= a for a, b in steps)
    if span >= _GROWING and never_fell and sum(1 for a, b in steps if b > a) >= 2:
        for seen in per_day[max(per_day)].values():
            add("only growing: unused disks", seen)

    habits = []
    for habit, resources in sorted(found.items()):
        template, params = _RULES[habit](timezone)
        rule = prepare_rule(template, params)
        habits.append(
            {
                "habit": habit,
                "resources": sorted(name for name, _ in resources),
                "rule": {"template": template, "params": params},
                "found_in_history": _found(rule["policy"], history, resources),
            }
        )
    nothing = "not enough data" if len(not_judged) == 4 else "no habit found"
    status = "ok" if habits else nothing
    return {"status": status, "timezone": timezone, "habits": habits, "not_judged": not_judged}


_WEEKEND_DAYS: Final = (timedelta(days=0), timedelta(days=1))

_RULES: Final[dict[str, Callable[[str], tuple[str, dict[str, Any]]]]] = {
    "on at weekends": lambda zone: ("runs_on_weekends", {"timezone": zone}),
    "on at night": lambda zone: ("runs_at_night", {"timezone": zone}),
    "made and forgotten: server without an owner": lambda _: (
        "missing_tag",
        {"resource": "aws.ec2", "tag": "Owner"},
    ),
    "made and forgotten: unused disk": lambda _: ("unattached_volume", {}),
    "only growing: unused disks": lambda _: ("unattached_volume", {}),
}


def _found(policy: dict[str, Any], history: History, resources: list[tuple[str, Seen]]) -> int:
    """In how many saved snapshots the rule finds one of the resources of the habit."""
    wanted = {str(seen[-1][1].get("key")) for _, seen in resources}
    count = 0
    for points in history.parts.values():
        for point in points:
            _, breaches, _ = run_rule(policy, point.snapshot, now=point.at)
            count += bool(wanted & {str(b.get("ResourceKey")) for b in breaches})
    return count


__all__ = ["find_habits"]
