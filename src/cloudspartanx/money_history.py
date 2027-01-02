"""Money over time, from the snapshots that ``watch`` saved.

Money is ``Decimal``, times are UTC. Time without data is shown as unknown time, never as free.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from statistics import median
from typing import Any, Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cloudspartanx.cost import HOURS_PER_MONTH
from cloudspartanx.money import ESTIMATE_NOTE, load_region_prices, price_date, table_price
from cloudspartanx.problems import cloud_of_key
from cloudspartanx.snapshot import cloud_of

_Q2: Final = Decimal("0.01")
_ZERO: Final = Decimal(0)
_DAY: Final = timedelta(days=1)
_SETTINGS: Final = frozenset({"budget_month_usd", "currency", "timezone"})
# A response time after the first alert, used by "what if".
ASSUMPTION: Final = "the server is stopped when the first watch round alerts"


def q2(value: Decimal) -> Decimal:
    return value.quantize(_Q2, rounding=ROUND_HALF_UP)


def _hours(span: timedelta) -> Decimal:
    return Decimal(str(span.total_seconds())) / Decimal(3600)


# -- settings ----------------------------------------------------------------


@dataclass(frozen=True)
class Settings:
    budget: Decimal | None = None
    code: str = "USD"
    per_usd: Decimal | None = None
    rate_date: str = ""
    timezone: str = "UTC"


def load_settings(path: Path | None) -> Settings:
    """The budget and the currency of a settings file. Another currency needs rate and date."""
    if path is None:
        return Settings()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) - _SETTINGS:
        raise ValueError("the settings file may only hold budget_month_usd, currency and timezone")
    budget = None
    if "budget_month_usd" in data:
        budget = _number(data["budget_month_usd"], "budget_month_usd")
        if budget < 0:
            raise ValueError("budget_month_usd cannot be below 0")
    timezone = data.get("timezone", "UTC")
    try:
        ZoneInfo(str(timezone))
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError("timezone is not a known time zone, such as Asia/Kolkata") from exc
    currency = data.get("currency")
    if currency is None:
        return Settings(budget, timezone=str(timezone))
    if not isinstance(currency, dict) or set(currency) != {"code", "per_usd", "date"}:
        raise ValueError("currency needs code, per_usd and date")
    code = str(currency["code"]).upper()
    if not re.fullmatch(r"[A-Z]{3}", code):
        raise ValueError("currency code is three letters, such as INR")
    rate = _number(currency["per_usd"], "per_usd")
    if rate <= 0:
        raise ValueError("per_usd must be above 0")
    day = str(currency["date"])
    datetime.strptime(day, "%Y-%m-%d")
    return Settings(budget, code, rate, day, str(timezone))


def _number(value: Any, name: str) -> Decimal:
    if not isinstance(value, bool) and isinstance(value, int | str | float):
        text = str(value).strip()
        if re.fullmatch(r"-?\d+(\.\d+)?", text):
            return Decimal(text)
    raise ValueError(f"{name} must be a number")


def in_currency(result: Any, settings: Settings) -> Any:
    """Add the other currency beside every ``..._usd`` amount."""
    if settings.per_usd is None:
        return result
    code = settings.code.lower()

    def walk(value: Any) -> Any:
        if isinstance(value, list):
            return [walk(v) for v in value]
        if not isinstance(value, dict):
            return value
        out: dict[str, Any] = {}
        for key, item in value.items():
            out[key] = walk(item)
            if not str(key).endswith("_usd"):
                continue
            stem = f"{key[:-4]}_{code}"
            if isinstance(item, str) and settings.per_usd is not None:
                out[stem] = str(q2(Decimal(item) * settings.per_usd))
            elif isinstance(item, dict) and settings.per_usd is not None:
                out[stem] = {k: str(q2(Decimal(v) * settings.per_usd)) for k, v in item.items()}
        return out

    converted = walk(result)
    converted["currency"] = {
        "code": settings.code,
        "per_usd": str(settings.per_usd),
        "rate_date": settings.rate_date,
    }
    return converted


# -- history -----------------------------------------------------------------


@dataclass(frozen=True)
class Point:
    at: datetime
    record: dict[str, Any]  # money.cost_record of the snapshot
    snapshot: dict[str, Any]


@dataclass(frozen=True)
class Span:
    """The time from one snapshot to the next one, billed as the first one shows it."""

    part: tuple[str, str]
    start: datetime
    end: datetime
    point: Point

    @property
    def complete(self) -> bool:
        return not self.point.record["unread"]


@dataclass
class History:
    parts: dict[tuple[str, str], list[Point]] = field(default_factory=dict)
    spans: list[Span] = field(default_factory=list)
    gaps: list[tuple[tuple[str, str], datetime, datetime]] = field(default_factory=list)


def make_history(rows: Sequence[tuple[str, str, str, str, str]]) -> History:
    """``rows``: (captured_at, account_hash, region, snapshot_json, cost_json).

    A gap longer than 3 times the usual one of that account and region is unknown time.
    """
    from cloudspartanx.money import cost_record

    history = History()
    for captured, account, region, snapshot_json, cost_json in rows:
        snapshot = json.loads(snapshot_json)
        record = json.loads(cost_json) if cost_json else cost_record(snapshot)
        at = datetime.fromisoformat(captured).astimezone(UTC)
        history.parts.setdefault((account, region), []).append(Point(at, record, snapshot))
    for part, points in history.parts.items():
        points.sort(key=lambda p: p.at)
        pairs = [(a, b) for a, b in zip(points, points[1:], strict=False) if b.at > a.at]
        if not pairs:
            continue
        usual = timedelta(seconds=median((b.at - a.at).total_seconds() for a, b in pairs))
        for first, second in pairs:
            if second.at - first.at > usual * 3:
                history.gaps.append((part, first.at, second.at))
            else:
                history.spans.append(Span(part, first.at, second.at, first))
    return history


@dataclass
class Use:
    """How long one thing was billed in a period, and what that came to."""

    name: str = ""
    kind: str = ""
    hours: Decimal = _ZERO
    cost: Decimal = _ZERO
    sizes: set[str] = field(default_factory=set)
    price_dates: set[str] = field(default_factory=set)
    unknown: bool = False
    region: str = ""


def usage(history: History, start: datetime, end: datetime) -> tuple[dict[str, Use], Decimal]:
    """Billed hours and cost of every thing between two moments, and the hours with data."""
    used: dict[str, Use] = {}
    covered = _ZERO
    for span in history.spans:
        begin, stop = max(span.start, start), min(span.end, end)
        if stop <= begin:
            continue
        hours = _hours(stop - begin)
        covered += hours
        record = span.point.record
        for key, (name, kind, size, hourly, _why) in record["lines"].items():
            use = used.setdefault(key, Use(name, kind, region=record["region"]))
            if hourly is None:
                use.unknown = True
                continue
            price = Decimal(hourly)
            if price > 0:
                use.hours += hours
                use.cost += price * hours
                use.sizes.add(size)
                use.price_dates.add(record["price_date"])
    return used, covered


@dataclass(frozen=True)
class Day:
    start: datetime
    cost: Decimal
    complete: bool  # all 24 hours have data and every read worked
    at_least: bool
    clouds: dict[str, dict[str, Any]] = field(default_factory=dict)  # the part of each cloud


def _cloud(points: list[Point]) -> str:
    return cloud_of(points[0].snapshot)


def _of_cloud(used: dict[str, Use], cloud: str) -> Decimal:
    """What the things of one cloud cost. A key begins with its cloud."""
    return sum((u.cost for k, u in used.items() if cloud_of_key(k) == cloud), _ZERO)


def month_parts(history: History, now: datetime) -> dict[str, dict[str, Any]]:
    """The measured cost of this month of each cloud, and whether it is only a lower bound."""
    start, end = month_of(now)
    stop = min(now, end)
    used, _ = usage(history, start, stop)
    unsure = {cloud_of_key(k) for k, u in used.items() if u.unknown}
    unsure |= {
        _cloud(history.parts[s.part])
        for s in history.spans
        if not s.complete and s.end > start and s.start < stop
    }
    unsure |= {_cloud(history.parts[p]) for p, a, b in history.gaps if b > start and a < stop}
    return {
        cloud: {"measured_usd": str(q2(_of_cloud(used, cloud))), "at_least": cloud in unsure}
        for cloud in sorted({_cloud(points) for points in history.parts.values()})
    }


def days_of(history: History, only: date | None = None) -> list[Day]:
    """Every UTC day that has data, or only one of them."""
    if not history.spans:
        return []
    first = min(s.start for s in history.spans).date()
    last = max(s.end for s in history.spans).date()
    if only is not None:
        first, last = max(first, only), min(last, only)
    by_day: dict[date, list[Span]] = {}
    for span in history.spans:
        on = span.start.date()
        while on <= span.end.date():
            by_day.setdefault(on, []).append(span)
            on += _DAY
    out = []
    day = datetime.combine(first, time(), UTC)
    while day.date() <= last:
        spans = by_day.get(day.date(), [])
        used, _ = usage(History(spans=spans), day, day + _DAY)
        complete, any_data = True, False
        short: set[str] = set()  # clouds of which something of this day is not known
        clouds = {_cloud(points) for points in history.parts.values()}
        seen: set[str] = set()
        for part, points in history.parts.items():
            if not points[0].at.date() <= day.date() <= points[-1].at.date():
                continue
            cloud, whole = _cloud(points), True
            seen.add(cloud)
            covered = _ZERO
            for span in spans:
                if span.part != part:
                    continue
                begin, stop = max(span.start, day), min(span.end, day + _DAY)
                if stop <= begin:
                    continue
                any_data = True
                covered += _hours(stop - begin)
                complete = complete and span.complete
                whole = whole and span.complete
            complete = complete and covered >= Decimal("23.999")
            if not whole or covered < Decimal("23.999"):
                short.add(cloud)
        if any_data:
            cost = sum((u.cost for u in used.values()), _ZERO)
            # A cloud that was read before and has nothing on this day is missing, not free.
            if len(clouds) > 1:
                gone = {
                    _cloud(p) for p in history.parts.values() if p[0].at.date() <= day.date()
                } - seen
                short |= gone
                complete = complete and not gone
                seen |= gone
            short |= {cloud_of_key(k) for k, u in used.items() if u.unknown}
            at_least = not complete or any(u.unknown for u in used.values())
            parts = {
                cloud: {"cost": _of_cloud(used, cloud), "at_least": cloud in short}
                for cloud in sorted(seen)
            }
            out.append(Day(day, cost, complete, at_least, parts))
        day += _DAY
    return out


def history_view(history: History) -> dict[str, Any]:
    days = days_of(history)
    gaps = [
        {
            "region": part[1],
            "from": start.isoformat(),
            "to": end.isoformat(),
            "unknown_hours": str(q2(_hours(end - start))),
        }
        for part, start, end in sorted(history.gaps, key=lambda g: (g[1], g[0]))
    ]
    return {
        "days": [
            {
                "day": d.start.date().isoformat(),
                "cost_usd": str(q2(d.cost)),
                "complete": d.complete,
                "at_least": d.at_least,
                "clouds": {
                    cloud: {"cost_usd": str(q2(p["cost"])), "at_least": p["at_least"]}
                    for cloud, p in d.clouds.items()
                },
            }
            for d in days
        ],
        "total_usd": str(q2(sum((d.cost for d in days), _ZERO))),
        "unknown_time": gaps,
        "at_least": bool(gaps) or any(d.at_least for d in days),
        "note": ESTIMATE_NOTE,
    }


# -- forecast ----------------------------------------------------------------


def month_of(now: datetime) -> tuple[datetime, datetime]:
    start = datetime(now.year, now.month, 1, tzinfo=UTC)
    following = (start + timedelta(days=32)).replace(day=1)
    return start, following


def month_spent(history: History, now: datetime) -> tuple[Decimal, Decimal, bool]:
    """Measured cost of this month, the hours it covers, and whether parts are unknown."""
    start, end = month_of(now)
    used, _ = usage(history, start, min(now, end))
    cost = sum((u.cost for u in used.values()), _ZERO)
    hours = _ZERO
    for part in history.parts:
        covered = sum(
            (
                _hours(max(_DAY * 0, min(s.end, end) - max(s.start, start)))
                for s in history.spans
                if s.part == part
            ),
            _ZERO,
        )
        hours = max(hours, covered)
    return cost, hours, any(u.unknown for u in used.values())


def forecast(history: History, now: datetime, budget: Decimal | None) -> dict[str, Any]:
    """Low, middle and high cost of this month, from the last 7 complete days."""
    start, end = month_of(now)
    complete = [d for d in days_of(history) if d.complete and d.start + _DAY <= now]
    sample = [d.cost for d in complete[-7:]]
    spent, known_hours, unknown = month_spent(history, now)
    out: dict[str, Any] = {
        "month": start.strftime("%Y-%m"),
        "complete_days": len(sample),
        "measured_usd": str(q2(spent)),
        "budget_usd": None if budget is None else str(q2(budget)),
        "note": ESTIMATE_NOTE,
    }
    out["clouds"] = month_parts(history, now)
    out["measured_at_least"] = any(p["at_least"] for p in out["clouds"].values())
    if len(sample) < 3:
        out["status"] = "not enough data"
        out["over_budget"] = True if budget is not None and spent > budget else None
        return out
    rest = max(_ZERO, _hours(end - start) - known_hours) / Decimal(24)
    low, high = spent + min(sample) * rest, spent + max(sample) * rest
    middle = spent + sum(sample, _ZERO) / Decimal(len(sample)) * rest
    out.update(
        {
            "status": "ok",
            "low_usd": str(q2(low)),
            "middle_usd": str(q2(middle)),
            "high_usd": str(q2(high)),
            "at_least": unknown or any(d.at_least for d in complete[-7:]),
            "assumption": "time of this month without data costs like the complete days",
            "over_budget": None if budget is None else q2(middle) > budget,
        }
    )
    return out


def last_month_result(history: History, now: datetime, saved: Mapping[str, Any]) -> dict[str, Any]:
    """The saved forecast of the month before, beside what was measured in it."""
    start, _ = month_of(now)
    before, _ = month_of(start - timedelta(seconds=1))
    used, _ = usage(history, before, start)
    cost = sum((u.cost for u in used.values()), _ZERO)
    days = [d for d in days_of(history) if before <= d.start < start and d.complete]
    whole = len(days) == (start - before).days
    return {
        "month": before.strftime("%Y-%m"),
        "forecast_low_usd": saved["low_usd"],
        "forecast_middle_usd": saved["middle_usd"],
        "forecast_high_usd": saved["high_usd"],
        "measured_usd": str(q2(cost)),
        "measured_at_least": not whole,
        "difference_usd": str(q2(cost - Decimal(saved["middle_usd"]))),
    }


# -- why ---------------------------------------------------------------------

PARTS: Final = (
    "new",
    "gone",
    "ran_longer_or_shorter",
    "other_type_or_size",
    "other_price_list",
    "unknown",
)


def moment(text: str, *, end: bool = False) -> datetime:
    """A day such as ``2026-12-01`` (to its end when ``end``), or a time with a zone."""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        day = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=UTC)
        return day + _DAY if end else day
    at = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if at.tzinfo is None:
        raise ValueError("a time needs a time zone, such as 2026-12-01T00:00:00Z")
    return at.astimezone(UTC)


def _price_now(region: str, sizes: set[str], date: set[str]) -> Decimal | None:
    """Today's price of the old size, when today's price list is the one of the new period."""
    prices = load_region_prices(region)
    if len(sizes) != 1 or date != {price_date(prices)}:
        return None
    return table_price(prices, next(iter(sizes)))


def _split(old: Use, new: Use) -> dict[str, Decimal]:
    """Why one thing costs another amount. The values add up to ``new.cost - old.cost``."""
    delta = new.cost - old.cost
    if old.unknown != new.unknown:
        return {"unknown": delta}
    if not old.hours or not new.hours:
        return {"ran_longer_or_shorter": delta}
    old_rate, new_rate = old.cost / old.hours, new.cost / new.hours
    longer = (new.hours - old.hours) * old_rate
    out = {"ran_longer_or_shorter": longer}
    rest = delta - longer
    if old.sizes != new.sizes or len(old.sizes) > 1:
        listed = None
        if old.price_dates != new.price_dates:
            listed = _price_now(new.region, old.sizes, new.price_dates)
        price_part = _ZERO if listed is None else new.hours * (listed - old_rate)
        out["other_price_list"] = price_part
        out["other_type_or_size"] = rest - price_part
    elif old.price_dates != new.price_dates and new_rate != old_rate:
        out["other_price_list"] = rest
    else:
        out["unknown"] = rest
    return out


def explain(
    history: History,
    period: tuple[datetime, datetime],
    against: tuple[datetime, datetime],
) -> dict[str, Any]:
    """The difference between two periods, split into causes."""
    new, new_hours = usage(history, *period)
    old, old_hours = usage(history, *against)
    if not new_hours or not old_hours:
        raise ValueError("not enough data: one of the two periods has no saved snapshot")
    unpriced = sorted({u.name for used in (new, old) for u in used.values() if u.unknown})
    parts = dict.fromkeys(PARTS, _ZERO)
    causes: list[tuple[Decimal, str, str, str, str]] = []
    for key in sorted(set(new) | set(old)):
        before, after = old.get(key), new.get(key)
        if before is None and after is not None:
            split = {"new": after.cost}
        elif after is None and before is not None:
            split = {"gone": -before.cost}
        else:
            assert before is not None and after is not None
            split = _split(before, after)
        one = after or before
        assert one is not None
        for part, value in split.items():
            parts[part] += value
            if q2(value):
                causes.append((value, part, one.kind, one.name, key))
    new_total = q2(sum((u.cost for u in new.values()), _ZERO))
    old_total = q2(sum((u.cost for u in old.values()), _ZERO))
    delta = new_total - old_total
    rounded = {part: q2(value) for part, value in parts.items()}
    causes.sort(key=lambda c: (-c[0], c[4], c[1]))
    largest = None
    if causes:
        value, part, kind, name, _ = causes[0] if causes[0][0] > 0 else causes[-1]
        largest = {"cause": part, "kind": kind, "name": name, "amount_usd": str(q2(value))}
    return {
        "period_usd": str(new_total),
        "against_usd": str(old_total),
        "difference_usd": str(delta),
        "parts_usd": {part: str(value) for part, value in rounded.items()},
        "not_explained_usd": str(delta - sum(rounded.values(), _ZERO)),
        "hours_with_data": {"period": str(q2(new_hours)), "against": str(q2(old_hours))},
        "largest_cause": largest,
        "unknown_price": unpriced,
        "at_least": bool(unpriced),
        "note": ESTIMATE_NOTE,
    }


def offer_rule(history: History, result: Mapping[str, Any]) -> dict[str, Any] | None:
    """A guard rule against the largest cause, where one of the rule types can see it."""
    largest = result.get("largest_cause")
    if not largest or Decimal(largest["amount_usd"]) <= 0:
        return None
    cause, kind = largest["cause"], largest["kind"]
    if cause == "other_type_or_size" and kind == "servers":
        types = sorted(
            {
                str((r.get("attributes") or {}).get("instance_type"))
                for points in history.parts.values()
                for r in points[0].snapshot.get("resources") or []
                if r.get("resource_type") == "instance" and r.get("service") == "ec2"
            }
            - {"None", ""}
        )
        if types:
            return {
                "title": "Only the server types that were in use before",
                "template": "max_instance_type",
                "params": {"allowed_types": types},
            }
    if cause in ("new", "ran_longer_or_shorter"):
        if kind == "servers":
            return {
                "title": "No server running over 12 hours",
                "template": "max_hours",
                "params": {"hours": 12},
            }
        if kind == "disks":
            return {
                "title": "No disk that no server uses",
                "template": "unattached_volume",
                "params": {},
            }
        if kind in ("databases", "database_storage"):
            return {
                "title": "Every database has an Owner tag",
                "template": "missing_tag",
                "params": {"resource": "aws.rds", "tag": "Owner"},
            }
    return None


# -- what if -----------------------------------------------------------------


def what_if(
    history: History, rules: Sequence[Mapping[str, Any]], hours: Sequence[int]
) -> list[dict[str, Any]]:
    """Alerts and money for each hour limit, replayed on the saved snapshots.

    ``rules`` are hour rules of a rules file. Money is counted once per server and time,
    however many rules would have alerted.
    """
    from cloudspartanx.guard_rules import run_rule
    from cloudspartanx.guard_templates import build_from_template

    if not history.spans:
        raise ValueError("not enough data: watch needs at least two rounds")
    unpriced = sorted(
        {
            str(line[0])
            for span in history.spans
            for line in span.point.record["lines"].values()
            if line[1] == "servers" and line[3] is None
        }
    )
    out = []
    for limit in hours:
        if not 0 < limit <= 100000:
            raise ValueError("--hours are whole numbers above 0")
        alerts: dict[str, int] = {}
        saved: dict[tuple[str, datetime], Decimal] = {}
        for rule in rules:
            params = {**rule["params"], "hours": float(limit)}
            policy = build_from_template(rule["template"], params).policy
            name = str(policy["name"])
            alerts.setdefault(name, 0)
            for part, points in history.parts.items():
                # server -> launch time of the run that was already alerted
                alerted: dict[str, str] = {}
                starts = {s.start: s for s in history.spans if s.part == part}
                for point in points:
                    _, breaches, _ = run_rule(policy, point.snapshot, now=point.at)
                    found = {str(b.get("ResourceKey")) for b in breaches}
                    for rec in point.snapshot.get("resources") or []:
                        key = str(rec.get("key") or "")
                        run = str((rec.get("attributes") or {}).get("launch_time"))
                        if key in found and alerted.get(key) != run:
                            alerted[key] = run
                            alerts[name] += 1
                        span = starts.get(point.at)
                        line = point.record["lines"].get(key)
                        if span is None or alerted.get(key) != run or not line or not line[3]:
                            continue
                        money = Decimal(line[3]) * _hours(span.end - span.start)
                        saved[(key, span.start)] = money
        total = sum(saved.values(), _ZERO)
        out.append(
            {
                "hours": limit,
                "alerts": sum(alerts.values()),
                "alerts_by_rule": dict(sorted(alerts.items())),
                "saved_usd": str(q2(total)),
                "servers_without_price": unpriced,
                "assumption": ASSUMPTION,
                "note": ESTIMATE_NOTE,
            }
        )
    return out


__all__ = [
    "ASSUMPTION",
    "HOURS_PER_MONTH",
    "PARTS",
    "Settings",
    "days_of",
    "explain",
    "forecast",
    "history_view",
    "in_currency",
    "last_month_result",
    "load_settings",
    "make_history",
    "moment",
    "month_spent",
    "offer_rule",
    "q2",
    "what_if",
]
