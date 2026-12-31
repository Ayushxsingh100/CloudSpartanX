"""Phase 19 Money Guard: Decimal-only cost estimates, forecast, why, what-if, emergency.

All monetary calculations use ``decimal.Decimal`` (never ``float``).
Missing prices are always reported as unknown (never ``0``), with totals marked ``at least``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, Final

from cloudspartanx.cost import HOURS_PER_MONTH

DATA_DIR: Final = Path(__file__).with_name("data")
ESTIMATE_NOTE: Final = "Estimate from AWS list prices only; excludes traffic, taxes, and discounts."
_Q2: Final = Decimal("0.01")
_Q4: Final = Decimal("0.0001")
_SAFE_EC2_ID_RE: Final = re.compile(r"^i-[0-9a-f]{8,17}$")
_SAFE_ASG_NAME_RE: Final = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_HOURS_PER_DAY: Final = Decimal("24")


def _d(val: Any) -> Decimal:
    return val if isinstance(val, Decimal) else Decimal(str(val))


def _q2(val: Decimal) -> Decimal:
    return val.quantize(_Q2, rounding=ROUND_HALF_UP)


def load_region_prices(region: str, *, data_dir: Path = DATA_DIR) -> dict[str, Any] | None:
    """Load dated price JSON for ``region``. Never falls back to another region."""
    slug = str(region or "").strip().lower().replace("-", "_")
    if not slug or not re.fullmatch(r"[a-z0-9_]+", slug):
        return None
    path = data_dir / f"prices_{slug}.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


def convert_currency(
    amount_usd: Decimal, rate: Decimal | None, rate_date: str | None
) -> dict[str, Any]:
    """Return USD or explicitly converted currency with rate and date."""
    if rate is None or not rate_date:
        return {"currency": "USD", "amount": str(_q2(amount_usd)), "rate": "1", "rate_date": None}
    if rate <= 0:
        raise ValueError("currency conversion rate must be positive")
    return {
        "currency": "CUSTOM",
        "amount": str(_q2(amount_usd * rate)),
        "rate": str(rate),
        "rate_date": rate_date,
    }


def _hourly_rate(rec: Mapping[str, Any], price_data: Mapping[str, Any] | None) -> Decimal | None:
    if price_data is None:
        return None
    svc = str(rec.get("service") or "")
    rtype = str(rec.get("resource_type") or "")
    attrs = rec.get("attributes") if isinstance(rec.get("attributes"), Mapping) else {}
    if svc == "ec2" and rtype == "instance":
        if str(attrs.get("state") or "") == "stopped":
            return Decimal("0")
        itype = str(attrs.get("instance_type") or "")
        raw = (price_data.get("ec2_hourly_usd") or {}).get(itype)
        return _d(raw) if raw is not None else None
    if svc == "ec2" and rtype == "volume":
        size = attrs.get("size")
        vtype = str(attrs.get("volume_type") or "gp3")
        raw = (price_data.get("ebs_gb_month_usd") or {}).get(vtype)
        if raw is None or isinstance(size, bool) or size is None:
            return None
        return (_d(raw) * _d(size)) / HOURS_PER_MONTH
    if svc == "rds" and rtype == "db_instance":
        dclass = str(attrs.get("db_instance_class") or attrs.get("engine") or "")
        raw = (price_data.get("rds_hourly_usd") or {}).get(dclass)
        return _d(raw) if raw is not None else None
    if svc == "ec2" and rtype == "nat_gateway":
        raw = price_data.get("nat_gateway_hourly_usd")
        return _d(raw) if raw is not None else None
    if svc in ("elbv2", "elb"):
        raw = price_data.get("load_balancer_hourly_usd")
        return _d(raw) if raw is not None else None
    if svc == "ec2" and rtype == "eip":
        raw = price_data.get("public_ip_hourly_usd")
        return _d(raw) if raw is not None else None
    return None


def cost_today(
    snapshot: Mapping[str, Any],
    *,
    price_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Estimate current hourly/daily/monthly cost of resources in one snapshot."""
    region = str(snapshot.get("region") or "us-east-1")
    prices = price_data if price_data is not None else load_region_prices(region)
    items: list[dict[str, Any]] = []
    unknown: list[str] = []
    total_hourly = Decimal("0")

    for rec in snapshot.get("resources") or []:
        if not isinstance(rec, Mapping):
            continue
        svc = str(rec.get("service") or "")
        rtype = str(rec.get("resource_type") or "")
        if (svc, rtype) not in {
            ("ec2", "instance"),
            ("ec2", "volume"),
            ("rds", "db_instance"),
            ("ec2", "nat_gateway"),
            ("elbv2", "load_balancer"),
            ("elb", "classic_load_balancer"),
            ("ec2", "eip"),
        }:
            continue
        key = str(rec.get("key") or rec.get("aws_id") or "")
        hourly = _hourly_rate(rec, prices)
        if hourly is None:
            unknown.append(key)
            continue
        total_hourly += hourly
        items.append(
            {
                "key": key,
                "service": svc,
                "resource_type": rtype,
                "name": str(rec.get("name") or ""),
                "hourly_usd": str(hourly.quantize(_Q4, rounding=ROUND_HALF_UP)),
                "daily_usd": str(_q2(hourly * _HOURS_PER_DAY)),
                "monthly_usd": str(_q2(hourly * HOURS_PER_MONTH)),
            }
        )

    items.sort(key=lambda x: (-_d(x["hourly_usd"]), x["key"]))
    at_least = bool(unknown) or prices is None
    total_daily = _q2(total_hourly * _HOURS_PER_DAY)
    total_monthly = _q2(total_hourly * HOURS_PER_MONTH)
    prefix = "at least " if at_least else ""
    return {
        "region": region,
        "price_date": (
            str(prices.get("fetched_at") or prices.get("price_date") or "unknown")
            if prices
            else "unknown"
        ),
        "hourly_usd": str(total_hourly.quantize(_Q4, rounding=ROUND_HALF_UP)),
        "daily_usd": str(total_daily),
        "monthly_usd": str(total_monthly),
        "monthly_label": f"{prefix}${total_monthly}/month",
        "at_least": at_least,
        "unknown_items": sorted(unknown),
        "items": items,
        "note": ESTIMATE_NOTE,
    }


def compute_history_cost(
    points: Sequence[tuple[datetime, bool, Decimal]],
    *,
    expected_interval: timedelta = timedelta(minutes=15),
) -> dict[str, Any]:
    """Sum cost across ``(timestamp, complete, hourly_usd)`` snapshots.

    Any gap longer than 3x ``expected_interval`` is reported as unknown time.
    """
    ordered = sorted(points, key=lambda p: p[0])
    known = Decimal("0")
    unknown_hours = Decimal("0")
    max_gap = expected_interval * 3

    for (t1, ok1, h1), (t2, ok2, _h2) in zip(ordered, ordered[1:], strict=False):
        gap = t2 - t1
        if gap <= timedelta(0):
            continue
        hours = Decimal(str(gap.total_seconds())) / Decimal("3600")
        if ok1 and ok2 and gap <= max_gap:
            known += h1 * hours
        else:
            unknown_hours += hours

    return {
        "known_cost_usd": str(_q2(known)),
        "unknown_hours": str(_q2(unknown_hours)),
        "at_least": unknown_hours > 0,
        "note": ESTIMATE_NOTE,
    }


def forecast_month(
    daily_complete_usd: Sequence[Decimal],
    *,
    spent_so_far_usd: Decimal,
    days_remaining: int,
    budget_usd: Decimal | None = None,
) -> dict[str, Any]:
    """Forecast month-end spend using the last 7 complete days (needs >= 3 days)."""
    sample = [_d(x) for x in daily_complete_usd[-7:]]
    if len(sample) < 3:
        return {
            "status": "not enough data",
            "complete_days": len(sample),
            "note": ESTIMATE_NOTE,
        }
    rem = Decimal(max(0, int(days_remaining)))
    avg_day = sum(sample, Decimal("0")) / Decimal(len(sample))
    low = _q2(_d(spent_so_far_usd) + min(sample) * rem)
    mid = _q2(_d(spent_so_far_usd) + avg_day * rem)
    high = _q2(_d(spent_so_far_usd) + max(sample) * rem)
    over_budget = None
    spike_day = None
    if budget_usd is not None:
        b = _d(budget_usd)
        over_budget = mid > b
        spike_day = max(sample) > (b * Decimal("0.20")) if b > 0 else max(sample) > 0
    return {
        "status": "ok",
        "complete_days": len(sample),
        "low_usd": str(low),
        "expected_usd": str(mid),
        "high_usd": str(high),
        "budget_usd": str(_q2(_d(budget_usd))) if budget_usd is not None else None,
        "over_budget": over_budget,
        "daily_spike_over_20pct": spike_day,
        "note": ESTIMATE_NOTE,
    }


@dataclass(frozen=True)
class BillLine:
    key: str
    hours: Decimal
    unit_price: Decimal
    size_key: str
    price_list_id: str

    @property
    def total(self) -> Decimal:
        return _q2(self.hours * self.unit_price)


def explain_bill_change(
    old_lines: Iterable[BillLine],
    new_lines: Iterable[BillLine],
) -> dict[str, Any]:
    """Decompose ``sum(new) - sum(old)`` into exact ``Decimal`` causes.

    Invariant: sum(parts) + not_explained == total_delta.
    """
    old_map = {b.key: b for b in old_lines}
    new_map = {b.key: b for b in new_lines}
    keys = sorted(set(old_map) | set(new_map))

    parts: dict[str, Decimal] = {
        "new_resource": Decimal("0"),
        "removed_resource": Decimal("0"),
        "runtime_change": Decimal("0"),
        "size_or_type_change": Decimal("0"),
        "price_list_change": Decimal("0"),
        "unknown": Decimal("0"),
    }
    old_total = Decimal("0")
    new_total = Decimal("0")

    for k in keys:
        o = old_map.get(k)
        n = new_map.get(k)
        if o is not None:
            old_total += o.total
        if n is not None:
            new_total += n.total
        if o is None and n is not None:
            parts["new_resource"] += n.total
        elif n is None and o is not None:
            parts["removed_resource"] -= o.total
        elif o is not None and n is not None:
            delta = n.total - o.total
            if (
                n.price_list_id != o.price_list_id
                and n.size_key == o.size_key
                and n.hours == o.hours
            ):
                parts["price_list_change"] += delta
            elif n.size_key != o.size_key:
                parts["size_or_type_change"] += delta
            elif n.hours != o.hours:
                parts["runtime_change"] += delta
            elif delta != 0:
                parts["unknown"] += delta

    total_delta = _q2(new_total - old_total)
    explained = sum(parts.values(), Decimal("0"))
    not_explained = _q2(total_delta - explained)

    largest = max(parts.items(), key=lambda kv: kv[1])[0] if parts else "unknown"
    rule_hint = {
        "new_resource": "alert when a new paid resource is created",
        "runtime_change": "warn when a non-production server runs more than 12 hours",
        "size_or_type_change": "only allow small instance types in non-production",
        "price_list_change": "review AWS regional price list update",
    }.get(largest, "check unclassified cost change")

    return {
        "old_total_usd": str(_q2(old_total)),
        "new_total_usd": str(_q2(new_total)),
        "total_delta_usd": str(total_delta),
        "parts": {k: str(_q2(v)) for k, v in parts.items()},
        "not_explained_usd": str(not_explained),
        "largest_cause": largest,
        "suggested_rule": rule_hint,
        "note": ESTIMATE_NOTE,
    }


def whatif_hours(
    runs: Sequence[tuple[str, Decimal, Decimal]],
    *,
    thresholds: Sequence[int] = (4, 6, 12, 24),
    assumed_stop_hours: Decimal = Decimal("24"),
) -> list[dict[str, Any]]:
    """Replay ``(resource_id, actual_hours, hourly_usd)`` for each hour threshold.

    Counts avoided money only for hours saved beyond ``threshold + 2`` up to
    ``assumed_stop_hours`` (never double-counting a resource).
    """
    out: list[dict[str, Any]] = []
    for thr in thresholds:
        t = Decimal(int(thr))
        alerts = 0
        saved = Decimal("0")
        for _rid, actual, hourly in runs:
            if actual >= t:
                alerts += 1
                # Assume person stops within 2 hours of alert instead of running until next morning.
                stop_at = t + Decimal("2")
                if actual > stop_at:
                    saved_h = min(actual, assumed_stop_hours) - stop_at
                    if saved_h > 0:
                        saved += saved_h * hourly
        out.append(
            {
                "threshold_hours": int(thr),
                "alerts": alerts,
                "estimated_saved_usd": str(_q2(saved)),
                "assumption": (
                    f"stopped within 2h of alert instead of running "
                    f"until {assumed_stop_hours}h"
                ),
            }
        )
    return out


def emergency_view(
    snapshot: Mapping[str, Any],
    *,
    spent_usd: Decimal,
    budget_usd: Decimal,
    price_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return highest-cost running resources first with safe stop commands (never executed)."""
    today = cost_today(snapshot, price_data=price_data)
    region = str(snapshot.get("region") or "us-east-1")
    recs = {
        str(r.get("key") or ""): r
        for r in (snapshot.get("resources") or [])
        if isinstance(r, Mapping)
    }
    entries: list[dict[str, Any]] = []

    for item in today["items"]:
        rec = recs.get(item["key"], {})
        aws_id = str(rec.get("aws_id") or "")
        svc = item["service"]
        rtype = item["resource_type"]
        tags = rec.get("tags") if isinstance(rec.get("tags"), Mapping) else {}
        is_prod = str(tags.get("Environment") or "").lower() == "production"
        is_db = svc == "rds"

        if is_db or is_prod:
            note = "check first"
            cmd = None
        elif svc == "ec2" and rtype == "instance" and _SAFE_EC2_ID_RE.fullmatch(aws_id):
            note = "review before stopping"
            cmd = f"aws ec2 stop-instances --region {region} --instance-ids {aws_id}"
        else:
            note = "no automatic command"
            cmd = None

        link = (
            f"https://{region}.console.aws.amazon.com/ec2/home?region={region}#InstanceDetails:instanceId={aws_id}"
            if svc == "ec2" and rtype == "instance" and _SAFE_EC2_ID_RE.fullmatch(aws_id)
            else f"https://{region}.console.aws.amazon.com/console/home?region={region}"
        )
        entries.append(
            {
                **item,
                "aws_id": aws_id,
                "console_url": link,
                "stop_command": cmd,
                "safety_note": note,
            }
        )

    return {
        "spent_usd": str(_q2(_d(spent_usd))),
        "budget_usd": str(_q2(_d(budget_usd))),
        "hourly_usd": today["hourly_usd"],
        "at_least": today["at_least"],
        "resources": entries,
        "note": ESTIMATE_NOTE,
    }


def fetch_cost_explorer_bill(
    session: Any,
    *,
    use_cost_explorer: bool,
    start_date: str,
    end_date: str,
) -> dict[str, Any]:
    """Read real bill from Cost Explorer ONLY when explicitly opted in.

    ``ce:GetCostAndUsage`` is intentionally NOT in ``READ_ONLY_OPERATIONS``.
    """
    if not use_cost_explorer:
        raise PermissionError(
            "Cost Explorer is off by default (AWS charges $0.01/request). "
            "Pass --use-cost-explorer to opt in."
        )
    ce = session.client("ce")
    resp = ce.get_cost_and_usage(
        TimePeriod={"Start": start_date, "End": end_date},
        Granularity="MONTHLY",
        Metrics=["UnblendedCost"],
    )
    results = resp.get("ResultsByTime") or []
    amount = Decimal("0")
    unit = "USD"
    if results:
        total = (results[0].get("Total") or {}).get("UnblendedCost") or {}
        amount = _d(total.get("Amount", "0"))
        unit = str(total.get("Unit", "USD"))
    return {
        "start_date": start_date,
        "end_date": end_date,
        "amount": str(_q2(amount)),
        "unit": unit,
        "cost_explorer_fee_usd": "0.01",
    }
