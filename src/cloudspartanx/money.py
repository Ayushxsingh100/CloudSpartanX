"""Phase 19 Money Guard: Decimal-only cost estimates, forecast, why, what-if, emergency.

All monetary calculations use ``decimal.Decimal`` (never ``float``).
Missing prices are always reported as unknown (never ``0``), with totals marked ``at least``.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, Final

from cloudspartanx import azure_money, gcp_money
from cloudspartanx.connections import REGION_RE
from cloudspartanx.cost import HOURS_PER_MONTH
from cloudspartanx.snapshot import cloud_of

DATA_DIR: Final = Path(__file__).with_name("data")
ESTIMATE_NOTE: Final = (
    "Estimate from AWS list prices only; it is without traffic, taxes, and discounts. "
    "Servers are priced as Linux; public addresses that AWS gives by itself are not counted."
)
# The reads that a money total needs.
COST_READS: Final = (
    "ec2:instances",
    "ec2:volumes",
    "rds:db_instances",
    "ec2:nat_gateways",
    "ec2:addresses",
    "elbv2:load_balancers",
    "elb:load_balancers",
)
KINDS: Final = {
    ("ec2", "instance"): "servers",
    ("ec2", "volume"): "disks",
    ("rds", "db_instance"): "databases",
    ("ec2", "nat_gateway"): "nat_gateways",
    ("elbv2", "load_balancer"): "load_balancers",
    ("elb", "classic_load_balancer"): "load_balancers",
    ("ec2", "eip"): "addresses",
}
_RDS_UP: Final = frozenset(
    {
        "available",
        "backing-up",
        "configuring-enhanced-monitoring",
        "creating",
        "maintenance",
        "modifying",
        "rebooting",
        "renaming",
        "resetting-master-credentials",
        "starting",
        "stopping",
        "storage-full",
        "storage-optimization",
        "upgrading",
    }
)
_Q2: Final = Decimal("0.01")
_Q4: Final = Decimal("0.0001")
_SAFE_EC2_ID_RE: Final = re.compile(r"^i-[0-9a-f]{8,17}$")
_SAFE_ASG_NAME_RE: Final = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_HOURS_PER_DAY: Final = Decimal("24")


def _d(val: Any) -> Decimal:
    return val if isinstance(val, Decimal) else Decimal(str(val))


def _q2(val: Decimal) -> Decimal:
    return val.quantize(_Q2, rounding=ROUND_HALF_UP)


def price_dir() -> Path:
    """Where the price files are. ``CSX_PRICE_DIR`` names another folder."""
    return Path(os.environ.get("CSX_PRICE_DIR", "") or DATA_DIR)


def load_region_prices(region: str, *, data_dir: Path | None = None) -> dict[str, Any] | None:
    """Load dated price JSON for ``region``. Never falls back to another region."""
    slug = str(region or "").strip().lower().replace("-", "_")
    if not slug or not re.fullmatch(r"[a-z0-9_]+", slug):
        return None
    path = (data_dir or price_dir()) / f"prices_{slug}.json"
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


@dataclass(frozen=True)
class Line:
    """One thing that costs money by the hour."""

    key: str
    name: str
    kind: str  # servers, disks, databases, database_storage, nat_gateways, ...
    size: str  # "table|name|amount" in the price file, so that a price can be looked up again
    hourly: Decimal | None  # None: unknown, never 0
    why: str = ""  # why the price is unknown


def table_price(prices: Mapping[str, Any] | None, size: str) -> Decimal | None:
    """The hourly price of ``table|name|amount`` in a price file, or None."""
    if prices is None or not size:
        return None
    table, name, amount = size.split("#")
    raw: Any = prices.get(table)
    if name:
        raw = raw.get(name) if isinstance(raw, Mapping) else None
    if raw is None or isinstance(raw, Mapping):
        return None
    value = _d(raw) * _d(amount)
    return value / HOURS_PER_MONTH if "_gb_month_" in table else value


def _amount(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return str(value)


def resource_lines(rec: Mapping[str, Any], prices: Mapping[str, Any] | None) -> list[Line]:
    """What one resource of a snapshot costs. Empty: not a resource that is counted here."""
    if str(rec.get("key") or "").startswith("azure:"):
        return _azure_lines(rec)
    if str(rec.get("key") or "").startswith("gcp:"):
        return _gcp_lines(rec)
    service, rtype = str(rec.get("service") or ""), str(rec.get("resource_type") or "")
    kind = KINDS.get((service, rtype))
    if kind is None:
        return []
    key = str(rec.get("key") or rec.get("aws_id") or "")
    name = str(rec.get("name") or rec.get("aws_id") or key)
    attrs: Mapping[str, Any] = rec.get("attributes") or {}

    def free() -> Line:
        return Line(key, name, kind, "", Decimal(0))

    def unknown(why: str, *, of: str = kind, ident: str = key) -> Line:
        return Line(ident, name, of, "", None, why)

    def priced(table: str, entry: str, amount: str, *, of: str = kind, ident: str = key) -> Line:
        size = f"{table}#{entry}#{amount}"
        hourly = table_price(prices, size)
        if hourly is None:
            why = "no price file for the region" if prices is None else f"no price for {entry}"
            return Line(ident, name, of, size, None, why)
        return Line(ident, name, of, size, hourly)

    state = str(attrs.get("state") or "")
    if kind == "servers":
        if state in ("stopped", "stopping", "terminated", "shutting-down"):
            return [free()]
        if state not in ("running", "pending"):
            return [unknown(f"its state is not known ({state or 'not read'})")]
        if str(attrs.get("platform") or "Linux/UNIX") != "Linux/UNIX":
            return [unknown("it is not a Linux server")]
        if attrs.get("lifecycle"):
            return [unknown(f"it is a {attrs['lifecycle']} server")]
        itype = str(attrs.get("instance_type") or "")
        if not itype:
            return [unknown("its type is not known")]
        return [priced("ec2_hourly_usd", itype, "1")]
    if kind == "disks":
        if state in ("deleting", "deleted"):
            return [free()]
        vtype, size = str(attrs.get("volume_type") or ""), _amount(attrs.get("size"))
        if not vtype or size is None:
            return [unknown("its type or size is not known")]
        lines = [priced("ebs_gb_month_usd", vtype, size)]
        if vtype.startswith("io"):
            lines.append(unknown("the price of its provisioned speed", ident=f"{key}#speed"))
        return lines
    if kind == "databases":
        engine, size = str(attrs.get("engine") or ""), _amount(attrs.get("allocated_storage"))
        dclass = str(attrs.get("db_instance_class") or "")
        storage, multi = str(attrs.get("storage_type") or ""), attrs.get("multi_az")
        status = str(attrs.get("status") or "")
        zones = {True: "multi", False: "single"}.get(multi) if isinstance(multi, bool) else None
        store_key = f"{key}#storage"
        if status == "stopped":
            lines = [free()]
        elif status not in _RDS_UP:
            lines = [unknown(f"its state is not known ({status or 'not read'})")]
        elif not (engine and dclass and zones):
            lines = [unknown("its engine, class or Multi-AZ setting is not known")]
        else:
            lines = [priced("rds_hourly_usd", f"{engine}|{zones}|{dclass}", "1")]
        if not (size and storage and zones) or engine.startswith("aurora"):
            why = "the size or type of its storage is not known"
            lines.append(unknown(why, of="database_storage", ident=store_key))
        else:
            entry = f"{storage}|{zones}"
            lines.append(
                priced("rds_gb_month_usd", entry, size, of="database_storage", ident=store_key)
            )
        return lines
    if kind == "nat_gateways":
        if state in ("deleting", "deleted", "failed"):
            return [free()]
        if state not in ("available", "pending"):
            return [unknown("its state is not known")]
        return [priced("nat_gateway_hourly_usd", "", "1")]
    if kind == "load_balancers":
        flavour = "classic" if service == "elb" else str(attrs.get("type") or "")
        if flavour not in ("classic", "application", "network"):
            return [unknown(f"no price for a {flavour or 'unknown'} load balancer")]
        return [priced("load_balancer_hourly_usd", flavour, "1")]
    return [priced("public_ip_hourly_usd", "", "1")]


def _azure_lines(rec: Mapping[str, Any]) -> list[Line]:
    """One resource of Azure, with the price file of its own region."""
    kind = azure_money.KINDS.get((str(rec.get("service")), str(rec.get("resource_type"))))
    if kind is None:
        return []
    key = str(rec.get("key"))
    name = str(rec.get("name") or rec.get("aws_id") or key)
    prices = azure_money.load_prices(str(rec.get("region") or ""), price_dir())
    hourly, why = azure_money.price_of(rec, prices)
    return [Line(key, name, kind, "", None if why else Decimal(hourly), why)]


def _gcp_lines(rec: Mapping[str, Any]) -> list[Line]:
    """One resource of Google Cloud, with the price file of its own region."""
    key = str(rec.get("key"))
    name = str(rec.get("name") or rec.get("aws_id") or key)
    prices = gcp_money.load_prices(str(rec.get("region") or ""), price_dir())
    return [
        Line(key + what, name, kind, "", None if why else Decimal(hourly), why)
        for what, kind, (hourly, why) in gcp_money.prices_of(rec, prices)
    ]


def _price_date_of(snapshot: Mapping[str, Any], prices: Mapping[str, Any] | None) -> str:
    """The date of the prices used. Azure has a file per region: the oldest one counts."""
    of = {"azure": azure_money, "gcp": gcp_money}.get(cloud_of(snapshot))
    if of is None:
        return price_date(prices)
    regions = {str(r.get("region")) for r in snapshot.get("resources") or []}
    used = (of.load_prices(region, price_dir()) for region in regions)
    return min((price_date(p) for p in used if p), default="unknown")


def price_date(prices: Mapping[str, Any] | None) -> str:
    if not prices:
        return "unknown"
    return str(prices.get("price_date") or prices.get("fetched_at") or "unknown")


def unread_reads(snapshot: Mapping[str, Any]) -> list[str]:
    """The reads a total needs that did not work. A snapshot made by hand names none."""
    if "coverage" not in snapshot:
        return []
    coverage = snapshot.get("coverage") or {}
    of = {"azure": azure_money.READS, "gcp": gcp_money.READS}
    reads = of.get(cloud_of(snapshot), COST_READS)
    return [name for name in reads if coverage.get(name) != "complete"]


def cost_record(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """What a snapshot cost by the hour, with the prices of today. ``watch`` keeps this."""
    prices = load_region_prices(str(snapshot.get("region") or ""))
    lines: dict[str, Any] = {}
    for rec in snapshot.get("resources") or []:
        for line in resource_lines(rec, prices):
            lines[line.key] = [
                line.name,
                line.kind,
                line.size,
                None if line.hourly is None else str(line.hourly),
                line.why,
            ]
    return {
        "region": str(snapshot.get("region") or ""),
        "price_date": _price_date_of(snapshot, prices),
        "unread": unread_reads(snapshot),
        "lines": lines,
    }


def _note(snapshot: Mapping[str, Any]) -> str:
    notes = {"azure": azure_money.NOTE, "gcp": gcp_money.NOTE}
    return notes.get(cloud_of(snapshot), ESTIMATE_NOTE)


def _amounts(hourly: Decimal) -> dict[str, str]:
    return {
        "hourly_usd": str(hourly.quantize(_Q4, rounding=ROUND_HALF_UP)),
        "daily_usd": str(_q2(hourly * _HOURS_PER_DAY)),
        "monthly_usd": str(_q2(hourly * HOURS_PER_MONTH)),
    }


def cost_today(
    snapshot: Mapping[str, Any],
    *,
    price_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Estimate current hourly/daily/monthly cost of resources in one snapshot."""
    region = str(snapshot.get("region") or "us-east-1")
    prices = price_data if price_data is not None else load_region_prices(region)
    items: list[dict[str, Any]] = []
    unknown: list[dict[str, str]] = []
    by_kind: dict[str, Decimal] = {}
    total_hourly = Decimal("0")

    for rec in snapshot.get("resources") or []:
        if not isinstance(rec, Mapping):
            continue
        lines = resource_lines(rec, prices)
        if not lines:
            continue
        for line in lines:
            if line.hourly is None:
                unknown.append({"key": line.key, "name": line.name, "why": line.why})
            else:
                by_kind[line.kind] = by_kind.get(line.kind, Decimal(0)) + line.hourly
        known = [line.hourly for line in lines if line.hourly is not None]
        if not known:
            continue
        hourly = sum(known, Decimal(0))
        total_hourly += hourly
        items.append(
            {
                "key": str(rec.get("key") or rec.get("aws_id") or ""),
                "service": str(rec.get("service") or ""),
                "resource_type": str(rec.get("resource_type") or ""),
                "name": str(rec.get("name") or ""),
                **_amounts(hourly),
            }
        )

    items.sort(key=lambda x: (-_d(x["hourly_usd"]), x["key"]))
    unread = unread_reads(snapshot)
    dated = _price_date_of(snapshot, prices)
    at_least = bool(unknown) or bool(unread) or dated == "unknown"
    total = _amounts(total_hourly)
    prefix = "at least " if at_least else ""
    return {
        "region": region,
        "price_date": dated,
        **total,
        "monthly_label": f"{prefix}${total['monthly_usd']}/month",
        "at_least": at_least,
        "by_kind": {kind: _amounts(value) for kind, value in sorted(by_kind.items())},
        "unknown_items": sorted({u["key"] for u in unknown}),
        "unknown": sorted(unknown, key=lambda u: (u["name"], u["key"])),
        "not_read": unread,
        "items": items,
        "note": _note(snapshot),
    }


def _place(snapshot: Mapping[str, Any], part: Mapping[str, Any]) -> str:
    """The region of AWS. Azure and Google Cloud are read whole: their cloud is named with it."""
    cloud = cloud_of(snapshot)
    return str(part["region"]) if cloud == "aws" else f"{cloud} {part['region']}"


def totals_of(snapshots: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """``cost_today`` of several accounts and regions together."""
    if not snapshots:
        raise ValueError("there is no snapshot to price")
    parts = [cost_today(snap) for snap in snapshots]
    hourly = Decimal(0)
    by_kind: dict[str, Decimal] = {}
    by_cloud: dict[str, Decimal] = {}
    unsure: dict[str, bool] = {}
    for snap, part in zip(snapshots, parts, strict=True):
        cloud = cloud_of(snap)
        by_cloud.setdefault(cloud, Decimal(0))
        unsure[cloud] = unsure.get(cloud, False) or part["at_least"]
        prices = load_region_prices(str(snap.get("region") or ""))
        for rec in snap.get("resources") or []:
            for line in resource_lines(rec, prices):
                if line.hourly is not None:
                    hourly += line.hourly
                    by_cloud[cloud] += line.hourly
                    by_kind[line.kind] = by_kind.get(line.kind, Decimal(0)) + line.hourly
    at_least = any(p["at_least"] for p in parts)
    total = _amounts(hourly)
    return {
        **total,
        "monthly_label": f"{'at least ' if at_least else ''}${total['monthly_usd']}/month",
        "at_least": at_least,
        "by_kind": {kind: _amounts(value) for kind, value in sorted(by_kind.items())},
        "clouds": {
            cloud: {**_amounts(value), "at_least": unsure[cloud]}
            for cloud, value in sorted(by_cloud.items())
        },
        "regions": sorted({p["region"] for p in parts}),
        "price_dates": {
            _place(s, p): p["price_date"] for s, p in zip(snapshots, parts, strict=True)
        },
        "unknown": sorted(
            (u for p in parts for u in p["unknown"]), key=lambda u: (u["name"], u["key"])
        ),
        "not_read": sorted(
            {
                f"{_place(s, p)}: {r}"
                for s, p in zip(snapshots, parts, strict=True)
                for r in p["not_read"]
            }
        ),
        "items": sorted(
            (i for p in parts for i in p["items"]),
            key=lambda x: (-_d(x["hourly_usd"]), x["key"]),
        ),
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
                    f"stopped within 2h of alert instead of running " f"until {assumed_stop_hours}h"
                ),
            }
        )
    return out


def _check_first(rec: Mapping[str, Any], tags_kept: Sequence[str] | None) -> str:
    """Why a person must look first. Empty: nothing speaks against stopping it."""
    if str(rec.get("service") or "") == "rds":
        return "it is a database"
    tags = rec.get("tags", {})
    if not isinstance(tags, Mapping):
        return "its tags were not read"
    if tags_kept is not None and "environment" not in {str(t).casefold() for t in tags_kept}:
        return "the Environment tag was not kept"
    for name, value in tags.items():
        if str(name).strip().casefold() == "environment":
            word = str(value).strip().casefold()
            if "prod" in word or "prd" in word or word == "[redacted]":
                return "its Environment tag says production"
    return ""


def _commands(
    snapshot: Mapping[str, Any], price_data: Mapping[str, Any] | None
) -> list[dict[str, Any]]:
    today = cost_today(snapshot, price_data=price_data)
    region = str(snapshot.get("region") or "us-east-1")
    good_region = REGION_RE.match(region) is not None
    recs = {
        str(r.get("key") or r.get("aws_id") or ""): r
        for r in (snapshot.get("resources") or [])
        if isinstance(r, Mapping)
    }
    priced = {item["key"]: item for item in today["items"]}
    # A resource without a price is listed too: it may be the most expensive one.
    for key in sorted({u["key"].split("#")[0] for u in today["unknown"]} - set(priced)):
        rec = recs.get(key, {})
        priced[key] = {
            "key": key,
            "service": str(rec.get("service") or ""),
            "resource_type": str(rec.get("resource_type") or ""),
            "name": str(rec.get("name") or ""),
            "hourly_usd": None,
            "daily_usd": None,
            "monthly_usd": None,
        }
    entries: list[dict[str, Any]] = []
    for item in priced.values():
        rec = recs.get(item["key"], {})
        aws_id = str(rec.get("aws_id") or "")
        is_server = item["service"] == "ec2" and item["resource_type"] == "instance"
        state = str((rec.get("attributes") or {}).get("state") or "")
        safe = is_server and good_region and _SAFE_EC2_ID_RE.fullmatch(aws_id) is not None
        first = _check_first(rec, snapshot.get("tags_kept"))
        cmd = None
        if first:
            note = "check first"
        elif safe and state in ("running", "pending"):
            note = "review before stopping"
            cmd = f"aws ec2 stop-instances --region {region} --instance-ids {aws_id}"
        else:
            note = "no automatic command"
        home = f"https://{region}.console.aws.amazon.com"
        link = None
        if good_region:
            link = f"{home}/console/home?region={region}"
        if safe:
            link = f"{home}/ec2/home?region={region}#InstanceDetails:instanceId={aws_id}"
        entries.append(
            {
                **item,
                "region": region,
                "aws_id": aws_id,
                "console_url": link,
                "stop_command": cmd,
                "safety_note": note,
                "reason": first,
            }
        )
    return entries


def _dearest_first(entry: Mapping[str, Any]) -> tuple[Decimal, str]:
    hourly = entry["hourly_usd"]
    return (Decimal("-Infinity") if hourly is None else -_d(hourly), str(entry["key"]))


def emergency_list(snapshots: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The most expensive resources of all accounts and regions. Nothing is run."""
    total = totals_of(snapshots)
    entries = [e for snap in snapshots for e in _commands(snap, None)]
    return {
        "hourly_usd": total["hourly_usd"],
        "monthly_label": total["monthly_label"],
        "at_least": total["at_least"],
        "not_read": total["not_read"],
        "resources": sorted(entries, key=_dearest_first),
        "note": ESTIMATE_NOTE,
    }


def emergency_view(
    snapshot: Mapping[str, Any],
    *,
    spent_usd: Decimal,
    budget_usd: Decimal,
    price_data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return highest-cost running resources first with safe stop commands (never executed)."""
    today = cost_today(snapshot, price_data=price_data)
    return {
        "spent_usd": str(_q2(_d(spent_usd))),
        "budget_usd": str(_q2(_d(budget_usd))),
        "hourly_usd": today["hourly_usd"],
        "at_least": today["at_least"],
        "resources": sorted(_commands(snapshot, price_data), key=_dearest_first),
        "note": _note(snapshot),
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
    amounts = [(r.get("Total") or {}).get("UnblendedCost") or {} for r in results]
    if not amounts or not all("Amount" in a for a in amounts):
        raise ValueError("Cost Explorer gave no amount; the bill is not known")
    amount = sum((_d(a["Amount"]) for a in amounts), Decimal("0"))
    unit = str(amounts[0].get("Unit", "USD"))
    return {
        "start_date": start_date,
        "end_date": end_date,
        "amount": str(_q2(amount)),
        "unit": unit,
        "at_least": bool(resp.get("NextPageToken")),
        "cost_explorer_fee_usd": "0.01",
    }
