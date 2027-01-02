"""``export-data``: findings, resources and costs of a scan as CSV and Parquet."""

from __future__ import annotations

import csv
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

from cloudspartanx.cost import HOURS_PER_MONTH
from cloudspartanx.money import load_region_prices, price_date, resource_lines

_Q4: Final = Decimal("0.0001")
BATCH: Final = 10_000
_DANGEROUS: Final = ("=", "+", "-", "@")
# Column name and type: text, time, money or flag.
TABLES: Final[dict[str, tuple[tuple[str, str], ...]]] = {
    "findings": (
        ("account_last4", "text"),
        ("region", "text"),
        ("resource_key", "text"),
        ("rule", "text"),
        ("severity", "text"),
        ("cause", "text"),
        ("captured_at", "time"),
    ),
    "resources": (
        ("account_last4", "text"),
        ("region", "text"),
        ("resource_key", "text"),
        ("service", "text"),
        ("resource_type", "text"),
        ("name", "text"),
        ("captured_at", "time"),
    ),
    "costs": (
        ("account_last4", "text"),
        ("region", "text"),
        ("resource_key", "text"),
        ("kind", "text"),
        ("monthly_usd", "money"),
        ("known", "flag"),
        ("why_unknown", "text"),
        ("price_date", "text"),
        ("captured_at", "time"),
    ),
}


def _time(value: Any) -> datetime | None:
    try:
        at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (at if at.tzinfo else at.replace(tzinfo=UTC)).astimezone(UTC)


def rows(table: str, snapshots: Sequence[Mapping[str, Any]]) -> Iterator[dict[str, Any]]:
    """The rows of one table, one after the other. The order is the same every time."""
    for snap in snapshots:
        head = {
            "account_last4": str(snap.get("account_last4", "")),
            "region": str(snap.get("region", "")),
            "captured_at": _time(snap.get("captured_at")),
        }
        if table == "findings":
            for item in sorted(
                snap.get("findings") or [],
                key=lambda f: (str(f.get("resource_key")), str(f.get("rule"))),
            ):
                yield head | {
                    name: str(item.get(name, ""))
                    for name in ("resource_key", "rule", "severity", "cause")
                }
            continue
        records = sorted(snap.get("resources") or [], key=lambda r: str(r.get("key")))
        if table == "resources":
            for rec in records:
                yield head | {
                    "resource_key": str(rec.get("key", "")),
                    "service": str(rec.get("service", "")),
                    "resource_type": str(rec.get("resource_type", "")),
                    "name": str(rec.get("name", "")),
                }
            continue
        prices = load_region_prices(head["region"])
        for rec in records:
            for line in resource_lines(rec, prices):
                known = line.hourly is not None
                yield head | {
                    "resource_key": line.key,
                    "kind": line.kind,
                    # An unknown cost is empty, never 0.
                    "monthly_usd": (line.hourly * HOURS_PER_MONTH).quantize(_Q4) if known else None,
                    "known": known,
                    "why_unknown": "" if known else line.why,
                    "price_date": price_date(prices) if prices else "",
                }


def csv_cell(value: Any) -> str:
    """A text that a spreadsheet would run as a formula gets a ' in front."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    text = str(value)
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(_DANGEROUS):
        return "'" + text
    return text


def write_csv(path: Path, table: str, snapshots: Sequence[Mapping[str, Any]]) -> int:
    names = [name for name, _ in TABLES[table]]
    count = 0
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(names)
        for row in rows(table, snapshots):
            writer.writerow([csv_cell(row[name]) for name in names])
            count += 1
    return count


def write_parquet(path: Path, table: str, snapshots: Sequence[Mapping[str, Any]]) -> int:
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise ValueError('Parquet needs an extra package: pip install -e ".[export]"') from exc
    types = {
        "text": pa.string(),
        "time": pa.timestamp("us", tz="UTC"),
        "money": pa.decimal128(20, 4),
        "flag": pa.bool_(),
    }
    schema = pa.schema([(name, types[kind]) for name, kind in TABLES[table]])
    count = 0
    batch: list[dict[str, Any]] = []
    with pq.ParquetWriter(path, schema) as writer:
        for row in rows(table, snapshots):
            batch.append(row)
            count += 1
            if len(batch) == BATCH:
                writer.write_table(pa.Table.from_pylist(batch, schema=schema))
                batch = []
        if batch:
            writer.write_table(pa.Table.from_pylist(batch, schema=schema))
    return count


def export(
    out: Path, snapshots: Sequence[Mapping[str, Any]], formats: Sequence[str]
) -> dict[str, int]:
    """Write the three tables. Returns the files and their rows."""
    out.mkdir(parents=True, exist_ok=True)
    made: dict[str, int] = {}
    for table in TABLES:
        for form in formats:
            write = write_csv if form == "csv" else write_parquet
            made[f"{table}.{form}"] = write(out / f"{table}.{form}", table, snapshots)
    return made
