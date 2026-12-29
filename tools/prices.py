"""Read the public AWS price lists and write the few prices that CloudSpartanX uses.

No AWS account is needed. The lists are large (the EC2 list has about 300 MB), so they are read
line by line and never stored. No price is typed in by hand. A price that is missing, or that the
list gives twice with different values, is left out, and CloudSpartanX then shows it as unknown.

Usage: python tools/prices.py [output file]
"""

from __future__ import annotations

import csv
import io
import json
import sys
import urllib.request
from collections.abc import Iterable, Iterator
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Final

REGION: Final = "us-east-1"
BASE_URL: Final = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws"
DEFAULT_OUT: Final = (
    Path(__file__).resolve().parents[1] / "src" / "cloudspartanx" / "data" / "prices_us_east_1.json"
)
EC2_FAMILIES: Final = frozenset(
    "t2 t3 t3a t4g m5 m5a m6i m6a m6g m7i m7a m7g c5 c5a c6i c6a c6g c7i c7a c7g "
    "r5 r5a r6i r6a r6g r7i r7a r7g g4dn g5 g6 p3".split()
)
RDS_FAMILIES: Final = frozenset("t3 t4g m5 m6i m6g m7g r5 r6i r6g r7g".split())
RDS_ENGINES: Final = {"PostgreSQL": "postgres", "MySQL": "mysql", "MariaDB": "mariadb"}
RDS_VOLUMES: Final = {"General Purpose": "gp2", "General Purpose-GP3": "gp3"}
Found = tuple[str, str, str]  # (table, name, price)


def read_offer(lines: Iterable[str]) -> tuple[str, Iterator[dict[str, str]]]:
    """Return the publication date of a price list and its rows."""
    rows = csv.reader(lines)
    date = ""
    for row in rows:
        if row and row[0] == "Publication Date":
            date = row[1]
        if row and row[0] == "SKU":
            header = row
            break
    else:
        raise ValueError("this is not an AWS price list")
    if not date:
        raise ValueError("the price list has no date")
    return date, (dict(zip(header, row, strict=False)) for row in rows)


def ec2_price(r: dict[str, str]) -> Found | None:
    if r["TermType"] != "OnDemand" or r["Region Code"] != REGION or r["Currency"] != "USD":
        return None
    if r["Product Family"] == "Storage":
        volume = r["Volume API Name"]
        names = ("EBS:VolumeUsage", f"EBS:VolumeUsage.{volume}")
        if r["Unit"] in ("GB-Mo", "GB-month") and volume and r["usageType"] in names:
            return "ebs_gb_month_usd", volume, r["PricePerUnit"]
        return None
    wanted = {
        "Operating System": "Linux",
        "Tenancy": "Shared",
        "CapacityStatus": "Used",
        "Pre Installed S/W": "NA",
        "License Model": "No License required",
        "operation": "RunInstances",
        "Unit": "Hrs",
    }
    kind = r["Instance Type"]
    if kind.split(".")[0] not in EC2_FAMILIES or any(r[k] != v for k, v in wanted.items()):
        return None
    return "ec2_hourly_usd", kind, r["PricePerUnit"]


def rds_price(r: dict[str, str]) -> Found | None:
    if r["TermType"] != "OnDemand" or r["Region Code"] != REGION or r["Currency"] != "USD":
        return None
    zones = {"Single-AZ": "single", "Multi-AZ": "multi"}.get(r["Deployment Option"])
    if zones is None:
        return None
    if r["Product Family"] == "Database Storage":
        volume = RDS_VOLUMES.get(r["Volume Type"])
        if volume is None or r["Unit"] != "GB-Mo" or r["Database Engine"] != "Any":
            return None
        return "rds_gb_month_usd", f"{volume}|{zones}", r["PricePerUnit"]
    engine, kind = RDS_ENGINES.get(r["Database Engine"]), r["Instance Type"]
    if (
        engine is None
        or r["Product Family"] != "Database Instance"
        or r["Unit"] != "Hrs"
        or kind.removeprefix("db.").split(".")[0] not in RDS_FAMILIES
    ):
        return None
    return "rds_hourly_usd", f"{engine}|{zones}|{kind}", r["PricePerUnit"]


def collect(found: Iterable[Found | None]) -> dict[str, dict[str, str]]:
    """Sort prices into tables. Two different prices for one thing mean that none is used."""
    seen: dict[tuple[str, str], set[Decimal]] = {}
    for item in found:
        if item is None:
            continue
        try:
            price = Decimal(item[2])
        except InvalidOperation:
            price = Decimal(0)
        seen.setdefault((item[0], item[1]), set()).add(price)
    out: dict[str, dict[str, str]] = {}
    for (table, name), prices in sorted(seen.items()):
        if len(prices) == 1 and (price := prices.pop()) > 0:
            out.setdefault(table, {})[name] = str(price.normalize())
    return out


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    out_path = Path(args[0]) if args else DEFAULT_OUT
    doc: dict[str, object] = {"schema": "cloudspartanx-prices-1", "region": REGION}
    try:
        for offer, date_key, pick in (
            ("AmazonEC2", "price_date", ec2_price),
            ("AmazonRDS", "rds_price_date", rds_price),
        ):
            url = f"{BASE_URL}/{offer}/current/{REGION}/index.csv"
            with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310
                date, rows = read_offer(io.TextIOWrapper(resp, encoding="utf-8", newline=""))
                doc[date_key] = date[:10]
                doc.update(collect(pick(r) for r in rows))
        for table in ("ec2_hourly_usd", "ebs_gb_month_usd", "rds_hourly_usd", "rds_gb_month_usd"):
            if not doc.get(table):
                raise ValueError(f"the price list has no {table}")
    except Exception as exc:
        print(f"Error: prices not updated, the old file stays: {exc}", file=sys.stderr)
        return 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote the prices of {doc['price_date']} to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
