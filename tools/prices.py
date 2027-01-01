"""Read the public AWS price lists and write the few prices that CloudSpartanX uses.

No AWS account is needed. The lists are large (the EC2 list has about 300 MB), so they are read
line by line and never stored. No price is typed in by hand. A price that is missing, or that the
list gives twice with different values, is left out, and CloudSpartanX then shows it as unknown.

Usage: python tools/prices.py [--region NAME]... [--keep-existing]

One file per region is written: src/cloudspartanx/data/prices_<region>.json. With
--keep-existing, values that are already in a file stay, and only missing tables are added.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import urllib.parse
import urllib.request
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from functools import partial
from pathlib import Path
from typing import Final

REGIONS: Final = ("us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-south-1")
BASE_URL: Final = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws"
DATA_DIR: Final = Path(__file__).resolve().parents[1] / "src" / "cloudspartanx" / "data"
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


def _wanted_row(r: dict[str, str], region: str) -> bool:
    return r["TermType"] == "OnDemand" and r["Region Code"] == region and r["Currency"] == "USD"


def _usage(r: dict[str, str]) -> str:
    """The usage type without the short region name in front of it, such as ``APS3-``."""
    # ``TS-`` is not a region: it means a trust store, which has another price.
    return re.sub(r"^(?!TS-)[A-Z]{2,4}[0-9]?-", "", r["usageType"])


def ec2_price(r: dict[str, str], region: str) -> Found | None:
    if not _wanted_row(r, region):
        return None
    if r["Product Family"] == "NAT Gateway":
        if _usage(r) == "NatGateway-Hours" and r["Unit"] == "Hrs":
            return "nat_gateway", "hourly", r["PricePerUnit"]
        return None
    if r["Product Family"] == "Storage":
        volume = r["Volume API Name"]
        names = ("EBS:VolumeUsage", f"EBS:VolumeUsage.{volume}")
        if r["Unit"] in ("GB-Mo", "GB-month") and volume and _usage(r) in names:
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


def rds_price(r: dict[str, str], region: str) -> Found | None:
    if not _wanted_row(r, region):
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


_BALANCERS: Final = {
    "LoadBalancing": "classic",
    "LoadBalancing:Application": "application",
    "LoadBalancing:Network": "network",
}


def elb_price(r: dict[str, str], region: str) -> Found | None:
    kind = _BALANCERS.get(r["operation"]) if _wanted_row(r, region) else None
    if kind is None or r["Unit"] != "Hrs" or _usage(r) != "LoadBalancerUsage":
        return None
    return "load_balancer_hourly_usd", kind, r["PricePerUnit"]


def address_price(r: dict[str, str], region: str) -> Found | None:
    if not _wanted_row(r, region) or r["Unit"] != "Hrs":
        return None
    if _usage(r) != "PublicIPv4:InUseAddress":
        return None
    return "public_ip", "hourly", r["PricePerUnit"]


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


OFFERS: Final = (
    ("AmazonEC2", "price_date", ec2_price),
    ("AmazonRDS", "rds_price_date", rds_price),
    ("AWSELB", "load_balancer_price_date", elb_price),
    ("AmazonVPC", "address_price_date", address_price),
)
_NEEDED: Final = (
    "ec2_hourly_usd",
    "ebs_gb_month_usd",
    "rds_hourly_usd",
    "rds_gb_month_usd",
    "nat_gateway_hourly_usd",
    "load_balancer_hourly_usd",
    "public_ip_hourly_usd",
)


def region_prices(region: str) -> dict[str, object]:
    """Every price of one region, read from the public lists."""
    doc: dict[str, object] = {
        "schema": "cloudspartanx-prices-1",
        "region": region,
        "source": f"{BASE_URL}/<service>/current/{region}/index.csv",
    }
    for offer, date_key, pick in OFFERS:
        url = f"{BASE_URL}/{offer}/current/{region}/index.csv"
        with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310
            date, rows = read_offer(io.TextIOWrapper(resp, encoding="utf-8", newline=""))
            doc[date_key] = date[:10]
            tables = collect(map(partial(pick, region=region), rows))
        for name in ("nat_gateway", "public_ip"):
            if name in tables:
                doc[f"{name}_hourly_usd"] = tables.pop(name)["hourly"]
        doc.update(tables)
    missing = [table for table in _NEEDED if not doc.get(table)]
    if missing:
        raise ValueError(f"the price lists of {region} have no {', '.join(missing)}")
    return doc


AZURE_URL: Final = "https://prices.azure.com/api/retail/prices"
AZURE_REGIONS: Final = ("centralindia", "eastus", "northeurope", "westeurope")
_AZURE_SIZE: Final = re.compile(r"Standard_(B|D|E|F)\d+[a-z]*(_v\d+)?")
_AZURE_DISKS: Final = {
    "Premium SSD Managed Disks": ("Premium", "P"),
    "Standard SSD Managed Disks": ("StandardSSD", "E"),
    "Standard HDD Managed Disks": ("Standard", "S"),
}


def _plain(row: dict[str, object], unit: str) -> bool:
    """A price that everybody pays by use, in US dollars."""
    return (
        row.get("type") == "Consumption"
        and row.get("currencyCode") == "USD"
        and row.get("unitOfMeasure") == unit
    )


def azure_vm_tables(rows: Iterable[dict[str, object]]) -> dict[str, dict[str, str]]:
    def pick(row: dict[str, object]) -> Found | None:
        size, product = str(row.get("armSkuName")), str(row.get("productName"))
        sku = str(row.get("skuName"))
        if not _plain(row, "1 Hour") or not _AZURE_SIZE.fullmatch(size):
            return None
        if product.endswith(("Windows", "Cloud Services")) or "Spot" in sku:
            return None
        if "Low Priority" in sku:
            return None
        return "vm_linux_hourly_usd", size, str(row.get("retailPrice"))

    return collect(map(pick, rows))


def azure_disk_tables(rows: Iterable[dict[str, object]]) -> dict[str, dict[str, str]]:
    def pick(row: dict[str, object]) -> Found | None:
        family = _AZURE_DISKS.get(str(row.get("productName")))
        meter = re.fullmatch(r"([PES])(\d+) (LRS|ZRS) Disk", str(row.get("meterName")))
        if not family or not meter or meter[1] != family[1] or not _plain(row, "1/Month"):
            return None
        entry = f"{family[0]}_{meter[3]}|{meter[1]}{meter[2]}"
        return "disk_monthly_usd", entry, str(row.get("retailPrice"))

    return collect(map(pick, rows))


def azure_address_tables(rows: Iterable[dict[str, object]]) -> dict[str, dict[str, str]]:
    def pick(row: dict[str, object]) -> Found | None:
        meter = re.fullmatch(
            r"(Standard|Basic) IPv4 (Static|Dynamic) Public IP", str(row.get("meterName"))
        )
        if not meter or not _plain(row, "1 Hour"):
            return None
        return "public_ip_hourly_usd", f"{meter[1]}|{meter[2]}", str(row.get("retailPrice"))

    return collect(map(pick, rows))


def azure_rows(filters: str) -> Iterator[dict[str, object]]:
    """Every row of every page of one question to the public price list."""
    url = f"{AZURE_URL}?{urllib.parse.urlencode({'$filter': filters})}"
    for _page in range(200):
        with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310
            data = json.load(resp)
        yield from data["Items"]
        url = data.get("NextPageLink") or ""
        if not url:
            return
        if urllib.parse.urlsplit(url).hostname != urllib.parse.urlsplit(AZURE_URL).hostname:
            raise ValueError("the next page of the price list is on another address")
    raise ValueError("the price list has more pages than expected")


def azure_prices(region: str) -> dict[str, object]:
    doc: dict[str, object] = {
        "schema": "cloudspartanx-azure-prices-1",
        "region": region,
        "source": AZURE_URL,
        "price_date": datetime.now(UTC).date().isoformat(),  # the day the list was read
    }
    asked = (
        (azure_vm_tables, "serviceName eq 'Virtual Machines' and priceType eq 'Consumption'"),
        (azure_disk_tables, "serviceName eq 'Storage' and priceType eq 'Consumption'"),
        (azure_address_tables, "serviceName eq 'Virtual Network' and priceType eq 'Consumption'"),
    )
    for tables, filters in asked:
        doc.update(tables(azure_rows(f"{filters} and armRegionName eq '{region}'")))
    needed = ("vm_linux_hourly_usd", "disk_monthly_usd", "public_ip_hourly_usd")
    if missing := [table for table in needed if not doc.get(table)]:
        raise ValueError(f"the price list of {region} has no {', '.join(missing)}")
    return doc


def write_azure(regions: list[str]) -> int:
    for region in regions:
        path = DATA_DIR / f"azure_prices_{region}.json"
        try:
            doc = azure_prices(region)
        except Exception as exc:
            print(f"Error: {region} not updated, the old file stays: {exc}", file=sys.stderr)
            return 1
        path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"Wrote the Azure prices of {region}, {doc['price_date']}, to {path}", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the price file of each region.")
    parser.add_argument("--region", action="append", choices=REGIONS + AZURE_REGIONS)
    parser.add_argument("--keep-existing", action="store_true")
    parser.add_argument("--azure", action="store_true", help="The price files of Azure")
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    wanted = AZURE_REGIONS if args.azure else REGIONS
    if any(region not in wanted for region in args.region or []):
        parser.error("this region does not belong to the cloud asked for")
    if args.azure:
        return write_azure(list(args.region or AZURE_REGIONS))
    for region in args.region or REGIONS:
        path = DATA_DIR / f"prices_{region.replace('-', '_')}.json"
        try:
            doc = region_prices(region)
            if args.keep_existing and path.is_file():
                doc.update(json.loads(path.read_text(encoding="utf-8")))
        except Exception as exc:
            print(f"Error: {region} not updated, the old file stays: {exc}", file=sys.stderr)
            return 1
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"Wrote the prices of {region}, {doc['price_date']}, to {path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
