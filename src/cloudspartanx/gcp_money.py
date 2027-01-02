"""What servers, disks and addresses of Google Cloud cost by the hour (second day, D-10).

The prices are in ``data/gcp_prices_<region>.json``. Google has no public price list that a
program can read without a key, so only what could be read on its price pages is shipped. What is
not in the file, or not known about a resource, has no price: it is never 0.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

HOURS_PER_MONTH: Final = Decimal(730)
NOTE: Final = (
    "Estimate from Google Cloud list prices only; it is without traffic, taxes and licences. "
    "Discounts are not known: sustained use, committed use and prices agreed for your "
    "organisation can make the bill lower."
)
READS: Final = ("compute:instances", "compute:disks", "compute:addresses")
# The kinds that cost money. Databases and buckets are named, and have no price here.
KINDS: Final = {
    ("compute", "instance"): "servers",
    ("compute", "disk"): "disks",
    ("compute", "address"): "addresses",
    ("sql", "instance"): "databases",
    ("storage", "bucket"): "storage",
}


def load_prices(region: str, data_dir: Path) -> dict[str, Any] | None:
    slug = str(region or "").lower()
    if not re.fullmatch(r"[a-z]+-[a-z]+[0-9]+", slug):
        return None
    path = data_dir / f"gcp_prices_{slug}.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


Price = tuple[str, str]  # (the price by the hour, "") or ("", why it is unknown)


def _listed(
    prices: Mapping[str, Any] | None, table: str, entry: str, times: Decimal = Decimal(1)
) -> Price:
    if prices is None:
        return "", "no price file for the region"
    value = (prices.get(table) or {}).get(entry)
    return (str(Decimal(str(value)) * times), "") if value else ("", f"no price for {entry}")


def _list(value: Any) -> list[Any]:
    """An uploaded file may hold anything where a list belongs."""
    return value if isinstance(value, list) else []


def prices_of(
    record: Mapping[str, Any], prices: Mapping[str, Any] | None
) -> list[tuple[str, str, Price]]:
    """(what, kind, price) for each thing that is paid for with this resource."""
    kind = (str(record.get("service")), str(record.get("resource_type")))
    of: Mapping[str, Any] = record.get("attributes") or {}
    if kind == ("compute", "instance"):
        status = of.get("status")
        if status == "TERMINATED":
            server = ("0", "")
        elif status not in ("RUNNING", "PROVISIONING", "STAGING"):
            server = ("", "its state is not one with a known price")
        elif of.get("purchase") not in (None, "STANDARD"):
            server = ("", "it is a Spot server")
        else:
            server = _listed(prices, "vm_hourly_usd", str(of.get("machine_type") or "unknown type"))
        found = [("", "servers", server)]
        if status == "RUNNING":  # an address of a server costs, reserved or not
            found += [
                (f"#address-{n}", "addresses", _listed(prices, "external_ip_hourly_usd", "in_use"))
                for n in range(len(_list(of.get("public_addresses"))))
            ]
        return found
    if kind == ("compute", "disk"):
        size, disk = of.get("size_gb"), of.get("type")
        if not isinstance(size, int) or size <= 0 or not disk:
            price = ("", "its size or kind is not known")
        else:
            price = _listed(prices, "disk_gb_month_usd", str(disk), Decimal(size) / HOURS_PER_MONTH)
        return [("", "disks", price)]
    if kind == ("compute", "address"):
        if of.get("address_type") != "EXTERNAL":
            return []
        if of.get("status") == "RESERVED":
            return [("", "addresses", _listed(prices, "external_ip_hourly_usd", "unused"))]
        users = _list(of.get("user_ids"))
        if of.get("status") == "IN_USE" and all("/instances/" in str(u) for u in users):
            return []  # counted with the server that uses it
        return [("", "addresses", ("", "what uses it is not a server that was priced"))]
    name = KINDS.get(kind)
    return [("", name, ("", "its price is not in the price file"))] if name else []
