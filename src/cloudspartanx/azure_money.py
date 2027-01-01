"""What servers, disks and public addresses of Azure cost by the hour (second day, C-11).

The prices are in ``data/azure_prices_<region>.json``, which ``tools/prices.py --azure`` writes
from the public price list of Microsoft. What is not in the file, or not known about a resource,
has no price: it is never 0.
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
    "Estimate from Azure pay-as-you-go list prices only; it is without traffic, taxes and "
    "discounts. Linux servers, managed disks and public IPv4 addresses only."
)
READS: Final = ("compute:virtual_machines", "compute:disks", "network:public_addresses")
# The kinds that cost money. Databases and storage are named, and have no price here.
KINDS: Final = {
    ("compute", "virtual_machine"): "servers",
    ("compute", "disk"): "disks",
    ("network", "public_address"): "addresses",
    ("sql", "server"): "databases",
    ("postgresql", "server"): "databases",
    ("storage", "account"): "storage",
}
# The sizes of managed disks by their number: a disk is billed as the next size that holds it.
_DISK_SIZES: Final = {
    1: 4,
    2: 8,
    3: 16,
    4: 32,
    6: 64,
    10: 128,
    15: 256,
    20: 512,
    30: 1024,
    40: 2048,
    50: 4096,
    60: 8192,
    70: 16384,
    80: 32767,
}  # fmt: on
_DISK_LETTERS: Final = {"Premium": ("P", 1), "StandardSSD": ("E", 1), "Standard": ("S", 4)}


def load_prices(region: str, data_dir: Path) -> dict[str, Any] | None:
    slug = str(region or "").lower()
    if not re.fullmatch(r"[a-z0-9]+", slug):
        return None
    path = data_dir / f"azure_prices_{slug}.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


def disk_entry(sku: str, size: int) -> str | None:
    """The entry of the price file for a disk, such as ``Premium_LRS|P4``."""
    family = _DISK_LETTERS.get(sku.split("_")[0])
    if family is None or not sku.endswith(("_LRS", "_ZRS")):
        return None
    letter, smallest = family
    for number, holds in _DISK_SIZES.items():
        if number >= smallest and size <= holds:
            return f"{sku}|{letter}{number}"
    return None


def price_of(record: Mapping[str, Any], prices: Mapping[str, Any] | None) -> tuple[str, str]:
    """("", why it is unknown) or (the price by the hour, "")."""
    kind = (str(record.get("service")), str(record.get("resource_type")))
    of: Mapping[str, Any] = record.get("attributes") or {}

    def listed(table: str, entry: str, per: Decimal = Decimal(1)) -> tuple[str, str]:
        if prices is None:
            return "", "no price file for the region"
        value = (prices.get(table) or {}).get(entry)
        return (str(Decimal(str(value)) / per), "") if value else ("", f"no price for {entry}")

    if kind == ("compute", "virtual_machine"):
        state = of.get("power_state")
        if state == "deallocated":
            return "0", ""
        if state not in ("running", "stopped", "starting"):  # "stopped" is still paid for
            return "", "its power state is not known"
        if of.get("os_type") != "Linux":
            return "", "it is not known to be a Linux server"
        if of.get("purchase") == "Spot":
            return "", "it is a Spot server"
        return listed("vm_linux_hourly_usd", str(of.get("vm_size") or "unknown size"))
    if kind == ("compute", "disk"):
        size, sku = of.get("size_gb"), str(of.get("sku") or "")
        if not isinstance(size, int) or size <= 0 or not sku:
            return "", "its size or kind is not known"
        entry = disk_entry(sku, size)
        if entry is None:
            return "", f"no price for a {sku[:40]} disk"
        return listed("disk_monthly_usd", entry, HOURS_PER_MONTH)
    if kind == ("network", "public_address"):
        sku, allocation = of.get("sku"), of.get("allocation")
        if not sku or not allocation:
            return "", "its kind is not known"
        if (sku, allocation) == ("Basic", "Dynamic") and of.get("attached_to") == "":
            return "0", ""
        return listed("public_ip_hourly_usd", f"{sku}|{allocation}")
    return "", "its price is not in the price file"
