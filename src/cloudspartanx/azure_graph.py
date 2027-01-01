"""The links of an Azure snapshot for the dependency map (second day, C-09).

Each link goes from what depends to what it depends on, and says why.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Final

_VNETS, _CARDS, _MACHINES = (
    "network:virtual_networks",
    "network:interfaces",
    "compute:virtual_machines",
)
# Reads that must be there before one can say who uses a resource.
READS_NEEDED: Final[dict[tuple[str, str], tuple[str, ...]]] = {
    ("network", "virtual_network"): (_VNETS, _CARDS, _MACHINES),
    ("network", "subnet"): (_VNETS, _CARDS, _MACHINES),
    ("network", "security_group"): ("network:security_groups", _VNETS, _CARDS, _MACHINES),
    ("network", "interface"): (_CARDS, _MACHINES),
    ("network", "public_address"): ("network:public_addresses", _CARDS),
    ("compute", "virtual_machine"): (_MACHINES, "authorization:role_assignments"),
    ("compute", "disk"): ("compute:disks", _MACHINES),
    ("sql", "server"): ("sql:servers", "sql:firewall_rules"),
    ("postgresql", "server"): ("postgresql:servers", "postgresql:firewall_rules"),
}
# Users that no read of Azure sees. They are always named in the answer.
_PROGRAMS: Final = "programs that connect to this database"
NEVER_READ: Final[dict[tuple[str, str], str]] = {
    ("network", "virtual_network"): "peerings, gateways, private endpoints and hosted services",
    ("network", "subnet"): "private endpoints, load balancers and hosted services",
    ("network", "security_group"): "scale sets and hosted services that use this group",
    ("compute", "virtual_machine"): "load balancers and programs that use this server",
    ("sql", "server"): _PROGRAMS,
    ("postgresql", "server"): _PROGRAMS,
}


def links(records: list[dict[str, Any]]) -> Iterator[tuple[str, str, str, str]]:
    """(from, to, type, why) as keys, for every link of which both ends were read."""
    key_of = {r["aws_id"]: r["key"] for r in records}
    for record in records:
        kind = record["resource_type"]
        of = record.get("attributes") or {}
        own = record["aws_id"]
        found: list[tuple[str | None, str | None, str, str]] = []
        if kind == "subnet":
            found = [
                (own, of.get("network_id"), "in_network", "the subnet is a part of this network"),
                (
                    own,
                    of.get("security_group_id"),
                    "uses_security_group",
                    "this group filters what reaches the subnet",
                ),
            ]
        elif kind == "security_rule":
            why = "the rule is a part of this group"
            found = [(own, of.get("group_id"), "belongs_to_group", why)]
        elif kind == "interface":
            found = [
                (own, s, "in_subnet", "the network card has its address in this subnet")
                for s in of.get("subnet_ids") or []
            ]
            why = "this group filters what reaches the network card"
            found.append((own, of.get("security_group_id"), "uses_security_group", why))
            why = "the network card answers on this public address"
            found += [(own, a, "uses_address", why) for a in of.get("public_address_ids") or []]
        elif kind == "virtual_machine":
            why = "the server is on the network through this card"
            found = [(own, c, "uses_interface", why) for c in of.get("interface_ids") or []]
            why = "the server keeps its data on this disk"
            found += [(own, d, "uses_disk", why) for d in of.get("disk_ids") or []]
        elif kind == "firewall_rule":
            why = "the rule lets addresses reach this database server"
            found = [(own, of.get("server_id"), "belongs_to_server", why)]
        elif kind == "role_assignment":
            why = "a role is given on this resource"
            found = [(own, of.get("scope"), "has_role_on", why)]
        for start, end, edge_type, why in found:
            if start in key_of and end in key_of:
                yield key_of[start], key_of[end], edge_type, why
