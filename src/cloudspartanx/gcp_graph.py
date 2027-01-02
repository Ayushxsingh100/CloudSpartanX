"""The links of a Google Cloud snapshot for the dependency map (second day, D-08).

Each link goes from what depends to what it depends on, and says why.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Final

from cloudspartanx.gcp_checks import _targets

_NETWORKS, _SERVERS, _RULES = "compute:networks", "compute:instances", "compute:firewalls"
# Reads that must be there before one can say who uses a resource.
READS_NEEDED: Final[dict[tuple[str, str], tuple[str, ...]]] = {
    ("compute", "network"): (_NETWORKS, "compute:subnetworks", _RULES, _SERVERS),
    ("compute", "subnetwork"): ("compute:subnetworks", _SERVERS),
    ("compute", "firewall"): (_RULES, _SERVERS),
    ("compute", "instance"): (_SERVERS,),
    ("compute", "disk"): ("compute:disks", _SERVERS),
    ("compute", "address"): ("compute:addresses", _SERVERS),
    ("iam", "service_account"): ("iam:service_accounts", _SERVERS),
    ("sql", "instance"): ("sql:instances",),
    ("storage", "bucket"): ("storage:buckets", "storage:bucket_rights"),
}
# Users that no read sees. They are always named in the answer.
NEVER_READ: Final[dict[tuple[str, str], str]] = {
    ("compute", "network"): "peerings, VPN, load balancers and hosted services",
    ("compute", "subnetwork"): "load balancers and hosted services",
    ("compute", "firewall"): "instance templates and groups that give new servers this tag",
    ("compute", "instance"): "load balancers, instance groups and programs that use this server",
    ("compute", "disk"): "snapshots and images made from this disk",
    ("compute", "address"): "names in DNS and programs that use this address",
    ("iam", "service_account"): "programs and other projects that act as this account",
    ("sql", "instance"): "programs that connect to this database",
    ("storage", "bucket"): "programs and people that read or write this bucket",
}


def links(records: list[dict[str, Any]]) -> Iterator[tuple[str, str, str, str]]:
    """(from, to, type, why) as keys, for every link of which both ends were read."""
    key_of = {r["aws_id"]: r["key"] for r in records}
    rules = [r for r in records if r["resource_type"] == "firewall"]
    for record in records:
        kind = record["resource_type"]
        of = record.get("attributes") or {}
        own = record["aws_id"]
        found: list[tuple[str | None, str | None, str, str]] = []
        if kind == "subnetwork":
            why = "the subnet is a part of this network"
            found = [(own, of.get("network_id"), "in_network", why)]
        elif kind == "firewall":
            why = "the rule is a part of this network"
            found = [(own, of.get("network_id"), "belongs_to_network", why)]
        elif kind == "instance" and record["service"] == "compute":
            why = "the server is on this network"
            found = [(own, n, "in_network", why) for n in of.get("network_ids") or []]
            why = "the server has its address in this subnet"
            found += [(own, s, "in_subnet", why) for s in of.get("subnetwork_ids") or []]
            why = "the server keeps its data on this disk"
            found += [(own, d, "uses_disk", why) for d in of.get("disk_ids") or []]
            why = "the server acts as this account"
            found += [
                (own, f"serviceAccounts/{a}", "acts_as", why) for a in of.get("accounts") or []
            ]
            why = "this rule filters what reaches the server"
            found += [
                (own, rule["aws_id"], "uses_firewall", why)
                for rule in rules
                if rule["attributes"].get("network_id") in (of.get("network_ids") or [])
                and _targets(rule["attributes"], of) is True
            ]
        elif kind == "address":
            why = "the server answers on this address"
            found = [(user, own, "uses_address", why) for user in of.get("user_ids") or []]
        for start, end, edge_type, why in found:
            if start in key_of and end in key_of:
                yield key_of[start], key_of[end], edge_type, why
