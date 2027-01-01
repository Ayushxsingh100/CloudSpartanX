"""Problems of an Azure snapshot. It looks only at the snapshot, and calls nothing clean that it
could not judge (second day, C-07).

A connection from the internet to a network card has to pass the group of the subnet and the group
of the card. Inside a group the rule with the lowest priority number that fits decides.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Final

from cloudspartanx.rules import _is_cidr_private, _is_wide_public_cidr

SSH: Final = "SSH_OPEN_TO_INTERNET"
RDP: Final = "RDP_OPEN_TO_INTERNET"
DATABASE: Final = "DATABASE_PORT_OPEN_TO_INTERNET"
PORTS: Final = {22: SSH, 3389: RDP} | {p: DATABASE for p in (1433, 1521, 3306, 5432, 6379, 27017)}

_EVERYBODY: Final = frozenset({"*", "any", "internet"})
_NOBODY_OUTSIDE: Final = frozenset({"virtualnetwork", "azureloadbalancer"})
_CARD_READS: Final = [
    "network:interfaces",
    "network:public_addresses",
    "network:security_groups",
    "network:virtual_networks",
]

OPEN, CLOSED, UNKNOWN, NO_GROUP = "open", "closed", "unknown", "no group"

Record = dict[str, Any]


def _network(text: str) -> Any:
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _source(rule: Record, version: int) -> str:
    """Whom a rule lets in or keeps out: "all", "some", "none" of the internet, or "unknown"."""
    prefixes = rule.get("source_prefixes")
    if prefixes is None:
        return "none" if rule.get("source_groups") else "unknown"
    found = set()
    networks = []
    for text in prefixes:
        word = str(text).lower()
        network = _network(word)
        if word in _EVERYBODY:
            found.add("all")
        elif word in _NOBODY_OUTSIDE:
            found.add("none")
        elif network is None:
            found.add("unknown")
        elif network.version == version:
            networks.append(network)
    for network in ipaddress.collapse_addresses(networks):
        if _is_wide_public_cidr(str(network)):
            found.add("all")
        elif not _is_cidr_private(str(network)):
            found.add("some")
    return next((w for w in ("all", "unknown", "some") if w in found), "none")


def _port(ports: list[str] | None, port: int) -> bool | None:
    if not ports:
        return None
    unclear = False
    for text in ports:
        if text == "*":
            return True
        low, _, high = text.partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            unclear = True
        elif int(low) <= port <= int(high or low):
            return True
    return None if unclear else False


def _destination(rule: Record, address: Any, card_groups: list[str] | None, denies: bool) -> Any:
    """True, False or None. ``address`` is None when a group is judged without a card."""
    groups = rule.get("destination_groups") or []
    if groups and card_groups is not None and set(groups) & set(card_groups):
        return True
    prefixes = rule.get("destination_prefixes")
    if prefixes is None:
        return None
    unclear = False
    for text in prefixes:
        word = str(text).lower()
        network = _network(word)
        if word in ("*", "any", "virtualnetwork"):
            return True
        if address is None:  # some card could have it: it can open, it cannot close for all
            if not denies:
                return True
        elif network is None:
            unclear = True
        elif network.version == address.version and address in network:
            return True
    return None if unclear else False


def _fits(rule: Record, port: int, address: Any, card_groups: list[str] | None) -> bool | None:
    denies = rule.get("access") == "Deny"
    source = _source(rule, address.version if address is not None else 4)
    protocol = rule.get("protocol")
    source_ports = rule.get("source_ports")
    parts = [
        {"all": True, "unknown": None}.get(source, False),
        _port(rule.get("destination_ports"), port),
        None if protocol is None else protocol in ("*", "Tcp"),
        # Whoever connects chooses the port they come from, so only a deny is narrowed by it.
        None if source_ports is None else (not denies or "*" in source_ports),
        _destination(rule, address, card_groups, denies),
    ]
    if False in parts:
        return False
    return None if None in parts else True


def judge_group(
    rules: list[Record], port: int, address: Any = None, card_groups: list[str] | None = None
) -> str:
    """What one group says about the internet reaching this port."""
    inbound = [r for r in rules if r.get("direction") != "Outbound"]
    if any(r.get("priority") is None or r.get("access") is None for r in inbound):
        return UNKNOWN
    unclear: set[str] = set()
    for rule in sorted(inbound, key=lambda r: r["priority"]):
        fits = _fits(rule, port, address, card_groups)
        if rule.get("direction") is None and fits is not False:
            fits = None
        if fits is False:
            continue
        if fits is None:
            unclear.add(rule["access"])
            continue
        if rule["access"] == "Allow":
            return UNKNOWN if "Deny" in unclear else OPEN
        return UNKNOWN if "Allow" in unclear else CLOSED
    return UNKNOWN if "Allow" in unclear else CLOSED  # Azure denies what no rule allows


class _Estate:
    def __init__(self, snapshot: dict[str, Any]) -> None:
        self.coverage = snapshot.get("coverage") or {}
        self.records: dict[str, dict[str, Record]] = {}
        for record in snapshot.get("resources") or []:
            kind = f"{record['service']}:{record['resource_type']}"
            self.records.setdefault(kind, {})[record["aws_id"]] = record
        self.rules: dict[str, list[Record]] = {}
        for record in self.of("network:security_rule").values():
            attributes = record["attributes"]
            self.rules.setdefault(attributes.get("group_id"), []).append(attributes)

    def of(self, kind: str) -> dict[str, Record]:
        return self.records.get(kind, {})

    def level(self, group: str | None, port: int, address: Any, card_groups: Any) -> str:
        if group == "":
            return NO_GROUP
        record = self.of("network:security_group").get(group or "")
        if record is None or record["attributes"].get("rules_told") is not True:
            return UNKNOWN
        return judge_group(self.rules.get(group, []), port, address, card_groups)

    def subnet_group(self, subnet: str) -> str | None:
        record = self.of("network:subnet").get(subnet)
        return None if record is None else record["attributes"].get("security_group_id")

    def without_group(self, public: list[str] | None) -> str:
        """No group anywhere. A public address of the kind Standard lets nothing in by itself."""
        if not public:
            return UNKNOWN  # a load balancer in front is not read
        skus = {
            self.of("network:public_address").get(a, {}).get("attributes", {}).get("sku")
            for a in public
        }
        if "Basic" in skus:
            return OPEN
        return CLOSED if skus == {"Standard"} else UNKNOWN

    def card(self, card: Record, port: int) -> str:
        of = card["attributes"]
        addresses = [_network(a) for a in of.get("private_addresses") or []]
        results = set()
        for network in addresses or [None]:
            address = None if network is None else network.network_address
            groups = of.get("application_group_ids")
            subnets = of.get("subnet_ids")
            levels = [self.level(of.get("security_group_id"), port, address, groups)]
            levels += [
                self.level(self.subnet_group(s), port, address, groups) for s in subnets or []
            ] or [UNKNOWN]
            if CLOSED in levels:
                results.add(CLOSED)
            elif UNKNOWN in levels:
                results.add(UNKNOWN)
            elif set(levels) == {NO_GROUP}:
                results.add(self.without_group(of.get("public_address_ids")))
            else:
                results.add(OPEN)
        return next((w for w in (OPEN, UNKNOWN) if w in results), CLOSED)

    def unused_groups(self) -> list[Record]:
        """Groups that no card uses. Only said when all cards and subnets were read."""
        reads = ("network:interfaces", "network:virtual_networks")
        if any(self.coverage.get(read) != "complete" for read in reads):
            return []
        used = set()
        for card in self.of("network:interface").values():
            used.add(card["attributes"].get("security_group_id"))
            for subnet in card["attributes"].get("subnet_ids") or []:
                used.add(self.subnet_group(subnet))
        return [g for i, g in self.of("network:security_group").items() if i not in used]


def _finding(record: Record, port: int, severity: str, reads: list[str], public: Any) -> Record:
    return {
        "resource_key": record["key"],
        "rule": PORTS[port],
        "cause": f"port={port}",
        "severity": severity,
        "required_reads": reads,
        "internet_reachable": public,
        "reaches_db": None,
        "sensitive_data": None,
    }


def open_ports(snapshot: dict[str, Any]) -> tuple[list[Record], list[str]]:
    estate = _Estate(snapshot)
    findings: list[Record] = []
    not_checked: list[str] = []
    if estate.coverage.get("network:interfaces") != "complete":
        not_checked.append("open ports: not every network card was read")
    for card in estate.of("network:interface").values():
        public = bool(card["attributes"].get("public_address_ids")) or None
        unknown = []
        for port in PORTS:
            result = estate.card(card, port)
            if result == OPEN:
                severity = "High" if public else "Medium"
                findings.append(_finding(card, port, severity, _CARD_READS, public))
            elif result == UNKNOWN:
                unknown.append(port)
        if unknown:
            listed = ", ".join(str(p) for p in sorted(unknown))
            word = "port" if len(unknown) == 1 else "ports"
            not_checked.append(f"network card {card['name']}: {word} {listed} could not be judged")
    reads = ["network:interfaces", "network:security_groups", "network:virtual_networks"]
    for group in estate.unused_groups():
        for port in PORTS:
            if estate.level(group["aws_id"], port, None, None) == OPEN:
                findings.append(_finding(group, port, "Medium", reads, False))
    return findings, not_checked


def judge(snapshot: dict[str, Any]) -> tuple[list[Record], list[str]]:
    """Every problem of a snapshot, and what could not be judged. Both sorted."""
    findings, not_checked = open_ports(snapshot)
    findings.sort(key=lambda f: (f["resource_key"], f["rule"], f["cause"]))
    return findings, sorted(set(not_checked))
