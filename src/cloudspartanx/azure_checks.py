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


def _finding(
    record: Record, port: int, rule: str, severity: str, reads: list[str], public: Any
) -> Record:
    return {
        "resource_key": record["key"],
        "rule": rule,
        "cause": f"port={port}",
        "severity": severity,
        "required_reads": reads,
        "internet_reachable": public,
        "reaches_db": None,
        "sensitive_data": None,
    }


class _Judged:
    """What was found, what is said to be unknown, and which (resource, rule) could not be judged.

    A finding of a pair that could not be judged keeps its state: it is not solved.
    """

    def __init__(self) -> None:
        self.findings: list[Record] = []
        self.not_checked: list[str] = []
        self.unjudged: set[tuple[str, str]] = set()

    def unknown(self, record: Record, line: str | None, *rules: str) -> None:
        if line:
            self.not_checked.append(line)
        self.unjudged.update((record["key"], rule) for rule in rules)


def open_ports(estate: _Estate, judged: _Judged, ports: dict[int, str] = PORTS) -> None:
    findings, not_checked = judged.findings, judged.not_checked
    if estate.coverage.get("network:interfaces") != "complete":
        not_checked.append("open ports: not every network card was read")
    for card in estate.of("network:interface").values():
        public = bool(card["attributes"].get("public_address_ids")) or None
        unknown = []
        for port in ports:
            result = estate.card(card, port)
            if result == OPEN:
                severity = "High" if public else "Medium"
                findings.append(_finding(card, port, ports[port], severity, _CARD_READS, public))
            elif result == UNKNOWN:
                unknown.append(port)
                judged.unknown(card, None, ports[port])
        if unknown:
            listed = ", ".join(str(p) for p in sorted(unknown))
            word = "port" if len(unknown) == 1 else "ports"
            not_checked.append(f"network card {card['name']}: {word} {listed} could not be judged")
    reads = ["network:interfaces", "network:security_groups", "network:virtual_networks"]
    for group in estate.unused_groups():
        for port in ports:
            result = estate.level(group["aws_id"], port, None, None)
            if result == OPEN:
                findings.append(_finding(group, port, ports[port], "Medium", reads, False))
            elif result == UNKNOWN:
                judged.unknown(group, None, ports[port])


OWNER_ROLE: Final = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
ASKED_OWN_KEY: Final = "asked:disk_customer_key"
_OWN_KEY: Final = frozenset(
    {"EncryptionAtRestWithCustomerKey", "EncryptionAtRestWithPlatformAndCustomerKeys"}
)


def _problem(record: Record, rule: str, cause: str, severity: str, *reads: str) -> Record:
    database = rule.startswith("DATABASE_OPEN")
    return {
        "resource_key": record["key"],
        "rule": rule,
        "cause": cause,
        "severity": severity,
        "required_reads": list(reads),
        # The same rules as for AWS: storage is no way to a database.
        "internet_reachable": True if rule == "DATABASE_OPEN_TO_INTERNET" else None,
        "reaches_db": True if database else False if rule.startswith("STORAGE") else None,
        "sensitive_data": None,
    }


def _storage(estate: _Estate, judged: _Judged) -> None:
    findings = judged.findings
    for record in estate.of("storage:account").values():
        of, name = record["attributes"], record["name"]
        https = of.get("https_only")
        if https is False:
            findings.append(
                _problem(
                    record,
                    "STORAGE_WITHOUT_HTTPS",
                    "https_only=false",
                    "Medium",
                    "storage:accounts",
                )
            )
        elif https is None:
            line = f"storage account {name}: whether HTTPS is needed was not told"
            judged.unknown(record, line, "STORAGE_WITHOUT_HTTPS")
        public = of.get("public_blob_access")
        access, default = of.get("public_network_access"), of.get("network_default_action")
        if public is False or access == "Disabled" or default == "Deny":
            continue
        if public is True and default == "Allow" and access != "SecuredByPerimeter":
            findings.append(
                _problem(
                    record,
                    "STORAGE_PUBLIC_ACCESS_ALLOWED",
                    "blob_public_access=allowed",
                    "High",
                    "storage:accounts",
                )
            )
        else:
            line = f"storage account {name}: whether everybody can read it could not be judged"
            judged.unknown(record, line, "STORAGE_PUBLIC_ACCESS_ALLOWED")


def _ranges(rules: list[Record]) -> tuple[bool, bool, bool]:
    """(a wide range of the internet, the rule for all of Azure, a rule that cannot be read)."""
    networks: list[Any] = []
    azure = unclear = False
    for rule in rules:
        try:
            first = ipaddress.IPv4Address(rule.get("start_address"))
            last = ipaddress.IPv4Address(rule.get("end_address"))
            if int(first) == 0 and int(last) == 0:
                azure = True
                continue
            networks.extend(ipaddress.summarize_address_range(first, last))
        except (ValueError, TypeError):
            unclear = True
    wide = any(_is_wide_public_cidr(str(n)) for n in ipaddress.collapse_addresses(networks))
    return wide, azure, unclear


def _databases(estate: _Estate, judged: _Judged) -> None:
    findings = judged.findings
    for service in ("sql", "postgresql"):
        reads = (f"{service}:servers", f"{service}:firewall_rules")
        rules: dict[str, list[Record]] = {}
        for record in estate.of(f"{service}:firewall_rule").values():
            of = record["attributes"]
            rules.setdefault(of.get("server_id"), []).append(of)
        for key, record in estate.of(f"{service}:server").items():
            access = record["attributes"].get("public_network_access")
            if access == "Disabled":
                continue
            wide, azure, unclear = _ranges(rules.get(key, []))
            if access == "Enabled" and wide:
                findings.append(
                    _problem(
                        record, "DATABASE_OPEN_TO_INTERNET", "firewall=wide range", "High", *reads
                    )
                )
                continue
            if access == "Enabled" and azure:
                findings.append(
                    _problem(
                        record,
                        "DATABASE_OPEN_TO_ALL_OF_AZURE",
                        "firewall=every Azure resource, also of other customers",
                        "Medium",
                        *reads,
                    )
                )
            # Without a wide rule nothing of the internet gets in, if every rule was read.
            read = record["attributes"].get("rules_told") is True and not unclear
            if wide or not read or access not in ("Enabled", None):
                line = f"database server {record['name']}: whether the internet reaches it "
                judged.unknown(
                    record,
                    line + "could not be judged",
                    "DATABASE_OPEN_TO_INTERNET",
                    "DATABASE_OPEN_TO_ALL_OF_AZURE",
                )


def _disks(estate: _Estate, judged: _Judged) -> None:
    findings = judged.findings
    if estate.coverage.get(ASKED_OWN_KEY) != "complete":
        return
    for record in estate.of("compute:disk").values():
        kind = record["attributes"].get("encryption_type")
        if kind is None:
            line = f"disk {record['name']}: its kind of encryption was not told"
            judged.unknown(record, line, "DISK_WITHOUT_OWN_KEY")
        elif kind not in _OWN_KEY:
            # The wish is one of the "reads": a scan without it cannot solve the finding.
            findings.append(
                _problem(
                    record,
                    "DISK_WITHOUT_OWN_KEY",
                    "encryption=platform key",
                    "Medium",
                    "compute:disks",
                    ASKED_OWN_KEY,
                )
            )


def _owners(estate: _Estate, judged: _Judged) -> None:
    """A role assignment names a kind, not a person. Only a group of another organisation is
    surely outside. Whether a user is a guest, Azure does not tell here."""
    untold = 0
    for record in estate.of("authorization:role_assignment").values():
        of = record["attributes"]
        if of.get("role_id") not in (OWNER_ROLE, None):
            continue
        if of.get("role_id") == OWNER_ROLE and of.get("principal_type") == "ForeignGroup":
            judged.findings.append(
                _problem(
                    record,
                    "OWNER_FOR_OUTSIDERS",
                    f"role=Owner kind=ForeignGroup scope={of.get('scope_level')}",
                    "High",
                    "authorization:role_assignments",
                )
            )
        else:
            untold += 1
            if of.get("role_id") is None or of.get("principal_type") is None:
                judged.unknown(record, None, "OWNER_FOR_OUTSIDERS")
    if untold:
        judged.not_checked.append(
            f"Owner role: {untold} assignment(s) where it cannot be told whether outside people "
            "or everybody hold it"
        )


_DATABASE_READS: Final = (
    "sql:servers",
    "sql:firewall_rules",
    "postgresql:servers",
    "postgresql:firewall_rules",
)
# Every check there is for Azure, and the reads it needs (second day, E-07).
CHECKS: Final[dict[str, tuple[str, ...]]] = {
    **{rule: tuple(_CARD_READS) for rule in (SSH, RDP, DATABASE)},
    "STORAGE_WITHOUT_HTTPS": ("storage:accounts",),
    "STORAGE_PUBLIC_ACCESS_ALLOWED": ("storage:accounts",),
    "DATABASE_OPEN_TO_INTERNET": _DATABASE_READS,
    "DATABASE_OPEN_TO_ALL_OF_AZURE": _DATABASE_READS,
    "DISK_WITHOUT_OWN_KEY": ("compute:disks",),
    "OWNER_FOR_OUTSIDERS": ("authorization:role_assignments",),
}


def judge(
    snapshot: dict[str, Any],
) -> tuple[list[Record], list[str], frozenset[tuple[str, str]]]:
    """Every problem of a snapshot, what is not checked, and what cannot be called solved."""
    estate, judged = _Estate(snapshot), _Judged()
    for check in (open_ports, _storage, _databases, _disks, _owners):
        check(estate, judged)
    judged.findings.sort(key=lambda f: (f["resource_key"], f["rule"], f["cause"]))
    return judged.findings, sorted(set(judged.not_checked)), frozenset(judged.unjudged)
