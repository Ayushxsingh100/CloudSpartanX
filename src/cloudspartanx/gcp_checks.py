"""Problems of a Google Cloud snapshot. It looks only at the snapshot, and calls nothing clean
that it could not judge (second day, D-06).

The firewall rules of a network are looked at from the lowest priority number; at the same number
a deny wins. Rules of the organisation, a folder or a firewall policy stand before or behind them.
What such a rule would do with the port is not weighed: the port is then unknown.
"""

from __future__ import annotations

from typing import Any, Final

from cloudspartanx.azure_checks import PORTS, _Judged, _network
from cloudspartanx.rules import _is_wide_public_cidr

OPEN, CLOSED, UNKNOWN = "open", "closed", "unknown"
_PORT_READS: Final = ["compute:effective_firewalls", "compute:firewalls", "compute:instances"]
_TCP: Final = frozenset({"tcp", "6", "all"})

Record = dict[str, Any]


def _of(snapshot: dict[str, Any], read: str) -> list[Record]:
    return [r for r in snapshot.get("resources") or [] if r.get("read") == read]


def _port(protocols: list[str] | None, port: int) -> bool | None:
    """Whether a rule with these words is about this TCP port."""
    if protocols is None:
        return None
    unclear = False
    for word in protocols:
        protocol, _, ports = str(word).partition(":")
        if protocol not in _TCP:
            continue
        if not ports:
            return True
        low, _, high = ports.partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            unclear = True
        elif int(low) <= port <= int(high or low):
            return True
    return None if unclear else False


def _internet(ranges: list[str]) -> bool | None:
    """Whether the whole internet is among these sources. None when it cannot be told."""
    unclear = False
    for text in ranges:
        network = _network(str(text))
        if network is None:
            unclear = True
        elif _is_wide_public_cidr(str(network)):
            if network.version == 4:
                return True
            unclear = True  # whether the server has an address of this kind is not read
    return None if unclear else False


def _targets(rule: Record, server: Record | None) -> bool | None:
    tags, accounts = rule.get("target_tags"), rule.get("target_accounts")
    if tags is None or accounts is None:
        return None
    if not tags and not accounts:
        return True
    if server is None:
        return True  # a rule with no server: it opens for whoever gets the tag
    if server.get("tags") is None or server.get("accounts") is None:
        return None
    return bool(set(tags) & set(server["tags"]) or set(accounts) & set(server["accounts"]))


def _source(rule: Record) -> bool | None:
    ranges = rule.get("source_ranges")
    if ranges is None:
        return None
    if not ranges:  # only other servers of the network, when it names any
        return False if rule.get("source_tags") or rule.get("source_accounts") else None
    return _internet(ranges)


def _destination(rule: Record, server: Record | None) -> bool | None:
    ranges = rule.get("destination_ranges")
    if ranges is None:
        return None
    if not ranges or server is None:
        return True
    addresses = [_network(a) for a in server.get("private_addresses") or []]
    networks = [_network(r) for r in ranges]
    if not addresses or None in addresses or None in networks:
        return None
    return any(
        a.version == n.version and a.network_address in n for a in addresses for n in networks
    )


def _network_rules(rules: list[Record], port: int, server: Record | None) -> str:
    """What the firewall rules of one network say about the internet reaching this port."""
    if any(r.get("priority") is None for r in rules):
        return UNKNOWN
    unclear: set[bool] = set()  # whether rules that may fit allow or deny
    for rule in sorted(rules, key=lambda r: (r["priority"], not r.get("denied"))):
        denies = bool(rule.get("denied"))
        protocols = rule.get("denied") if denies else rule.get("allowed")
        disabled, direction = rule.get("disabled"), rule.get("direction")
        parts = [
            None if disabled is None else not disabled,
            None if direction is None else direction == "INGRESS",
            _port(protocols, port),
            _source(rule),
            _targets(rule, server),
            _destination(rule, server),
        ]
        if False in parts:
            continue
        if None in parts:
            unclear.add(denies)
            continue
        if denies:
            return UNKNOWN if False in unclear else CLOSED
        return UNKNOWN if True in unclear else OPEN
    return UNKNOWN if False in unclear else CLOSED  # Google denies what no rule allows


def _outer_may_decide(rules: list[Record], port: int) -> bool:
    """Whether a rule of a policy above the network could decide about this port."""
    for rule in rules:
        if rule.get("disabled") is True or rule.get("direction") == "EGRESS":
            continue
        if str(rule.get("action")).lower() == "goto_next":
            continue
        protocols, ranges = rule.get("protocols"), rule.get("source_ranges")
        about = not protocols or _port(protocols, port) is not False
        if about and (not ranges or _internet(ranges) is not False):
            return True
    return False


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


def open_ports(snapshot: dict[str, Any], judged: _Judged) -> None:
    coverage = snapshot.get("coverage") or {}
    rules: dict[str, list[Record]] = {}
    for record in _of(snapshot, "compute:firewalls"):
        rules.setdefault(record["attributes"].get("network_id"), []).append(record["attributes"])
    outer: dict[str, list[Record]] = {}
    for record in _of(snapshot, "compute:effective_firewalls"):
        of = record["attributes"]
        outer.setdefault(of.get("instance_id"), []).append(of)
    every_rule = coverage.get("compute:firewalls") == "complete"
    if coverage.get("compute:instances") != "complete":
        judged.not_checked.append("open ports: not every server was read")
    if not every_rule:
        judged.not_checked.append("open ports: not every firewall rule was read")
    servers = _of(snapshot, "compute:instances")
    for record in servers:
        server = record["attributes"]
        public = bool(server.get("public_addresses")) or None
        networks = server.get("network_ids")
        unknown = []
        for port in PORTS:
            results = {_network_rules(rules.get(n, []), port, server) for n in networks or []}
            told = server.get("policy_told") is True and every_rule and bool(networks)
            if not told or _outer_may_decide(outer.get(record["aws_id"], []), port):
                result = UNKNOWN
            else:
                result = next((w for w in (OPEN, UNKNOWN) if w in results), CLOSED)
            if result == OPEN:
                severity = "High" if public else "Medium"
                judged.findings.append(_finding(record, port, severity, _PORT_READS, public))
            elif result == UNKNOWN:
                unknown.append(port)
                judged.unknown(record, None, PORTS[port])
        if unknown:
            listed = ", ".join(str(p) for p in sorted(unknown))
            word = "port" if len(unknown) == 1 else "ports"
            judged.not_checked.append(
                f"server {record['name']}: {word} {listed} could not be judged"
            )
    _unused(snapshot, servers, judged)


def _unused(snapshot: dict[str, Any], servers: list[Record], judged: _Judged) -> None:
    """A rule that opens a port and reaches no server now: the next server gets it."""
    coverage = snapshot.get("coverage") or {}
    if any(coverage.get(r) != "complete" for r in ("compute:instances", "compute:firewalls")):
        return
    for record in _of(snapshot, "compute:firewalls"):
        rule = record["attributes"]
        used = any(
            rule.get("network_id") in (s["attributes"].get("network_ids") or [])
            and _targets(rule, s["attributes"]) is not False
            for s in servers
        )
        if used or rule.get("denied"):
            continue
        for port in PORTS:
            result = _network_rules([rule], port, None)
            if result == OPEN:
                reads = ["compute:firewalls", "compute:instances"]
                judged.findings.append(_finding(record, port, "Medium", reads, False))
            elif result == UNKNOWN:
                judged.unknown(record, None, PORTS[port])


def judge(
    snapshot: dict[str, Any],
) -> tuple[list[Record], list[str], frozenset[tuple[str, str]]]:
    """Every problem of a snapshot, what is not checked, and what cannot be called solved."""
    judged = _Judged()
    for check in (open_ports,):
        check(snapshot, judged)
    judged.findings.sort(key=lambda f: (f["resource_key"], f["rule"], f["cause"]))
    return judged.findings, sorted(set(judged.not_checked)), frozenset(judged.unjudged)
