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


def open_ports(snapshot: dict[str, Any], judged: _Judged, ports: dict[int, str] = PORTS) -> None:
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
        for port in ports:
            results = {_network_rules(rules.get(n, []), port, server) for n in networks or []}
            told = server.get("policy_told") is True and every_rule and bool(networks)
            if not told or _outer_may_decide(outer.get(record["aws_id"], []), port):
                result = UNKNOWN
            else:
                result = next((w for w in (OPEN, UNKNOWN) if w in results), CLOSED)
            if result == OPEN:
                severity = "High" if public else "Medium"
                judged.findings.append(
                    _finding(record, port, ports[port], severity, _PORT_READS, public)
                )
            elif result == UNKNOWN:
                unknown.append(port)
                judged.unknown(record, None, ports[port])
        if unknown:
            listed = ", ".join(str(p) for p in sorted(unknown))
            word = "port" if len(unknown) == 1 else "ports"
            judged.not_checked.append(
                f"server {record['name']}: {word} {listed} could not be judged"
            )
    _unused(snapshot, servers, judged, ports)


def _unused(
    snapshot: dict[str, Any], servers: list[Record], judged: _Judged, ports: dict[int, str]
) -> None:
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
        for port in ports:
            result = _network_rules([rule], port, None)
            if result == OPEN:
                reads = ["compute:firewalls", "compute:instances"]
                judged.findings.append(_finding(record, port, ports[port], "Medium", reads, False))
            elif result == UNKNOWN:
                judged.unknown(record, None, ports[port])


def _problem(record: Record, rule: str, cause: str, severity: str, *reads: str) -> Record:
    return {
        "resource_key": record["key"],
        "rule": rule,
        "cause": cause,
        "severity": severity,
        "required_reads": list(reads),
        # The same rules as for AWS: storage is no way to a database.
        "internet_reachable": (
            True if rule in ("DATABASE_OPEN_TO_INTERNET", "BUCKET_OPEN_TO_EVERYBODY") else None
        ),
        "reaches_db": (
            True
            if rule.startswith("DATABASE_OPEN")
            else False if rule.startswith("BUCKET") else None
        ),
        "sensitive_data": None,
    }


def buckets(snapshot: dict[str, Any], judged: _Judged) -> None:
    rule = "BUCKET_OPEN_TO_EVERYBODY"
    for record in _of(snapshot, "storage:buckets"):
        of = record["attributes"]
        prevention = of.get("public_access_prevention")
        if prevention == "enforced":
            continue
        acl, uniform = of.get("public_acl"), of.get("uniform_access")
        # With one way of access for the whole bucket the lists of single files say nothing.
        by_list = bool(acl) and uniform is False
        if of.get("public_roles") or by_list:
            reads = ("storage:buckets", "storage:bucket_rights")
            cause = "rights=everybody" if of.get("public_roles") else "list=everybody"
            judged.findings.append(_problem(record, rule, cause, "High", *reads))
        elif (
            prevention is None
            or of.get("rights_told") is not True
            or of.get("public_with_condition")
            or (uniform is not True and acl is None)
        ):
            line = f"bucket {record['name']}: whether everybody can read it could not be judged"
            judged.unknown(record, line, rule)


def databases(snapshot: dict[str, Any], judged: _Judged) -> None:
    opened, plain = "DATABASE_OPEN_TO_INTERNET", "DATABASE_WITHOUT_TLS"
    for record in _of(snapshot, "sql:instances"):
        of, name = record["attributes"], record["name"]
        public, networks = of.get("public_ip"), of.get("networks")
        wide = _internet(networks) if networks is not None else None
        if public is True and wide is True:
            judged.findings.append(
                _problem(record, opened, "networks=everybody", "High", "sql:instances")
            )
        elif public is not False and (public is None or wide is None):
            line = f"database {name}: whether the internet reaches it could not be judged"
            judged.unknown(record, line, opened)
        mode, needed = of.get("ssl_mode"), of.get("require_ssl")
        if mode == "ALLOW_UNENCRYPTED_AND_ENCRYPTED":
            judged.findings.append(
                _problem(record, plain, "tls=not needed", "Medium", "sql:instances")
            )
        elif mode not in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED") and not needed:
            line = f"database {name}: whether a connection needs TLS was not told"
            judged.unknown(record, line, plain)


_BASIC: Final = frozenset({"roles/owner", "roles/editor"})


def rights(snapshot: dict[str, Any], judged: _Judged) -> None:
    """Who holds wide roles on the project. Roles given above the project are not read."""
    wide, outside = "DEFAULT_ACCOUNT_WIDE_RIGHTS", "OWNER_FOR_OUTSIDERS"
    reads = ("project:rights",)
    untold = 0
    above = False
    for record in _of(snapshot, "project:rights"):
        of = record["attributes"]
        above = above or bool(of.get("in_organization"))
        role = of.get("role")
        if role in _BASIC and of.get("default_account"):
            if of.get("conditional"):
                line = f"{role}: a default account holds it under a condition"
                judged.unknown(record, line, wide)
            else:
                cause = f"role={role}"
                judged.findings.append(_problem(record, wide, cause, "High", *reads))
        if role != "roles/owner" or of.get("member_kind") in ("serviceAccount", "deleted"):
            continue
        everybody = str(of.get("member_kind")).startswith("all")
        outsider = everybody or (of.get("consumer_address") and of.get("in_organization"))
        if outsider and not of.get("conditional"):
            cause = "role=owner member=outside"
            judged.findings.append(_problem(record, outside, cause, "High", *reads))
        else:
            untold += 1
            judged.unknown(record, None, outside)
    if untold:
        judged.not_checked.append(
            f"Owner role: {untold} member(s) where it cannot be told whether they are outside"
        )
    if above:
        judged.not_checked.append("roles given on a folder or the organisation are not read")


# Every check there is for Google Cloud, and the reads it needs (second day, E-07).
CHECKS: Final[dict[str, tuple[str, ...]]] = {
    **{rule: tuple(_PORT_READS) for rule in sorted(set(PORTS.values()))},
    "BUCKET_OPEN_TO_EVERYBODY": ("storage:buckets", "storage:bucket_rights"),
    "DATABASE_OPEN_TO_INTERNET": ("sql:instances",),
    "DATABASE_WITHOUT_TLS": ("sql:instances",),
    "OWNER_FOR_OUTSIDERS": ("project:rights",),
    "DEFAULT_ACCOUNT_WIDE_RIGHTS": ("project:rights",),
}


def judge(
    snapshot: dict[str, Any],
) -> tuple[list[Record], list[str], frozenset[tuple[str, str]]]:
    """Every problem of a snapshot, what is not checked, and what cannot be called solved."""
    judged = _Judged()
    for check in (open_ports, buckets, databases, rights):
        check(snapshot, judged)
    judged.findings.sort(key=lambda f: (f["resource_key"], f["rule"], f["cause"]))
    return judged.findings, sorted(set(judged.not_checked)), frozenset(judged.unjudged)
