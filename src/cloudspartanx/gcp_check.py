"""``check`` on Terraform code of ``google`` (second day, D-11), as strict as for Azure.

Newly opening SSH, RDP or a database port to the internet is Block. A change is a Pass only when it
is in ``PASS_CHANGES``. Everything else is Not checked. Only what is written out in the code is
read: a value from a variable or another block is unknown.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from cloudspartanx.azure_check import (
    _NARROW,
    Verdict,
    _literal,
    _read,
    _Resource,
    judge_changes,
    judge_resources,
)
from cloudspartanx.azure_checks import OPEN, PORTS
from cloudspartanx.gcp_checks import _internet, _network_rules

_LABELS: Final = "no rule of this check reads labels, and they open and remove nothing"
_TEXT: Final = "a description is a note and opens nothing"
_PREVENT: Final = "a Pass only when public access becomes prevented, never the other way"

# Kind of resource -> setting -> why a change of it may be a Pass. Nothing else may.
# ``tags`` of Google are not labels: they decide which firewall rules reach a server.
PASS_CHANGES: Final[dict[str, dict[str, str]]] = {
    "google_compute_network": {},
    "google_compute_subnetwork": {},
    "google_compute_firewall": {"description": _TEXT, "source_ranges": _NARROW},
    "google_compute_address": {"labels": _LABELS},
    "google_compute_instance": {"labels": _LABELS},
    "google_compute_disk": {"labels": _LABELS},
    "google_storage_bucket": {"labels": _LABELS, "public_access_prevention": _PREVENT},
    "google_sql_database_instance": {},
}
_ONE_WAY: Final = {_PREVENT: ('"inherited"', '"enforced"')}
# A bucket that says nothing has "inherited".
_UNWRITTEN: Final = {"public_access_prevention": '"inherited"'}
_REFERENCE: Final = re.compile(r"(google_compute_network\.[\w-]+)\.(name|id|self_link)")
_NAMES: Final = {22: "SSH", 3389: "RDP"}


def _words(resource: _Resource, name: str) -> list[str] | None:
    """A list that is written out. One that is not written at all is empty."""
    if name not in resource.written:
        return []
    value = _literal(resource.written[name])
    ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
    return value if ok else None


def _protocols(blocks: list[dict[str, str]]) -> list[str] | None:
    found = []
    for block in blocks:
        protocol = _literal(block.get("protocol"))
        ports = _literal(block["ports"]) if "ports" in block else []
        if not isinstance(protocol, str) or not isinstance(ports, list):
            return None
        word = protocol.lower()
        found += [f"{word}:{port}" for port in ports] or [word]
    return found


def _rule(resource: _Resource) -> dict[str, Any]:
    """A rule as the port judgement of a snapshot reads it."""

    def of(name: str, unwritten: Any) -> Any:
        return _literal(resource.written[name]) if name in resource.written else unwritten

    allow = [attributes for path, attributes in resource.nested if path == "allow"]
    deny = [attributes for path, attributes in resource.nested if path == "deny"]
    priority = of("priority", 1000)
    disabled = of("disabled", False)
    rule = {
        "direction": of("direction", "INGRESS"),
        "priority": priority if isinstance(priority, int) else None,
        "disabled": disabled if isinstance(disabled, bool) else None,
        "allowed": _protocols(allow) if allow else [],
        "denied": _protocols(deny) if deny else [],
        "source_ranges": _words(resource, "source_ranges"),
        "source_tags": _words(resource, "source_tags"),
        "source_accounts": _words(resource, "source_service_accounts"),
        "target_tags": _words(resource, "target_tags"),
        "target_accounts": _words(resource, "target_service_accounts"),
        "destination_ranges": _words(resource, "destination_ranges"),
        "is_deny": bool(deny),
    }
    if deny and rule["denied"] is None:  # what it stops is not known, so it stops nothing surely
        rule["denied"] = ["unknown:all"]
    if resource.unclear:  # it may not be made at all
        rule["priority"] = None
    return rule


def _networks(resources: dict[str, _Resource]) -> dict[str, list[dict[str, Any]]]:
    named = {
        _literal(r.written.get("name")): address
        for address, r in resources.items()
        if r.kind == "google_compute_network" and _literal(r.written.get("name"))
    }
    found: dict[str, list[dict[str, Any]]] = {}
    for address, resource in resources.items():
        if resource.kind == "google_compute_firewall":
            written = resource.written.get("network", '"default"')
            reference = _REFERENCE.fullmatch(written)
            network = (
                reference[1] if reference else named.get(_literal(written), written or address)
            )
            found.setdefault(network, []).append(_rule(resource))
    return found


def _open(rules: list[dict[str, Any]]) -> set[int]:
    # A rule that only lets in, and is not clear, can close nothing: it is left out here.
    usable = [r for r in rules if r["is_deny"] or r["priority"] is not None]
    # One server for each tag and account a rule is meant for, and one with none: a deny for one
    # tag does not close the port of a server with another.
    servers: list[dict[str, Any]] = [{"tags": [], "accounts": [], "private_addresses": []}]
    for rule in usable:
        servers += [{**servers[0], "tags": [t]} for t in rule["target_tags"] or []]
        servers += [{**servers[0], "accounts": [a]} for a in rule["target_accounts"] or []]
    return {
        port
        for port in PORTS
        if any(_network_rules(usable, port, server) == OPEN for server in servers)
    }


def _wide(resource: _Resource | None) -> bool:
    if resource is None or resource.unclear or resource.kind != "google_sql_database_instance":
        return False
    public, ranges = True, []
    for path, attributes in resource.nested:
        if path == "settings.ip_configuration" and "ipv4_enabled" in attributes:
            public = _literal(attributes["ipv4_enabled"]) is not False
        if path == "settings.ip_configuration.authorized_networks":
            ranges.append(_literal(attributes.get("value")))
    return public and _internet([r for r in ranges if isinstance(r, str)]) is True


def _judge_ports(old: dict[str, _Resource], new: dict[str, _Resource], verdict: Verdict) -> None:
    before, after = _networks(old), _networks(new)
    for network, rules in sorted(after.items()):
        was = _open(before.get(network, []))
        for port in sorted(_open(rules)):
            what = f"port {port} ({_NAMES.get(port, 'database')})"
            if port in was:
                verdict.existing.append(f"{network}: {what} was already open to the internet")
            else:
                verdict.blocks.append((network, f"{what} is newly open to the internet"))
    for address, resource in sorted(new.items()):
        if _wide(resource):
            why = "the database is open to the internet by its authorized networks"
            if _wide(old.get(address)):
                verdict.existing.append(f"{address}: {why}, as before")
            else:
                verdict.blocks.append((address, why))


def is_google(old_dir: Path, new_dir: Path) -> tuple[bool, bool]:
    """(some resource is of Google, every resource is of Google)."""
    kinds = [r.kind for d in (old_dir, new_dir) for r in (_read(d) or {}).values()]
    google = [k.startswith("google_") for k in kinds]
    return any(google), bool(google) and all(google)


def judge(
    old_dir: Path, new_dir: Path, outside: Callable[[Path], list[str]] | None = None
) -> Verdict:
    """What newly opens a port, and every change that is not proven harmless."""
    return judge_resources(
        old_dir,
        new_dir,
        outside,
        ports=_judge_ports,
        may_pass=lambda r, name, b, a: judge_changes(
            PASS_CHANGES, _ONE_WAY, r, name, _UNWRITTEN.get(name) if b is None else b, a
        ),
    )
