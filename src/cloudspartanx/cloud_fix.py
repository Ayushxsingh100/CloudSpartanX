"""Proposed repairs of Azure and Google code: closing an open port, closing public storage
(second day, E-08). Each is a change of the code that the real checker judges. Everything else
goes to a person.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Final

from core.terraform_model.hcl.ast import Block

from cloudspartanx.attr_fix import (
    NeedsPersonError,
    _attribute,
    _blocks,
    _File,
    _find,
    _insert,
    _labels,
    _replace,
    _source,
)
from cloudspartanx.azure_checks import PORTS
from cloudspartanx.rules import _is_wide_public_cidr

STORAGE: Final = "STORAGE_PUBLIC_ACCESS_ALLOWED"
BUCKET: Final = "BUCKET_OPEN_TO_EVERYBODY"
_PORTS: Final[dict[str, tuple[int, ...]]] = {
    rule: tuple(sorted(p for p, r in PORTS.items() if r == rule)) for rule in set(PORTS.values())
}
STORAGE_TYPES: Final = frozenset({STORAGE, BUCKET})
TYPES: Final = frozenset({*_PORTS, *STORAGE_TYPES})
_WEB: Final = (80, 443)


def is_other_cloud(address: str) -> bool:
    """Whether this address is a resource of Azure or Google."""
    parts = address.split("[")[0].split(".")
    return len(parts) >= 2 and parts[-2].startswith(("azurerm_", "google_"))


def _text(file: _File, block: Block, name: str) -> str | None:
    attribute = _attribute(block, name)
    return None if attribute is None else _source(file, attribute).decode().strip()


def _plain(file: _File, block: Block, name: str) -> str | None:
    """A quoted value that is written out. None: not written."""
    text = _text(file, block, name)
    if text is None:
        return None
    if not re.fullmatch(r'"[^"$%]*"', text):
        raise NeedsPersonError(f"{name} comes from a variable or an expression")
    return text[1:-1]


def _listed(file: _File, block: Block, name: str) -> list[str] | None:
    text = _text(file, block, name)
    if text is None:
        return None
    if not re.fullmatch(r'\[\s*("[^"$%]*"\s*,?\s*)*\]', text):
        raise NeedsPersonError(f"{name} comes from a variable or an expression")
    return re.findall(r'"([^"]*)"', text)


def _hits(written: list[str], wanted: tuple[int, ...]) -> bool:
    """Whether these words open a wanted port. A rule that also serves the web is a person's."""
    ranges = []
    for word in written:
        low, _, high = word.partition("-")
        if word == "*":
            raise NeedsPersonError("a public rule opens every port")
        if not low.isdigit() or (high and not high.isdigit()):
            raise NeedsPersonError(f"the port {word} cannot be read")
        ranges.append((int(low), int(high or low)))
    if not any(low <= port <= high for low, high in ranges for port in wanted):
        return False
    if any(low <= port <= high for low, high in ranges for port in _WEB):
        raise NeedsPersonError("the rule also opens a web port")
    return True


def _is_public(word: str) -> bool:
    if word.lower() in ("*", "any", "internet"):
        return True
    try:
        ipaddress.ip_network(word, strict=False)
    except ValueError:
        return False
    return _is_wide_public_cidr(word)


def _azure_change(file: _File, rule: Block, wanted: tuple[int, ...], allowed: str) -> list:
    if (_plain(file, rule, "access"), _plain(file, rule, "direction")) != ("Allow", "Inbound"):
        return []
    one, many = "source_address_prefix", "source_address_prefixes"
    single, several = _plain(file, rule, one), _listed(file, rule, many)
    sources = [single] if single is not None else several or []
    if not any(_is_public(s) for s in sources):
        return []
    ports = _listed(file, rule, "destination_port_ranges")
    if ports is None:
        port = _plain(file, rule, "destination_port_range")
        if port is None:
            raise NeedsPersonError("the ports of a public rule are not written out")
        ports = [port]
    if not _hits(ports, wanted):
        return []
    if single is not None:
        return [(file, _attribute(rule, one), f'"{allowed}"')]
    return [(file, _attribute(rule, many), f'["{allowed}"]')]


def _google_change(file: _File, block: Block, wanted: tuple[int, ...], allowed: str) -> list:
    sources = _listed(file, block, "source_ranges")
    if sources is None:
        raise NeedsPersonError("the sources of the rule are not written out")
    if not any(_is_public(s) for s in sources):
        return []
    words: list[str] = []
    for item in block.body.items:
        if not (isinstance(item, Block) and item.type == "allow"):
            continue
        protocol = _plain(file, item, "protocol")
        if protocol is None:
            raise NeedsPersonError("the protocol of the rule is not written out")
        if protocol.lower() not in ("tcp", "6", "all"):
            continue
        ports = _listed(file, item, "ports")
        words += ["*"] if ports is None else ports
    if not words or not _hits(words, wanted):
        return []
    return [(file, _attribute(block, "source_ranges"), f'["{allowed}"]')]


def _looped(block: Block) -> bool:
    return bool(
        _attribute(block, "count")
        or _attribute(block, "for_each")
        or any(isinstance(i, Block) and i.type == "dynamic" for i in block.body.items)
    )


def narrow_ports(files: list[_File], address: str, finding_type: str, allowed: str) -> bool:
    """Let only the allowed range in where a rule lets the whole internet to these ports."""
    network = ipaddress.ip_network(allowed)
    if network.prefixlen < 8 or _is_wide_public_cidr(str(network)):
        raise ValueError("--allowed-range is too wide")
    wanted = _PORTS[finding_type]
    file, block = _find(files, address)
    kind, name = _labels(block)
    changes: list = []
    if kind == "google_compute_firewall":
        if _looped(block):
            raise NeedsPersonError("the rules are built by a loop")
        changes = _google_change(file, block, wanted, str(network))
    elif kind == "azurerm_network_security_rule":
        changes = _azure_change(file, block, wanted, str(network))
    elif kind == "azurerm_network_security_group":
        if _looped(block) or _attribute(block, "security_rule"):
            raise NeedsPersonError("the rules are built by a loop or written as a list")
        rules = [
            (file, i)
            for i in block.body.items
            if isinstance(i, Block) and i.type == "security_rule"
        ]
        written = _plain(file, block, "name")
        for other_file, other in _blocks(files):
            if _labels(other)[0] != "azurerm_network_security_rule":
                continue
            group = _text(other_file, other, "network_security_group_name")
            if group in (f"{address}.name", f'"{written}"'):
                if _looped(other):
                    raise NeedsPersonError("a rule of this group is built by a loop")
                rules.append((other_file, other))
        for rule_file, rule in rules:
            changes += _azure_change(rule_file, rule, wanted, str(network))
    else:
        raise NeedsPersonError(f"{name} is not a firewall rule or a security group")
    if not changes:
        raise NeedsPersonError("no rule in this code opens the port to the internet")
    for item, attribute, text in sorted(changes, key=lambda c: -c[1].expr.range.start_byte):
        _replace(item, attribute, text)
    return True


def close_storage(files: list[_File], address: str, finding_type: str) -> bool:
    """Forbid public reading of a storage account or a bucket."""
    kind, name, value = (
        ("azurerm_storage_account", "allow_nested_items_to_be_public", "false")
        if finding_type == STORAGE
        else ("google_storage_bucket", "public_access_prevention", '"enforced"')
    )
    file, block = _find(files, address)
    if _labels(block)[0] != kind:
        raise NeedsPersonError(f"{address} is not a {kind}")
    current = _text(file, block, name)
    if current == value:
        return False
    if current is None:
        _insert(file, block, f"{name} = {value}")
    elif current in ("true", '"inherited"', '"unspecified"'):
        _replace(file, _attribute(block, name), value)
    else:
        raise NeedsPersonError(f"{name} comes from a variable, a module or an expression")
    return True
