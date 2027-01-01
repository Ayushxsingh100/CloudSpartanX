"""``check`` on Terraform code of ``azurerm`` (second day, C-12).

Newly opening SSH, RDP or a database port to the internet is Block. A change is a Pass only when it
is in ``PASS_CHANGES``. Everything else is Not checked. Only what is written out in the code is
read: a value from a variable or another block is unknown.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from core.terraform_model.config import ParseStatus, load_configuration
from core.terraform_model.hcl.ast import Attribute, Block

from cloudspartanx.azure_checks import OPEN, PORTS, _ranges, judge_group

_TAGS: Final = "no rule of this check reads tags, and they open and remove nothing"
_TEXT: Final = "a description is a note and opens nothing"
_NARROW: Final = "a Pass only when a rule that lets in names fewer senders than before"
_NOT_PUBLIC: Final = "a Pass only when public reading becomes forbidden, never back"
_HTTPS: Final = "a Pass only when HTTPS becomes required, never the other way"
_CLOSE: Final = "a Pass only when the public network access is switched off"

# Kind of resource -> setting -> why a change of it may be a Pass. Nothing else may.
PASS_CHANGES: Final[dict[str, dict[str, str]]] = {
    "azurerm_resource_group": {},
    "azurerm_virtual_network": {},
    "azurerm_network_security_group": {"security_rule[]": _NARROW},
    "azurerm_network_security_rule": {
        "description": _TEXT,
        "source_address_prefix": _NARROW,
        "source_address_prefixes": _NARROW,
    },
    "azurerm_public_ip": {},
    "azurerm_linux_virtual_machine": {},
    "azurerm_managed_disk": {},
    "azurerm_storage_account": {
        "https_traffic_only_enabled": _HTTPS,
        "enable_https_traffic_only": _HTTPS,
        "public_network_access_enabled": _CLOSE,
        "allow_nested_items_to_be_public": _NOT_PUBLIC,
    },
    "azurerm_mssql_server": {"public_network_access_enabled": _CLOSE},
    "azurerm_postgresql_flexible_server": {"public_network_access_enabled": _CLOSE},
}
for _table in PASS_CHANGES.values():
    _table["tags"] = _TAGS

# The settings that pass in one direction only: (before, after).
_ONE_WAY: Final = {
    _HTTPS: ("false", "true"),
    _CLOSE: ("true", "false"),
    _NOT_PUBLIC: ("true", "false"),
}
# The provider takes this when the code says nothing.
_UNWRITTEN: Final = {"allow_nested_items_to_be_public": "true"}
_SOURCES: Final = re.compile(
    r"(\bsource_(?:address_prefix(?:es)?|ranges)\s*=\s*)(\"[^\"]*\"|\[[^\]]*\])"
)
_FIREWALLS: Final = re.compile(r"azurerm_\w*(sql|postgresql|mysql)\w*_firewall_rule")
_GROUP_REFERENCE: Final = re.compile(r"(azurerm_network_security_group\.[\w-]+)\.name")
_NAMES: Final = {22: "SSH", 3389: "RDP"}


@dataclass
class _Resource:
    kind: str
    written: dict[str, str]  # setting or inner block -> its text
    inner: list[dict[str, str]] = field(default_factory=list)  # security_rule blocks
    unclear: bool = False  # made by a loop: its rules are not all written out
    # Every inner block at any depth: (its path, such as "settings.ip_configuration", settings)
    nested: list[tuple[str, dict[str, str]]] = field(default_factory=list)


@dataclass
class Verdict:
    blocks: list[tuple[str, str]] = field(default_factory=list)  # (address, why)
    existing: list[str] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)


def _read(folder: Path) -> dict[str, _Resource] | None:
    outcome = load_configuration(folder)
    if outcome.status != ParseStatus.OK or outcome.configuration is None:
        return None
    files = {p.name: p.read_bytes() for p in Path(folder).glob("*.tf")}

    def text(node: Any) -> str:
        raw = files.get(node.range.file, b"")[node.range.start_byte : node.range.end_byte]
        return raw.replace(b"\r\n", b"\n").decode("utf-8", "replace").strip()

    found: dict[str, _Resource] = {}
    for body in outcome.configuration.bodies.values():
        for block in body.items:
            if not (isinstance(block, Block) and block.type == "resource"):
                continue
            kind, name = (label.value for label in block.labels)
            resource = _Resource(kind, {})
            for number, item in enumerate(block.body.items):
                if isinstance(item, Attribute):
                    resource.written[item.name] = text(item.expr)
                    continue
                resource.written[f"{item.type}[{number}]"] = text(item)
                if item.type == "security_rule":
                    resource.inner.append(
                        {i.name: text(i.expr) for i in item.body.items if isinstance(i, Attribute)}
                    )
                elif item.type == "dynamic":
                    resource.unclear = True
                inner = [(item.type, item)]
                while inner:
                    path, node = inner.pop()
                    attributes = {}
                    for i in node.body.items:
                        if isinstance(i, Attribute):
                            attributes[i.name] = text(i.expr)
                        else:
                            resource.unclear |= i.type == "dynamic"
                            inner.append((f"{path}.{i.type}", i))
                    resource.nested.append((path, attributes))
            resource.unclear |= bool({"count", "for_each", "security_rule"} & set(resource.written))
            found[f"{kind}.{name}"] = resource
    return found


def _literal(text: str | None) -> Any:
    """The value when it is written out, else None."""
    if text is None or "${" in text or "%{" in text:
        return None
    try:
        return json.loads(re.sub(r",\s*\]$", "]", text))
    except ValueError:
        return None


def _values(written: dict[str, str], one: str, many: str) -> list[str] | None:
    if one in written:
        value = _literal(written[one])
        return [value] if isinstance(value, str) else None
    value = _literal(written.get(many))
    ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
    return value if ok and value else None


def _rule(written: dict[str, str]) -> dict[str, Any]:
    """A rule as the port judgement of a snapshot reads it."""
    priority = _literal(written.get("priority"))
    protocol = _literal(written.get("protocol"))
    sources = _values(written, "source_address_prefix", "source_address_prefixes")
    groups = [k for k in written if k.startswith("source_application_security_group")]
    return {
        "direction": _literal(written.get("direction")),
        "access": _literal(written.get("access")),
        "priority": priority if isinstance(priority, int) else None,
        "protocol": {"tcp": "Tcp", "udp": "Udp"}.get(str(protocol).lower(), protocol),
        "source_prefixes": sources,
        "source_groups": groups,
        "source_ports": _values(written, "source_port_range", "source_port_ranges"),
        "destination_ports": _values(written, "destination_port_range", "destination_port_ranges"),
        "destination_prefixes": _values(
            written, "destination_address_prefix", "destination_address_prefixes"
        ),
    }


def _groups(resources: dict[str, _Resource]) -> dict[str, list[dict[str, Any]]]:
    """Each security group with its rules, inline and apart."""
    named = {
        _literal(r.written.get("name")): address
        for address, r in resources.items()
        if r.kind == "azurerm_network_security_group" and _literal(r.written.get("name"))
    }
    groups: dict[str, list[dict[str, Any]]] = {}
    for address, resource in resources.items():
        if resource.kind == "azurerm_network_security_group":
            rules = groups.setdefault(address, [])
            rules += [_rule(inner) for inner in resource.inner]
            if resource.unclear and ({"security_rule"} & set(resource.written)):
                written = resource.written.get("security_rule", "")
                if written.strip() != "[]":
                    rules.append(_rule({}))  # rules that cannot be seen
            if any(k.startswith("dynamic[") for k in resource.written):
                rules.append(_rule({}))
        elif resource.kind == "azurerm_network_security_rule":
            written = resource.written.get("network_security_group_name", "")
            reference = _GROUP_REFERENCE.fullmatch(written)
            group = reference[1] if reference else named.get(_literal(written), written or address)
            rule = _rule(resource.written)
            if resource.unclear:  # it may not be made at all
                rule["priority"] = None
            groups.setdefault(group, []).append(rule)
    return groups


def _open(rules: list[dict[str, Any]]) -> set[int]:
    # A rule that only lets in, and is not clear, can close nothing: it is left out here.
    usable = [r for r in rules if not (r["access"] == "Allow" and r["priority"] is None)]
    return {port for port in PORTS if judge_group(usable, port) == OPEN}


def _wide(resource: _Resource | None) -> bool:
    if resource is None or resource.unclear or not _FIREWALLS.fullmatch(resource.kind):
        return False
    rule = {
        "start_address": _literal(resource.written.get("start_ip_address")),
        "end_address": _literal(resource.written.get("end_ip_address")),
    }
    return _ranges([rule])[0]


def _judge_ports(old: dict[str, _Resource], new: dict[str, _Resource], verdict: Verdict) -> None:
    before, after = _groups(old), _groups(new)
    for group, rules in sorted(after.items()):
        was = _open(before.get(group, []))
        for port in sorted(_open(rules)):
            what = f"port {port} ({_NAMES.get(port, 'database')})"
            if port in was:
                verdict.existing.append(f"{group}: {what} was already open to the internet")
            else:
                verdict.blocks.append((group, f"{what} is newly open to the internet"))
    for address, resource in sorted(new.items()):
        if _wide(resource):
            why = "the database is open to the internet by this firewall rule"
            if _wide(old.get(address)):
                verdict.existing.append(f"{address}: {why}, as before")
            else:
                verdict.blocks.append((address, why))


def _senders(text: str) -> list[Any] | None:
    """The ranges that a written source names. None: not ranges that are written out."""
    value = _literal(text)
    words = [value] if isinstance(value, str) else value
    if not isinstance(words, list) or not words:
        return None
    found = []
    for word in words:
        if word in ("*", "Internet"):
            word = "0.0.0.0/0"
        try:
            found.append(ipaddress.ip_network(word, strict=False))
        except (ValueError, TypeError):
            return None
    return found


def _narrower(before: str, after: str) -> bool:
    old, new = _senders(before), _senders(after)
    if old is None or new is None:
        return False
    return all(any(n.version == o.version and n.subnet_of(o) for o in old) for n in new)


def narrowed(before: str | None, after: str | None) -> bool:
    """Whether the only change is that sources got narrower."""
    if before is None or after is None:
        return False
    rest = lambda text: _SOURCES.sub(r"\1", text)  # noqa: E731
    if rest(before) != rest(after):
        return False
    pairs = zip(_SOURCES.findall(before), _SOURCES.findall(after), strict=True)
    return all(old == new or _narrower(old[1], new[1]) for old, new in pairs)


def _lets_in(resource: _Resource, name: str, text: str) -> bool:
    """Only a rule that allows may name fewer senders: a narrower deny lets more in."""
    if name.startswith("security_rule["):
        # The text has its comments too: only one mention, and that one says Allow.
        return re.findall(r"\baccess\s*=\s*(\S+)", text) == ['"Allow"']
    if resource.kind == "google_compute_firewall":
        return not any(path == "deny" for path, _ in resource.nested)
    return resource.written.get("access") == '"Allow"'


def judge_changes(
    table: dict[str, dict[str, str]],
    one_way: dict[str, tuple[str, str]],
    resource: _Resource,
    name: str,
    before: str | None,
    after: str | None,
) -> bool:
    """Whether a table of Passes allows this change."""
    key = re.sub(r"\[\d+\]$", "[]", name)
    reason = table.get(resource.kind, {}).get(key)
    if reason is None:
        return False
    if reason == _NARROW:
        if name.startswith("security_rule["):
            # The whole block is one text: its access must stay Allow.
            return narrowed(before, after) and _lets_in(resource, name, after or "")
        text = f"{name} = {before}", f"{name} = {after}"
        return narrowed(*text) and _lets_in(resource, name, after or "")
    return reason not in one_way or (before, after) == one_way[reason]


def is_azure(old_dir: Path, new_dir: Path) -> tuple[bool, bool]:
    """(some resource is of Azure, every resource is of Azure)."""
    kinds = [r.kind for d in (old_dir, new_dir) for r in (_read(d) or {}).values()]
    azure = [k.startswith("azurerm_") for k in kinds]
    return any(azure), bool(azure) and all(azure)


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


def judge_resources(
    old_dir: Path,
    new_dir: Path,
    outside: Callable[[Path], list[str]] | None,
    *,
    ports: Callable[[dict[str, _Resource], dict[str, _Resource], Verdict], None],
    may_pass: Callable[[_Resource, str, str | None, str | None], bool],
) -> Verdict:
    """The same for the code of any cloud: its ports, and what of it may pass."""
    verdict = Verdict()
    old, new = _read(old_dir), _read(new_dir)
    if old is None or new is None:
        verdict.not_checked.append("a folder could not be read as Terraform code")
        return verdict
    ports(old, new, verdict)
    if outside is not None and outside(old_dir) != outside(new_dir):
        verdict.not_checked.append("changed code outside the resources is not judged")
    for address in sorted(set(old) | set(new)):
        before, after = old.get(address), new.get(address)
        if before is None or after is None:
            word = "added" if before is None else "removed"
            verdict.not_checked.append(f"{address}: a resource was {word}, which is not judged")
            continue
        for name in sorted(set(before.written) | set(after.written)):
            was, now = before.written.get(name), after.written.get(name)
            if was != now and not may_pass(after, name, was, now):
                setting = name.split("[")[0]
                verdict.not_checked.append(f"changed attribute not judged: {address}.{setting}")
    return verdict
