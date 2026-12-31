"""Which changes of the 9 resource types of the engine may be a Pass, and why.

The engine reads many settings without judging a change of them. A setting that is not in
``PASS_CHANGES`` is therefore Not checked when it changes on a resource that was there before.
A change of the security groups of a server or a database is a Pass only when the new groups let
in nobody who was not let in before.
"""

from __future__ import annotations

import ipaddress
import re
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from core.terraform_model.normalization import normalize_directory
from core.terraform_model.security_rules import index_rules

from cloudspartanx.engine_view import engine_view, real_names
from cloudspartanx.rules import normalize_for_rules

_NOW: Final = datetime(2026, 1, 1, tzinfo=UTC)
_TAGS: Final = "no rule reads tags, and they open and remove nothing"
_RULES: Final = "the SSH, database port, public range and app-to-database rules judge every rule"
_CAPACITY: Final = "the capacity rules judge the number, type and disk size of servers"
_GROUPS: Final = "a Pass only when every group is in the code and nobody new is let in"
_SAFE: Final = "the safe direction rule: the safe way passes, the other way blocks"
_EGRESS: Final = "outbound traffic: no rule judges it and it opens nothing inbound"

_GROUP_RULE_FIELDS: Final = (
    "type",
    "protocol",
    "from_port",
    "to_port",
    "cidr_blocks",
    "ipv6_cidr_blocks",
    "prefix_list_ids",
    "security_groups",
    "source_security_group_id",
    "self",
    "security_group_id",
    "description",
)

PASS_CHANGES: Final[dict[str, dict[str, str]]] = {
    "aws_vpc": {},
    "aws_subnet": {},
    "aws_route_table": {},
    "aws_route_table_association": {},
    "aws_internet_gateway": {},
    "aws_instance": {
        "count": _CAPACITY,
        "instance_type": _CAPACITY,
        "root_block_device": _CAPACITY,
        "vpc_security_group_ids": _GROUPS,
        "security_groups": _GROUPS,
    },
    "aws_security_group": {"ingress": _RULES, "egress": _EGRESS},
    "aws_security_group_rule": dict.fromkeys(_GROUP_RULE_FIELDS, _RULES),
    "aws_db_instance": {
        "publicly_accessible": _SAFE,
        "backup_retention_period": _SAFE,
        "deletion_protection": _SAFE,
        "vpc_security_group_ids": _GROUPS,
    },
}
for _table in PASS_CHANGES.values():
    _table["tags"] = _TAGS

# A change of one of these makes AWS delete the resource and make a new one.
_REPLACES: Final[dict[str, tuple[frozenset[str], str]]] = {
    "aws_vpc": (frozenset({"cidr_block"}), "VPC"),
    "aws_subnet": (frozenset({"vpc_id", "cidr_block", "availability_zone"}), "subnet"),
    "aws_instance": (
        frozenset(
            {"ami", "subnet_id", "private_ip", "associate_public_ip_address", "availability_zone"}
        ),
        "server",
    ),
    "aws_security_group": (frozenset({"name", "name_prefix", "vpc_id"}), "security group"),
    "aws_db_instance": (frozenset({"storage_encrypted"}), "database"),
}

_MEMBERSHIP: Final = ("vpc_security_group_ids", "security_groups")
_COMMENT: Final = re.compile(r"/\*.*?\*/|(?:#|//)[^\n]*", re.DOTALL)
_REF: Final = r"aws_(?:default_)?security_group\.[A-Za-z_][\w-]*\.(?:id|name)"
_REF_LIST: Final = re.compile(rf"\[\s*(?:{_REF}\s*(?:,\s*{_REF}\s*)*,?\s*)?\]")

Source = Mapping[str, tuple[str, dict[str, str], str, int]]
Access = tuple[str, int, int, str]  # protocol, first port, last port, source


def _base(address: str) -> str:
    return address.split("[", 1)[0]


def _evaluated(folder: Path) -> dict[str, dict[str, set[str]]]:
    """Address without index -> argument -> the values it has on the instances."""
    out: dict[str, dict[str, set[str]]] = {}
    for res in normalize_directory(folder, now=_NOW).resources or ():
        found = out.setdefault(_base(res.address), {})
        for name, value in res.attributes.items():
            found.setdefault(name, set()).add(repr(value))
    return out


def _source_values(attrs: Mapping[str, str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for key, text in attrs.items():
        out.setdefault(_base(key), []).append(text)
    return out


def _members(attrs: Mapping[str, str]) -> list[str] | None:
    """The groups a resource is in, as written. None: they cannot all be seen in the code."""
    found: list[str] = []
    for name in _MEMBERSHIP:
        text = attrs.get(name)
        if text is None:
            continue
        text = _COMMENT.sub(" ", text).strip()
        if not _REF_LIST.fullmatch(text):
            return None
        found += [ref.rsplit(".", 1)[0] for ref in re.findall(_REF, text)]
    # No group written means the default group of the VPC, whose rules are not in the code.
    return sorted(set(found)) or None


def _access(folder: Path, groups: list[str]) -> set[Access] | None:
    """Who the rules of these groups let in. None: not every rule is known."""
    index = index_rules(normalize_for_rules(folder))
    if any(target.startswith("UNRESOLVED:") for target in index):
        return None
    out: set[Access] = set()
    for address in groups:
        group = index.get(
            address.replace("aws_default_security_group.", "aws_security_group.csxdefault_")
        )
        if group is None or group.inline_indeterminate or group.unresolved_direction:
            return None
        for rule in group.ingress:
            if not rule.determinate or rule.unsupported or rule.protocol is None:
                return None
            protocol = rule.protocol.upper()
            if protocol == "ALL" or rule.from_port is None or rule.to_port is None:
                ports = (0, 65535)
            else:
                ports = (rule.from_port, rule.to_port)
            sources = [*rule.ipv4_sources, *rule.ipv6_sources]
            sources += [real_names(s) for s in rule.source_security_groups]
            sources += list(rule.prefix_list_ids)
            if rule.self_reference:
                sources.append(address)
            out.update((protocol, *ports, source) for source in sources)
    return out


def _within(source: str, other: str) -> bool:
    if source == other:
        return True
    try:
        net, wide = (ipaddress.ip_network(s, strict=False) for s in (source, other))
    except ValueError:
        return False
    return net.version == wide.version and net.subnet_of(wide)


def _newly_let_in(before: set[Access], after: set[Access]) -> list[Access]:
    return sorted(
        (protocol, first, last, source)
        for protocol, first, last, source in after
        if not any(
            old in ("ALL", protocol) and low <= first and last <= high and _within(source, wide)
            for old, low, high, wide in before
        )
    )


def _ports(first: int, last: int) -> str:
    if (first, last) == (0, 65535):
        return "all ports"
    return f"port {first}" if first == last else f"ports {first}-{last}"


def _judge_groups(
    address: str,
    name: str,
    old: Mapping[str, str],
    new: Mapping[str, str],
    views: tuple[Path, Path],
) -> str:
    """Why this change of security groups is not a Pass, or an empty text."""
    start = f"changed attribute not judged: {address}.{name}"
    was, now = _members(old), _members(new)
    before = None if was is None else _access(views[0], was)
    after = None if now is None else _access(views[1], now)
    if before is None or after is None:
        return f"{start} (not every group and rule before and after is known from the code)"
    opened = _newly_let_in(before, after)
    if not opened:
        return ""
    listed = ", ".join(f"{_ports(a, b)} from {source}" for _, a, b, source in opened[:5])
    return f"{start} (the new groups let in {listed}, which was not let in before)"


def judge_pass_table(
    old: Source, new: Source, old_dir: Path, new_dir: Path, allowed: Any
) -> list[str]:
    """The changes that no rule judges, on resources of the engine types that were there before.

    ``allowed`` gives for a type the arguments that the rest of the checker takes as judged.
    """
    shared = [a for a in sorted(set(old) & set(new)) if old[a][0] in PASS_CHANGES]
    if not shared:
        return []
    old_values, new_values = _evaluated(old_dir), _evaluated(new_dir)
    items: list[str] = []
    with tempfile.TemporaryDirectory(prefix="cloudspartanx-groups-") as work:
        views = engine_view(old_dir, new_dir, Path(work))
        for address in shared:
            rtype = old[address][0]
            if new[address][0] != rtype:
                continue
            before, after = old[address][1], new[address][1]
            old_text, new_text = _source_values(before), _source_values(after)
            old_now, new_now = old_values.get(address, {}), new_values.get(address, {})
            written = {
                n for n in set(old_text) | set(new_text) if old_text.get(n) != new_text.get(n)
            }
            # A variable or a local can change a value although the block stays as it is.
            computed = {n for n in set(old_now) | set(new_now) if old_now.get(n) != new_now.get(n)}
            changed = written | computed
            table = PASS_CHANGES[rtype]
            groups_judged = False
            for name in sorted(changed & (allowed(rtype) | set(table))):
                if name in _MEMBERSHIP and name in table:
                    if not groups_judged:
                        reason = _judge_groups(address, name, before, after, views)
                        if name not in written:
                            reason = f"changed attribute not judged: {address}.{name}"
                        items += [reason] if reason else []
                        groups_judged = True
                elif name not in table:
                    replaced, what = _REPLACES.get(rtype, (frozenset(), ""))
                    note = (
                        f" (AWS would replace the {what}: delete it and make a new one)"
                        if name in replaced
                        else ""
                    )
                    items.append(f"changed attribute not judged: {address}.{name}{note}")
    return items
