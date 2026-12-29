"""Judge more servers, another server type and more disk space in a Terraform change (Phase 10A).

The checker calls everything it cannot judge "not judged". This module looks at that list again. It
takes an item off the list only when it can show that the change is exactly one of these:

- more servers through ``count`` with a plain number, or a new block that is a copy of a server,
- another server type,
- a larger root disk,
- a new encrypted disk that is attached to one server.

Everything else keeps its answer. A smaller disk, fewer servers and too many servers are a Block.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

BLOCK: Final = "BLOCK"
NOT_CHECKED: Final = "NOT_CHECKED"
PASS: Final = "PASS"

# One server only: two servers cannot share these.
_ONE_SERVER_KEYS: Final = frozenset(
    {
        "private_ip",
        "secondary_private_ips",
        "ipv6_addresses",
        "network_interface",
        "primary_network_interface",
        "host_id",
        "provisioner",
        "connection",
        "dynamic",
        "for_each",
        "provider",
    }
)
_CHANGEABLE: Final = frozenset({"instance_type", "root_block_device"})
_ARM: Final = re.compile(r"^[a-z]+[0-9]+g[a-z]*\.|^a1\.")
_VOLUME_KEYS: Final = frozenset({"availability_zone", "size", "type", "encrypted", "tags"})
_VOLUME_TYPES: Final = frozenset({"gp2", "gp3", "st1", "sc1"})
_ATTACHMENT_KEYS: Final = frozenset({"device_name", "volume_id", "instance_id"})
_SERVER_REF: Final = re.compile(r"(aws_instance\.[A-Za-z_][\w-]*(?:\[\d+\])?)\.([a-z_]+)")
_DEVICE: Final = re.compile(r"/dev/(?:sd|xvd)([f-p])")

Source = Mapping[str, tuple[str, dict[str, str], str, int]]
Evaluated = Mapping[str, tuple[bool, dict[str, Any]]]  # address -> (known, attributes)


@dataclass
class CapacityReport:
    results: list[tuple[str, str, str]] = field(default_factory=list)  # address, outcome, reason
    warnings: list[str] = field(default_factory=list)
    judged: set[str] = field(default_factory=set)
    known_refs: set[str] = field(default_factory=set)


def limits_from_env() -> Any:
    """The limits of one change. The defaults are careful, and the owner can set others."""
    from cloudspartanx.change_rules import ChangeLimits

    base = ChangeLimits()

    def _number(name: str, default: int) -> int:
        raw = os.environ.get(name, "").strip()
        if not raw:
            return default
        if not raw.isdigit() or int(raw) > 100_000:
            raise ValueError(f"{name} must be a whole number")
        return int(raw)

    raw_types = os.environ.get("CSX_ALLOWED_SERVER_TYPES", "").replace(",", " ").split()
    return ChangeLimits(
        max_new_servers=_number("CSX_MAX_NEW_SERVERS", base.max_new_servers),
        max_storage_gb=_number("CSX_MAX_STORAGE_GB", base.max_storage_gb),
        allowed_types=frozenset(t.lower() for t in raw_types) or base.allowed_types,
    )


def value_of(attr: Any) -> Any:
    """The plain value of an evaluated argument, or None when it is absent or not known."""
    if not isinstance(attr, Mapping) or attr.get("form") != "ATTRIBUTE":
        return None
    val = attr.get("value")
    return None if isinstance(val, Mapping) and "$dail" in val else val


def nested_blocks(attrs: Mapping[str, Any], name: str) -> list[Mapping[str, Any]] | None:
    """The arguments of nested blocks. None: their number is not known."""
    raw = attrs.get(name)
    if raw is None:
        return []
    if not isinstance(raw, Mapping) or raw.get("form") != "BLOCKS" or raw.get("indeterminate"):
        return None
    return [b["arguments"] for b in raw["blocks"]]


def root_size(attrs: Mapping[str, Any]) -> int | None:
    blocks = nested_blocks(attrs, "root_block_device")
    if not blocks or len(blocks) != 1:
        return None
    size = value_of(blocks[0].get("volume_size"))
    return size if isinstance(size, int) and not isinstance(size, bool) else None


def _group(evaluated: Evaluated) -> dict[str, dict[int | None, dict[str, Any]] | None]:
    """Servers by address without index. None: the number of servers is not known."""
    out: dict[str, dict[int | None, dict[str, Any]] | None] = {}
    for addr, (known, attrs) in evaluated.items():
        if not addr.startswith("aws_instance."):
            continue
        base, _, rest = addr.partition("[")
        index = rest.rstrip("]")
        if not known or (rest and not index.isdigit()):
            out[base] = None
            continue
        group = out.setdefault(base, {})
        if group is not None:
            group[int(index) if rest else None] = attrs
    return out


def _without(attrs: Mapping[str, Any], names: frozenset[str] | set[str]) -> dict[str, Any]:
    return {k: v for k, v in attrs.items() if k.split("[", 1)[0] not in names}


def _uses_index(source: Mapping[str, str]) -> bool:
    text = " ".join(v for k, v in source.items() if k != "tags")
    return bool(re.search(r"\b(?:count\.index|each\.|self\.)", text))


def _can_have_copies(source: Mapping[str, str]) -> bool:
    names = {k.split("[", 1)[0] for k in source}
    return not names & _ONE_SERVER_KEYS and not _uses_index(source)


def _same_root_but_size(old: Mapping[str, Any], new: Mapping[str, Any]) -> bool:
    blocks = [nested_blocks(a, "root_block_device") for a in (old, new)]
    if any(b is None or len(b) != 1 for b in blocks):
        return False
    rest = [{k: v for k, v in b[0].items() if k != "volume_size"} for b in blocks if b]
    return rest[0] == rest[1]


# Without these nobody can say who reaches a new server and what it may do.
_MUST_BE_KNOWN: Final = (
    "vpc_security_group_ids",
    "security_groups",
    "iam_instance_profile",
    "associate_public_ip_address",
    "instance_type",
)


def _has_unknown(value: Any) -> bool:
    if isinstance(value, Mapping):
        return value.get("$dail") == "unknown" or any(_has_unknown(v) for v in value.values())
    return isinstance(value, (list, tuple)) and any(_has_unknown(v) for v in value)


def _judge_new_server(addr: str, attrs: Mapping[str, Any], report: CapacityReport) -> str:
    """The reason why one more server like this cannot be judged, or an empty text."""
    unknown = [n for n in _MUST_BE_KNOWN if _has_unknown(attrs.get(n))]
    if unknown:
        return f"a new server needs a known {', '.join(unknown)}"
    for name, what in (("ami", "image"), ("subnet_id", "subnet")):
        if _has_unknown(attrs.get(name)):
            report.warnings.append(
                f"{addr}: the {what} is not known here, it is the same as on the server before"
            )
    if not {"vpc_security_group_ids", "security_groups"} & set(attrs):
        report.warnings.append(f"{addr}: uses the default security group, which is not in the code")
    return ""


def judge_capacity(
    old_source: Source,
    new_source: Source,
    old_evaluated: Evaluated,
    new_evaluated: Evaluated,
    limits: Any | None = None,
) -> CapacityReport:
    """Judge every server change that is one of the known kinds, and leave out all others."""
    from cloudspartanx.change_rules import evaluate_ec2_change

    lim = limits or limits_from_env()
    report = CapacityReport()
    old_groups, new_groups = _group(old_evaluated), _group(new_evaluated)
    added_servers = 0
    added_gb = 0
    growing: list[str] = []

    def _add(addr: str, outcome: str, reason: str) -> None:
        report.results.append((addr, outcome, reason))

    for addr in sorted(new_groups):
        servers, before = new_groups[addr], old_groups.get(addr)
        if servers is None or addr not in new_source:
            continue
        source = new_source[addr][1]
        if addr not in old_source:
            # A new block counts only as a copy of a server that was there before.
            plain = _without(source, {"tags", "count"})
            peer = next(
                (
                    p
                    for p in sorted(old_source)
                    if old_groups.get(p)
                    and p in new_source
                    and _without(old_source[p][1], {"tags", "count"}) == plain
                ),
                None,
            )
            if peer is None or not servers or not _can_have_copies(source):
                continue
            model = next(iter((old_groups[peer] or {}).values()))
            if any(_without(s, {"tags"}) != _without(model, {"tags"}) for s in servers.values()):
                continue
            added_servers += len(servers)
            added_gb += len(servers) * (root_size(model) or 0)
            growing.append(addr)
            report.judged.add(addr)
            report.known_refs.add(addr)
            if problem := _judge_new_server(addr, model, report):
                _add(addr, NOT_CHECKED, problem)
            else:
                _add(addr, PASS, f"{len(servers)} new server(s), a copy of {peer}")
            continue

        if before is None:
            continue
        old_src = old_source[addr][1]
        if _without(old_src, {"tags", "count", *_CHANGEABLE}) != _without(
            source, {"tags", "count", *_CHANGEABLE}
        ):
            continue
        kept = set(before) & set(servers)
        if (None in before) != (None in servers) or (before and servers and not kept):
            continue
        fixed = {"tags", *_CHANGEABLE}
        if any(_without(before[i], fixed) != _without(servers[i], fixed) for i in kept):
            continue
        if any(
            before[i].get("root_block_device") != servers[i].get("root_block_device")
            and not _same_root_but_size(before[i], servers[i])
            for i in kept
        ):
            continue
        same = all(_without(before[i], {"tags"}) == _without(servers[i], {"tags"}) for i in kept)
        if len(before) == len(servers) and same:
            continue
        models = list(servers.values()) or list(before.values())
        first, extra = models[0], len(servers) - len(before)
        if any(_without(m, {"tags"}) != _without(first, {"tags"}) for m in models):
            continue
        if extra > 0 and not _can_have_copies(source):
            continue
        old_first = next(iter(before.values()), first)

        def _facts(attrs: Mapping[str, Any], count: int) -> dict[str, Any]:
            return {
                "count": count,
                "instance_type": value_of(attrs.get("instance_type")),
                "root_volume_size_gb": root_size(attrs),
            }

        old_facts, new_facts = _facts(old_first, len(before)), _facts(first, len(servers))
        verdict = evaluate_ec2_change(old_facts, new_facts, limits=lim)
        outcome, reasons = verdict.outcome, list(verdict.reasons)
        kinds = (old_facts["instance_type"], new_facts["instance_type"])
        if old_first.get("instance_type") != first.get("instance_type") and outcome == PASS:
            if not all(isinstance(k, str) for k in kinds):
                outcome, reasons = NOT_CHECKED, ["the old or new server type is not known"]
            elif bool(_ARM.match(kinds[0])) != bool(_ARM.match(kinds[1])):
                outcome = NOT_CHECKED
                reasons = [f"{kinds[1]} has another kind of processor, so the image may not start"]
        if not before and servers and kinds[1] not in lim.allowed_types and outcome == PASS:
            outcome, reasons = BLOCK, [f"instance_type {kinds[1]} is not in allowed types"]
        sizes = (old_facts["root_volume_size_gb"], new_facts["root_volume_size_gb"])
        if (
            old_first.get("root_block_device") != first.get("root_block_device")
            and None in sizes
            and outcome == PASS
        ):
            outcome, reasons = NOT_CHECKED, ["the old or new disk size is not known"]
        if extra > 0 and outcome == PASS and (problem := _judge_new_server(addr, first, report)):
            outcome, reasons = NOT_CHECKED, [problem]
        if extra > 0:
            added_servers += extra
            added_gb += extra * (sizes[1] or 0)
            growing.append(addr)
        if None not in sizes and sizes[1] > sizes[0]:
            added_gb += len(before) * (sizes[1] - sizes[0])
            growing.append(addr)
        report.judged.add(addr)
        report.warnings.extend(f"{addr}: {w}" for w in verdict.warnings)
        if not reasons:
            changes = [
                f"{label} {old_facts[key]} to {new_facts[key]}"
                for key, label in (
                    ("count", "servers"),
                    ("instance_type", "type"),
                    ("root_volume_size_gb", "root disk in GB"),
                )
                if old_facts[key] != new_facts[key]
            ]
            reasons = [", ".join(changes) + ", and nothing else on it changed"]
        _add(addr, outcome, "; ".join(reasons))

    added_gb += _judge_new_disks(old_source, new_source, new_evaluated, old_groups, report, growing)

    if added_servers > lim.max_new_servers:
        for addr in sorted(set(growing)):
            _add(addr, BLOCK, f"{added_servers} new servers, the limit is {lim.max_new_servers}")
    if added_gb > lim.max_storage_gb:
        for addr in sorted(set(growing)):
            _add(addr, BLOCK, f"{added_gb} GB of new disk space, the limit is {lim.max_storage_gb}")
    return report


def _judge_new_disks(
    old_source: Source,
    new_source: Source,
    new_evaluated: Evaluated,
    old_groups: Mapping[str, dict[int | None, dict[str, Any]] | None],
    report: CapacityReport,
    growing: list[str],
) -> int:
    """New encrypted disks, each attached once to a server that was there before."""
    total = 0
    attachments = [a for a in new_source if a.startswith("aws_volume_attachment.")]
    for addr in sorted(new_source):
        if not addr.startswith("aws_ebs_volume.") or addr in old_source:
            continue
        source = new_source[addr][1]
        size = value_of(new_evaluated.get(addr, (False, {}))[1].get("size"))
        kind = source.get("type", '"gp3"').strip('"')
        uses = [a for a in attachments if new_source[a][1].get("volume_id") == f"{addr}.id"]
        if (
            set(source) - _VOLUME_KEYS
            or source.get("encrypted") != "true"
            or not isinstance(size, int)
            or isinstance(size, bool)
            or size < 1
            or kind not in _VOLUME_TYPES
            or len(uses) != 1
            or uses[0] in old_source
        ):
            continue
        link = new_source[uses[0]][1]
        zone = _SERVER_REF.fullmatch(source.get("availability_zone", ""))
        server = _SERVER_REF.fullmatch(link.get("instance_id", ""))
        device = _DEVICE.fullmatch(link.get("device_name", "").strip('"'))
        if (
            set(link) != _ATTACHMENT_KEYS
            or not (zone and server and device)
            or (zone.group(2), server.group(2)) != ("availability_zone", "id")
            or zone.group(1) != server.group(1)
        ):
            continue
        base, _, rest = server.group(1).partition("[")
        index = int(rest.rstrip("]")) if rest else None
        if index not in (old_groups.get(base) or {}) or base not in new_source:
            continue
        others = [
            new_source[a][1].get("device_name", "")
            for a in attachments
            if a != uses[0] and new_source[a][1].get("instance_id", "").startswith(base)
        ]
        inside = " ".join(v for k, v in new_source[base][1].items() if "block_device" in k)
        taken = {m.group(1) for m in _DEVICE.finditer(" ".join([*others, inside]))}
        if device.group(1) in taken or "dynamic" in {k.split("[")[0] for k in new_source[base][1]}:
            continue
        total += size
        growing.append(addr)
        report.judged.update({addr, uses[0]})
        report.known_refs.update({addr, uses[0]})
        report.results.append((addr, PASS, f"new encrypted disk of {size} GB on {server.group(1)}"))
        report.warnings.append(f"{addr}: the new disk must be formatted and mounted by a person")
    return total


def still_open(items: list[str], report: CapacityReport, *, values_changed: bool) -> list[str]:
    """Drop the "not judged" items that the capacity rules have judged. Keep all others."""
    kinds = (
        "changed attribute not judged",
        "attribute on new resource not judged",
        "unsupported resource added",
    )
    left: list[str] = []
    for item in items:
        kind, _, rest = item.partition(": ")
        match = re.match(r"([a-z0-9_]+\.[A-Za-z_][\w-]*)(?:\[\d+\])?(?:\.| \()", rest)
        base = match.group(1) if match else ""
        if kind in kinds and base in report.judged:
            continue
        # The same text as in a server that is there, or a link inside a new pair of blocks.
        if (
            kind == "changed value is not known"
            and base in report.known_refs
            and not values_changed
        ):
            continue
        left.append(item)
    return left
