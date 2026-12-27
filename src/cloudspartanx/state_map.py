"""Minimal Terraform state file reader.

Reads a Terraform v4 state file on the user's machine and keeps three fields ONLY:
- Terraform address
- resource type
- AWS resource ID

For ``aws_security_group_rule``, ``id`` is not an AWS ID, so ``security_group_rule_id`` is used.
No other attribute from the state file is ever stored, printed, logged, or included in errors.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class StateFileError(Exception):
    """Raised when the state file cannot be read or parsed. Never contains state content."""


@dataclass(frozen=True)
class StateEntry:
    address: str
    resource_type: str
    aws_id: str


@dataclass(frozen=True)
class StateMap:
    entries: tuple[StateEntry, ...] = ()
    by_id: dict[str, tuple[StateEntry, ...]] = field(default_factory=dict)
    by_address: dict[str, StateEntry] = field(default_factory=dict)
    duplicate_ids: frozenset[str] = field(default_factory=frozenset)


def _format_address(resource: dict[str, Any], index_key: Any) -> str:
    mode = resource.get("mode", "managed")
    rtype = str(resource.get("type", ""))
    name = str(resource.get("name", ""))
    module = resource.get("module")
    prefix = f"{module}." if module else ""
    if mode == "data":
        prefix += "data."
    base = f"{prefix}{rtype}.{name}"
    if index_key is None:
        return base
    if isinstance(index_key, int):
        return f"{base}[{index_key}]"
    return f'{base}["{index_key}"]'


def _extract_aws_id(rtype: str, attrs: dict[str, Any]) -> str:
    if rtype == "aws_security_group_rule":
        raw = attrs.get("security_group_rule_id")
        return raw if isinstance(raw, str) and raw else ""
    if rtype in ("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"):
        raw = attrs.get("security_group_rule_id")
        if isinstance(raw, str) and raw:
            return raw
        raw_id = attrs.get("id")
        return raw_id if isinstance(raw_id, str) and raw_id else ""
    raw = attrs.get("id")
    return raw if isinstance(raw, str) and raw else ""


def load_state_map(state_path: Path) -> StateMap:
    """Read a Terraform state file and extract only (address, resource_type, aws_id)."""
    path = Path(state_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise StateFileError("cannot read Terraform state file") from exc

    try:
        doc = json.loads(raw_text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise StateFileError("invalid Terraform state file (JSON parse failed)") from exc

    if not isinstance(doc, dict):
        raise StateFileError("invalid Terraform state file (expected JSON object)")

    resources = doc.get("resources")
    if not isinstance(resources, list):
        raise StateFileError("invalid Terraform state file (missing resources list)")

    entries: list[StateEntry] = []
    by_id_mut: dict[str, list[StateEntry]] = {}
    by_address: dict[str, StateEntry] = {}

    for res in resources:
        if not isinstance(res, dict):
            continue
        if res.get("mode", "managed") != "managed":
            continue
        rtype = res.get("type")
        name = res.get("name")
        instances = res.get("instances")
        if (
            not isinstance(rtype, str)
            or not isinstance(name, str)
            or not isinstance(instances, list)
        ):
            continue
        for inst in instances:
            if not isinstance(inst, dict):
                continue
            attrs = inst.get("attributes")
            if not isinstance(attrs, dict):
                continue
            aws_id = _extract_aws_id(rtype, attrs)
            if not aws_id:
                continue
            address = _format_address(res, inst.get("index_key"))
            entry = StateEntry(address=address, resource_type=rtype, aws_id=aws_id)
            entries.append(entry)
            by_id_mut.setdefault(aws_id, []).append(entry)
            by_address[address] = entry

    by_id = {k: tuple(v) for k, v in by_id_mut.items()}
    duplicate_ids = frozenset(k for k, v in by_id.items() if len(v) > 1)
    return StateMap(
        entries=tuple(entries),
        by_id=by_id,
        by_address=by_address,
        duplicate_ids=duplicate_ids,
    )
