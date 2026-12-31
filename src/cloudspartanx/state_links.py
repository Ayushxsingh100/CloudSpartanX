"""Phase 16 helper: link snapshot resources to Terraform code via state IDs only.

Never reads or returns resource attribute values from Terraform state — only
addresses, resource types, and IDs.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cloudspartanx.code_map import CodeMap
from cloudspartanx.state_map import StateEntry, StateMap


def link_snapshot_to_code(
    snapshot: Mapping[str, Any],
    id_to_address: Mapping[str, tuple[str, str]],
) -> list[dict[str, Any]]:
    """Annotate snapshot resources with Terraform ``address`` and ``file`` (IDs only).

    ``id_to_address`` maps AWS ID -> ``(terraform_address, rel_file)``.
    Unmatched resources are marked ``"not in the code"``.
    """
    out: list[dict[str, Any]] = []
    for rec in snapshot.get("resources") or []:
        if not isinstance(rec, Mapping):
            continue
        aws_id = str(rec.get("aws_id") or "")
        match = id_to_address.get(aws_id)
        if match is not None:
            addr, rel_file = match
            out.append(
                {
                    "key": str(rec.get("key") or ""),
                    "aws_id": aws_id,
                    "status": "in_code",
                    "terraform_address": addr,
                    "file": rel_file,
                }
            )
        else:
            out.append(
                {
                    "key": str(rec.get("key") or ""),
                    "aws_id": aws_id,
                    "status": "not in the code",
                    "terraform_address": None,
                    "file": None,
                }
            )
    return out


def _group(entry: StateEntry) -> tuple[str, str]:
    """A bucket setting carries the bucket's name as its ID, so it is not the bucket itself."""
    kind = entry.resource_type
    return entry.aws_id, kind if kind.startswith("aws_s3_bucket_") else ""


def link_state_to_code(state: StateMap, code: CodeMap) -> list[dict[str, str]]:
    """One row for each address of the state: where it is written. No attribute values."""
    groups: dict[tuple[str, str], list[str]] = {}
    for entry in state.entries:
        groups.setdefault(_group(entry), []).append(entry.address)
    rows = []
    for entry in sorted(state.entries, key=lambda e: e.address):
        others = sorted(set(groups[_group(entry)]) - {entry.address})
        if others:
            status, where = "not_checked", f"the same ID is also at {', '.join(others)}"
        else:
            status, where = code.find(entry.address)
        rows.append({"address": entry.address, "status": status, "detail": where})
    return rows


def link_resources_to_code(
    resources: list[Mapping[str, Any]], state: StateMap, code: CodeMap
) -> list[dict[str, str]]:
    """One row for each AWS resource of a snapshot: its address, file and line."""
    rows_by_address = {r["address"]: r for r in link_state_to_code(state, code)}
    by_id: dict[str, list[str]] = {}
    for entry in state.entries:
        if _group(entry)[1] == "":
            by_id.setdefault(entry.aws_id, []).append(entry.address)
    id_to_address = {i: (a[0], rows_by_address[a[0]]["detail"]) for i, a in by_id.items()}
    out = []
    for link in link_snapshot_to_code({"resources": resources}, id_to_address):
        address = link["terraform_address"]
        if not link["aws_id"]:
            row = {"status": "not_checked", "address": "", "detail": "it has no ID"}
        elif address is None:
            row = {"status": "not in the code", "address": "", "detail": ""}
        else:
            row = rows_by_address[address]
        out.append({**row, "key": link["key"]})
    return sorted(out, key=lambda r: r["key"])


def format_code_line(row: Mapping[str, str]) -> str:
    name = " ".join(x for x in (row.get("key"), row.get("address")) if x)
    if row["status"] == "in_code":
        return f"  {name}  {row['detail']}"
    if row["status"] == "not_checked":
        return f"  {name}  Not checked: {row['detail']}"
    return f"  {name}  not in the code"
