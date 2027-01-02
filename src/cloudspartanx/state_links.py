"""Phase 16 helper: link snapshot resources to Terraform code via state IDs only.

Never reads or returns resource attribute values from Terraform state — only
addresses, resource types, and IDs.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from typing import Any, Final

from cloudspartanx.azure_scan import _mask_id
from cloudspartanx.code_map import CodeMap
from cloudspartanx.gcp_scan import _printable
from cloudspartanx.identity import load_or_create_hash_key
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


_ROLE_ASSIGNMENT: Final = "providers/microsoft.authorization/roleassignments/"
# Records whose ID is made by the scan, so that the ID of a state file cannot stand for them.
_NOT_BY_ID: Final = frozenset(
    {"compute:effective_firewalls", "iam:service_accounts", "project:rights"}
)


def _cloud_id(entry: StateEntry) -> tuple[str, str, str]:
    """A state ID as a scan of Azure or Google writes it: (cloud, account or project, ID).

    The second part is "" when the ID does not say it. Only the address, type and ID are read.
    """
    kind, found = entry.resource_type, entry.aws_id
    if kind.startswith("azurerm_"):
        parts = found.lower().strip("/").split("/")
        if len(parts) < 3 or parts[0] != "subscriptions":
            return "", "", ""
        rest = "/".join(parts[2:])
        if kind == "azurerm_role_assignment":
            return "azure", parts[1], _ROLE_ASSIGNMENT + parts[-1]
        return "azure", parts[1], _mask_id(rest)
    if kind.startswith("google_"):
        if found.startswith("projects/"):
            _, project, rest = found.split("/", 2) if found.count("/") > 1 else ("", "", "")
            return ("gcp", project, _printable(rest)) if rest else ("", "", "")
        # A bucket and a database are named without their project.
        folder = {"google_storage_bucket": "buckets", "google_sql_database_instance": "instances"}
        if kind in folder:
            return "gcp", "", f"{folder[kind]}/{_printable(found)}"
    return "", "", ""


def _cloud_index(state: StateMap) -> dict[tuple[str, str, str], list[str]]:
    """(cloud, hash of the account or project or "", ID) -> the addresses with it."""
    index: dict[tuple[str, str, str], list[str]] = {}
    secret: bytes | None = None
    for entry in state.entries:
        cloud, owner, found = _cloud_id(entry)
        if not cloud or _group(entry)[1]:
            continue
        if owner:
            secret = secret or load_or_create_hash_key()
            # As the two scans make the hash of their account or project.
            named = f"gcp:{owner}" if cloud == "gcp" else owner
            owner = hmac.new(secret, named.encode(), hashlib.sha256).hexdigest()
        index.setdefault((cloud, owner, found), []).append(entry.address)
    return index


def _group(entry: StateEntry) -> tuple[str, str]:
    """A bucket setting carries the bucket's name as its ID, so it is not the bucket itself."""
    kind = entry.resource_type
    # An association of Azure has the ID of the thing it hangs on.
    apart = kind.startswith("aws_s3_bucket_") or (
        kind.startswith("azurerm_") and kind.endswith("_association")
    )
    return entry.aws_id.lower() if kind.startswith("azurerm_") else entry.aws_id, (
        kind if apart else ""
    )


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
    """One row for each resource of a snapshot: its address, file and line."""
    rows_by_address = {r["address"]: r for r in link_state_to_code(state, code)}
    by_id: dict[str, list[str]] = {}
    for entry in state.entries:
        if _group(entry)[1] == "":
            by_id.setdefault(entry.aws_id, []).append(entry.address)
    id_to_address = {i: (a[0], rows_by_address[a[0]]["detail"]) for i, a in by_id.items()}
    clouds = _cloud_index(state)
    records = {str(r.get("key") or ""): r for r in resources}
    out = []
    for link in link_snapshot_to_code({"resources": resources}, id_to_address):
        address = link["terraform_address"]
        cloud, _, rest = link["key"].partition(":")
        if cloud in ("azure", "gcp"):
            account = rest.split(":")[0]
            found = clouds.get((cloud, account, link["aws_id"])) or clouds.get(
                (cloud, "", link["aws_id"])
            )
            address = found[0] if found else None
        if cloud in ("azure", "gcp") and records[link["key"]].get("read") in _NOT_BY_ID:
            detail = "this kind cannot be matched by its ID"
            row = {"status": "not_checked", "address": "", "detail": detail}
        elif not link["aws_id"]:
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
