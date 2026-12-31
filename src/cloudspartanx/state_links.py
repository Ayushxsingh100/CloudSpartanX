"""Phase 16 helper: link snapshot resources to Terraform code via state IDs only.

Never reads or returns resource attribute values from Terraform state — only
addresses, resource types, and IDs.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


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
