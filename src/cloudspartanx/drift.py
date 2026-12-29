"""Read-only drift detection comparing snapshot vs Terraform state map (Phase 12D).

Never repairs drift and never writes to any state file.
Only compares fields present on both sides. Marks ``missing_in_aws`` ONLY when
the read coverage for that resource type is ``complete``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DriftItem:
    status: str  # in_sync | changed_outside_tf | missing_in_aws | unmanaged | unknown
    address: str
    aws_id: str
    diffs: tuple[dict[str, Any], ...] = ()
    reason: str = ""


def detect_drift(
    *,
    snapshot: dict[str, Any],
    state_by_id: dict[str, dict[str, Any]],
) -> list[DriftItem]:
    """Compare a snapshot against ``state_by_id`` (read-only)."""
    cov = snapshot.get("coverage") if isinstance(snapshot.get("coverage"), dict) else {}
    resources = [r for r in (snapshot.get("resources") or []) if isinstance(r, dict)]
    aws_by_id = {str(r.get("aws_id") or ""): r for r in resources if r.get("aws_id")}

    items: list[DriftItem] = []

    for aws_id, st in sorted(state_by_id.items()):
        addr = str(st.get("address") or aws_id)
        read_name = str(st.get("read") or "")
        aws_rec = aws_by_id.get(aws_id)
        if aws_rec is None:
            if cov.get(read_name) == "complete":
                items.append(
                    DriftItem(
                        status="missing_in_aws",
                        address=addr,
                        aws_id=aws_id,
                        reason=f"absent from complete read ({read_name})",
                    )
                )
            else:
                items.append(
                    DriftItem(
                        status="unknown",
                        address=addr,
                        aws_id=aws_id,
                        reason=f"read not complete ({read_name}={cov.get(read_name, 'not_asked')})",
                    )
                )
            continue

        # Compare ONLY fields present on both sides (AWS-added defaults are NOT drift).
        expected = st.get("attributes") if isinstance(st.get("attributes"), dict) else {}
        actual = aws_rec.get("attributes") if isinstance(aws_rec.get("attributes"), dict) else {}
        diffs: list[dict[str, Any]] = []
        # A value of None was not read, so it is neither the same nor different.
        shared = [
            name
            for name in sorted(set(expected) & set(actual))
            if expected[name] is not None and actual[name] is not None
        ]
        if not shared:
            items.append(
                DriftItem(
                    status="unknown", address=addr, aws_id=aws_id, reason="no field to compare"
                )
            )
            continue
        for field_name in shared:
            if expected[field_name] != actual[field_name]:
                diffs.append(
                    {
                        "field": field_name,
                        "expected": expected[field_name],
                        "actual": actual[field_name],
                    }
                )
        if diffs:
            items.append(
                DriftItem(
                    status="changed_outside_tf",
                    address=addr,
                    aws_id=aws_id,
                    diffs=tuple(diffs),
                )
            )
        else:
            items.append(DriftItem(status="in_sync", address=addr, aws_id=aws_id))

    for aws_id, aws_rec in sorted(aws_by_id.items()):
        if aws_id not in state_by_id:
            items.append(
                DriftItem(
                    status="unmanaged",
                    address=str(aws_rec.get("key") or aws_id),
                    aws_id=aws_id,
                    reason="present in AWS snapshot but not in Terraform state",
                )
            )

    return items
