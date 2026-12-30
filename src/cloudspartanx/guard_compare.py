"""Compare guard rules with each other, and try one rule on older snapshots.

Adapted from Ward (https://github.com/Vanshdeep001/Ward) by Vanshdeep Srivastava,
files guardian/conflicts.py and simulator/timetravel.py in backend/app.
Used with the author's permission. See third_party/ward/README.md.

What is different here: a rule that could not be checked is never called useless or double.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from cloudspartanx.guard_inputs import check_policy_on_snapshot


def compare_rules(
    rules: list[tuple[str, dict[str, Any]]], snapshot: dict[str, Any], *, now: datetime
) -> list[dict[str, Any]]:
    """Find rules that find nothing, the same, or partly the same in this snapshot.

    ``rules`` is a list of (label, policy). This says something about this snapshot only.
    """
    notes: list[dict[str, Any]] = []
    found: list[tuple[str, set[str], bool]] = []
    for label, policy in rules:
        result = check_policy_on_snapshot(policy, snapshot, now=now)
        sure = not result["not_checked"] and all(s == "complete" for s in result["reads"].values())
        keys = {str(r.get("ResourceKey")) for r in result["breaches"]}
        found.append((label, keys, sure))
        if not sure:
            notes.append({"kind": "not_checked", "rules": [label], "shared": 0})
        elif not keys:
            notes.append({"kind": "finds_nothing_now", "rules": [label], "shared": 0})
    for n, (label_a, keys_a, sure_a) in enumerate(found):
        for label_b, keys_b, sure_b in found[n + 1 :]:
            shared = len(keys_a & keys_b)
            if not shared or not (sure_a and sure_b):
                continue
            if keys_a == keys_b:
                notes.append({"kind": "same_now", "rules": [label_a, label_b], "shared": shared})
            elif keys_a < keys_b or keys_b < keys_a:
                inner, outer = (label_a, label_b) if keys_a < keys_b else (label_b, label_a)
                notes.append(
                    {"kind": "inside_other_now", "rules": [inner, outer], "shared": shared}
                )
            else:
                notes.append({"kind": "overlap_now", "rules": [label_a, label_b], "shared": shared})
    return notes


def replay_rule(
    policy: dict[str, Any], snapshots: list[dict[str, Any]], *, now: datetime
) -> dict[str, Any]:
    """What would this rule have found? Each snapshot is judged at the time it was taken."""
    ordered = sorted(snapshots, key=lambda s: str(s.get("captured_at")))
    if len({(s.get("account_hash"), s.get("region")) for s in ordered}) > 1:
        raise ValueError("the snapshots are from different accounts or regions")
    runs: list[dict[str, Any]] = []
    before: set[str] = set()
    alerts = 0
    for snap in ordered:
        taken = datetime.fromisoformat(str(snap["captured_at"]).replace("Z", "+00:00"))
        result = check_policy_on_snapshot(policy, snap, now=min(taken, now))
        keys = {str(r.get("ResourceKey")) for r in result["breaches"]}
        fresh = keys - before
        alerts += len(fresh)
        # What was not checked this time keeps its earlier answer.
        before = (
            keys
            if result["status"] != "not_checked" and not result["not_checked"]
            else before | keys
        )
        runs.append(
            {
                "captured_at": snap["captured_at"],
                "status": result["status"],
                "breaches": sorted(keys),
                "new_breaches": sorted(fresh),
                "not_checked": len(result["not_checked"]),
            }
        )
    return {"snapshots": len(runs), "alerts": alerts, "runs": runs}
