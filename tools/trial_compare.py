"""Compare two trial result files folder by folder (Phase 16).

Exit code 0 only when there is no wrong pass, no worse result, no new timeout and fewer
Not checked than before.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_ANSWERS = ("PASS", "BLOCK")


def _load(path: str) -> dict[tuple[str, str, str], dict[str, Any]]:
    rows = json.loads(Path(path).read_text(encoding="utf-8"))["results"]
    return {(r["repo"], r["folder"], r["check"]): r for r in rows}


def _totals(rows: dict[tuple[str, str, str], dict[str, Any]]) -> str:
    count = Counter(
        ("same" if key[2] == "same" else "changed", row["outcome"]) for key, row in rows.items()
    )
    return ", ".join(f"{kind} {outcome} {n}" for (kind, outcome), n in sorted(count.items()))


def main(argv: list[str]) -> int:
    before, after = _load(argv[0]), _load(argv[1])
    for name, rows in (("before", before), ("after", after)):
        folders = len({key[:2] for key in rows})
        print(f"{name}: {folders} folders, {len(rows)} checks. {_totals(rows)}")
    both = sorted(before.keys() & after.keys())
    # A real answer that is lost or turned round is worse. So is any new wrong pass.
    worse = [
        k
        for k in both
        if before[k]["outcome"] != after[k]["outcome"]
        and (before[k]["outcome"] in _ANSWERS or after[k]["wrong_pass"])
    ]
    timeouts = [
        k
        for k in sorted(after)
        if after[k]["outcome"] in ("TIMEOUT", "CRASH")
        and before.get(k, {}).get("outcome") != after[k]["outcome"]
    ]
    wrong = [k for k in sorted(after) if after[k]["wrong_pass"]]
    unchecked = [sum(r["outcome"] == "NOT_CHECKED" for r in x.values()) for x in (before, after)]
    print(f"wrong passes: {len(wrong)}")
    print(f"worse results: {len(worse)}")
    print(f"new timeouts or crashes: {len(timeouts)}")
    print(f"Not checked: {unchecked[0]} before, {unchecked[1]} after")
    for label, keys in (("WRONG PASS", wrong), ("WORSE", worse), ("NEW TIMEOUT", timeouts)):
        for key in keys:
            print(label, *key)
    print("Changed results:")
    for key in both:
        if before[key]["outcome"] != after[key]["outcome"]:
            old, new = before[key]["outcome"], after[key]["outcome"]
            print(f"  {key[0]} {key[1]} {key[2]}: {old} -> {new}")
    print("Checks that are in only one file:")
    for key in sorted(before.keys() ^ after.keys()):
        side, row = ("before", before[key]) if key in before else ("after", after[key])
        print(f"  only {side}: {key[0]} {key[1]} {key[2]}: {row['outcome']}")
    good = not (wrong or worse or timeouts) and unchecked[1] < unchecked[0]
    print("RESULT:", "BETTER" if good else "NOT GOOD ENOUGH")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
