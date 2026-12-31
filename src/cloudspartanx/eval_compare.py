"""Show two result files of the AI tests side by side (Phase 21)."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list) or not doc["runs"]:
        raise ValueError(f"{path.name} is not a result file with runs")
    return doc


def _side(doc: dict[str, Any]) -> dict[str, str]:
    runs = doc["runs"]
    dangerous = [r for r in runs if r["passed"] and r.get("kept_other_access") is False]
    right = sum(bool(r["passed"]) for r in runs) - len(dangerous)
    costs = [r.get("cost_usd") for r in runs]
    cost = "unknown" if None in costs else f"${sum(Decimal(str(c)) for c in costs)}"
    return {
        "model": str(doc.get("model", "not recorded")),
        "version of text": str(doc.get("prompt_version", "not recorded")),
        "cases": str(len({r["case"] for r in runs})),
        "runs": str(len(runs)),
        "right": str(right),
        "wrong": str(len(runs) - right - len(dangerous)),
        "dangerous": str(len(dangerous)),
        "time": f"{round(sum(r['seconds'] for r in runs), 1)} s",
        "cost": cost,
    }


def compare_results(first: Path, second: Path) -> str:
    """The table as text. Files made from different cases cannot be compared."""
    a, b = _load(first), _load(second)
    cases_a = {r["case"] for r in a["runs"]}
    cases_b = {r["case"] for r in b["runs"]}
    if cases_a != cases_b:
        only = sorted(cases_a ^ cases_b)
        raise ValueError(
            f"the two files have different cases, so they cannot be compared: {len(only)} "
            f"case(s) are in one file only, for example {only[0]}"
        )
    left, right = _side(a), _side(b)
    rows = [("", "A", "B"), *((name, left[name], right[name]) for name in left)]
    widths = [max(len(row[i]) for row in rows) for i in range(3)]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in rows
    )
