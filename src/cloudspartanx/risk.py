"""Deterministic, versioned risk scoring (0-100).

Every score is the sum of explicit line items capped at 100.
Unknown inputs never lower the score: they are reported as unknown and label
the score as "at least <N>".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

RISK_TABLE_VERSION: Final = "risk-table-1"

SEVERITY_BASE_POINTS: Final[dict[str, int]] = {
    "critical": 70,
    "high": 50,
    "medium": 30,
    "low": 10,
}

FACTOR_POINTS: Final[dict[str, int]] = {
    "internet_reachable": 20,
    "reaches_db": 15,
    "sensitive_data": 10,
}

MAX_SCORE: Final = 100


@dataclass(frozen=True)
class RiskScore:
    score: int
    raw_score: int
    at_least: bool
    label: str
    table_version: str
    line_items: tuple[dict[str, Any], ...]
    unknown_factors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "raw_score": self.raw_score,
            "at_least": self.at_least,
            "label": self.label,
            "table_version": self.table_version,
            "line_items": list(self.line_items),
            "unknown_factors": list(self.unknown_factors),
        }


def compute_risk_score(
    severity: str,
    *,
    internet_reachable: bool | None = None,
    reaches_db: bool | None = None,
    sensitive_data: bool | None = None,
) -> RiskScore:
    """Compute a deterministic risk score using ``risk-table-1``."""
    sev_key = str(severity or "").strip().lower()
    items: list[dict[str, Any]] = []
    unknown: list[str] = []

    if sev_key in SEVERITY_BASE_POINTS:
        base = SEVERITY_BASE_POINTS[sev_key]
        items.append({"factor": f"severity:{sev_key}", "points": base})
    else:
        base = 0
        items.append({"factor": f"severity:{sev_key or 'unknown'}", "points": 0})
        unknown.append("severity")

    factor_values = (
        ("internet_reachable", internet_reachable),
        ("reaches_db", reaches_db),
        ("sensitive_data", sensitive_data),
    )
    raw = base
    for name, value in factor_values:
        if value is True:
            pts = FACTOR_POINTS[name]
            items.append({"factor": name, "points": pts})
            raw += pts
        elif value is False:
            items.append({"factor": name, "points": 0})
        else:
            items.append({"factor": name, "points": 0, "unknown": True})
            unknown.append(name)

    score = min(raw, MAX_SCORE)
    at_least = bool(unknown)
    label = f"at least {score}" if at_least else str(score)
    return RiskScore(
        score=score,
        raw_score=raw,
        at_least=at_least,
        label=label,
        table_version=RISK_TABLE_VERSION,
        line_items=tuple(items),
        unknown_factors=tuple(unknown),
    )
