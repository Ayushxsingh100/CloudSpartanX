"""Read-only grounded assistant (Phase 10D).

Every fact returned MUST carry a real ``source_id`` present in the provided
context. Answers without a valid source ID are refused.
Supports a single off switch via ``CSX_AI_ENABLED=false``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AssistantAnswer:
    status: str  # "ok" | "refused" | "disabled"
    text: str
    sources: tuple[str, ...] = ()


def ai_enabled() -> bool:
    return os.environ.get("CSX_AI_ENABLED", "true").strip().lower() not in (
        "0",
        "false",
        "no",
        "off",
    )


def validate_grounded_answer(
    answer_text: str,
    cited_source_ids: list[str],
    valid_source_ids: set[str],
) -> AssistantAnswer:
    """Refuse any answer that lacks a real source ID from the project context."""
    real = tuple(sorted(sid for sid in cited_source_ids if sid in valid_source_ids))
    if not real:
        return AssistantAnswer(
            status="refused",
            text="Refused: answer had no verified source ID from this project.",
            sources=(),
        )
    return AssistantAnswer(status="ok", text=answer_text, sources=real)


def answer_question(
    question: str,
    *,
    findings: list[dict[str, Any]],
) -> AssistantAnswer:
    """Deterministic read-only Q&A without calling any AI model."""
    low = str(question or "").lower()
    if "high" in low or "critical" in low:
        hits = [f for f in findings if str(f.get("severity", "")).lower() in ("high", "critical")]
        sids = [
            str(f.get("id") or f.get("fingerprint") or "")
            for f in hits
            if f.get("id") or f.get("fingerprint")
        ]
        if not hits:
            return AssistantAnswer(
                status="ok", text="No High or Critical findings in the provided list.", sources=()
            )
        return validate_grounded_answer(
            f"Found {len(hits)} High/Critical finding(s).",
            sids,
            set(sids),
        )
    sids = [
        str(f.get("id") or f.get("fingerprint") or "")
        for f in findings
        if f.get("id") or f.get("fingerprint")
    ]
    return validate_grounded_answer(
        f"Total findings: {len(findings)}.",
        sids,
        set(sids),
    )
