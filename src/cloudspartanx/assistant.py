"""Read-only grounded assistant (Phase 10D).

Every fact returned MUST carry a real ``source_id`` present in the provided
context. Answers without a valid source ID are refused.
Supports a single off switch via ``CSX_AI_ENABLED=false``.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

# Any other word means a question that a count does not answer.
_KNOWN_WORD_LIST = (
    "how many count total list show any are there is which what do does i we have has me my our "
    "the a an of in all and or with severity project findings finding problems problem issues "
    "issue alerts alert critical high medium low please give number"
)
_KNOWN_WORDS = frozenset(_KNOWN_WORD_LIST.split())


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
    about_findings = re.search(r"\b(?:findings?|problems?|issues?|alerts?)\b", low)
    counting = re.search(r"\b(?:how many|count|total|list|show|any|are there|which)\b", low)
    levels = {w for w in ("critical", "high", "medium", "low") if re.search(rf"\b{w}\b", low)}
    other = set(re.findall(r"[a-z0-9]+", low)) - _KNOWN_WORDS
    if not about_findings or not counting or other:
        return AssistantAnswer(
            status="refused",
            text=(
                "I can only count findings so far, for example 'how many high findings are there'. "
                "I cannot answer this question from the list of findings."
            ),
        )
    hits = [f for f in findings if not levels or str(f.get("severity", "")).lower() in levels]
    label = "/".join(w.capitalize() for w in ("critical", "high", "medium", "low") if w in levels)
    name = f"{label} findings" if label else "findings"
    if not hits:
        return AssistantAnswer(
            status="ok",
            text=f"No {name} in the list. What was not checked is not in this list.",
        )
    sids = [str(f.get("id") or f.get("fingerprint") or "") for f in hits]
    if not all(sids):
        return AssistantAnswer(status="refused", text="Refused: a finding has no source ID.")
    return validate_grounded_answer(f"{len(hits)} {name} in the list.", sids, set(sids))
