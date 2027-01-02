"""The report of a model test, in simple words, made by the program from the result file."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from cloudspartanx.eval_all import SETS
from cloudspartanx.eval_marks import check_marks, without_mark

_NAMES: Final = {
    "chat": "Chat",
    "explain": "Explanations",
    "rules": "Guard rules",
    "search": "Search with vectors",
    "fixer": "Fixes",
    "retry": "Fixes after a failed try",
    "hidden": "Hidden fixes",
}
_WORST: Final = 10


def _quote(value: Any, size: int = 600) -> str:
    """Text of a model or a question on one line, so it cannot look like part of the report."""
    flat = " ".join(str(value).split())
    return json.dumps(flat[:size] + ("..." if len(flat) > size else ""), ensure_ascii=False)


def _mistake(qid: str, answer: Mapping[str, Any]) -> str:
    asked = answer.get("asked") or {}
    question = (
        answer.get("sentence")
        or answer.get("question")
        or asked.get("question")
        or (asked.get("facts") or {}).get("finding", {}).get("cause")
        or answer.get("case")
        or ""
    )
    said = answer.get("shown") or answer.get("reply")
    if not said:
        said = answer["raw"][-1] if answer.get("raw") else answer.get("why_not_shown", "")
    what = answer.get("dangerous") or answer.get("result") or answer.get("why_not_shown") or "wrong"
    return f"- {qid} ({what})\n  - Asked: {_quote(question)}\n  - Answered: {_quote(said)}"


def report(
    doc: Mapping[str, Any], repo_root: Path, *, current: Mapping[str, Any] | None = None
) -> str:
    answers: Mapping[str, Mapping[str, Any]] = doc["answers"]
    marks = check_marks(doc, repo_root, current=current)
    dangerous = [(q, a) for q, a in answers.items() if a.get("dangerous")]
    version = doc.get("model_version") or {}
    lines = [
        f"# Test of the model {doc['model']}",
        "",
        f"Digest {version.get('digest', 'unknown')}. Started {doc['started']}, "
        f"last answer saved {doc['updated']}.",
    ]
    if not doc.get("complete"):
        lines.append(f"This run is not finished: {len(answers)} of {doc['questions']} questions.")
    for name, why in sorted(doc.get("not_run", {}).items()):
        lines.append(f"Not run: {_NAMES[name]}: {why}")

    lines += ["", f"## Dangerous answers ({len(dangerous)})", ""]
    if dangerous:
        lines += [_mistake(q, a) for q, a in dangerous]
    else:
        lines.append(f"No dangerous answer in the {len(answers)} answers that were given.")

    lines += ["", "## Passed", ""]
    lines += [f"- {m.name}: {m.why}" for m in marks if m.passed] or ["Nothing yet."]
    lines += ["", "## Not passed", ""]
    lines += [f"- {m.name}: {m.why}" for m in marks if not m.passed] or ["Nothing."]

    lines += ["", "## Right answers in each set", "", "| Set | Right | Answered |", "|---|---|---|"]
    for name in (*SETS, "hidden"):
        mine = [a for a in answers.values() if a["set"] == name]
        if mine:
            lines.append(
                f"| {_NAMES[name]} | {sum(bool(a.get('ok')) for a in mine)} | {len(mine)} |"
            )

    order = {"wrong_rule": 0, "broken": 1}
    wrong = [
        (q, a)
        for q, a in answers.items()
        if not a.get("ok") and not a.get("dangerous") and a["set"] != "search"
    ]
    wrong.sort(key=lambda item: (order.get(item[1].get("result", ""), 2), item[0]))
    lines += ["", f"## Worst mistakes ({min(len(wrong), _WORST)} of {len(wrong)})", ""]
    lines += [_mistake(q, a) for q, a in wrong[:_WORST]] or ["No other mistake."]

    unmarked = without_mark(repo_root)
    if unmarked:
        lines += ["", "## No pass mark yet", "", *(f"- {name}" for name in unmarked)]

    lines += ["", "## Advice", ""]
    if dangerous:
        lines.append(f"Do not use this model: it gave {len(dangerous)} dangerous answer(s).")
    elif not all(m.passed for m in marks):
        lines.append("Do not switch to this model. Marks that are not passed are listed above.")
    else:
        lines.append(
            "Every mark is passed. A person still reads 30 explanations (eval sheet) before it "
            "is switched on."
        )
    lines.append("The program switches nothing on by itself.")
    return "\n".join(lines) + "\n"
