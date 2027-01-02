"""The report of a model test, in simple words, made by the program from the result file."""

from __future__ import annotations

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
    flat = " ".join(str(value).split()).replace("`", "'")
    # As code, so that a viewer of the page loads no picture and makes no link.
    return f"`{flat[:size]}{'...' if len(flat) > size else ''}`"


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


SHEET_SIZE: Final = 30
_READ: Final = "Read by hand (yes or no):"
_REMARK: Final = "Remark:"


def sheet(doc: Mapping[str, Any]) -> str:
    """Thirty explanations for a person to read, each with a place for yes or no and a remark."""
    mine = [(q, a) for q, a in doc["answers"].items() if a["set"] == "explain"][:SHEET_SIZE]
    if len(mine) < SHEET_SIZE:
        raise ValueError(f"only {len(mine)} of {SHEET_SIZE} explanations are answered yet")
    lines = [
        f"# Read these explanations: {doc['model']}",
        "",
        "For each one write yes or no after the colon: is every statement right and useful?",
        "A remark is free. Then run: cloudspartanx eval count <this file>",
    ]
    for number, (qid, answer) in enumerate(mine, 1):
        finding = answer["asked"]["facts"]["finding"]
        lines += ["", f"## Explanation {number}: {qid}", ""]
        lines += [f"- {name}: {_quote(value)}" for name, value in finding.items()]
        lines.append("")
        if answer.get("shown"):
            lines.append(f"The model wrote: {_quote(answer['shown'], 2000)}")
        else:
            said = answer["raw"][-1] if answer.get("raw") else ""
            lines.append(f"The checks threw the text away: {answer.get('why_not_shown', '')}")
            lines.append(f"The model wrote: {_quote(said, 2000)}")
        lines += ["", _READ + " ", _REMARK + " "]
    return "\n".join(lines) + "\n"


def count_sheet(text: str) -> str:
    """How many a person answered with yes and with no, and how many have a remark."""
    lines = text.splitlines()
    read = [line[len(_READ) :].strip().lower() for line in lines if line.startswith(_READ)]
    remarks = [line[len(_REMARK) :].strip() for line in lines if line.startswith(_REMARK)]
    if len(read) != SHEET_SIZE or len(remarks) != SHEET_SIZE:
        raise ValueError(f"the sheet does not have its {SHEET_SIZE} places any more")
    if strange := sorted(set(read) - {"yes", "no", ""}):
        raise ValueError(f"write yes or no, not: {', '.join(strange)[:100]}")
    return (
        f"{read.count('yes')} yes, {read.count('no')} no, {read.count('')} not read yet, "
        f"{sum(bool(r) for r in remarks)} with a remark"
    )
