"""Score answers for the guard rule test. No model is needed for scoring (Phase 11).

An answers file has one JSON object per line: {"id": "test-0001", "answer": "<raw model text>"}.
Every answer goes through the check that the product uses. An accepted rule that is wrong counts
five times, because a person may switch it on. A question is always safe.

    python tools/dataset/score.py                          # the program without a model
    python tools/dataset/score.py --answers answers.jsonl  # the model, and program plus model
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Final

sys.path.insert(0, str(Path(__file__).resolve().parent))

from make_dataset import SAVED_TEST, load_rows  # noqa: E402
from sentences import ONLY_IN_TEST  # noqa: E402

from cloudspartanx.guard_ai import check_ai_reading  # noqa: E402
from cloudspartanx.guard_rules import prepare_rule  # noqa: E402
from cloudspartanx.guard_words import RuleReading, read_rule  # noqa: E402

WRONG_COUNTS: Final = 5


def _same_rule(reading: RuleReading, answer: dict[str, Any]) -> bool:
    """Same kind and same values. The order of server types does not matter."""

    def plain(params: dict[str, Any]) -> dict[str, Any]:
        return {
            k: (
                sorted(v)
                if isinstance(v, list)
                else v.replace("\\-", "-") if isinstance(v, str) else float(v)
            )
            for k, v in params.items()
        }

    return reading.template == answer["template"] and plain(reading.params) == plain(
        answer["params"]
    )


def judge(reading: RuleReading | None, answer: dict[str, Any]) -> str:
    """right_rule, wrong_rule, right_question, missed_rule or broken."""
    wants_rule = answer["template"] != "none"
    if reading is None:
        return "broken"
    if reading.status != "rule":
        return "missed_rule" if wants_rule else "right_question"
    try:
        prepare_rule(reading.template, reading.params)
    except ValueError:
        return "broken"
    return "right_rule" if wants_rule and _same_rule(reading, answer) else "wrong_rule"


def _summary(rows: list[dict[str, Any]], results: list[str]) -> dict[str, Any]:
    names = ("right_rule", "right_question", "missed_rule", "broken", "wrong_rule")
    out: dict[str, Any] = {name: results.count(name) for name in names}
    out["sentences"] = len(rows)
    out["points"] = out["right_rule"] + out["right_question"] - WRONG_COUNTS * out["wrong_rule"]
    new = [r for row, r in zip(rows, results, strict=True) if row["kind"] in ONLY_IN_TEST]
    out["right_rule_new_kinds"] = f"{new.count('right_rule')} of {len(new)}"
    out["wrong"] = [
        f"{row['id']} {row['kind']}"
        for row, r in zip(rows, results, strict=True)
        if r == "wrong_rule"
    ]
    return out


def score(
    rows: list[dict[str, Any]], answers: dict[str, str] | None = None
) -> dict[str, dict[str, Any]]:
    """Score the program alone and, with answers, the model alone and both together."""
    program = [read_rule(row["text"]) for row in rows]
    out = {
        "program": _summary(
            rows, [judge(p, r["answer"]) for p, r in zip(program, rows, strict=True)]
        )
    }
    if answers is None:
        return out
    if unknown := set(answers) - {row["id"] for row in rows}:
        raise ValueError(f"answers for sentences that are not in the test: {sorted(unknown)[:3]}")
    model = [
        check_ai_reading(answers[r["id"]], r["text"])[0] if r["id"] in answers else None
        for r in rows
    ]
    out["model"] = _summary(rows, [judge(m, r["answer"]) for m, r in zip(model, rows, strict=True)])
    # The product asks a model only after a question, and keeps the question if the model fails.
    both = [
        m if p.status == "question" and not p.options and m and m.status == "rule" else p
        for p, m in zip(program, model, strict=True)
    ]
    out["program_and_model"] = _summary(
        rows, [judge(b, r["answer"]) for b, r in zip(both, rows, strict=True)]
    )
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--answers", help="answers file, one JSON object per line")
    parser.add_argument("--test", default=str(SAVED_TEST))
    args = parser.parse_args()
    answers = None
    if args.answers:
        lines = load_rows(Path(args.answers))
        answers = {line["id"]: str(line["answer"]) for line in lines}
        if len(answers) != len(lines):
            raise ValueError("a sentence has two answers")
        seconds = sorted(float(line["seconds"]) for line in lines if "seconds" in line)
        if seconds:
            print(f"Middle answer time: {seconds[len(seconds) // 2]:.1f} seconds")
    print(json.dumps(score(load_rows(Path(args.test)), answers), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
