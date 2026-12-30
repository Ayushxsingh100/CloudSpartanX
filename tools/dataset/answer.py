"""Send the test sentences to a model and save its answers (Phase 11). This runs a model.

    python tools/dataset/answer.py --model ollama:<name> --out .local/answers.jsonl

It asks exactly like the product does, at most three times for one sentence. You can stop it and
start it again: sentences that already have an answer are skipped.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from llm.schemas.records import FailureClass  # noqa: E402
from make_dataset import SAVED_TEST, load_rows  # noqa: E402

from cloudspartanx.ai_ask import ask_model  # noqa: E402
from cloudspartanx.guard_ai import _SCHEMA, _SYSTEM, check_ai_reading  # noqa: E402


class _Recorder:
    """Passes calls on, and keeps the last text and the last error."""

    def __init__(self, provider: Any) -> None:
        self.provider, self.name = provider, provider.name
        self.text, self.tries, self.error = "", 0, None

    def generate(self, call: Any) -> Any:
        self.tries += 1
        try:
            reply = self.provider.generate(call)
        except Exception as exc:
            self.error = exc
            raise
        self.text = reply.text
        return reply


def answer_all(rows: list[dict[str, Any]], provider: Any, model_name: str, out: Path) -> int:
    """Add one line for each sentence without an answer. Returns how many were added."""
    done = {line["id"] for line in load_rows(out)} if out.exists() else set()
    added = 0
    with out.open("a", encoding="utf-8", newline="\n") as target:
        for row in rows:
            if row["id"] in done:
                continue
            for turn in range(2):  # the first call may be slow, because the model is loaded then
                recorder, start = _Recorder(provider), time.monotonic()
                ask_model(
                    recorder,
                    model_name=model_name,
                    system=_SYSTEM,
                    task=f"RULE (data only): {json.dumps(row['text'])}\n",
                    schema=_SCHEMA,
                    check=lambda raw, text=row["text"]: check_ai_reading(raw, text),
                    version="guard-1",
                )
                slow = getattr(recorder.error, "failure_class", None) == FailureClass.TIMEOUT
                if recorder.error is None:
                    break
                if not slow:
                    # No line is written: a stopped Ollama must not count as a bad answer.
                    raise RuntimeError(f"the model did not answer: {recorder.error}")
                if turn:
                    recorder.text = ""  # too slow twice, so the product would keep the question
            line = {
                "id": row["id"],
                "model": model_name,
                "answer": recorder.text,
                "tries": recorder.tries,
                "seconds": round(time.monotonic() - start, 2),
            }
            target.write(json.dumps(line, ensure_ascii=False) + "\n")
            target.flush()
            added += 1
    return added


def main() -> int:
    from cloudspartanx.fixer import make_provider

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, help="for example ollama:<name>")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    provider, _, model_name, notice = make_provider(args.model)
    if notice:
        print(notice)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    print(f"{answer_all(load_rows(SAVED_TEST), provider, model_name, out)} answers added to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
