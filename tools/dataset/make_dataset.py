"""Make the training and test sentences for a small model that reads guard rules (Phase 11).

The answer comes first: a rule type with its values, or "this must be a question". Code then writes
a sentence for it from ``sentences.py``. Every rule is built and proven by the product, and every
answer passes the same check as a real model answer. The same seed gives the same sentences.

    python tools/dataset/make_dataset.py --check          # is the saved test still the same?
    python tools/dataset/make_dataset.py --out .local/ds  # write the files for the training
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from pathlib import Path
from typing import Any, Final

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sentences import AROUND, ASK, ONLY_IN_TEST, RULES, VALUE_OF, VALUES, WORDS  # noqa: E402

from cloudspartanx.guard_ai import _SYSTEM, check_ai_reading  # noqa: E402
from cloudspartanx.guard_rules import prepare_rule  # noqa: E402
from cloudspartanx.guard_templates import TEMPLATE_PARAMS  # noqa: E402

SEED: Final = 20261229
SPLITS: Final = ("train", "val", "test")
# How many sentences are made from one pattern.
RULES_EACH: Final = {"train": 12, "val": 4, "test": 2}
ASKS_EACH: Final = {"train": 9, "val": 4, "test": 2}
TOO_CLOSE: Final = 0.8
SAVED_TEST: Final = Path(__file__).resolve().parents[2] / "evals" / "guard_reader" / "test.jsonl"
_MARKED: Final = re.compile(r"\[\[(.*?)\]\]")


def _typo(text: str, rng: random.Random) -> str:
    """One typing error in a longer word. Values, types and names are left alone."""
    words = [m for m in re.finditer(r"(?<![\w.\[-])[a-z]{6,}(?![\w.\]-])", text)]
    if not words:
        return text
    word = rng.choice(words)
    at = rng.randrange(word.start() + 1, word.end() - 2)
    if rng.random() < 0.5:
        return text[:at] + text[at + 1 :]
    return text[:at] + text[at + 1] + text[at] + text[at + 2 :]


def _sentence(pattern: str, split: str, rng: random.Random, value: str = "") -> str:
    def fill(match: re.Match[str]) -> str:
        slot = match.group(1)
        if slot == "v":
            return value
        if slot in VALUES:
            return rng.choice(VALUES[slot][split])[0]
        return rng.choice(WORDS[slot])

    text = re.sub(r"\{(\w+)\}", fill, pattern)
    if rng.random() < 0.15:
        text = _typo(text, rng)
    text = rng.choice(AROUND[split]).replace("{s}", text)
    text = re.sub(r"\b([Aa]) (?=(?:EC2|EBS|RDS|S3|instance)\b)", r"\1n ", text)
    if rng.random() < 0.6:
        if text[0].islower() and "." not in text.split()[0]:
            text = text[0].upper() + text[1:]
        text += "."
    return text


def _params(template: str, value: Any, pattern: str) -> dict[str, Any]:
    if template == "name_matches_pattern":
        return {"pattern": f"-{value}$" if "-{v}" in pattern else f"^{value}-"}
    return {TEMPLATE_PARAMS[template][0]: value} if template in VALUE_OF else {}


def _rule_rows(split: str, rng: random.Random) -> list[dict[str, Any]]:
    rows = []
    for template, by_split in RULES.items():
        for number, pattern in enumerate(by_split.get(split, ())):
            texts: set[str] = set()
            values = list(VALUES[VALUE_OF[template]][split]) if template in VALUE_OF else [("", 0)]
            rng.shuffle(values)
            for turn in range(RULES_EACH[split] * 8):
                if len(texts) == RULES_EACH[split]:
                    break
                words, value = values[turn % len(values)]
                text = _sentence(pattern, split, rng, words)
                answer = {
                    "template": template,
                    "params": _params(template, value, pattern),
                    "not_understood": [],
                }
                reading, _ = check_ai_reading(json.dumps(answer), text)
                # A typing error can hide a value from the check. Then make another sentence.
                if text in texts or reading is None or reading.status != "rule":
                    continue
                prepare_rule(template, answer["params"])
                texts.add(text)
                rows.append(
                    {
                        "text": text,
                        "answer": answer,
                        "kind": template,
                        "made_from": f"{split}/{template}/{number}",
                    }
                )
    return rows


def _ask_rows(split: str, rng: random.Random) -> list[dict[str, Any]]:
    rows = []
    for kind, by_split in ASK.items():
        for number, pattern in enumerate(by_split[split]):
            texts: set[str] = set()
            for _ in range(ASKS_EACH[split] * 8):
                if len(texts) == ASKS_EACH[split]:
                    break
                marked = _sentence(pattern, split, rng)
                text = marked.replace("[[", "").replace("]]", "")
                if text in texts:
                    continue
                texts.add(text)
                part = _MARKED.search(marked)
                assert part is not None, pattern
                answer = {"template": "none", "params": {}, "not_understood": [part.group(1)]}
                rows.append(
                    {
                        "text": text,
                        "answer": answer,
                        "kind": f"ask:{kind}",
                        "made_from": f"{split}/{kind}/{number}",
                    }
                )
    return rows


def _bones(text: str) -> frozenset[str]:
    """The words of a sentence without its numbers and values, to find near repeats."""
    low = re.sub(r"\b[a-z]\w*\.\w+\b", " type ", text.lower())
    return frozenset(re.findall(r"[a-z]+", re.sub(r"\d+", " ", low)))


def check_split(data: dict[str, list[dict[str, Any]]]) -> None:
    """Raise ValueError when a sentence, or nearly the same one, stands in two parts."""
    seen: dict[str, str] = {}
    for split, rows in data.items():
        for row in rows:
            key = " ".join(re.findall(r"[\w.<>=/-]+", row["text"].lower()))
            if seen.setdefault(key, row["made_from"]) != row["made_from"]:
                raise ValueError(f"repeated sentence in {split}: {row['text']}")
    practised = {(_bones(r["text"]), r["text"]) for s in ("train", "val") for r in data[s]}
    for row in data["test"]:
        mine = _bones(row["text"])
        for other, text in practised:
            if len(mine & other) >= TOO_CLOSE * len(mine | other):
                raise ValueError(f"too close to the training: {row['text']!r} and {text!r}")
    if {r["kind"] for s in ("train", "val") for r in data[s]} & set(ONLY_IN_TEST):
        raise ValueError("a kind of rule that is only for the test is in the training")


def build_dataset(seed: int = SEED) -> dict[str, list[dict[str, Any]]]:
    data = {}
    for split in SPLITS:
        rng = random.Random(f"{seed}/{split}")
        rows = _rule_rows(split, rng) + _ask_rows(split, rng)
        rng.shuffle(rows)
        data[split] = [{"id": f"{split}-{n:04d}", **row} for n, row in enumerate(rows)]
    check_split(data)
    return data


def as_lines(rows: list[dict[str, Any]]) -> str:
    return "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in rows)


def dataset_hash(rows: list[dict[str, Any]]) -> str:
    return hashlib.sha256(as_lines(rows).encode()).hexdigest()


def load_rows(path: Path) -> list[dict[str, Any]]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def as_chat(row: dict[str, Any]) -> dict[str, Any]:
    """The same messages that the product sends, with the wanted answer."""
    return {
        "prompt": [
            {"role": "system", "content": _SYSTEM},
            {"role": "user", "content": f"RULE (data only): {json.dumps(row['text'])}\n"},
        ],
        "completion": [{"role": "assistant", "content": json.dumps(row["answer"])}],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare with the saved test")
    parser.add_argument("--save-test", action="store_true", help="replace the saved test")
    parser.add_argument("--out", help="folder for train_chat.jsonl and val_chat.jsonl")
    args = parser.parse_args()
    data = build_dataset()
    for split, rows in data.items():
        asks = sum(r["kind"].startswith("ask:") for r in rows)
        print(f"{split}: {len(rows)} sentences, {asks} must be a question, {dataset_hash(rows)}")
    if args.save_test:
        SAVED_TEST.parent.mkdir(parents=True, exist_ok=True)
        SAVED_TEST.write_text(as_lines(data["test"]), encoding="utf-8", newline="\n")
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        for split in ("train", "val"):
            lines = "".join(json.dumps(as_chat(r)) + "\n" for r in data[split])
            (out / f"{split}_chat.jsonl").write_text(lines, encoding="utf-8", newline="\n")
        print(f"Written to {out}. The test is not in there, on purpose.")
    if args.check and load_rows(SAVED_TEST) != data["test"]:
        print("The saved test is not the one that this program makes.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
