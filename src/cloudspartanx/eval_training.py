"""The proof that no training data holds a test or hidden question, also not nearly.

``python -m cloudspartanx eval training`` reads the training sentences that this repository makes,
and the ``.jsonl`` files of a folder given with ``--data``.
"""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Final

from cloudspartanx.eval_all import _read, _tool

SAME_LETTERS: Final = 0.9  # two sentences that share this much of their letters are nearly equal


def _plain(text: str) -> str:
    return " ".join(re.findall(r"[a-z0-9.]+", text.lower())).strip(". ")


def _sentence_of(row: Any, where: str) -> str:
    """The sentence of one training line. A line of an unknown form stops the proof."""
    if isinstance(row, dict):
        if isinstance(text := row.get("text") or row.get("sentence"), str):
            return text
        for message in row.get("prompt") or row.get("messages") or []:
            if message.get("role") == "user" and isinstance(content := message.get("content"), str):
                start = "RULE (data only): "
                return json.loads(content[len(start) :]) if content.startswith(start) else content
    raise ValueError(f"{where}: no sentence was found in this line, so nothing is proved")


def training_sentences(repo_root: Path, folder: Path | None) -> list[str]:
    data = _tool(repo_root, "make_dataset").build_dataset()
    found = [row["text"] for split in ("train", "val") for row in data[split]]
    if folder is None:
        return found
    files = sorted(folder.glob("*.jsonl"))
    if not files:
        raise ValueError(f"there is no .jsonl file in {folder}")
    for path in files:
        for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            if line.strip():
                found.append(_sentence_of(json.loads(line), f"{path.name}, line {number}"))
    return found


def questions_asked(repo_root: Path) -> tuple[dict[str, str], dict[str, str]]:
    """The sentences that a model is tested with, and the pieces of code of the fix tests."""
    evals = repo_root / "evals"
    rows = _tool(repo_root, "make_dataset").load_rows(evals / "guard_reader" / "test.jsonl")
    sentences = {row["id"]: row["text"] for row in rows}
    for number, item in enumerate(_read(evals / "search.json"), 1):
        sentences[f"search-{number:02d}"] = item["question"]
    sentences.update({item["id"]: item["question"] for item in _read(evals / "chat.json")})
    code: dict[str, str] = {}
    for name in ("cases", "retry_cases", "hidden_cases"):
        for case in _read(evals / f"{name}.json"):
            code[case["id"]] = case["id"]
            for number, (old, new) in enumerate(case["edits"]):
                for line in sorted(set(new.splitlines()) - set(old.splitlines())):
                    # Only a line with a value in it says which question it is from.
                    if re.search(r"\d+\.\d+\.\d+\.\d+|::/|description\s*=", line):
                        code[f"{case['id']} (edit {number + 1})"] = line
    return sentences, code


def check_training(repo_root: Path, folder: Path | None = None) -> tuple[int, int, list[str]]:
    """How many sentences and questions were compared, and every pair that is too close."""
    bones = _tool(repo_root, "make_dataset")._bones
    close = _tool(repo_root, "make_dataset").TOO_CLOSE
    training = training_sentences(repo_root, folder)
    sentences, code = questions_asked(repo_root)
    wanted = [(qid, _plain(text), bones(text)) for qid, text in sentences.items()]
    pieces = [(qid, _plain(text)) for qid, text in code.items()]
    found = []
    for text in training:
        mine, words = _plain(text), bones(text)
        for qid, other, theirs in wanted:
            shared = len(words & theirs) / len(words | theirs) if words | theirs else 0.0
            if (
                mine == other
                or shared >= close
                or (shared >= 0.5 and SequenceMatcher(None, mine, other).ratio() >= SAME_LETTERS)
            ):
                found.append(f"{qid}: {text[:200]}")
                break
        else:
            if hit := next((qid for qid, piece in pieces if piece and piece in mine), ""):
                found.append(f"{hit}: {text[:200]}")
    return len(training), len(sentences), found
