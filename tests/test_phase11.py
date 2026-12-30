"""Tests for Phase 11: the sentences, the scorer and the training files. No model runs."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_DATASET = Path(__file__).resolve().parents[1] / "tools" / "dataset"
sys.path.insert(0, str(_DATASET))

import answer as answers_tool  # noqa: E402
import make_dataset as maker  # noqa: E402
import score as scorer  # noqa: E402
import train_qlora as trainer  # noqa: E402
from llm.adapter.provider import ProviderError  # noqa: E402
from llm.schemas.records import FailureClass  # noqa: E402
from sentences import ONLY_IN_TEST  # noqa: E402

from cloudspartanx.guard_ai import check_ai_reading  # noqa: E402
from cloudspartanx.guard_words import read_rule  # noqa: E402


@pytest.fixture(scope="module")
def data() -> dict:
    return maker.build_dataset()


def test_the_saved_test_is_the_one_that_the_seed_gives(data: dict) -> None:
    saved = maker.load_rows(maker.SAVED_TEST)
    assert saved == data["test"]
    assert maker.dataset_hash(saved) in (maker.SAVED_TEST.parent / "README.md").read_text("utf-8")
    asks = [r for r in saved if r["kind"].startswith("ask:")]
    assert len(saved) - len(asks) >= 200 and len(asks) >= 40


def test_a_repeat_between_training_and_test_is_an_error(data: dict) -> None:
    assert not {r["made_from"] for r in data["train"]} & {r["made_from"] for r in data["test"]}
    maker.check_split(data)
    near = {**data["train"][0], "text": data["test"][0]["text"] + " 5"}
    with pytest.raises(ValueError, match="too close|repeated"):
        maker.check_split({**data, "train": [*data["train"], near]})
    new_kind = {**data["train"][0], "kind": ONLY_IN_TEST[0], "text": "zebra quilt"}
    with pytest.raises(ValueError, match="only for the test"):
        maker.check_split({**data, "train": [*data["train"], new_kind]})


def test_scorer_right_wrong_refused_and_broken(data: dict) -> None:
    rows = data["test"]
    rules = sum(r["answer"]["template"] != "none" for r in rows)

    def model(texts: dict[str, str]) -> dict:
        return scorer.score(rows, texts)["model"]

    right = model({r["id"]: json.dumps(r["answer"]) for r in rows})
    assert right["points"] == len(rows) and right["wrong_rule"] == 0
    ask = json.dumps({"template": "none", "params": {}, "not_understood": ["all"]})
    refused = model({r["id"]: ask for r in rows})
    assert (refused["points"], refused["missed_rule"]) == (len(rows) - rules, rules)
    wrong_answer = {"template": "s3_block_public", "params": {}, "not_understood": []}
    other = [r for r in rows if r["kind"] != "s3_block_public"]
    wrong = scorer.score(other, {r["id"]: json.dumps(wrong_answer) for r in other})["model"]
    assert wrong["wrong_rule"] == len(other) and wrong["points"] == -5 * len(other)
    broken = model({r["id"]: "I think so" for r in rows[:9]})
    assert broken["broken"] == len(rows) and broken["points"] == 0
    with pytest.raises(ValueError, match="not in the test"):
        scorer.score(rows, {"test-9999": ask})


def test_answers_are_saved_once_and_a_stopped_model_is_no_bad_answer(
    data: dict, tmp_path: Path
) -> None:
    rows, out = data["test"][:3], tmp_path / "answers.jsonl"
    gold = {r["text"]: json.dumps(r["answer"]) for r in rows}
    calls = []

    def generate(call: object) -> SimpleNamespace:
        calls.append(call)
        if len(calls) == 3:
            raise ProviderError(FailureClass.TRANSIENT_ERROR, "stopped")
        text = json.loads(call.task.split("RULE (data only): ")[1].splitlines()[0])
        return SimpleNamespace(text=gold[text])

    provider = SimpleNamespace(name="fake", generate=generate)
    with pytest.raises(RuntimeError, match="did not answer"):
        answers_tool.answer_all(rows, provider, "m", out)
    assert answers_tool.answer_all(rows, provider, "m", out) == 1
    saved = {line["id"]: line["answer"] for line in maker.load_rows(out)}
    assert scorer.score(rows, saved)["model"]["points"] == 3

    def slow(_call: object) -> None:
        raise ProviderError(FailureClass.TIMEOUT, "slow")

    late = tmp_path / "late.jsonl"
    late_provider = SimpleNamespace(name="fake", generate=slow)
    assert answers_tool.answer_all(rows[:1], late_provider, "m", late) == 1
    assert maker.load_rows(late)[0]["answer"] == ""


def test_training_files_read_the_data(data: dict, tmp_path: Path) -> None:
    for split in ("train", "val"):
        lines = "".join(json.dumps(maker.as_chat(r)) + "\n" for r in data[split])
        (tmp_path / f"{split}_chat.jsonl").write_text(lines, encoding="utf-8")
    train_rows, val_rows, _ = trainer.load_data(tmp_path)
    assert (len(train_rows), len(val_rows)) == (len(data["train"]), len(data["val"]))
    notebook = json.loads((_DATASET / "train_qlora.ipynb").read_text(encoding="utf-8"))
    code = ["".join(c["source"]) for c in notebook["cells"] if c["cell_type"] == "code"]
    assert sum("train_qlora.py" in c for c in code) == 3
    assert all(not c["outputs"] for c in notebook["cells"] if c["cell_type"] == "code")


def test_values_that_the_reader_checks_against_the_sentence() -> None:
    def accepted(text: str, template: str, params: dict) -> bool:
        raw = json.dumps({"template": template, "params": params, "not_understood": []})
        reading = check_ai_reading(raw, text)[0]
        return reading is not None and reading.status == "rule"

    assert accepted("hide MySQL from the world", "no_open_port", {"port": 3306})
    assert not accepted("hide MySQL from the world", "no_open_port", {"port": 5432})
    week = "database backups must survive a week"
    assert accepted(week, "rds_min_backup_days", {"min_days": 7})
    assert not accepted(week, "rds_min_backup_days", {"min_days": 14})
    # The full stop at the end of a sentence is not a part of the name.
    dot = read_rule("Server names must start with team-a-.")
    assert dot.params == read_rule("Server names must start with team-a-").params
