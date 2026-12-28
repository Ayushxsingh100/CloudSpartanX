"""Tests for Phase 11: deterministic dataset maker, honest split, and model-free scorer."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

_DS_DIR = Path(__file__).resolve().parents[1] / "tools" / "dataset"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, _DS_DIR / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_dataset_deterministic_honest_split_and_sizes() -> None:
    maker = _load("make_dataset")
    s1 = maker.build_dataset(seed=20261228)
    s2 = maker.build_dataset(seed=20261228)
    assert maker.dataset_hash(s1["test"]) == maker.dataset_hash(s2["test"])
    assert len(s1["test"]) >= 200
    refused_q = [r for r in s1["test"] if r["label"] in ("refuse", "question")]
    assert len(refused_q) >= 40
    # Zero cross-split text leakage
    t_train = {r["text"].lower() for r in s1["train"]}
    t_test = {r["text"].lower() for r in s1["test"]}
    assert not (t_train & t_test)


def test_scorer_all_right_all_wrong_all_refused_and_broken() -> None:
    maker = _load("make_dataset")
    scorer = _load("score")
    gold = maker.build_dataset()["test"][:30]

    right = scorer.score_predictions(gold, gold)
    assert right["correct"] == len(gold)
    assert right["false_accept"] == 0
    assert right["weighted_error"] == 0

    all_refused = [{"text": r["text"], "label": "refuse"} for r in gold]
    ref = scorer.score_predictions(gold, all_refused)
    assert ref["false_accept"] == 0

    all_wrong = [
        {"text": r["text"], "label": "accept", "policy": {"name": "bad", "actions": ["stop"]}}
        for r in gold
    ]
    bad = scorer.score_predictions(gold, all_wrong)
    assert bad["false_accept"] == len(gold)
    assert bad["weighted_error"] == len(gold) * 5

    broken = scorer.score_predictions(gold, [])
    assert broken["invalid_json"] == len(gold)


def test_training_script_parses_without_running() -> None:
    trainer = _load("train_qlora")
    cfg = trainer.build_training_config()
    assert cfg["status"] == "prepared_not_run"
    assert cfg["seed"] == 20261228
