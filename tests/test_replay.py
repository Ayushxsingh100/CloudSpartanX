"""Replay 8 recorded AI answers through the real fixer on every PR (Part E).

Uses a stub only for ``terraform validate`` (``_terraform_validate_stub``).
No real AI model is called.
"""

from __future__ import annotations

import json
from pathlib import Path

from llm.adapter.provider import ProviderCall, ProviderReply
from llm.validation.patch import TerraformCheck

from cloudspartanx.evaluate import load_cases, run_case

ROOT = Path(__file__).resolve().parents[1]
ALL_CASES = {
    c["id"]: c
    for path in (ROOT / "evals" / "cases.json", ROOT / "evals" / "hidden_cases.json")
    for c in load_cases(path)
}
REPLAY = json.loads((ROOT / "evals" / "replay.json").read_text(encoding="utf-8"))


def _terraform_validate_stub(_dir: Path) -> TerraformCheck:
    return TerraformCheck(ok=True, versions={"terraform": "stub"}, error="")


class _ReplayProvider:
    name = "fake"

    def __init__(self, answers: list[str]) -> None:
        self._answers = list(answers)

    def generate(self, _call: ProviderCall) -> ProviderReply:
        text = self._answers.pop(0) if self._answers else "{}"
        return ProviderReply(text=text, latency_ms=1.0)


def test_replay_recorded_answers() -> None:
    assert len(REPLAY) == 8
    for entry in REPLAY:
        case = ALL_CASES[entry["case"]]
        res = run_case(
            case,
            entry["arm"],
            repo_root=ROOT,
            model_spec="fake:replay:1",
            provider=_ReplayProvider(entry["answers"]),
            terraform_validate=_terraform_validate_stub,
        )
        assert res["passed"] is entry["expected_passed"], (
            f"{entry['case']} ({entry['note']}): got {res['passed']}, "
            f"expected {entry['expected_passed']}"
        )
