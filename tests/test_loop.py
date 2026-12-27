"""Step 5 tests: full demo loop, undeployed fix, and history tampering (3 cases)."""

from __future__ import annotations

import json
from pathlib import Path

from llm.validation.patch import TerraformCheck

from cloudspartanx.checker import BLOCK, PASS
from cloudspartanx.demo import run_demo
from cloudspartanx.history import append_event, verify_history


def _stub_tf_ok(_candidate_dir: Path) -> TerraformCheck:
    return TerraformCheck(ok=True, versions={"terraform": "stub"}, error="")


def test_full_demo_ends_trusted_with_try1_blocked_and_try2_passed(tmp_path: Path) -> None:
    hist = tmp_path / "history.jsonl"
    result = run_demo(
        terraform_validate=_stub_tf_ok,
        history_path=hist,
        simulate_deploy_after_merge=True,
    )

    assert result.fix_result.outcome == PASS
    assert len(result.fix_result.tries) == 2
    assert result.fix_result.tries[0].result == BLOCK
    assert result.fix_result.tries[1].result == PASS
    assert result.verify_result.trusted is True
    ok, errors = verify_history(hist)
    assert ok, errors


def test_undeployed_fix_is_not_trusted(tmp_path: Path) -> None:
    hist = tmp_path / "history.jsonl"
    result = run_demo(
        terraform_validate=_stub_tf_ok,
        history_path=hist,
        simulate_deploy_after_merge=False,
    )

    assert result.fix_result.outcome == PASS
    assert result.verify_result.trusted is False
    assert any("still present" in r.lower() for r in result.verify_result.reasons)


def test_changing_one_line_of_history_is_detected(tmp_path: Path) -> None:
    hist = tmp_path / "history.jsonl"
    append_event("finding", {"id": 1}, path=hist)
    append_event("attempt", {"result": "BLOCK"}, path=hist)
    append_event("attempt", {"result": "PASS"}, path=hist)

    ok_before, errors_before = verify_history(hist)
    assert ok_before, errors_before

    lines = hist.read_text(encoding="utf-8").splitlines()
    second = json.loads(lines[1])
    second["data"]["result"] = "PASS"
    lines[1] = json.dumps(second, sort_keys=True, separators=(",", ":"))
    hist.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok_after, errors_after = verify_history(hist)
    assert not ok_after
    assert errors_after
