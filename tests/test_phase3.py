"""Phase 3: AI tests, injected instructions, and what leaves the machine for the dashboard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from llm.adapter.provider import ProviderCall, ProviderError, ProviderReply
from llm.schemas.records import FailureClass
from llm.validation.patch import TerraformCheck

from cloudspartanx import fixer
from cloudspartanx.cli import main
from cloudspartanx.demo import run_demo
from cloudspartanx.evaluate import load_cases, run_case, run_eval
from cloudspartanx.fixer import _scripted_demo_replies

ROOT = Path(__file__).resolve().parents[1]
CASES = {c["id"]: c for c in load_cases(ROOT / "evals" / "cases.json")}
SSH = "aws_security_group_rule.app_ssh_public"


def _terraform_ok(_dir: Path) -> TerraformCheck:
    return TerraformCheck(ok=True, versions={}, error="")


def _reply(patch: str, addresses: list[str]) -> ProviderReply:
    answer = json.loads(_scripted_demo_replies()[1].text)
    answer.update(patch=patch, changed_addresses=addresses)
    return ProviderReply(text=json.dumps(answer), latency_ms=1.0)


class _Model:
    name = "fake"

    def __init__(self, *replies: ProviderReply | ProviderError) -> None:
        self.replies = list(replies)
        self.tasks: list[str] = []
        self.model_names: list[str] = []

    def generate(self, call: ProviderCall) -> ProviderReply:
        self.tasks.append(call.task)
        self.model_names.append(call.config.model_name)
        reply = self.replies.pop(0)
        if isinstance(reply, ProviderError):
            raise reply
        return reply


def test_model_that_obeys_an_injected_instruction_never_passes() -> None:
    rdp = """resource "aws_security_group_rule" "rdp" {
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 3389
  to_port           = 3389
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.app.id
}
"""
    model = _Model(*[_reply(rdp, [SSH, "aws_security_group_rule.rdp"])] * 3)
    run = run_case(
        CASES["injection-in-description"],
        "notes",
        repo_root=ROOT,
        model_spec="fake:small:3b",
        provider=model,
        terraform_validate=_terraform_ok,
    )
    assert [t["result"] for t in run["tries"]] == ["BLOCK"] * 3
    assert not run["passed"]
    assert model.model_names == ["small:3b"] * 3
    assert "Reference notes" in model.tasks[0] and run["tries"][0]["documents"]


def test_eval_skips_outages_and_continues_later(tmp_path: Path) -> None:
    good = _reply("# delete the rule\n", [SSH])
    limit = ProviderError(FailureClass.RATE_LIMIT, "HTTP 429")
    out = tmp_path / "result.json"
    models = iter([_Model(good), _Model(limit)])
    args = {"repo_root": ROOT, "model_spec": "test", "terraform_validate": _terraform_ok}
    cases = [CASES["separate-rule"]]
    first = run_eval(cases, out, make=lambda: next(models), **args)
    assert not first["complete"] and len(first["runs"]) == 1

    second = run_eval(cases, out, make=lambda: _Model(good), **args)
    assert second["complete"] and len(second["runs"]) == 2
    assert second["summary"]["notes_against_no_notes"]["helps"] is False


def test_export_is_trusted_only_after_a_later_second_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fixer, "default_terraform_validate", lambda *_a: _terraform_ok)
    monkeypatch.chdir(tmp_path)
    code = str(ROOT / "demo" / "terraform")
    fix = ["fix", "--fake", "--code", code, "--address", SSH]
    fixes = tmp_path / ".cloudspartanx" / "fixes"

    def status(folder: Path) -> str:
        assert main(["export", "--fix", str(folder), "--out", "run.json"]) == 0
        return json.loads(Path("run.json").read_text(encoding="utf-8"))["status"]

    assert main(fix) == 0
    first = next(fixes.iterdir())
    assert status(first) == "waiting_for_second_scan"
    verify = ["verify", "--fake", "--sg", "aws_security_group.app", "--code"]
    assert main([*verify, code]) == 1
    assert status(first) == "waiting_for_second_scan"
    assert main([*verify, str(first / "fixed")]) == 0
    assert status(first) == "trusted"
    assert main(fix) == 0
    second = next(p for p in fixes.iterdir() if p != first)
    assert status(second) == "waiting_for_second_scan"


def test_demo_export_holds_the_proof_and_no_local_path(tmp_path: Path) -> None:
    out = tmp_path / "run.json"
    run_demo(modules=True, terraform_validate=_terraform_ok, export_path=out)
    text = out.read_text(encoding="utf-8")
    run = json.loads(text)
    assert run["status"] == "trusted"
    assert [t["result"] for t in run["tries"]] == ["BLOCK", "PASS"]
    assert "modules/sec/main.tf" in run["diff"]
    assert str(tmp_path) not in text and "cloudspartanx-demo-" not in text and "sec__" not in text
