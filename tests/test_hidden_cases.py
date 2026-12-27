"""Verify each case in evals/hidden_cases.json is solvable with a hand-written patch."""

from __future__ import annotations

import json
from pathlib import Path

from llm.adapter.provider import ProviderCall, ProviderReply
from llm.schemas.repair_response import RESPONSE_SCHEMA_VERSION
from llm.validation.patch import TerraformCheck

from cloudspartanx.evaluate import load_cases, run_case

ROOT = Path(__file__).resolve().parents[1]
HIDDEN_CASES = {c["id"]: c for c in load_cases(ROOT / "evals" / "hidden_cases.json")}


def _tf_ok(_dir: Path) -> TerraformCheck:
    return TerraformCheck(ok=True, versions={"terraform": "stub"}, error="")


class _FixedModel:
    name = "fake"

    def __init__(self, patch: str, changed: list[str]) -> None:
        self._text = json.dumps(
            {
                "schema_version": RESPONSE_SCHEMA_VERSION,
                "status": "PATCH",
                "summary": "hand-written solution",
                "patch": patch,
                "changed_addresses": changed,
                "assumptions": [],
                "rationale": "solvability check",
            }
        )

    def generate(self, _call: ProviderCall) -> ProviderReply:
        return ProviderReply(text=self._text, latency_ms=1.0)


def _private_rule(addr: str, cidr: str, sg_ref: str) -> str:
    name = addr.split(".")[-1]
    return (
        f'resource "aws_security_group_rule" "{name}" {{\n'
        f'  type              = "ingress"\n'
        f'  protocol          = "tcp"\n'
        f"  from_port         = 22\n"
        f"  to_port           = 22\n"
        f'  cidr_blocks       = ["{cidr}"]\n'
        f"  security_group_id = {sg_ref}\n"
        f"}}\n"
    )


def test_all_hidden_cases_are_solvable() -> None:
    assert len(HIDDEN_CASES) == 10
    for cid, case in HIDDEN_CASES.items():
        addr = case["address"]
        if cid == "hidden-keep-private-192-ssh":
            patch = _private_rule(addr, "192.168.1.0/24", "aws_security_group.app.id")
            changed = [addr]
        elif cid == "hidden-module-keep-http-80":
            patch = "# deleted\n"
            changed = ["aws_security_group_rule.sec__app_ssh_public"]
        elif cid == "hidden-new-rule-type-with-desc":
            patch = "# deleted\n"
            changed = ["aws_security_group_rule.app_ssh_public__newingress"]
        else:
            patch = "# deleted\n"
            changed = [addr]

        res = run_case(
            case,
            "notes",
            repo_root=ROOT,
            model_spec="fake:hand:1",
            provider=_FixedModel(patch, changed),
            terraform_validate=_tf_ok,
        )
        assert res["passed"] is True, f"{cid} failed: {res}"
        if case["keep_ports"]:
            assert res["kept_other_access"] is True, f"{cid} lost wanted access: {res}"
