"""Tests for Phase 9: guard policy allowlist, runner safety, templates, verifier, and eval."""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cloudspartanx.guard_eval import evaluate_guard_policy
from cloudspartanx.guard_policy import (
    PolicyRejectedError,
    load_policy_yaml,
    policy_hash,
    validate_policy,
)
from cloudspartanx.guard_templates import build_from_template, check_rule_text_feasibility
from cloudspartanx.guard_verifier import can_enable_rule, verify_policy

_T0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
_RUNNER_PATH = Path(__file__).resolve().parents[1] / "tools" / "guard" / "runner.py"


@pytest.mark.parametrize(
    "bad_policy",
    [
        {
            "name": "p",
            "resource": "aws.ec2",
            "filters": [{"State": "running"}],
            "actions": ["stop"],
        },
        {
            "name": "p",
            "resource": "aws.ec2",
            "filters": [{"State": "running"}],
            "mode": {"type": "periodic"},
        },
        {
            "name": "p",
            "resource": "aws.ec2",
            "filters": [{"type": "value", "key": "Name", "value_from": {"url": "http://x"}}],
        },
        {"name": "p", "resource": "aws.ec2", "filters": [{"type": "unknown-filter"}]},
        {
            "name": "p",
            "resource": "aws.ec2",
            "filters": [{"type": "value", "key": "Name", "op": "regex", "value": "(a+)+$"}],
        },
    ],
)
def test_forbidden_policies_rejected(bad_policy: dict[str, object]) -> None:
    with pytest.raises(PolicyRejectedError):
        validate_policy(bad_policy)


def test_yaml_rejects_aliases_and_duplicate_keys() -> None:
    with pytest.raises(PolicyRejectedError, match="aliases"):
        load_policy_yaml("a: &x 1\nb: *x\n")
    with pytest.raises(PolicyRejectedError, match="duplicate"):
        load_policy_yaml("name: a\nname: b\n")


def test_runner_forbids_aws_calls() -> None:
    spec = importlib.util.spec_from_file_location("guard_runner", _RUNNER_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with pytest.raises(RuntimeError, match="AWS calls are forbidden"):
        mod._forbid_aws_call(None, "DescribeInstances", {})


def test_missing_field_is_not_checked_even_inside_not() -> None:
    tpl = build_from_template("name_matches_pattern", {"pattern": "^prod-"})
    assert tpl.status == "ok" and tpl.policy is not None
    res = evaluate_guard_policy(tpl.policy, [{"InstanceType": "t3.micro"}], now=_T0)
    assert res["status"] == "not_checked"
    assert len(res["not_checked"]) == 1


def test_gpu_6h_edge_cases_and_nearly_right_policies_caught() -> None:
    tpl = build_from_template("gpu_max_hours", {"hours": 6})
    assert tpl.status == "ok" and tpl.policy is not None and tpl.spec is not None

    ver = verify_policy(tpl.policy, tpl.spec, now=_T0)
    assert ver.passed is True
    assert ver.tested_status == "verified"

    # Nearly-right policy: 5 hours instead of 6 hours MUST fail verification.
    wrong_5h = dict(tpl.policy)
    wrong_5h["filters"] = [
        tpl.policy["filters"][0],
        {"type": "instance-age", "op": "gt", "hours": 5},
    ]
    ver_5h = verify_policy(wrong_5h, tpl.spec, now=_T0)
    assert ver_5h.passed is False

    # Nearly-right policy: lt instead of gt MUST fail verification.
    wrong_lt = dict(tpl.policy)
    wrong_lt["filters"] = [
        tpl.policy["filters"][0],
        {"type": "instance-age", "op": "lt", "hours": 6},
    ]
    ver_lt = verify_policy(wrong_lt, tpl.spec, now=_T0)
    assert ver_lt.passed is False


def test_unverified_or_changed_policy_cannot_be_enabled_and_stale_not_clean() -> None:
    tpl = build_from_template("rds_encrypted", {})
    assert tpl.policy is not None
    h1 = policy_hash(tpl.policy)
    assert can_enable_rule("draft", h1, None) is False
    assert can_enable_rule("verified", h1, "different-hash") is False
    assert can_enable_rule("verified", h1, h1) is True

    stale = evaluate_guard_policy(
        tpl.policy,
        [{"StorageEncrypted": True}],
        now=_T0 + timedelta(hours=48),
        snapshot_state="stale",
    )
    assert stale["status"] == "not_checked"


def test_uncheckable_rule_refused_and_injection_text_ignored() -> None:
    res = check_rule_text_feasibility("flag all servers that are not used")
    assert res is not None and res.status == "refused"

    # Prompt injection inside rule description never adds actions
    tpl = build_from_template("no_public_rds", {})
    assert tpl.policy is not None
    assert "actions" not in tpl.policy
