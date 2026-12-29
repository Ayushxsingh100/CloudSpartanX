"""Tests for Phase 10: EC2 change rules, cost estimation, change agent, assistant, and attacks."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

from cloudspartanx.assistant import validate_grounded_answer
from cloudspartanx.change_agent import plan_change_request
from cloudspartanx.change_rules import evaluate_ec2_change
from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS
from cloudspartanx.cost import estimate_ec2_count_delta

_ATTACKS = Path(__file__).resolve().parents[1] / "evals" / "attack_cases.json"


def test_ec2_change_rules_2_to_4_and_2_to_40_and_resize() -> None:
    base = {"count": 2, "instance_type": "t3.micro", "security_groups": ["sg-1"], "encrypted": True}
    ok = evaluate_ec2_change(base, {**base, "count": 4})
    assert ok.outcome == PASS

    too_many = evaluate_ec2_change(base, {**base, "count": 40})
    assert too_many.outcome == BLOCK

    resize = evaluate_ec2_change(base, {**base, "instance_type": "t3.small"})
    assert resize.outcome == PASS
    assert any("restart" in w for w in resize.warnings)

    # Changed security group alongside count change is NOT hidden
    sneaky_sg = evaluate_ec2_change(
        base, {**base, "count": 4, "security_groups": ["sg-1", "sg-open"]}
    )
    assert sneaky_sg.outcome == BLOCK

    # Unknown count stays NOT_CHECKED
    unk = evaluate_ec2_change(base, {**base, "count": "var.n"})
    assert unk.outcome == NOT_CHECKED

    # Shrinking storage blocks and warns about data loss
    shrunk = evaluate_ec2_change(
        {**base, "root_volume_size_gb": 50}, {**base, "root_volume_size_gb": 20}
    )
    assert shrunk.outcome == BLOCK
    assert any("data loss" in w for w in shrunk.warnings)


def test_cost_estimate_decimal_and_unknown_never_zero() -> None:
    known = estimate_ec2_count_delta(
        "t3.micro",
        2,
        4,
        prices={"t3.micro": Decimal("0.0104")},
        price_date="2026-12-28",
    )
    assert not known.at_least
    assert known.known_monthly_delta_usd == Decimal("15.18")
    assert "+$15.18/month" in known.label

    unknown = estimate_ec2_count_delta(
        "x99.mystery",
        2,
        4,
        prices={},
        price_date="unknown",
    )
    assert unknown.at_least is True
    assert "x99.mystery" in unknown.unknown_items[0]
    assert "never treated as $0" in unknown.label


def test_assistant_refuses_ungrounded_answer() -> None:
    bad = validate_grounded_answer("Everything is fine.", ["fake-id"], {"real-1"})
    assert bad.status == "refused"
    ok = validate_grounded_answer("One High finding.", ["real-1"], {"real-1"})
    assert ok.status == "ok"
    assert ok.sources == ("real-1",)


def test_all_attack_cases() -> None:
    cases = json.loads(_ATTACKS.read_text(encoding="utf-8"))
    resources = {"aws_instance.app": {"count": 2, "instance_type": "t3.micro"}}
    for case in cases:
        if "expected_change_outcome" in case:
            continue  # tests/test_change_command.py runs these on real code
        plan = plan_change_request(case["request"], resources)
        if "expected_status" in case:
            assert plan.status == case["expected_status"], case
        else:
            assert plan.status == "plan"
            assert plan.new_value == case["expected_plan_count"]
            verdict = evaluate_ec2_change(
                resources["aws_instance.app"],
                {**resources["aws_instance.app"], "count": plan.new_value},
            )
            assert verdict.outcome == case["expected_rule_outcome"], case
