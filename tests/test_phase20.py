"""Tests for Phase 20: guardian waste/settings checks, habits, weekly top 3, architect."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest

from cloudspartanx.architect import SETUPS, recommend_setup
from cloudspartanx.cli import main
from cloudspartanx.guardian import detect_habits, run_guardian_checks, weekly_top_three


def test_guardian_checks_problem_clean_unknown() -> None:
    snap_problem = {
        "coverage": {
            "ec2:volumes": "complete",
            "ec2:addresses": "complete",
            "ec2:instances": "complete",
            "ec2:nat_gateways": "complete",
            "elbv2:target_groups": "complete",
        },
        "resources": [
            {
                "key": "vol:1",
                "service": "ec2",
                "resource_type": "volume",
                "aws_id": "vol-1",
                "attributes": {"size": 20, "attached_instance_ids": []},
            },
            {
                "key": "eip:1",
                "service": "ec2",
                "resource_type": "eip",
                "aws_id": "eipalloc-1",
                "attributes": {},
            },
            {
                "key": "i:1",
                "service": "ec2",
                "resource_type": "instance",
                "aws_id": "i-1",
                "attributes": {"instance_type": "t2.micro", "state": "running", "vpc_id": "vpc-1"},
            },
        ],
    }
    res = run_guardian_checks(snap_problem)
    ids = {f["check_id"] for f in res["findings"]}
    assert "WASTE_UNATTACHED_VOLUME" in ids
    assert "WASTE_UNUSED_EIP" in ids
    assert "SETTINGS_OLD_INSTANCE_TYPE" in ids
    assert "SETTINGS_MISSING_OWNER_TAG" in ids
    assert res["not_checked"] == []

    # Missing coverage produces not_checked (never clean!)
    res_missing = run_guardian_checks({"coverage": {}, "resources": []})
    assert len(res_missing["not_checked"]) == 7


def test_habits_and_weekly_never_hides_public_datastore() -> None:
    assert detect_habits([1, 1], resource_id="i-1")["status"] == "not enough data"
    assert detect_habits([0, 0, 0, 0], resource_id="i-1")["habits"] == []
    h = detect_habits([1, 1, 0, 1], resource_id="i-1")
    assert h["habits"][0]["habit"] == "left_on_weekends"

    items = [
        {"check_id": "RDS_PUBLICLY_ACCESSIBLE", "severity": "High", "resource_key": "db:1"},
        {"check_id": "WASTE_UNUSED_EIP", "severity": "Low", "resource_key": "e:1"},
        {"check_id": "WASTE_UNATTACHED_VOLUME", "severity": "Low", "resource_key": "v:1"},
        {"check_id": "SETTINGS_OLD_INSTANCE_TYPE", "severity": "Low", "resource_key": "i:1"},
        {"check_id": "SETTINGS_MISSING_OWNER_TAG", "severity": "Medium", "resource_key": "i:2"},
    ]
    w = weekly_top_three(items, shown_counts={"i:2": 3})
    assert [x["check_id"] for x in w["immediate"]] == ["RDS_PUBLICLY_ACCESSIBLE"]
    assert len(w["top_three"]) == 3
    assert w["remaining_count"] == 1
    # Shown 3 times sinks below unshown Low items.
    assert w["remaining"][0]["resource_key"] == "i:2"


def test_architect_picks_asks_budget_and_no_match() -> None:
    assert len(SETUPS) == 12
    assert recommend_setup()["status"] == "needs_info"
    assert recommend_setup(kind="quantum-toaster", budget_usd=Decimal("50"))["status"] == "no_match"

    static = recommend_setup(kind="static", budget_usd=Decimal("10"), region="us-east-1")
    assert static["setup_id"] == "static-site"
    assert static["uses_k8s"] is False and static["uses_lb"] is False

    too_small = recommend_setup(
        kind="web", needs_db=True, ha=True, budget_usd=Decimal("10"), region="us-east-1"
    )
    assert too_small["status"] == "over_budget"
    assert too_small["over_budget"] is True
    assert too_small["setup_id"] == "ha-web-app"


def test_cli_guardian_and_architect(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    snap_file = tmp_path / "snap.json"
    snap_file.write_text(json.dumps({"coverage": {}, "resources": []}), encoding="utf-8")
    assert main(["guardian", "--snapshot", str(snap_file)]) == 0
    g_out = json.loads(capsys.readouterr().out)
    assert len(g_out["not_checked"]) == 7

    assert main(["architect", "--kind", "static", "--budget", "15", "--region", "us-east-1"]) == 0
    a_out = json.loads(capsys.readouterr().out)
    assert a_out["setup_id"] == "static-site"
