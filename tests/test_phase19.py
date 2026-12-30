"""Tests for Phase 19: Decimal money guard, forecast, exact bill diff, emergency, CE guard."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from cloudspartanx.aws_session import (
    READ_ONLY_OPERATIONS,
    ReadOnlyViolationError,
    create_read_only_session,
)
from cloudspartanx.cli import main
from cloudspartanx.money import (
    BillLine,
    compute_history_cost,
    convert_currency,
    cost_today,
    emergency_view,
    explain_bill_change,
    fetch_cost_explorer_bill,
    forecast_month,
    load_region_prices,
    whatif_hours,
)

_PRICES = {
    "fetched_at": "2026-12-01",
    "ec2_hourly_usd": {"t3.micro": "0.0104", "t3.large": "0.0832"},
    "ebs_gb_month_usd": {"gp3": "0.08"},
}


def test_hand_calculated_month_and_unknown_price() -> None:
    snap = {
        "region": "us-east-1",
        "resources": [
            {
                "key": "ec2:1",
                "service": "ec2",
                "resource_type": "instance",
                "aws_id": "i-0123456789abcdef0",
                "name": "web",
                "attributes": {"instance_type": "t3.micro", "state": "running"},
            },
            {
                "key": "ec2:2",
                "service": "ec2",
                "resource_type": "instance",
                "aws_id": "i-0123456789abcdef1",
                "name": "stopped-box",
                "attributes": {"instance_type": "t3.large", "state": "stopped"},
            },
            {
                "key": "ec2:3",
                "service": "ec2",
                "resource_type": "instance",
                "aws_id": "i-0123456789abcdef2",
                "name": "mystery",
                "attributes": {"instance_type": "z9.super", "state": "running"},
            },
        ],
    }
    res = cost_today(snap, price_data=_PRICES)
    # 0.0104 * 730 = 7.592 -> 7.59; stopped box = 0; mystery is unknown (never 0!)
    assert res["monthly_usd"] == "7.59"
    assert res["at_least"] is True
    assert res["unknown_items"] == ["ec2:3"]
    assert res["monthly_label"] == "at least $7.59/month"
    assert load_region_prices("nonexistent-region-9") is None


def test_200_random_histories_why_sum_is_exact() -> None:
    rng = random.Random(42)
    for _ in range(200):
        old_lines: list[BillLine] = []
        new_lines: list[BillLine] = []
        for i in range(rng.randint(1, 8)):
            key = f"r-{i}"
            mode = rng.choice(["keep", "new", "gone", "resize", "price"])
            h_old = Decimal(rng.randint(1, 730))
            p_old = Decimal(rng.choice(["0.01", "0.05", "0.10", "0.25"]))
            if mode == "new":
                new_lines.append(BillLine(key, h_old, p_old, "t3.micro", "v1"))
            elif mode == "gone":
                old_lines.append(BillLine(key, h_old, p_old, "t3.micro", "v1"))
            elif mode == "resize":
                old_lines.append(BillLine(key, h_old, p_old, "t3.micro", "v1"))
                new_lines.append(BillLine(key, h_old, p_old * 2, "t3.large", "v1"))
            elif mode == "price":
                old_lines.append(BillLine(key, h_old, p_old, "t3.micro", "v1"))
                new_lines.append(BillLine(key, h_old, p_old + Decimal("0.01"), "t3.micro", "v2"))
            else:
                old_lines.append(BillLine(key, h_old, p_old, "t3.micro", "v1"))
                new_lines.append(
                    BillLine(key, Decimal(rng.randint(1, 730)), p_old, "t3.micro", "v1")
                )
        res = explain_bill_change(old_lines, new_lines)
        parts_sum = sum((Decimal(v) for v in res["parts"].values()), Decimal("0"))
        assert parts_sum + Decimal(res["not_explained_usd"]) == Decimal(res["total_delta_usd"])


def test_history_gap_and_budget_zero() -> None:
    t0 = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    hist = compute_history_cost(
        [
            (t0, True, Decimal("1.00")),
            (t0 + timedelta(minutes=15), True, Decimal("1.00")),
            (t0 + timedelta(hours=2), True, Decimal("1.00")),  # > 3*15m gap = unknown!
        ]
    )
    assert hist["known_cost_usd"] == "0.25"
    assert hist["unknown_hours"] == "1.75"
    assert hist["at_least"] is True

    short = forecast_month(
        [Decimal("5"), Decimal("6")], spent_so_far_usd=Decimal("10"), days_remaining=20
    )
    assert short["status"] == "not enough data"

    zero_b = forecast_month(
        [Decimal("1"), Decimal("2"), Decimal("3")],
        spent_so_far_usd=Decimal("5"),
        days_remaining=10,
        budget_usd=Decimal("0"),
    )
    assert zero_b["over_budget"] is True
    assert zero_b["daily_spike_over_20pct"] is True

    conv = convert_currency(Decimal("10.00"), Decimal("84.0"), "2026-12-01")
    assert conv["amount"] == "840.00"


def test_emergency_view_dangerous_name_and_production_protection() -> None:
    snap = {
        "region": "us-east-1",
        "resources": [
            {
                "key": "ec2:evil",
                "service": "ec2",
                "resource_type": "instance",
                "aws_id": "i-1234; rm -rf /",
                "name": "evil",
                "attributes": {"instance_type": "t3.large", "state": "running"},
            },
            {
                "key": "ec2:prod",
                "service": "ec2",
                "resource_type": "instance",
                "aws_id": "i-0123456789abcdef0",
                "name": "prod",
                "tags": {"Environment": "production"},
                "attributes": {"instance_type": "t3.large", "state": "running"},
            },
            {
                "key": "ec2:dev",
                "service": "ec2",
                "resource_type": "instance",
                "aws_id": "i-0abcdef0123456789",
                "name": "dev",
                "attributes": {"instance_type": "t3.micro", "state": "running"},
            },
        ],
    }
    ev = emergency_view(
        snap, spent_usd=Decimal("50"), budget_usd=Decimal("100"), price_data=_PRICES
    )
    by_key = {r["key"]: r for r in ev["resources"]}
    assert by_key["ec2:evil"]["stop_command"] is None
    assert by_key["ec2:prod"]["stop_command"] is None
    assert by_key["ec2:prod"]["safety_note"] == "check first"
    assert by_key["ec2:dev"]["stop_command"] == (
        "aws ec2 stop-instances --region us-east-1 --instance-ids i-0abcdef0123456789"
    )


def test_cost_explorer_refused_by_guard_and_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "ce:GetCostAndUsage" not in READ_ONLY_OPERATIONS
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    sess = create_read_only_session(region="us-east-1")
    ce = sess.client("ce")
    with pytest.raises(ReadOnlyViolationError):
        ce.get_cost_and_usage(
            TimePeriod={"Start": "2026-11-01", "End": "2026-12-01"},
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
        )

    class _FakeCeSession:
        def client(self, service: str) -> Any:
            assert service == "ce"

            class _C:
                def get_cost_and_usage(self, **_k: Any) -> dict[str, Any]:
                    return {
                        "ResultsByTime": [
                            {"Total": {"UnblendedCost": {"Amount": "12.34", "Unit": "USD"}}}
                        ]
                    }

            return _C()

    with pytest.raises(PermissionError):
        fetch_cost_explorer_bill(
            _FakeCeSession(),
            use_cost_explorer=False,
            start_date="2026-11-01",
            end_date="2026-12-01",
        )
    bill = fetch_cost_explorer_bill(
        _FakeCeSession(), use_cost_explorer=True, start_date="2026-11-01", end_date="2026-12-01"
    )
    assert bill["amount"] == "12.34"


def test_whatif_and_cli_money_today(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wf = whatif_hours([("i-1", Decimal("20"), Decimal("1.00"))], thresholds=(4, 12))
    assert wf[0]["estimated_saved_usd"] == "14.00"
    assert wf[1]["estimated_saved_usd"] == "6.00"

    snap_file = tmp_path / "snap.json"
    snap_file.write_text(
        json.dumps(
            {
                "region": "us-east-1",
                "resources": [
                    {
                        "key": "ec2:1",
                        "service": "ec2",
                        "resource_type": "instance",
                        "aws_id": "i-0123456789abcdef0",
                        "name": "web",
                        "attributes": {"instance_type": "t3.micro", "state": "running"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert main(["money", "today", "--snapshot", str(snap_file)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "note" in out and "list prices" in out["note"]
