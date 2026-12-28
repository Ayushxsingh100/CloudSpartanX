"""Regression tests from the second-look audit of Phases 7 to 10."""

from __future__ import annotations

from datetime import UTC, datetime

from cloudspartanx.dep_graph import build_graph, compute_impact
from cloudspartanx.guard_eval import evaluate_guard_policy

_T0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)


def test_second_look_unknown_resource_and_not_asked_read_never_say_none() -> None:
    snap = {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": _T0.isoformat(),
        "account_hash": "a" * 64,
        "account_last4": "9012",
        "region": "us-east-1",
        "coverage": {"ec2:instances": "not_asked"},
        "resources": [],
        "not_checked": [],
    }
    graph = build_graph(snap)
    impact = compute_impact(graph, "aws:missing:key", snapshot=snap, now=_T0)
    assert impact["impact_level"] == "unknown"
    assert impact["complete"] is False
    assert any("not found" in r for r in impact["incomplete_reasons"])
    assert any("incomplete reads: ec2:instances" in r for r in impact["incomplete_reasons"])


def test_second_look_guard_ingress_missing_ports_fails_closed() -> None:
    policy = {
        "name": "no-open-22",
        "resource": "aws.security-group",
        "filters": [{"type": "ingress", "Ports": [22], "Cidr": "0.0.0.0/0"}],
    }
    sg = {"IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
    res = evaluate_guard_policy(policy, [sg], now=_T0)
    assert res["status"] == "breach"
