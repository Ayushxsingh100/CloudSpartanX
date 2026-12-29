"""Phase 14 test: whole-product simulated release check and 1,000-resource speed check."""

from __future__ import annotations

import importlib.util
import time
from datetime import UTC, datetime
from pathlib import Path

from cloudspartanx.dep_graph import build_graph, compute_impact
from cloudspartanx.identity import make_account_ref
from cloudspartanx.scan import Inventory
from cloudspartanx.snapshot import build_snapshot, diff_snapshots


def test_whole_product_release_check_passes() -> None:
    path = Path(__file__).resolve().parents[1] / "tools" / "release_check.py"
    spec = importlib.util.spec_from_file_location("release_check", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    result = mod.run_release_check()
    assert result["all_ok"] is True, result


def test_speed_1000_resources_under_5_seconds() -> None:
    t0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    acct = make_account_ref("123456789012", key=b"bench-key")
    vpcs = tuple({"VpcId": f"vpc-{i}", "CidrBlock": "10.0.0.0/16"} for i in range(1000))
    inv = Inventory(vpcs=vpcs)

    start = time.monotonic()
    snap = build_snapshot(
        inv, account_ref=acct, region="us-east-1", coverage={"ec2:vpcs": "complete"}, captured_at=t0
    )
    diff = diff_snapshots(snap, snap, now=t0)
    graph = build_graph(snap)
    impact = compute_impact(graph, snap["resources"][0]["key"], snapshot=snap, now=t0)
    elapsed = time.monotonic() - start

    assert len(diff.unchanged) == 1000
    assert impact["impact_level"] == "unknown"  # only the networks were read
    assert elapsed < 5.0, f"too slow: {elapsed:.2f}s"
