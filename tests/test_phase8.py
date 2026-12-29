"""Tests for Phase 8: dependency map (cloudspartanx-graph-1) and impact analysis."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cloudspartanx.cli import main as cli_main
from cloudspartanx.dep_graph import (
    GRAPH_SCHEMA,
    build_graph,
    compute_impact,
    subgraph_around,
)

_T0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
_ACCT = "a" * 64
_REG = "us-east-1"


def _k(svc: str, rtype: str, aws_id: str) -> str:
    reg = "global" if svc in ("s3", "iam") else _REG
    return f"aws:{_ACCT}:{reg}:{svc}:{rtype}:{aws_id}"


def _snap(
    resources: list[dict[str, Any]], *, coverage: dict[str, str] | None = None
) -> dict[str, Any]:
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": _T0.isoformat(),
        "account_hash": _ACCT,
        "account_last4": "9012",
        "region": _REG,
        "coverage": coverage
        or {
            "ec2:instances": "complete",
            "ec2:security_groups": "complete",
            "ec2:security_group_rules": "complete",
            "rds:db_instances": "complete",
            "lambda:functions": "complete",
        },
        "resources": resources,
        "not_checked": [],
    }


def _res(
    svc: str, rtype: str, aws_id: str, attrs: dict[str, Any], name: str = ""
) -> dict[str, Any]:
    return {
        "key": _k(svc, rtype, aws_id),
        "service": svc,
        "resource_type": rtype,
        "aws_id": aws_id,
        "region": "global" if svc in ("s3", "iam") else _REG,
        "name": name or aws_id,
        "read": f"{svc}:{rtype}s",
        "attributes": attrs,
    }


def test_scenario_1_shared_security_group() -> None:
    """Doc 07 scenario 1: change a security group used by both a server and a database."""
    snap = _snap(
        [
            _res("ec2", "security_group", "sg-shared", {"vpc_id": "vpc-1"}),
            _res("ec2", "instance", "i-app", {"security_group_ids": ["sg-shared"]}),
            _res("rds", "db_instance", "db-main", {"security_group_ids": ["sg-shared"]}),
        ]
    )
    graph = build_graph(snap)
    assert graph["schema"] == GRAPH_SCHEMA
    impact = compute_impact(graph, _k("ec2", "security_group", "sg-shared"), snapshot=snap, now=_T0)
    direct_keys = {d["key"] for d in impact["direct"]}
    assert direct_keys == {_k("ec2", "instance", "i-app"), _k("rds", "db_instance", "db-main")}
    # Load balancers are never read, so the answer is always a minimum.
    assert impact["impact_level"] == "at least limited"
    assert impact["complete"] is False
    assert "load balancers" in impact["not_covered"]
    assert impact["incomplete_reasons"] == []


def test_scenario_2_db_reached_through_sg() -> None:
    """Doc 07 scenario 2: change a database that servers reach through a security group rule."""
    snap = _snap(
        [
            _res("ec2", "security_group", "sg-app", {"vpc_id": "vpc-1"}),
            _res("ec2", "security_group", "sg-db", {"vpc_id": "vpc-1"}),
            _res(
                "ec2",
                "security_group_rule",
                "sgr-app-to-db",
                {"group_id": "sg-db", "referenced_group_id": "sg-app"},
            ),
            _res("ec2", "instance", "i-app", {"security_group_ids": ["sg-app"]}),
            _res("rds", "db_instance", "db-main", {"security_group_ids": ["sg-db"]}),
        ]
    )
    graph = build_graph(snap)
    # Reverse traversal from sg-db finds sgr-app-to-db and db-main directly,
    # and sg-app indirectly, then i-app indirectly.
    impact = compute_impact(graph, _k("ec2", "security_group", "sg-db"), snapshot=snap, now=_T0)
    found = {d["key"] for d in impact["direct"]} | {i["key"] for i in impact["indirect"]}
    assert _k("rds", "db_instance", "db-main") in found
    assert _k("ec2", "instance", "i-app") in found


def test_scenario_3_shared_iam_role() -> None:
    """Doc 07 scenario 3: change an IAM role shared by a server and a Lambda function."""
    snap = _snap(
        [
            _res("iam", "role", "role-shared", {}),
            _res("ec2", "instance", "i-app", {"iam_role": "role-shared"}),
            _res("lambda", "function", "fn-worker", {"iam_role": "role-shared"}),
        ]
    )
    graph = build_graph(snap)
    impact = compute_impact(graph, _k("iam", "role", "role-shared"), snapshot=snap, now=_T0)
    direct_keys = {d["key"] for d in impact["direct"]}
    assert direct_keys == {_k("ec2", "instance", "i-app"), _k("lambda", "function", "fn-worker")}
    assert impact["impact_level"] == "at least limited"


def test_scenario_4_incomplete_data_never_reports_none_or_limited() -> None:
    """Doc 07 scenario 4: partial/failed read or stale snapshot never says none/limited."""
    snap_partial = _snap(
        [_res("iam", "role", "role-shared", {})],
        coverage={"ec2:instances": "partial", "lambda:functions": "failed"},
    )
    graph = build_graph(snap_partial)
    impact = compute_impact(graph, _k("iam", "role", "role-shared"), snapshot=snap_partial, now=_T0)
    assert impact["impact_level"] == "unknown"
    assert impact["complete"] is False

    # Stale snapshot with 1 dependent -> "at least limited", never "limited"
    snap_stale = _snap(
        [
            _res("iam", "role", "role-shared", {}),
            _res("ec2", "instance", "i-app", {"iam_role": "role-shared"}),
        ]
    )
    impact_stale = compute_impact(
        graph=build_graph(snap_stale),
        resource_key=_k("iam", "role", "role-shared"),
        snapshot=snap_stale,
        now=_T0 + timedelta(hours=48),
    )
    assert impact_stale["impact_level"] == "at least limited"
    assert impact_stale["complete"] is False


def test_cycle_missing_node_conflict_and_limits() -> None:
    # Cycle: A -> B -> A via terraform edges
    snap = _snap([_res("ec2", "vpc", "vpc-1", {})])
    graph = build_graph(
        snap,
        tf_edges=[
            {"from": "n-a", "to": "n-b", "type": "depends_on", "source": "terraform"},
            {"from": "n-b", "to": "n-a", "type": "depends_on", "source": "terraform"},
            {
                "from": _k("ec2", "vpc", "vpc-1"),
                "to": "other-vpc",
                "type": "in_vpc",
                "source": "terraform",
            },
        ],
    )
    imp = compute_impact(graph, "n-a", snapshot=snap, now=_T0)
    assert len(imp["direct"]) == 1

    # Missing reference becomes unknown node, never dropped
    snap_missing = _snap([_res("ec2", "instance", "i-1", {"subnet_id": "subnet-missing"})])
    g_miss = build_graph(snap_missing)
    missing_nodes = [n for n in g_miss["nodes"] if n["kind"] == "unknown"]
    assert len(missing_nodes) == 1
    assert missing_nodes[0]["aws_id"] == "subnet-missing"

    # Conflict between AWS and Terraform is preserved and reported
    snap_conf = _snap([_res("ec2", "subnet", "subnet-1", {"vpc_id": "vpc-aws"})])
    g_conf = build_graph(
        snap_conf,
        tf_edges=[
            {
                "from": _k("ec2", "subnet", "subnet-1"),
                "to": _k("ec2", "vpc", "vpc-tf"),
                "type": "in_vpc",
                "source": "terraform",
            }
        ],
    )
    assert len(g_conf["conflicts"]) == 1

    # Max depth truncation marks complete=False
    chain_edges = [
        {"from": f"n-{i}", "to": f"n-{i - 1}", "type": "dep", "source": "terraform"}
        for i in range(1, 10)
    ]
    g_chain = build_graph(_snap([]), tf_edges=chain_edges)
    imp_trunc = compute_impact(g_chain, "n-0", max_depth=3)
    assert imp_trunc["complete"] is False
    assert "max depth" in imp_trunc["truncated_reason"]

    # Subgraph neighborhood helper returns bounded subset
    sub = subgraph_around(g_chain, "n-0", depth=2)
    assert {n["key"] for n in sub["nodes"]} == {"n-0", "n-1", "n-2"}


def test_cli_impact(tmp_path: Path, capsys: Any) -> None:
    snap = _snap(
        [
            _res("iam", "role", "role-1", {}),
            _res("ec2", "instance", "i-1", {"iam_role": "role-1"}),
        ]
    )
    p = tmp_path / "snap.json"
    p.write_text(json.dumps(snap), encoding="utf-8")
    rc = cli_main(
        ["impact", "--snapshot", str(p), "--resource", _k("iam", "role", "role-1"), "--json"]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["impact_level"] == "at least limited"
    assert len(out["direct"]) == 1
