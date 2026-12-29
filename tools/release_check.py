"""Check of the building blocks of Phases 7 to 12 with hand-made values (Phase 14A).

This does not prove a release: it does not run the real scan, fix or checker, and
no command or web page uses the approval, change and drift parts yet.

Runs without AI models and without any real AWS account.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from cloudspartanx.approval import (
    FixApprovalRecord,
    compute_fix_version,
    decide_approval,
    is_fix_trusted,
    verify_before_use,
)
from cloudspartanx.change_agent import plan_change_request
from cloudspartanx.change_rules import evaluate_ec2_change
from cloudspartanx.checker import PASS
from cloudspartanx.cost import estimate_ec2_count_delta
from cloudspartanx.dep_graph import build_graph, compute_impact
from cloudspartanx.drift import detect_drift
from cloudspartanx.findings_lifecycle import apply_scan_to_findings
from cloudspartanx.guard_eval import evaluate_guard_policy
from cloudspartanx.guard_templates import build_from_template
from cloudspartanx.identity import build_resource_key, make_account_ref
from cloudspartanx.risk import compute_risk_score
from cloudspartanx.scan import Inventory
from cloudspartanx.snapshot import build_snapshot, diff_snapshots


def run_release_check() -> dict[str, Any]:
    t0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(hours=1)
    acct = make_account_ref("123456789012", key=b"release-check-dummy-key")
    inv1 = Inventory(
        vpcs=({"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"},),
        security_groups=({"GroupId": "sg-app", "GroupName": "app", "VpcId": "vpc-1"},),
        instances=(
            {
                "InstanceId": "i-app",
                "InstanceType": "t3.micro",
                "VpcId": "vpc-1",
                "SecurityGroups": [{"GroupId": "sg-app"}],
            },
        ),
        db_instances=(
            {
                "DBInstanceIdentifier": "db-main",
                "Engine": "postgres",
                "PubliclyAccessible": False,
                "StorageEncrypted": False,
                "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-app"}],
            },
        ),
    )
    cov = {
        "ec2:vpcs": "complete",
        "ec2:security_groups": "complete",
        "ec2:instances": "complete",
        "rds:db_instances": "complete",
    }
    snap1 = build_snapshot(inv1, account_ref=acct, region="us-east-1", coverage=cov, captured_at=t0)
    snap2 = build_snapshot(inv1, account_ref=acct, region="us-east-1", coverage=cov, captured_at=t1)
    diff = diff_snapshots(snap1, snap2, now=t1)

    sg_key = build_resource_key(
        account_hash=acct.account_hash,
        region="us-east-1",
        service="ec2",
        resource_type="security_group",
        aws_id="sg-app",
    )
    assert sg_key is not None

    findings, _ = apply_scan_to_findings(
        {},
        [
            {
                "resource_key": sg_key,
                "rule": "SSH_OPEN_TO_INTERNET",
                "cause": "0.0.0.0/0",
                "severity": "High",
                "required_reads": ["ec2:security_groups"],
            }
        ],
        coverage=cov,
        scan_time=t0,
        now=t0,
    )
    risk = compute_risk_score(
        "High", internet_reachable=True, reaches_db=True, sensitive_data=False
    )
    graph = build_graph(snap1)
    impact = compute_impact(graph, sg_key, snapshot=snap1, now=t0)

    tpl = build_from_template("rds_encrypted", {})
    assert tpl.policy is not None
    guard = evaluate_guard_policy(tpl.policy, [{"StorageEncrypted": False}], now=t0)

    plan = plan_change_request(
        "double count on aws_instance.app",
        {"aws_instance.app": {"count": 2, "instance_type": "t3.micro"}},
    )
    assert plan.status == "plan" and plan.new_value == 4
    chg = evaluate_ec2_change(
        {"count": 2, "instance_type": "t3.micro"},
        {"count": 4, "instance_type": "t3.micro"},
    )
    cost = estimate_ec2_count_delta(
        "t3.micro", 2, 4, prices={"t3.micro": Decimal("0.0104")}, price_date="example-check"
    )

    vh = compute_fix_version(
        before_hash="a" * 64,
        after_hash="b" * 64,
        resource="aws_security_group.app",
        change_kind="ssh_fix",
        pr_url="https://github.com/Ayushxsingh100/CloudSpartanX/pull/1",
        server_check_id="chk-1",
    )
    rec = decide_approval(
        FixApprovalRecord(
            version_hash=vh,
            before_hash="a" * 64,
            after_hash="b" * 64,
            author_id="u1",
            check_source="server_check",
            check_status="pass",
        ),
        actor_id="u2",
        actor_role="approver",
        decision="approved",
        reason="release check",
        member_count=2,
        now=t0,
    )
    ok_use, _ = verify_before_use(
        rec, current_version_hash=vh, approver_still_authorized=True, now=t0
    )
    trusted, _ = is_fix_trusted(
        merged=True,
        post_merge_snapshot_complete=True,
        post_merge_scan_time=t1,
        merged_at=t0,
        problem_still_present=False,
        new_problems_introduced=False,
    )
    drift = detect_drift(snapshot=snap1, state_by_id={})

    return {
        "scope": "building blocks with hand-made values",
        "snapshot_diff_state": diff.state,
        "findings_count": len(findings),
        "risk_score": risk.score,
        "impact_level": impact["impact_level"],
        "guard_status": guard["status"],
        "change_outcome": chg.outcome,
        "cost_label": cost.label,
        "approval_verified": ok_use,
        "trusted": trusted,
        "drift_items": len(drift),
        "all_ok": (
            diff.state == "fresh"
            and len(findings) == 1
            and risk.score == 85
            and impact["impact_level"] == "at least limited"
            and guard["status"] == "breach"
            and chg.outcome == PASS
            and ok_use
            and trusted
        ),
    }


def main() -> int:
    result = run_release_check()
    print(json.dumps(result, indent=2))
    return 0 if result["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
