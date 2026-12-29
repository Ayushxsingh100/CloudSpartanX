"""Tests for the mistakes found in the review of Phases 7 to 13."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cloudspartanx.approval import folder_content_hash
from cloudspartanx.assistant import answer_question
from cloudspartanx.change_agent import plan_change_request
from cloudspartanx.checks_ext import run_extended_checks
from cloudspartanx.cli import main as cli_main
from cloudspartanx.dep_graph import build_graph, compute_impact
from cloudspartanx.drift import detect_drift
from cloudspartanx.guard_eval import evaluate_guard_policy
from cloudspartanx.guard_inputs import check_policy_on_snapshot
from cloudspartanx.guard_policy import PolicyRejectedError, validate_policy
from cloudspartanx.guard_templates import build_from_template
from cloudspartanx.guard_verifier import verify_policy
from cloudspartanx.identity import make_account_ref
from cloudspartanx.scan import Inventory
from cloudspartanx.snapshot import build_snapshot, check_resource_record, snapshot_freshness
from cloudspartanx.webhook import WebhookRefusedError, validate_webhook_url

_T0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
_ACCT = make_account_ref("123456789012", key=b"test-key")
_READS = (
    "ec2:vpcs ec2:subnets ec2:route_tables ec2:internet_gateways ec2:instances ec2:volumes "
    "ec2:security_groups ec2:security_group_rules rds:db_instances rds:db_subnet_groups "
    "lambda:functions s3:buckets s3:public_access s3:encryption s3:logging"
)
_TEMPLATES: dict[str, dict[str, Any]] = {
    "gpu_max_hours": {"hours": 6},
    "max_instance_type": {"allowed_types": ["t3.micro", "t3.small"]},
    "no_open_port": {"port": 22},
    "rds_encrypted": {},
    "rds_min_backup_days": {"min_days": 7},
    "unattached_volume": {},
    "no_public_rds": {},
    "name_matches_pattern": {"pattern": "^prod-"},
}


def _snapshot(**coverage: str) -> dict[str, Any]:
    """A bad account in the exact form that AWS answers with."""
    inventory = Inventory(
        instances=(
            {
                "InstanceId": "i-gpu",
                "InstanceType": "g5.xlarge",
                "State": {"Name": "running"},
                "LaunchTime": _T0 - timedelta(hours=9),
                "SubnetId": "subnet-1",
                "SecurityGroups": [{"GroupId": "sg-1"}],
                "IamInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/web"},
                "Tags": [{"Key": "Name", "Value": "test-gpu"}],
            },
        ),
        security_groups=({"GroupId": "sg-1", "GroupName": "web", "VpcId": "vpc-1"},),
        security_group_rules=(
            {
                "SecurityGroupRuleId": "sgr-1",
                "GroupId": "sg-1",
                "IsEgress": False,
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "CidrIpv6": "::/0",
            },
        ),
        db_instances=(
            {
                "DBInstanceIdentifier": "db-1",
                "PubliclyAccessible": True,
                "StorageEncrypted": False,
                "BackupRetentionPeriod": 1,
                "DeletionProtection": False,
                "DBSubnetGroup": {"DBSubnetGroupName": "group-1"},
            },
        ),
        db_subnet_groups=(
            {"DBSubnetGroupName": "group-1", "Subnets": [{"SubnetIdentifier": "subnet-2"}]},
        ),
        volumes=({"VolumeId": "vol-1", "State": "available", "Encrypted": True},),
        lambda_functions=(
            {
                "FunctionName": "fn",
                "RoleName": "fn-role",
                "SubnetIds": ["subnet-3"],
                "SecurityGroupIds": ["sg-fn"],
            },
        ),
    )
    states = {**dict.fromkeys(_READS.split(), "complete"), **coverage}
    return build_snapshot(
        inventory, account_ref=_ACCT, region="us-east-1", coverage=states, captured_at=_T0
    )


@pytest.mark.parametrize("template", sorted(_TEMPLATES))
def test_each_template_is_proven_and_works_on_a_real_snapshot(template: str) -> None:
    built = build_from_template(template, _TEMPLATES[template])
    assert built.policy is not None
    proof = verify_policy(built.policy, built.spec, now=_T0)
    assert proof.passed, proof.failures

    found = check_policy_on_snapshot(built.policy, _snapshot(), now=_T0)
    assert found["status"] == "breach", found

    # Nothing was read: never clean.
    unread = {**_snapshot(), "resources": [], "coverage": {"ec2:vpcs": "complete"}}
    assert check_policy_on_snapshot(built.policy, unread, now=_T0)["status"] == "not_checked"


def test_a_failed_read_of_something_else_does_not_stop_a_rule() -> None:
    policy = build_from_template("rds_encrypted", {}).policy
    assert policy is not None
    snap = {**_snapshot(), "resources": []}
    snap["coverage"]["lambda:functions"] = "failed"
    assert check_policy_on_snapshot(policy, snap, now=_T0)["status"] == "clean"
    snap["coverage"]["rds:db_instances"] = "failed"
    assert check_policy_on_snapshot(policy, snap, now=_T0)["status"] == "not_checked"


def test_nearly_right_rules_are_not_verified() -> None:
    gpu = build_from_template("gpu_max_hours", {"hours": 6})
    assert gpu.policy is not None
    kind, _, running = gpu.policy["filters"]
    age = {"type": "instance-age", "op": "gt", "hours": 6}
    for filters in (
        [kind, {**age, "hours": 6.4}, running],
        [{"InstanceType": "g5.xlarge"}, age, running],
        [kind, age],
    ):
        assert not verify_policy({**gpu.policy, "filters": filters}, gpu.spec, now=_T0).passed
    port = build_from_template("no_open_port", {"port": 22})
    assert port.policy is not None
    only_ipv4 = [{"type": "ingress", "Ports": [22], "Cidr": "0.0.0.0/0"}]
    assert not verify_policy({**port.policy, "filters": only_ipv4}, port.spec, now=_T0).passed


@pytest.mark.parametrize(
    "flt",
    [
        {"type": "value", "key": "Name", "op": "regex", "value": "(a|a)*$"},
        {"type": "value", "key": "Name", "op": "regex", "value": "^(a|aa)+$"},
        {"type": "value", "key": "Name", "op": "regex", "value": "a*a*a*a*b"},
        {"type": "value", "key": "Name", "op": "regex", "value": r"(a)\1"},
        {"type": "value", "key": "Name", "op": "in", "value": "prod"},
        {"type": "value", "key": "Name", "op": "gt", "value": "7"},
        {"type": "value", "key": "Name"},
        {"type": "instance-age", "op": "gt"},
    ],
)
def test_dangerous_or_empty_filters_are_refused(flt: dict[str, Any]) -> None:
    with pytest.raises(PolicyRejectedError):
        validate_policy({"name": "p", "resource": "aws.ec2", "filters": [flt]})


def test_values_that_cannot_be_judged_are_not_clean() -> None:
    gpu = build_from_template("gpu_max_hours", {"hours": 6}).policy
    assert gpu is not None
    server = {"InstanceType": "g5.xlarge", "State": "running", "LaunchTime": "yesterday"}
    assert evaluate_guard_policy(gpu, [server], now=_T0)["status"] == "not_checked"


def _key(kind: str, aws_id: str) -> str:
    return f"aws:{_ACCT.account_hash}:us-east-1:{kind}:{aws_id}"


@pytest.mark.parametrize(
    ("target", "user"),
    [
        ("ec2:security_group:sg-fn", "lambda:function:fn"),
        ("ec2:subnet:subnet-3", "lambda:function:fn"),
        ("ec2:subnet:subnet-2", "rds:db_instance:db-1"),
    ],
)
def test_impact_finds_functions_and_databases(target: str, user: str) -> None:
    snap = _snapshot()
    kind, aws_id = target.rsplit(":", 1)
    impact = compute_impact(build_graph(snap), _key(kind, aws_id), snapshot=snap, now=_T0)
    users = {i["key"] for i in [*impact["direct"], *impact["indirect"]]}
    assert _key(*user.rsplit(":", 1)) in users
    assert impact["complete"] is False


def test_impact_never_says_none_when_a_needed_read_is_missing() -> None:
    snap = _snapshot()
    del snap["coverage"]["lambda:functions"]
    snap["resources"] = [r for r in snap["resources"] if r["aws_id"] == "sg-1"]
    key = _key("ec2:security_group", "sg-1")
    impact = compute_impact(build_graph(snap), key, snapshot=snap, now=_T0)
    assert impact["impact_level"] == "unknown"
    assert "not read: lambda:functions" in impact["incomplete_reasons"]


def test_snapshot_form_time_and_secrets() -> None:
    snap = _snapshot()
    assert "123456789012" not in json.dumps(snap)
    for rec in snap["resources"]:
        assert (
            check_resource_record(rec, account_hash=_ACCT.account_hash, region="us-east-1") is None
        )
    assert snapshot_freshness(snap, now=_T0) == "fresh"
    assert snapshot_freshness(snap, now=_T0 - timedelta(days=2)) == "unknown"
    assert snapshot_freshness({**snap, "coverage": {"a": "not_asked"}}, now=_T0) == "unknown"


class _Client:
    def __init__(self, **answers: Any) -> None:
        self._answers = answers

    def can_paginate(self, _name: str) -> bool:
        return False

    def __getattr__(self, name: str) -> Any:
        def _call(**_kwargs: Any) -> Any:
            answer = self._answers.get(name, {})
            if isinstance(answer, Exception):
                raise answer
            return answer

        return _call


def test_a_denied_function_policy_is_not_a_fixed_problem() -> None:
    lam = _Client(
        list_functions={"Functions": [{"FunctionName": "f", "Runtime": "python3.13"}]},
        get_function_url_config=PermissionError("denied"),
        get_policy={"Policy": "{broken"},
    )

    class _Session:
        def client(self, name: str) -> _Client:
            return lam if name == "lambda" else _Client()

    res = run_extended_checks(_Session(), db_instances=[{"DBInstanceIdentifier": "d"}])
    assert res.coverage["lambda:functions"] == "complete"
    assert res.coverage["lambda:url_config"] == res.coverage["lambda:policy"] == "failed"
    assert res.lambda_functions[0]["PublicPolicy"] is None
    assert res.coverage["rds:db_instances"] == "partial"


def test_scan_writes_a_snapshot_with_its_findings(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("CSX_ACCOUNT_HASH_KEY", "test-key")
    code = tmp_path / "code"
    code.mkdir()
    (code / "main.tf").write_text('resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n')
    out = tmp_path / "snap.json"
    rc = cli_main(["scan", "--fake", "--code", str(code), "--snapshot-out", str(out)])
    assert rc in (0, 1, 2), rc
    snap = json.loads(out.read_text(encoding="utf-8"))
    rules = {f["rule"] for f in snap["findings"]}
    assert "VPC_FLOW_LOGS_MISSING" in rules and "CLOUDTRAIL_MISSING" in rules
    prefix = f"aws:{snap['account_hash']}:"
    assert all(f["resource_key"].startswith(prefix) for f in snap["findings"])
    assert all(set(f["required_reads"]) <= set(snap["coverage"]) for f in snap["findings"])


@pytest.mark.parametrize(
    ("request_text", "expected"),
    [
        ("double web", ("plan", "count", 4)),
        ("set web count to 4", ("plan", "count", 4)),
        ("double the storage of web", ("plan", "root_volume_size_gb", 40)),
        ("change disk of web to 200", ("plan", "root_volume_size_gb", 200)),
        ("change web to t3.small", ("plan", "instance_type", "t3.small")),
        ("set web-2 count to 3", ("plan", "count", 3)),
        ("double the size of web", ("question", "", None)),
        ("dont double web", ("question", "", None)),
        ("upgrade web to 3", ("question", "", None)),
        ("set web count to 3 and to 9", ("question", "", None)),
        ("set web to t3.small and 4 servers", ("question", "", None)),
        ("add 2 servers to web", ("question", "", None)),
        ("set the disk of web to 1 TB", ("question", "", None)),
        ("double my database", ("refused", "", None)),
    ],
)
def test_change_requests(request_text: str, expected: tuple[str, str, Any]) -> None:
    servers = {
        "aws_instance.web": {"count": 2, "instance_type": "t3.micro", "root_volume_size_gb": 20},
        "aws_instance.web-2": {"count": 1, "instance_type": "t3.micro"},
    }
    plan = plan_change_request(request_text, servers)
    assert (plan.status, plan.change_kind, plan.new_value) == expected


def test_assistant_does_not_answer_another_question() -> None:
    findings = [{"id": "f1", "severity": "High"}]
    assert answer_question("Is my database public?", findings=findings).status == "refused"
    counted = answer_question("How many high findings are there?", findings=findings)
    assert counted.status == "ok" and counted.sources == ("f1",)


@pytest.mark.parametrize(
    "host", ["100.64.0.1", "[::ffff:10.0.0.1]", "[64:ff9b::a00:1]", "10.0.0.1"]
)
def test_webhook_refuses_inner_addresses(host: str) -> None:
    with pytest.raises(WebhookRefusedError):
        validate_webhook_url(f"https://{host}/x", resolved_ips=["93.184.216.34"])


def test_folder_hash_and_drift(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text("a")
    before = folder_content_hash(tmp_path)
    (tmp_path / "terraform.tfstate").write_text("{}")
    assert folder_content_hash(tmp_path) == before
    module = tmp_path / ".terraform" / "modules" / "m"
    module.mkdir(parents=True)
    (module / "main.tf").write_text("b")
    assert folder_content_hash(tmp_path) != before

    snap = {
        "coverage": {"ec2:vpcs": "complete"},
        "resources": [{"aws_id": "vpc-1", "key": "k", "attributes": {"cidr_block": None}}],
    }
    state = {"vpc-1": {"address": "a", "read": "ec2:vpcs", "attributes": {"cidr_block": "x"}}}
    assert [i.status for i in detect_drift(snapshot=snap, state_by_id=state)] == ["unknown"]
