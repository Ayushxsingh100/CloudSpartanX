"""Tests for Phase 7: identity, snapshots, diff, lifecycle, risk score, and extended checks."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cloudspartanx.aws_session import READ_ONLY_OPERATIONS
from cloudspartanx.checks_ext import check_rds_instances, run_extended_checks
from cloudspartanx.cli import main as cli_main
from cloudspartanx.findings_lifecycle import (
    apply_scan_to_findings,
    expire_suppressions,
    finding_fingerprint,
    validate_suppression,
)
from cloudspartanx.identity import build_resource_key, make_account_ref
from cloudspartanx.risk import compute_risk_score
from cloudspartanx.scan import Inventory
from cloudspartanx.snapshot import build_snapshot, diff_snapshots, snapshot_freshness

_T0 = datetime(2026, 12, 28, 10, 0, 0, tzinfo=UTC)
_T1 = _T0 + timedelta(hours=1)
_T2 = _T0 + timedelta(hours=2)
_KEY = b"test-hmac-key-not-a-real-secret"


def test_identity_key_global_and_missing_fields() -> None:
    acct = make_account_ref("123456789012", key=_KEY)
    assert acct.account_last4 == "9012"
    assert "123456789012" not in acct.account_hash

    ec2_key = build_resource_key(
        account_hash=acct.account_hash,
        region="us-east-1",
        service="ec2",
        resource_type="instance",
        aws_id="i-123",
    )
    assert ec2_key is not None and ":us-east-1:ec2:instance:i-123" in ec2_key

    s3_key = build_resource_key(
        account_hash=acct.account_hash,
        region="us-west-2",
        service="s3",
        resource_type="bucket",
        aws_id="my-bucket",
    )
    assert s3_key is not None and ":global:s3:bucket:my-bucket" in s3_key

    assert (
        build_resource_key(
            account_hash=acct.account_hash,
            region="",
            service="ec2",
            resource_type="instance",
            aws_id="i-123",
        )
        is None
    )
    assert (
        build_resource_key(
            account_hash=acct.account_hash,
            region="us-east-1",
            service="ec2",
            resource_type="instance",
            aws_id="",
        )
        is None
    )


def test_snapshot_allowlist_drops_secrets_and_env_vars() -> None:
    acct = make_account_ref("123456789012", key=_KEY)
    inv = Inventory(
        instances=(
            {
                "InstanceId": "i-abc",
                "InstanceType": "t3.micro",
                "State": {"Name": "running"},
                "VpcId": "vpc-1",
                "SubnetId": "subnet-1",
                "SecurityGroups": [{"GroupId": "sg-1"}],
                "UserData": "echo SECRET_USER_DATA",
                "Tags": [
                    {"Key": "Name", "Value": "app-server"},
                    {"Key": "Owner", "Value": "secret-owner@example.com"},
                ],
            },
        ),
        lambda_functions=(
            {
                "FunctionName": "fn-1",
                "Runtime": "python3.12",
                "Environment": {"Variables": {"DB_PASSWORD": "PLANTED_LAMBDA_SECRET"}},
            },
        ),
    )
    snap = build_snapshot(
        inv,
        account_ref=acct,
        region="us-east-1",
        coverage={"ec2:instances": "complete", "lambda:functions": "complete"},
        captured_at=_T0,
    )
    raw = json.dumps(snap)
    assert "SECRET_USER_DATA" not in raw
    assert "secret-owner@example.com" not in raw
    assert "PLANTED_LAMBDA_SECRET" not in raw
    assert "123456789012" not in raw
    assert "app-server" in raw


def test_snapshot_diff_partial_never_removes_and_rejects_mismatch() -> None:
    acct_a = make_account_ref("123456789012", key=_KEY)
    acct_b = make_account_ref("987654321098", key=_KEY)
    inv_full = Inventory(vpcs=({"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"},))
    inv_empty = Inventory()

    old = build_snapshot(
        inv_full,
        account_ref=acct_a,
        region="us-east-1",
        coverage={"ec2:vpcs": "complete"},
        captured_at=_T0,
    )
    new_partial = build_snapshot(
        inv_empty,
        account_ref=acct_a,
        region="us-east-1",
        coverage={"ec2:vpcs": "partial"},
        captured_at=_T1,
    )
    diff_p = diff_snapshots(old, new_partial, now=_T1)
    assert diff_p.state == "partial"
    assert len(diff_p.removed) == 0
    assert len(diff_p.unknown) == 1

    new_complete = build_snapshot(
        inv_empty,
        account_ref=acct_a,
        region="us-east-1",
        coverage={"ec2:vpcs": "complete"},
        captured_at=_T2,
    )
    diff_c = diff_snapshots(old, new_complete, now=_T2)
    assert diff_c.state == "fresh"
    assert len(diff_c.removed) == 1
    assert len(diff_c.unknown) == 0

    assert snapshot_freshness(new_complete, now=_T2 + timedelta(hours=30)) == "stale"

    other_acct = build_snapshot(
        inv_empty,
        account_ref=acct_b,
        region="us-east-1",
        coverage={"ec2:vpcs": "complete"},
        captured_at=_T2,
    )
    with pytest.raises(ValueError, match="different AWS accounts"):
        diff_snapshots(old, other_acct, now=_T2)

    other_reg = build_snapshot(
        inv_empty,
        account_ref=acct_a,
        region="eu-west-1",
        coverage={"ec2:vpcs": "complete"},
        captured_at=_T2,
    )
    with pytest.raises(ValueError, match="different AWS regions"):
        diff_snapshots(old, other_reg, now=_T2)


def test_finding_lifecycle_partial_fixed_reopened_and_older_scan() -> None:
    obs = {
        "resource_key": "aws:abc:us-east-1:ec2:security_group_rule:sgr-1",
        "rule": "SSH_OPEN_TO_INTERNET",
        "cause": "0.0.0.0/0",
        "severity": "High",
        "required_reads": ["ec2:security_group_rules"],
    }
    fp = finding_fingerprint(obs["resource_key"], obs["rule"], obs["cause"])

    state, ev = apply_scan_to_findings(
        {}, [obs], coverage={"ec2:security_group_rules": "complete"}, scan_time=_T0, now=_T0
    )
    assert state[fp].state == "open"
    assert [e.event_type for e in ev] == ["opened"]

    # Partial scan must NOT mark fixed.
    state, ev = apply_scan_to_findings(
        state, [], coverage={"ec2:security_group_rules": "partial"}, scan_time=_T1, now=_T1
    )
    assert state[fp].state == "open"
    assert ev == []

    # Complete newer scan marks fixed.
    state, ev = apply_scan_to_findings(
        state, [], coverage={"ec2:security_group_rules": "complete"}, scan_time=_T2, now=_T2
    )
    assert state[fp].state == "fixed"
    assert [e.event_type for e in ev] == ["fixed"]

    # Older scan must NOT overwrite newer fixed state.
    state, ev = apply_scan_to_findings(
        state, [obs], coverage={"ec2:security_group_rules": "complete"}, scan_time=_T1, now=_T2
    )
    assert state[fp].state == "fixed"
    assert [e.event_type for e in ev] == ["ignored_older_scan"]

    # Newer scan where finding returns marks reopened.
    t3 = _T2 + timedelta(hours=1)
    state, ev = apply_scan_to_findings(
        state, [obs], coverage={"ec2:security_group_rules": "complete"}, scan_time=t3, now=t3
    )
    assert state[fp].state == "reopened"
    assert [e.event_type for e in ev] == ["reopened"]


def test_suppression_validation_and_auto_reopen() -> None:
    with pytest.raises(ValueError, match="reason"):
        validate_suppression(reason="   ", expires_at=_T0 + timedelta(days=10), now=_T0)
    with pytest.raises(ValueError, match="180"):
        validate_suppression(reason="ok", expires_at=_T0 + timedelta(days=181), now=_T0)

    obs = {
        "resource_key": "aws:abc:us-east-1:rds:db_instance:db-1",
        "rule": "RDS_NO_BACKUPS",
        "cause": "backup_retention_period=0",
        "severity": "Medium",
        "required_reads": ["rds:db_instances"],
    }
    fp = finding_fingerprint(obs["resource_key"], obs["rule"], obs["cause"])
    state, _ = apply_scan_to_findings(
        {}, [obs], coverage={"rds:db_instances": "complete"}, scan_time=_T0, now=_T0
    )
    sup = validate_suppression(reason="dev DB", expires_at=_T0 + timedelta(days=5), now=_T0)
    from dataclasses import replace

    state[fp] = replace(state[fp], state="suppressed", suppression=sup)
    after, ev = expire_suppressions(state, now=_T0 + timedelta(days=6))
    assert after[fp].state == "reopened"
    assert after[fp].suppression is None
    assert [e.event_type for e in ev] == ["suppression_expired"]


def test_risk_score_sums_caps_and_unknown() -> None:
    s = compute_risk_score("High", internet_reachable=True, reaches_db=True, sensitive_data=False)
    assert sum(item["points"] for item in s.line_items) == s.raw_score == 85
    assert s.score == 85
    assert not s.at_least
    assert s.label == "85"

    capped = compute_risk_score(
        "Critical", internet_reachable=True, reaches_db=True, sensitive_data=True
    )
    assert capped.raw_score == 115
    assert capped.score == 100

    unk = compute_risk_score(
        "Medium", internet_reachable=None, reaches_db=False, sensitive_data=None
    )
    assert unk.score == 30
    assert unk.at_least is True
    assert unk.label == "at least 30"
    assert set(unk.unknown_factors) == {"internet_reachable", "sensitive_data"}


def test_rds_checks_problem_and_clean() -> None:
    bad = check_rds_instances(
        [
            {
                "DBInstanceIdentifier": "bad-db",
                "PubliclyAccessible": True,
                "StorageEncrypted": False,
                "BackupRetentionPeriod": 0,
                "DeletionProtection": False,
            }
        ]
    )
    assert {f.finding_type for f in bad} == {
        "RDS_PUBLICLY_ACCESSIBLE",
        "RDS_STORAGE_UNENCRYPTED",
        "RDS_NO_BACKUPS",
        "RDS_NO_DELETION_PROTECTION",
    }

    clean = check_rds_instances(
        [
            {
                "DBInstanceIdentifier": "good-db",
                "PubliclyAccessible": False,
                "StorageEncrypted": True,
                "BackupRetentionPeriod": 7,
                "DeletionProtection": True,
            }
        ]
    )
    assert clean == []


class _FakeClient:
    def __init__(self, responses: dict[str, Any]) -> None:
        self._responses = responses

    def can_paginate(self, _op: str) -> bool:
        return False

    def __getattr__(self, name: str) -> Any:
        def _call(**kwargs: Any) -> Any:
            val = self._responses.get(name)
            if isinstance(val, Exception):
                raise val
            if callable(val):
                return val(**kwargs)
            return val or {}

        return _call


class _FakeSession:
    def __init__(self, clients: dict[str, _FakeClient]) -> None:
        self._clients = clients

    def client(self, service: str) -> _FakeClient:
        return self._clients[service]


class _AccessDenied(Exception):
    def __init__(self) -> None:
        super().__init__("AccessDenied")
        self.response = {"Error": {"Code": "AccessDenied"}}


def test_extended_checks_lambda_env_dropped_and_missing_permission_continues() -> None:
    session = _FakeSession(
        {
            "ec2": _FakeClient(
                {
                    "describe_volumes": {"Volumes": [{"VolumeId": "vol-1", "Encrypted": False}]},
                    "describe_flow_logs": {"FlowLogs": []},
                }
            ),
            "s3": _FakeClient(
                {
                    "get_bucket_encryption": {"ServerSideEncryptionConfiguration": {"Rules": []}},
                    "get_bucket_logging": {},
                }
            ),
            "lambda": _FakeClient(
                {
                    "list_functions": {
                        "Functions": [
                            {
                                "FunctionName": "fn-bad",
                                "Runtime": "python3.8",
                                "Environment": {"Variables": {"API_KEY": "TOP_SECRET_VALUE"}},
                            }
                        ]
                    },
                    "get_function_url_config": {"AuthType": "NONE"},
                    "get_policy": {
                        "Policy": json.dumps(
                            {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Principal": "*",
                                        "Action": "lambda:InvokeFunction",
                                    }
                                ]
                            }
                        )
                    },
                }
            ),
            "kms": _FakeClient({"list_keys": _AccessDenied()}),
            "cloudtrail": _FakeClient({"describe_trails": {"trailList": []}}),
        }
    )
    res = run_extended_checks(
        session, vpcs=[{"VpcId": "vpc-1"}], s3_buckets=["b-1"], s3_pab_map={"b-1": True}
    )
    types = {f.finding_type for f in res.findings}
    assert {
        "EBS_VOLUME_UNENCRYPTED",
        "VPC_FLOW_LOGS_MISSING",
        "S3_DEFAULT_ENCRYPTION_MISSING",
        "S3_ACCESS_LOGS_MISSING",
        "LAMBDA_OUTDATED_RUNTIME",
        "LAMBDA_PUBLIC_URL_NO_AUTH",
        "LAMBDA_PUBLIC_POLICY",
        "CLOUDTRAIL_MISSING",
    }.issubset(types)
    assert res.coverage["kms:keys"] == "failed"
    assert any("kms:list_keys" in item for item in res.not_checked)
    assert "TOP_SECRET_VALUE" not in json.dumps(res.lambda_functions)


def test_read_only_allowlist_has_phase7_ops() -> None:
    expected = {
        "ec2:DescribeVolumes",
        "ec2:DescribeFlowLogs",
        "lambda:ListFunctions",
        "lambda:GetFunctionUrlConfig",
        "lambda:GetPolicy",
        "s3:GetBucketEncryption",
        "s3:GetBucketLogging",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
    }
    assert expected.issubset(READ_ONLY_OPERATIONS)


def test_cli_snapshot_diff_and_findings_filter(tmp_path: Path, capsys: Any) -> None:
    acct = make_account_ref("123456789012", key=_KEY)
    old_snap = build_snapshot(
        Inventory(),
        account_ref=acct,
        region="us-east-1",
        coverage={"ec2:vpcs": "complete"},
        captured_at=_T0,
    )
    new_snap = build_snapshot(
        Inventory(vpcs=({"VpcId": "vpc-new", "CidrBlock": "10.0.0.0/16"},)),
        account_ref=acct,
        region="us-east-1",
        coverage={"ec2:vpcs": "complete"},
        captured_at=_T1,
    )
    old_p = tmp_path / "old.json"
    new_p = tmp_path / "new.json"
    old_p.write_text(json.dumps(old_snap), encoding="utf-8")
    new_p.write_text(json.dumps(new_snap), encoding="utf-8")

    rc = cli_main(["snapshot", "diff", "--old", str(old_p), "--new", str(new_p), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["counts"]["added"] == 1

    f_p = tmp_path / "findings.json"
    f_p.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "severity": "High",
                        "finding_type": "RDS_PUBLICLY_ACCESSIBLE",
                        "description": "a",
                    },
                    {
                        "severity": "Low",
                        "finding_type": "S3_ACCESS_LOGS_MISSING",
                        "description": "b",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    rc = cli_main(["findings", "--file", str(f_p), "--severity", "high", "--json"])
    assert rc == 0
    fout = json.loads(capsys.readouterr().out)
    assert fout["count"] == 1
