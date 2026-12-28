"""Tests for read-only --aws scan and verify mode (Part B), all inside moto."""

from __future__ import annotations

import json
import re
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudspartanx.aws_session import (
    READ_ONLY_IAM_ACTIONS,
    ReadOnlyViolationError,
    account_last4_and_region,
    create_read_only_session,
)
from cloudspartanx.cli import main
from cloudspartanx.fake_aws import simulated_deploy
from cloudspartanx.scan import scan_aws
from cloudspartanx.verify import verify_fix

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_TF = REPO_ROOT / "demo" / "terraform"


def _set_dummy_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


def test_scan_finds_open_ssh_through_aws_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _set_dummy_aws(monkeypatch)
    out_json = tmp_path / "scan.json"
    with mock_aws():
        deployed = simulated_deploy(DEMO_TF, state_dir=tmp_path / "state")
        rc = main(
            [
                "scan",
                "--code",
                str(DEMO_TF),
                "--aws",
                "--region",
                "us-east-1",
                "--state",
                str(deployed.state_path),
                "--json",
                str(out_json),
            ]
        )
    assert rc == 0
    out = capsys.readouterr().out
    assert "read-only" in out
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert any(f["finding"]["finding_type"] == "SSH_OPEN_TO_INTERNET" for f in data["findings"])


def test_read_only_guard_refuses_write_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_dummy_aws(monkeypatch)
    with mock_aws():
        session = create_read_only_session(region="us-east-1")
        ec2 = session.client("ec2")
        with pytest.raises(ReadOnlyViolationError):
            ec2.create_vpc(CidrBlock="10.0.0.0/16")


def test_missing_rights_give_not_checked_and_not_trusted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_dummy_aws(monkeypatch)
    with mock_aws():
        deployed = simulated_deploy(DEMO_TF, state_dir=tmp_path / "state")
        session = create_read_only_session(region="us-east-1")

        def deny_sg(model, **_kwargs):
            if model.name == "DescribeSecurityGroups":
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "denied"}},
                    "DescribeSecurityGroups",
                )

        session.events.register("before-call.ec2.*", deny_sg)
        res = scan_aws(session, allow_real_aws=True)
        assert any("ec2:describe_security_groups" in item for item in res.not_checked)

        ver = verify_fix(
            session, deployed.state_path, "aws_security_group.app", allow_real_aws=True
        )
        assert ver.trusted is False


def test_both_or_neither_fake_and_aws_is_error(tmp_path: Path) -> None:
    assert main(["scan", "--code", str(DEMO_TF)]) == 3
    assert main(["scan", "--code", str(DEMO_TF), "--fake", "--aws"]) == 3
    assert main(["verify", "--code", str(DEMO_TF), "--sg", "aws_security_group.app"]) == 3
    assert (
        main(
            [
                "verify",
                "--code",
                str(DEMO_TF),
                "--sg",
                "aws_security_group.app",
                "--fake",
                "--aws",
                "--state",
                str(tmp_path / "s.tfstate"),
            ]
        )
        == 3
    )


def test_aws_setup_doc_policy_matches_allowlist() -> None:
    text = (REPO_ROOT / "docs" / "AWS_SETUP.md").read_text(encoding="utf-8")
    match = re.search(r"```json\s*(\{.*?\})\s*```", text, re.DOTALL)
    assert match is not None
    policy = json.loads(match.group(1))
    actions = set(policy["Statement"][0]["Action"])
    assert actions == set(READ_ONLY_IAM_ACTIONS)
    assert {"s3:ListAllMyBuckets", "s3:GetBucketPublicAccessBlock"} <= actions


def test_profile_that_assumes_a_role_works(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "config").write_text(
        "[profile base]\nregion = us-east-1\n"
        "[profile scan]\nregion = us-east-1\nsource_profile = base\n"
        "role_arn = arn:aws:iam::123456789012:role/readonly\n",
        encoding="utf-8",
    )
    (tmp_path / "credentials").write_text(
        "[base]\naws_access_key_id = testing\naws_secret_access_key = testing\n", encoding="utf-8"
    )
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    with mock_aws():
        session = create_read_only_session(profile="scan")
        assert account_last4_and_region(session) == ("9012", "us-east-1")


def test_unreadable_parts_are_not_shown_as_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _set_dummy_aws(monkeypatch)
    denied = {"GetPublicAccessBlock", "ListRoles", "GetPolicyVersion"}

    def deny(model, **_kwargs):
        if model.name in denied:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, model.name)

    def session_without_rights(**kwargs):
        session = create_read_only_session(**kwargs)
        session.events.register("before-call.*.*", deny)
        return session

    monkeypatch.setattr(
        "cloudspartanx.aws_session.create_read_only_session", session_without_rights
    )
    state = tmp_path / "terraform.tfstate"
    state.write_text('{"version": 4, "resources": []}', encoding="utf-8")
    with mock_aws():
        boto3.client("s3").create_bucket(Bucket="some-bucket")
        boto3.client("iam").create_policy(
            PolicyName="p",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
                }
            ),
        )
        args = ["scan", "--aws", "--region", "us-east-1", "--code", str(DEMO_TF)]
        assert main([*args, "--state", str(state)]) == 2
    out = capsys.readouterr().out
    assert "some-bucket" in out and "list_roles" in out and "IAM policy" in out
    assert "No findings." not in out
    assert "123456789012" not in out
