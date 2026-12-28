"""Tests for scheduled scan/fix workflow helpers (Part B)."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from cloudspartanx.aws_session import (
    ReadOnlyViolationError,
    allow_state_object,
    install_read_only_guard,
)
from cloudspartanx.scan import Finding, MatchedFinding
from cloudspartanx.scan_action import (
    MAX_FINDINGS_BYTES,
    FindingsValidationError,
    build_findings_file,
    download_s3_state,
    fixed_branch_name,
    format_scan_summary,
    has_open_pr_for_branch,
    load_and_validate_findings_file,
    write_findings_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sample_matched() -> list[MatchedFinding]:
    return [
        MatchedFinding(
            finding=Finding(
                finding_type="SSH_OPEN_TO_INTERNET",
                severity="High",
                rule_id="sgr-1234",
                group_id="sg-1234",
                instances=("i-1234",),
                can_reach_db=True,
                description="arn:aws:iam::123456789012:role/secret password=hunter2",
            ),
            status="matched",
            address="aws_security_group_rule.app_ssh_public",
            file="main.tf",
            line=10,
            message="matched",
            auto_fix_allowed=True,
        )
    ]


def test_findings_file_has_no_account_number_or_state_value(tmp_path: Path) -> None:
    doc = build_findings_file(_sample_matched(), [], is_private=True)
    path = write_findings_file(doc, tmp_path / "findings.json")
    raw = path.read_text(encoding="utf-8")
    assert "123456789012" not in raw
    assert "hunter2" not in raw
    loaded = load_and_validate_findings_file(path)
    assert set(loaded["findings"][0].keys()) == {"address", "type", "severity", "file", "line"}


def test_changed_or_oversized_findings_file_is_refused(tmp_path: Path) -> None:
    tampered = tmp_path / "bad.json"
    tampered.write_text(
        json.dumps(
            {
                "schema": "cloudspartanx-findings-1",
                "is_private": True,
                "not_checked_count": 0,
                "findings": [],
                "extra": "tampered",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(FindingsValidationError):
        load_and_validate_findings_file(tampered)

    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_FINDINGS_BYTES + 1))
    with pytest.raises(FindingsValidationError):
        load_and_validate_findings_file(big)


def test_no_second_pr_for_same_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    branch = fixed_branch_name("aws_security_group_rule.app_ssh_public")
    assert branch == fixed_branch_name("aws_security_group_rule.app_ssh_public")

    class _Proc:
        returncode = 0
        stdout = json.dumps([{"headRefName": f"{branch}-1a2b3c4d", "isCrossRepository": False}])

    monkeypatch.setattr("subprocess.run", lambda *_a, **_kw: _Proc())
    assert has_open_pr_for_branch("gh", branch, tmp_path) is True


def test_public_repo_shows_only_counts() -> None:
    doc = build_findings_file(_sample_matched(), ["ec2:describe_subnets"], is_private=False)
    text = format_scan_summary(doc, is_private=None)
    assert "counts only" in text
    assert "aws_security_group_rule.app_ssh_public" not in text
    assert "Findings: 1" in text
    assert "Not checked items: 1" in text


def test_s3_state_file_is_deleted_after_failure(tmp_path: Path) -> None:
    dest = tmp_path / "state.tfstate"
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="csx-state-test")
        s3.put_object(Bucket="csx-state-test", Key="prod.tfstate", Body=b'{"version":4}')
        with (
            pytest.raises(RuntimeError, match="boom"),
            download_s3_state(s3, "s3://csx-state-test/prod.tfstate", dest),
        ):
            assert dest.is_file()
            raise RuntimeError("boom")
    assert not dest.exists()


def test_guarded_session_reads_only_the_state_object(tmp_path: Path) -> None:
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="csx-state-test")
        for key in ("prod.tfstate", "other"):
            s3.put_object(Bucket="csx-state-test", Key=key, Body=b"{}")
        session = boto3.Session(region_name="us-east-1")
        install_read_only_guard(session)
        with pytest.raises(ReadOnlyViolationError):
            session.client("s3").get_object(Bucket="csx-state-test", Key="prod.tfstate")
        allow_state_object(session, "csx-state-test", "prod.tfstate")
        client = session.client("s3")
        with download_s3_state(client, "s3://csx-state-test/prod.tfstate", tmp_path / "s") as st:
            assert st.read_bytes() == b"{}"
        with pytest.raises(ReadOnlyViolationError):
            client.get_object(Bucket="csx-state-test", Key="other")
        with pytest.raises(ReadOnlyViolationError):
            client.delete_object(Bucket="csx-state-test", Key="prod.tfstate")


def test_example_workflow_permissions_are_split() -> None:
    text = (REPO_ROOT / "examples" / "workflows" / "cloudspartanx-scan.yml").read_text("utf-8")
    assert "upload-artifact" not in text
    assert "runner.temp" in text
    assert "if: always()" in text
    fix_action = (REPO_ROOT / "actions" / "fix" / "action.yml").read_text("utf-8")
    assert "unset AWS_ACCESS_KEY_ID" in fix_action
