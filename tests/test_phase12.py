"""Tests for Phase 12: fix versioning, approvals, pre-use verify, drift, Trusted, and webhook."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cloudspartanx.approval import (
    FixApprovalRecord,
    compute_fix_version,
    decide_approval,
    folder_content_hash,
    is_fix_trusted,
    verify_before_use,
)
from cloudspartanx.drift import detect_drift
from cloudspartanx.webhook import (
    WebhookRefusedError,
    sign_webhook_payload,
    validate_webhook_url,
)

_T0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)


def test_folder_hash_crlf_same_and_one_byte_differs(tmp_path: Path) -> None:
    d_lf = tmp_path / "lf"
    d_crlf = tmp_path / "crlf"
    d_byte = tmp_path / "byte"
    for d, content in (
        (d_lf, b"line1\nline2\n"),
        (d_crlf, b"line1\r\nline2\r\n"),
        (d_byte, b"line1\nline3\n"),
    ):
        d.mkdir()
        (d / "main.tf").write_bytes(content)

    assert folder_content_hash(d_lf) == folder_content_hash(d_crlf)
    assert folder_content_hash(d_lf) != folder_content_hash(d_byte)


def test_approval_rules_uploaded_self_approve_role_loss_expiry_and_concurrency() -> None:
    vh = compute_fix_version(
        before_hash="a" * 64,
        after_hash="b" * 64,
        resource="aws_security_group.app",
        change_kind="ssh_fix",
        pr_url="https://github.com/org/repo/pull/1",
        server_check_id="chk-1",
    )

    # Uploaded claim cannot be approved
    claim = FixApprovalRecord(
        version_hash=vh,
        before_hash="a" * 64,
        after_hash="b" * 64,
        author_id="u1",
        check_source="uploaded",
        check_status="pass",
    )
    with pytest.raises(ValueError, match="server check"):
        decide_approval(
            claim,
            actor_id="u2",
            actor_role="owner",
            decision="approved",
            reason="ok",
            member_count=2,
            now=_T0,
        )

    # Valid server check
    rec = FixApprovalRecord(
        version_hash=vh,
        before_hash="a" * 64,
        after_hash="b" * 64,
        author_id="u1",
        check_source="server_check",
        check_status="pass",
    )
    # Self-approval blocked in shared project
    with pytest.raises(PermissionError, match="own change"):
        decide_approval(
            rec,
            actor_id="u1",
            actor_role="owner",
            decision="approved",
            reason="ok",
            member_count=2,
            now=_T0,
        )

    # Allowed in solo project with explicit note
    solo = decide_approval(
        rec,
        actor_id="u1",
        actor_role="owner",
        decision="approved",
        reason="solo",
        member_count=1,
        now=_T0,
    )
    assert solo.self_approved is True
    assert solo.note == "approved by the same person"

    # Second decision on already-decided record fails (concurrency guard)
    with pytest.raises(ValueError, match="conflict"):
        decide_approval(
            solo,
            actor_id="u2",
            actor_role="owner",
            decision="rejected",
            reason="late",
            member_count=2,
            now=_T0,
        )

    # verify_before_use checks version, role, expiry, and unreachable server
    assert (
        verify_before_use(None, current_version_hash=vh, approver_still_authorized=True, now=_T0)[0]
        is False
    )
    assert (
        verify_before_use(
            solo, current_version_hash="x" * 64, approver_still_authorized=True, now=_T0
        )[0]
        is False
    )
    assert (
        verify_before_use(solo, current_version_hash=vh, approver_still_authorized=False, now=_T0)[
            0
        ]
        is False
    )
    assert (
        verify_before_use(
            solo,
            current_version_hash=vh,
            approver_still_authorized=True,
            now=_T0 + timedelta(days=8),
        )[0]
        is False
    )
    assert (
        verify_before_use(solo, current_version_hash=vh, approver_still_authorized=True, now=_T0)[0]
        is True
    )


def test_drift_partial_never_missing_and_trusted_requires_complete_post_merge() -> None:
    snap = {
        "coverage": {"ec2:vpcs": "partial", "rds:db_instances": "complete"},
        "resources": [
            {
                "aws_id": "db-1",
                "key": "k-db",
                "attributes": {"publicly_accessible": True, "engine": "postgres"},
            }
        ],
    }
    state = {
        "vpc-1": {"address": "aws_vpc.main", "read": "ec2:vpcs", "attributes": {}},
        "db-1": {
            "address": "aws_db_instance.main",
            "read": "rds:db_instances",
            "attributes": {"publicly_accessible": False},
        },
    }
    items = {i.aws_id: i for i in detect_drift(snapshot=snap, state_by_id=state)}
    assert items["vpc-1"].status == "unknown"  # partial read never says missing_in_aws
    assert items["db-1"].status == "changed_outside_tf"

    # Merged alone is NOT Trusted
    assert (
        is_fix_trusted(
            merged=True,
            post_merge_snapshot_complete=False,
            post_merge_scan_time=_T0 + timedelta(hours=1),
            merged_at=_T0,
            problem_still_present=False,
            new_problems_introduced=False,
        )[0]
        is False
    )
    assert (
        is_fix_trusted(
            merged=True,
            post_merge_snapshot_complete=True,
            post_merge_scan_time=_T0 + timedelta(hours=1),
            merged_at=_T0,
            problem_still_present=False,
            new_problems_introduced=False,
        )[0]
        is True
    )


def test_webhook_rejects_http_private_metadata_and_signs_hmac() -> None:
    with pytest.raises(WebhookRefusedError, match="https"):
        validate_webhook_url("http://example.com/hook", resolved_ips=["93.184.216.34"])
    with pytest.raises(WebhookRefusedError, match="forbidden"):
        validate_webhook_url("https://internal.local/hook", resolved_ips=["127.0.0.1"])
    with pytest.raises(WebhookRefusedError, match="forbidden"):
        validate_webhook_url("https://meta.local/hook", resolved_ips=["169.254.169.254"])
    assert validate_webhook_url("https://example.com/hook", resolved_ips=["93.184.216.34"]) == [
        "93.184.216.34"
    ]
    sig = sign_webhook_payload(b"test-secret", "1700000000", "evt-1", b'{"ok":true}')
    assert len(sig) == 64 and "test-secret" not in sig
