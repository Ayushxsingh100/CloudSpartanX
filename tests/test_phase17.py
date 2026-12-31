"""Tests for Phase 17: safe directions, auto-fix vs plan-only, idempotency, repair states."""

from __future__ import annotations

from pathlib import Path

import pytest

from cloudspartanx.checker import check_folders
from cloudspartanx.safe_directions import (
    apply_finding_repair_state,
    judge_direction,
    plan_or_fix_attribute,
)


def test_safe_directions_reverse_is_always_block() -> None:
    assert judge_direction("aws_db_instance", "publicly_accessible", True, False) == "PASS"
    assert judge_direction("aws_db_instance", "publicly_accessible", False, True) == "BLOCK"
    assert judge_direction("aws_db_instance", "backup_retention_period", 0, 7) == "PASS"
    assert judge_direction("aws_db_instance", "backup_retention_period", 7, 0) == "BLOCK"
    assert judge_direction("aws_db_instance", "deletion_protection", False, True) == "PASS"
    assert judge_direction("aws_db_instance", "deletion_protection", True, False) == "BLOCK"
    assert judge_direction("aws_kms_key", "enable_key_rotation", False, True) == "PASS"
    assert judge_direction("aws_kms_key", "enable_key_rotation", True, False) == "BLOCK"
    assert judge_direction("aws_cloudtrail", "enable_logging", False, True) == "PASS"
    assert judge_direction("aws_cloudtrail", "enable_key_rotation", False, True) == "NOT_CHECKED"


def test_encryption_is_plan_only_and_fixes_are_idempotent() -> None:
    tf_enc = 'resource "aws_db_instance" "db" {\n  storage_encrypted = false\n}\n'
    enc = plan_or_fix_attribute("aws_db_instance", "storage_encrypted", tf_enc)
    assert enc["mode"] == "plan_only"
    assert enc["allow_pr"] is False

    tf_dyn = 'resource "aws_db_instance" "db" {\n  publicly_accessible = var.pub\n}\n'
    dyn = plan_or_fix_attribute(
        "aws_db_instance", "publicly_accessible", tf_dyn, source_is_dynamic=True
    )
    assert dyn["mode"] == "plan_only"
    assert dyn["allow_pr"] is False

    tf_pub = 'resource "aws_db_instance" "db" {\n  publicly_accessible = true\n}\n'
    fix1 = plan_or_fix_attribute("aws_db_instance", "publicly_accessible", tf_pub)
    assert fix1["mode"] == "auto_fix" and fix1["changed"] is True
    assert "cut off" in fix1["warning"]
    fix2 = plan_or_fix_attribute("aws_db_instance", "publicly_accessible", fix1["updated_text"])
    assert fix2["changed"] is False and fix2["allow_pr"] is False

    tf_bk = 'resource "aws_db_instance" "db" {\n  backup_retention_period = 0\n}\n'
    bk = plan_or_fix_attribute("aws_db_instance", "backup_retention_period", tf_bk)
    assert bk["changed"] is True and "restart" in bk["warning"]


def test_finding_repair_lifecycle_and_superseded_approval() -> None:
    records = [{"finding_id": "f1", "state": "open", "approval_valid": True}]
    apply_finding_repair_state(records, finding_id="f1", action="acknowledge")
    assert records[0]["state"] == "acknowledged" and records[0]["hidden"] is False

    apply_finding_repair_state(records, finding_id="f1", action="register_fix", fix_id="fix-1")
    assert records[0]["state"] == "in_repair"

    apply_finding_repair_state(records, finding_id="f1", action="register_fix", fix_id="fix-2")
    assert records[0]["superseded_fixes"] == ["fix-1"]
    assert records[0]["approval_valid"] is False

    apply_finding_repair_state(records, finding_id="f1", action="refuse_fix")
    assert records[0]["state"] == "open"

    apply_finding_repair_state(records, finding_id="f1", action="complete_scan_clean")
    assert records[0]["state"] == "fixed"


_KEY = 'resource "aws_kms_key" "k" {{\n  enable_key_rotation = {on}\n{more}}}\n'
_KEEP = "  lifecycle {{\n    ignore_changes = {what}\n  }}\n"


@pytest.mark.parametrize(
    ("more", "outcome"),
    [
        ("", "PASS"),
        ('  key_usage = "ENCRYPT_DECRYPT"\n', "PASS"),
        (_KEEP.format(what="[description]"), "PASS"),
        (_KEEP.format(what="all"), "NOT_CHECKED"),
        (_KEEP.format(what="[\n description, # ]\n enable_key_rotation,\n ]"), "NOT_CHECKED"),
        ('  customer_master_key_spec = "RSA_2048"\n', "NOT_CHECKED"),
        ("  key_usage = var.usage\n", "NOT_CHECKED"),
        ('  custom_key_store_id = "cks-1"\n', "NOT_CHECKED"),
    ],
)
def test_a_change_that_aws_never_gets_is_no_pass(tmp_path: Path, more: str, outcome: str) -> None:
    for name, on in (("old", "false"), ("new", "true")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(_KEY.format(on=on, more=more), "utf-8")
    assert check_folders(tmp_path / "old", tmp_path / "new").outcome == outcome
    assert check_folders(tmp_path / "new", tmp_path / "old").outcome == "BLOCK"
