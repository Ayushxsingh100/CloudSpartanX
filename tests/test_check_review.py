"""Review fixes tests for Part A: checker false passes (6 cases)."""

from __future__ import annotations

import shutil
from pathlib import Path

from cloudspartanx.checker import BLOCK, NOT_CHECKED, check_folders

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL = REPO_ROOT / "engine" / "fixtures" / "canonical_regression"
BASELINE = CANONICAL / "baseline"
PATCH_SAFE = CANONICAL / "patch_safe"


def _copy_tf_only(src: Path, dst: Path) -> Path:
    dst.mkdir(parents=True)
    for p in src.iterdir():
        if p.is_file() and (p.name.endswith(".tf") or p.name == ".terraform.lock.hcl"):
            shutil.copyfile(p, dst / p.name)
    return dst


def test_variable_change_to_storage_encrypted_is_not_checked(tmp_path: Path) -> None:
    old = _copy_tf_only(PATCH_SAFE, tmp_path / "old")
    new = _copy_tf_only(PATCH_SAFE, tmp_path / "new")
    for folder, default in ((old, "true"), (new, "false")):
        text = (folder / "main.tf").read_text(encoding="utf-8")
        text = text.replace(
            "  skip_final_snapshot         = true",
            "  skip_final_snapshot         = true\n  storage_encrypted           = var.enc",
        )
        (folder / "main.tf").write_text(text, encoding="utf-8")
        (folder / "variables.tf").write_text(
            f'variable "enc" {{\n  type    = bool\n  default = {default}\n}}\n',
            encoding="utf-8",
        )

    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()


def test_local_change_to_s3_is_not_checked(tmp_path: Path) -> None:
    old = _copy_tf_only(PATCH_SAFE, tmp_path / "old")
    new = _copy_tf_only(PATCH_SAFE, tmp_path / "new")
    s3_tf = (
        'resource "aws_s3_bucket_public_access_block" "b" {\n'
        '  bucket            = "demo-bucket"\n'
        "  block_public_acls = local.block\n"
        "}\n"
    )
    for folder, val in ((old, "true"), (new, "false")):
        (folder / "s3.tf").write_text(s3_tf, encoding="utf-8")
        (folder / "locals.tf").write_text(
            f"locals {{\n  block = {val}\n}}\n",
            encoding="utf-8",
        )

    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()


def test_count_app_server_with_broken_db_rule_blocks(tmp_path: Path) -> None:
    old = _copy_tf_only(PATCH_SAFE, tmp_path / "old")
    new = _copy_tf_only(PATCH_SAFE, tmp_path / "new")
    for folder in (old, new):
        text = (folder / "main.tf").read_text(encoding="utf-8")
        text = text.replace(
            'resource "aws_instance" "app" {',
            'resource "aws_instance" "app" {\n  count = 2',
        )
        (folder / "main.tf").write_text(text, encoding="utf-8")

    # Break DB rule in new
    new_text = (new / "main.tf").read_text(encoding="utf-8")
    start = new_text.index('resource "aws_security_group_rule" "app_to_db_5432"')
    end = new_text.index("}\n", start) + 2
    new_text = new_text[:start] + new_text[end:]
    new_text = new_text.replace(
        'resource "aws_security_group" "db" {\n'
        '  name        = "db"\n'
        '  description = "Database security group"\n'
        "  vpc_id      = aws_vpc.main.id\n"
        "  egress      = []",
        'resource "aws_security_group" "db" {\n'
        '  name        = "db"\n'
        '  description = "Database security group"\n'
        "  vpc_id      = aws_vpc.main.id\n"
        "  ingress     = []\n"
        "  egress      = []",
    )
    (new / "main.tf").write_text(new_text, encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome == BLOCK, report.format_plain()


def test_port_3389_to_world_is_not_checked(tmp_path: Path) -> None:
    old = _copy_tf_only(PATCH_SAFE, tmp_path / "old")
    new = _copy_tf_only(PATCH_SAFE, tmp_path / "new")
    text = (new / "main.tf").read_text(encoding="utf-8")
    text = text.replace("  ingress     = []\n", "")
    text += (
        '\nresource "aws_security_group_rule" "rdp_public" {\n'
        '  type              = "ingress"\n'
        '  protocol          = "tcp"\n'
        "  from_port         = 3389\n"
        "  to_port           = 3389\n"
        '  cidr_blocks       = ["0.0.0.0/0"]\n'
        "  security_group_id = aws_security_group.app.id\n"
        "}\n"
    )
    (new / "main.tf").write_text(text, encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()
    assert "opens a port to a public range that no rule judges" in report.format_plain()


def test_port_5432_to_half_internet_is_not_checked(tmp_path: Path) -> None:
    old = _copy_tf_only(PATCH_SAFE, tmp_path / "old")
    new = _copy_tf_only(PATCH_SAFE, tmp_path / "new")
    text = (new / "main.tf").read_text(encoding="utf-8")
    text = text.replace(
        'resource "aws_security_group" "db" {',
        'resource "aws_security_group" "db" {',
    )
    text += (
        '\nresource "aws_security_group_rule" "db_half_internet" {\n'
        '  type              = "ingress"\n'
        '  protocol          = "tcp"\n'
        "  from_port         = 5432\n"
        "  to_port           = 5432\n"
        '  cidr_blocks       = ["0.0.0.0/1"]\n'
        "  security_group_id = aws_security_group.db.id\n"
        "}\n"
    )
    (new / "main.tf").write_text(text, encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()
    assert "opens a port to a public range that no rule judges" in report.format_plain()


def test_public_ssh_with_s3_change_and_no_connected_pair_blocks(tmp_path: Path) -> None:
    old = _copy_tf_only(PATCH_SAFE, tmp_path / "old")
    new = _copy_tf_only(PATCH_SAFE, tmp_path / "new")
    # Disconnect app and db in BOTH old and new so no pair is connected
    for folder in (old, new):
        text = (folder / "main.tf").read_text(encoding="utf-8")
        start = text.index('resource "aws_security_group_rule" "app_to_db_5432"')
        end = text.index("}\n", start) + 2
        text = text[:start] + text[end:]
        text = text.replace(
            'resource "aws_security_group" "db" {\n'
            '  name        = "db"\n'
            '  description = "Database security group"\n'
            "  vpc_id      = aws_vpc.main.id\n"
            "  egress      = []",
            'resource "aws_security_group" "db" {\n'
            '  name        = "db"\n'
            '  description = "Database security group"\n'
            "  vpc_id      = aws_vpc.main.id\n"
            "  ingress     = []\n"
            "  egress      = []",
        )
        (folder / "main.tf").write_text(text, encoding="utf-8")

    # Add S3 change (Not checked) AND open public SSH (Block) in new
    s3_old = (
        'resource "aws_s3_bucket_public_access_block" "b" {\n'
        '  bucket            = "demo-bucket"\n'
        "  block_public_acls = true\n"
        "}\n"
    )
    (old / "s3.tf").write_text(s3_old, encoding="utf-8")
    (new / "s3.tf").write_text(s3_old.replace("true", "false"), encoding="utf-8")

    new_main = (new / "main.tf").read_text(encoding="utf-8")
    new_main = new_main.replace("  ingress     = []\n", "", 1)
    new_main += (
        '\nresource "aws_security_group_rule" "ssh_open" {\n'
        '  type              = "ingress"\n'
        '  protocol          = "tcp"\n'
        "  from_port         = 22\n"
        "  to_port           = 22\n"
        '  cidr_blocks       = ["0.0.0.0/0"]\n'
        "  security_group_id = aws_security_group.app.id\n"
        "}\n"
    )
    (new / "main.tf").write_text(new_main, encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome == BLOCK, report.format_plain()


def test_unknown_value_behind_changed_local_is_not_checked(tmp_path: Path) -> None:
    """A change hidden behind a variable without a default must never be a Pass."""
    folders = []
    for name, expr in (("old", "var.enc"), ("new", "!var.enc")):
        folder = tmp_path / name
        shutil.copytree(PATCH_SAFE, folder)
        main_tf = folder / "main.tf"
        text = main_tf.read_text(encoding="utf-8")
        anchor = "skip_final_snapshot         = true"
        assert anchor in text
        main_tf.write_text(
            text.replace(anchor, anchor + "\n  storage_encrypted = local.enc"), encoding="utf-8"
        )
        (folder / "enc.tf").write_text(
            'variable "enc" {\n  type = bool\n}\n\nlocals {\n  enc = ' + expr + "\n}\n",
            encoding="utf-8",
        )
        folders.append(folder)
    report = check_folders(folders[0], folders[1])
    assert report.outcome == NOT_CHECKED, report.reasons
