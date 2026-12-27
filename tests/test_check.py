"""Step 2 tests: cloudspartanx check (8 cases)."""

from __future__ import annotations

import shutil
from pathlib import Path

from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS, check_folders

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL = REPO_ROOT / "engine" / "fixtures" / "canonical_regression"
BASELINE = CANONICAL / "baseline"
PATCH_SAFE = CANONICAL / "patch_safe"
PATCH_REGRESSION = CANONICAL / "patch_regression"


def _copy_dir(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst)
    return dst


def _copy_tf_only(src: Path, dst: Path) -> Path:
    dst.mkdir(parents=True)
    for p in src.iterdir():
        if p.is_file() and (p.name.endswith(".tf") or p.name == ".terraform.lock.hcl"):
            shutil.copyfile(p, dst / p.name)
    return dst


def test_baseline_to_patch_safe_passes(tmp_path: Path) -> None:
    old = _copy_tf_only(BASELINE, tmp_path / "old")
    new = _copy_tf_only(PATCH_SAFE, tmp_path / "new")
    report = check_folders(old, new)
    assert report.outcome == PASS, report.format_plain()
    assert report.exit_code == 0


def test_baseline_to_patch_regression_blocks_and_names_db_connection() -> None:
    report = check_folders(BASELINE, PATCH_REGRESSION)
    assert report.outcome == BLOCK, report.format_plain()
    assert report.exit_code == 1
    plain = report.format_plain()
    assert "INV-FUNC-001" in plain
    assert "aws_db_instance.database" in plain or "database" in plain.lower()


def test_baseline_to_baseline_blocks_already_broken() -> None:
    report = check_folders(BASELINE, BASELINE)
    assert report.outcome == BLOCK, report.format_plain()
    assert "already broken before this change" in report.format_plain()


def test_s3_public_access_block_change_is_not_checked(tmp_path: Path) -> None:
    old = _copy_dir(PATCH_SAFE, tmp_path / "old")
    new = _copy_dir(PATCH_SAFE, tmp_path / "new")
    s3_old = (
        'resource "aws_s3_bucket_public_access_block" "b" {\n'
        '  bucket                  = "demo-bucket"\n'
        "  block_public_acls       = true\n"
        "}\n"
    )
    s3_new = s3_old.replace("true", "false")
    (old / "s3.tf").write_text(s3_old, encoding="utf-8")
    (new / "s3.tf").write_text(s3_new, encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()
    assert report.exit_code == 2


def test_storage_encrypted_false_is_not_checked(tmp_path: Path) -> None:
    old = _copy_dir(PATCH_SAFE, tmp_path / "old")
    new = _copy_dir(PATCH_SAFE, tmp_path / "new")
    main_tf = (new / "main.tf").read_text(encoding="utf-8")
    main_tf = main_tf.replace(
        "  skip_final_snapshot         = true",
        "  skip_final_snapshot         = true\n  storage_encrypted           = false",
    )
    (new / "main.tf").write_text(main_tf, encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()


def test_provider_region_change_is_not_checked(tmp_path: Path) -> None:
    old = _copy_dir(PATCH_SAFE, tmp_path / "old")
    new = _copy_dir(PATCH_SAFE, tmp_path / "new")
    (old / "provider.tf").write_text(
        'provider "aws" {\n  region = "us-east-1"\n}\n', encoding="utf-8"
    )
    (new / "provider.tf").write_text(
        'provider "aws" {\n  region = "eu-west-1"\n}\n', encoding="utf-8"
    )

    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()


def test_mysql_without_app_to_db_rule_is_never_pass(tmp_path: Path) -> None:
    old = _copy_dir(PATCH_SAFE, tmp_path / "old")
    new = _copy_dir(PATCH_SAFE, tmp_path / "new")
    for folder in (old, new):
        text = (folder / "main.tf").read_text(encoding="utf-8")
        text = text.replace(
            'engine                      = "postgres"', 'engine                      = "mysql"'
        )
        (folder / "main.tf").write_text(text, encoding="utf-8")

    # Remove the app_to_db_5432 rule from new
    new_text = (new / "main.tf").read_text(encoding="utf-8")
    start = new_text.index('resource "aws_security_group_rule" "app_to_db_5432"')
    end = new_text.index("}\n", start) + 2
    (new / "main.tf").write_text(new_text[:start] + new_text[end:], encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome != PASS, report.format_plain()


def test_module_block_is_not_checked(tmp_path: Path) -> None:
    old = _copy_dir(PATCH_SAFE, tmp_path / "old")
    new = _copy_dir(PATCH_SAFE, tmp_path / "new")
    mod_tf = 'module "vpc" {\n  source = "./modules/vpc"\n}\n'
    (old / "mod.tf").write_text(mod_tf, encoding="utf-8")
    (new / "mod.tf").write_text(mod_tf, encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED, report.format_plain()
