"""Phase 2 review fix tests for Part A (3 tests)."""

from __future__ import annotations

import shutil
from pathlib import Path

from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS, check_folders

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL = REPO_ROOT / "engine" / "fixtures" / "canonical_regression"
PATCH_SAFE = CANONICAL / "patch_safe"


def _copy_tf(src: Path, dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    for p in src.iterdir():
        if p.is_file() and (p.name.endswith(".tf") or p.name == ".terraform.lock.hcl"):
            shutil.copyfile(p, dst / p.name)
    return dst


def test_a1_changed_unknown_values_are_not_checked(tmp_path: Path) -> None:
    cases = [
        (
            "s3_pab_var_swap",
            'variable "a" {\n  type = bool\n}\nvariable "b" {\n  type = bool\n}\n'
            'resource "aws_s3_bucket_public_access_block" "p" {\n'
            '  bucket = "b1"\n'
            "  block_public_acls = var.a\n"
            "  block_public_policy = true\n"
            "  ignore_public_acls = true\n"
            "  restrict_public_buckets = true\n"
            "}\n",
            'variable "a" {\n  type = bool\n}\nvariable "b" {\n  type = bool\n}\n'
            'resource "aws_s3_bucket_public_access_block" "p" {\n'
            '  bucket = "b1"\n'
            "  block_public_acls = var.b\n"
            "  block_public_policy = true\n"
            "  ignore_public_acls = true\n"
            "  restrict_public_buckets = true\n"
            "}\n",
        ),
        (
            "storage_encrypted_var_swap",
            'variable "a" {\n  type = bool\n}\nvariable "b" {\n  type = bool\n}\n',
            'variable "a" {\n  type = bool\n}\nvariable "b" {\n  type = bool\n}\n',
        ),
        (
            "iam_policy_var_swap",
            'variable "p" {\n  type = string\n}\nvariable "q" {\n  type = string\n}\n'
            'resource "aws_iam_policy" "pol" {\n  name = "pol"\n  policy = var.p\n}\n',
            'variable "p" {\n  type = string\n}\nvariable "q" {\n  type = string\n}\n'
            'resource "aws_iam_policy" "pol" {\n  name = "pol"\n  policy = var.q\n}\n',
        ),
        (
            "new_iam_policy_unknown_resource",
            "",
            'variable "p" {\n  type = string\n}\n'
            'resource "aws_iam_policy" "pol" {\n'
            '  name = "pol"\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect = "Allow"\n'
            '      Action = ["s3:GetObject"]\n'
            "      Resource = var.p\n"
            "    }]\n"
            "  })\n"
            "}\n",
        ),
        (
            "attachment_arn_var_swap",
            'variable "p" {\n  type = string\n}\nvariable "q" {\n  type = string\n}\n'
            'resource "aws_iam_role_policy_attachment" "a" {\n'
            '  role = "r"\n  policy_arn = var.p\n'
            "}\n",
            'variable "p" {\n  type = string\n}\nvariable "q" {\n  type = string\n}\n'
            'resource "aws_iam_role_policy_attachment" "a" {\n'
            '  role = "r"\n  policy_arn = var.q\n'
            "}\n",
        ),
        (
            "ingress_3306_cidr_var_swap",
            'variable "a" {\n  type = string\n}\nvariable "b" {\n  type = string\n}\n'
            'resource "aws_security_group_rule" "db3306" {\n'
            '  type = "ingress"\n'
            '  protocol = "tcp"\n'
            "  from_port = 3306\n"
            "  to_port = 3306\n"
            "  cidr_blocks = [var.a]\n"
            "  security_group_id = aws_security_group.db.id\n"
            "}\n",
            'variable "a" {\n  type = string\n}\nvariable "b" {\n  type = string\n}\n'
            'resource "aws_security_group_rule" "db3306" {\n'
            '  type = "ingress"\n'
            '  protocol = "tcp"\n'
            "  from_port = 3306\n"
            "  to_port = 3306\n"
            "  cidr_blocks = [var.b]\n"
            "  security_group_id = aws_security_group.db.id\n"
            "}\n",
        ),
    ]
    for name, old_extra, new_extra in cases:
        old = _copy_tf(PATCH_SAFE, tmp_path / f"{name}_old")
        new = _copy_tf(PATCH_SAFE, tmp_path / f"{name}_new")
        if name == "storage_encrypted_var_swap":
            for folder, vname in ((old, "var.a"), (new, "var.b")):
                m = (folder / "main.tf").read_text(encoding="utf-8")
                m = m.replace(
                    "  skip_final_snapshot         = true",
                    "  skip_final_snapshot         = true\n"
                    f"  storage_encrypted           = {vname}",
                )
                (folder / "main.tf").write_text(m, encoding="utf-8")
        if old_extra:
            (old / "extra.tf").write_text(old_extra, encoding="utf-8")
        if new_extra:
            (new / "extra.tf").write_text(new_extra, encoding="utf-8")

        report = check_folders(old, new)
        assert report.outcome == NOT_CHECKED, f"{name}: {report.format_plain()}"


def test_a2_pab_moved_blocks_and_a3_module_subfolder_file_not_checked(tmp_path: Path) -> None:
    # A2: moving public access block from bucket_a to bucket_b leaves bucket_a unprotected -> BLOCK
    old = _copy_tf(PATCH_SAFE, tmp_path / "a2_old")
    new = _copy_tf(PATCH_SAFE, tmp_path / "a2_new")
    buckets = (
        'resource "aws_s3_bucket" "a" {\n  bucket = "bucket-a"\n}\n'
        'resource "aws_s3_bucket" "b" {\n  bucket = "bucket-b"\n}\n'
    )
    pab_tpl = (
        'resource "aws_s3_bucket_public_access_block" "p" {{\n'
        "  bucket                  = aws_s3_bucket.{target}.id\n"
        "  block_public_acls       = true\n"
        "  block_public_policy     = true\n"
        "  ignore_public_acls      = true\n"
        "  restrict_public_buckets = true\n"
        "}}\n"
    )
    (old / "s3.tf").write_text(buckets + pab_tpl.format(target="a"), encoding="utf-8")
    (new / "s3.tf").write_text(buckets + pab_tpl.format(target="b"), encoding="utf-8")
    r_a2 = check_folders(old, new)
    assert r_a2.outcome == BLOCK, r_a2.format_plain()

    # A3: changed file in module subfolder templates/policy.json -> NOT_CHECKED
    m_old = _copy_tf(PATCH_SAFE, tmp_path / "a3_old")
    m_new = _copy_tf(PATCH_SAFE, tmp_path / "a3_new")
    for folder, content in ((m_old, '{"v":1}'), (m_new, '{"v":2}')):
        mod = folder / "modules" / "sec"
        (mod / "templates").mkdir(parents=True, exist_ok=True)
        (mod / "main.tf").write_text("locals {\n  ok = true\n}\n", encoding="utf-8")
        (mod / "templates" / "policy.json").write_text(content, encoding="utf-8")
        with (folder / "main.tf").open("a", encoding="utf-8") as fh:
            fh.write('\nmodule "sec" {\n  source = "./modules/sec"\n}\n')
    r_a3 = check_folders(m_old, m_new)
    assert r_a3.outcome == NOT_CHECKED, r_a3.format_plain()
    assert "templates/policy.json" in r_a3.format_plain()


def test_a4_policy_doc_and_module_string_policy_and_a5_moved_line_note(tmp_path: Path) -> None:
    # A4a: narrow aws_iam_policy_document used only by aws_iam_policy.policy -> PASS
    old_doc = _copy_tf(PATCH_SAFE, tmp_path / "doc_old")
    new_doc = _copy_tf(PATCH_SAFE, tmp_path / "doc_new")
    (new_doc / "iam.tf").write_text(
        'data "aws_iam_policy_document" "narrow" {\n'
        "  statement {\n"
        '    effect    = "Allow"\n'
        '    actions   = ["s3:GetObject"]\n'
        '    resources = ["arn:aws:s3:::demo-bucket/file.txt"]\n'
        "  }\n"
        "}\n"
        'resource "aws_iam_policy" "narrow" {\n'
        '  name   = "narrow"\n'
        "  policy = data.aws_iam_policy_document.narrow.json\n"
        "}\n",
        encoding="utf-8",
    )
    r_doc = check_folders(old_doc, new_doc)
    assert r_doc.outcome == PASS, r_doc.format_plain()

    # A4b: policy passed as a string module input (tostring(jsonencode(...)))
    def _make_pol_mod(root: Path, action: str, resource: str) -> Path:
        _copy_tf(PATCH_SAFE, root)
        mod = root / "modules" / "pol"
        mod.mkdir(parents=True, exist_ok=True)
        (mod / "main.tf").write_text(
            'variable "pol" {\n  type = string\n}\n'
            'resource "aws_iam_policy" "p" {\n'
            '  name   = "mod-pol"\n'
            "  policy = var.pol\n"
            "}\n",
            encoding="utf-8",
        )
        with (root / "main.tf").open("a", encoding="utf-8") as fh:
            fh.write(
                '\nmodule "pol" {\n'
                '  source = "./modules/pol"\n'
                "  pol = jsonencode({\n"
                '    Version = "2012-10-17"\n'
                "    Statement = [{\n"
                '      Effect = "Allow"\n'
                f'      Action = ["{action}"]\n'
                f'      Resource = "{resource}"\n'
                "    }]\n"
                "  })\n"
                "}\n"
            )
        return root

    base_mod = _copy_tf(PATCH_SAFE, tmp_path / "pol_base")
    bad_mod = _make_pol_mod(tmp_path / "pol_bad", "*", "*")
    good_mod = _make_pol_mod(tmp_path / "pol_good", "s3:GetObject", "arn:aws:s3:::my-bucket/k")
    assert check_folders(base_mod, bad_mod).outcome == BLOCK
    r_good_mod = check_folders(base_mod, good_mod)
    assert r_good_mod.outcome == PASS, r_good_mod.format_plain()

    # A5: adding a comment above a terraform block inside a module must not trigger Not checked
    a5_old = _copy_tf(PATCH_SAFE, tmp_path / "a5_old")
    a5_new = _copy_tf(PATCH_SAFE, tmp_path / "a5_new")
    for folder, comment in ((a5_old, ""), (a5_new, "# moved line\n")):
        mod = folder / "modules" / "cfg"
        mod.mkdir(parents=True, exist_ok=True)
        (mod / "main.tf").write_text(
            comment + 'terraform {\n  required_version = ">= 1.15.0"\n}\n',
            encoding="utf-8",
        )
        with (folder / "main.tf").open("a", encoding="utf-8") as fh:
            fh.write('\nmodule "cfg" {\n  source = "./modules/cfg"\n}\n')
    r_a5 = check_folders(a5_old, a5_new)
    assert r_a5.outcome == PASS, r_a5.format_plain()
