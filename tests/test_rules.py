"""Step 7b tests: S3, IAM, and existing-problem rules (3 tests)."""

from __future__ import annotations

import shutil
from pathlib import Path

from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS, check_folders

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL = REPO_ROOT / "engine" / "fixtures" / "canonical_regression"
BASELINE = CANONICAL / "baseline"
PATCH_SAFE = CANONICAL / "patch_safe"


def _copy_tf(src: Path, dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    for p in src.iterdir():
        if p.is_file() and (p.name.endswith(".tf") or p.name == ".terraform.lock.hcl"):
            shutil.copyfile(p, dst / p.name)
    return dst


def test_s3_rules_table(tmp_path: Path) -> None:
    cases = [
        (
            "all_flags_on",
            "",
            'resource "aws_s3_bucket_public_access_block" "b" {\n'
            '  bucket                  = "demo-bucket"\n'
            "  block_public_acls       = true\n"
            "  block_public_policy     = true\n"
            "  ignore_public_acls      = true\n"
            "  restrict_public_buckets = true\n"
            "}\n",
            PASS,
        ),
        (
            "one_flag_off",
            "",
            'resource "aws_s3_bucket_public_access_block" "b" {\n'
            '  bucket                  = "demo-bucket"\n'
            "  block_public_acls       = true\n"
            "  block_public_policy     = false\n"
            "  ignore_public_acls      = true\n"
            "  restrict_public_buckets = true\n"
            "}\n",
            BLOCK,
        ),
        (
            "flag_unknown",
            "",
            'variable "flag" {\n  type = bool\n}\n'
            'resource "aws_s3_bucket_public_access_block" "b" {\n'
            '  bucket                  = "demo-bucket"\n'
            "  block_public_acls       = var.flag\n"
            "  block_public_policy     = true\n"
            "  ignore_public_acls      = true\n"
            "  restrict_public_buckets = true\n"
            "}\n",
            NOT_CHECKED,
        ),
        (
            "block_removed_while_bucket_stays",
            'resource "aws_s3_bucket" "b" {\n  bucket = "demo-bucket"\n}\n'
            'resource "aws_s3_bucket_public_access_block" "b" {\n'
            "  bucket                  = aws_s3_bucket.b.id\n"
            "  block_public_acls       = true\n"
            "  block_public_policy     = true\n"
            "  ignore_public_acls      = true\n"
            "  restrict_public_buckets = true\n"
            "}\n",
            'resource "aws_s3_bucket" "b" {\n  bucket = "demo-bucket"\n}\n',
            BLOCK,
        ),
        (
            "public_policy",
            "",
            'resource "aws_s3_bucket_policy" "p" {\n'
            '  bucket = "demo-bucket"\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect    = "Allow"\n'
            '      Principal = "*"\n'
            '      Action    = "s3:GetObject"\n'
            '      Resource  = "arn:aws:s3:::demo-bucket/*"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            BLOCK,
        ),
        (
            "public_acl",
            "",
            'resource "aws_s3_bucket_acl" "a" {\n'
            '  bucket = "demo-bucket"\n'
            '  acl    = "public-read"\n'
            "}\n",
            BLOCK,
        ),
    ]
    for name, old_extra, new_extra, expected in cases:
        old = _copy_tf(PATCH_SAFE, tmp_path / f"{name}_old")
        new = _copy_tf(PATCH_SAFE, tmp_path / f"{name}_new")
        if old_extra:
            (old / "s3.tf").write_text(old_extra, encoding="utf-8")
        if new_extra:
            (new / "s3.tf").write_text(new_extra, encoding="utf-8")
        report = check_folders(old, new)
        assert report.outcome == expected, f"{name}: {report.format_plain()}"


def test_iam_rules_table(tmp_path: Path) -> None:
    admin_json = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
    )
    cases = [
        (
            "exact_actions",
            'resource "aws_iam_policy" "p" {\n'
            '  name = "read-one"\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect   = "Allow"\n'
            '      Action   = ["s3:GetObject"]\n'
            '      Resource = "arn:aws:s3:::my-bucket/key"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            PASS,
        ),
        (
            "admin_jsonencode",
            'resource "aws_iam_policy" "p" {\n'
            '  name = "admin"\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            '    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n'
            "  })\n"
            "}\n",
            BLOCK,
        ),
        (
            "admin_json_string",
            'resource "aws_iam_policy" "p" {\n'
            '  name   = "admin"\n'
            f"  policy = {admin_json!r}\n".replace("'", '"')
            + "}\n",
            BLOCK,
        ),
        (
            "admin_policy_document",
            'data "aws_iam_policy_document" "adm" {\n'
            "  statement {\n"
            '    effect    = "Allow"\n'
            '    actions   = ["*"]\n'
            '    resources = ["*"]\n'
            "  }\n"
            "}\n"
            'resource "aws_iam_policy" "p" {\n'
            '  name   = "admin"\n'
            "  policy = data.aws_iam_policy_document.adm.json\n"
            "}\n",
            BLOCK,
        ),
        (
            "admin_via_local",
            "locals {\n"
            '  pol = jsonencode({ Version = "2012-10-17", '
            'Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })\n'
            "}\n"
            'resource "aws_iam_policy" "p" {\n'
            '  name   = "admin"\n'
            "  policy = local.pol\n"
            "}\n",
            BLOCK,
        ),
        (
            "s3_wildcard",
            'resource "aws_iam_policy" "p" {\n'
            '  name = "s3all"\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect = "Allow", Action = "s3:*", Resource = "arn:aws:s3:::b/*"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            NOT_CHECKED,
        ),
        (
            "iam_passrole",
            'resource "aws_iam_policy" "p" {\n'
            '  name = "pr"\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::1:role/r"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            NOT_CHECKED,
        ),
        (
            "not_action",
            'resource "aws_iam_policy" "p" {\n'
            '  name = "na"\n'
            "  policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect = "Allow", NotAction = "s3:DeleteObject", '
            'Resource = "arn:aws:s3:::b/*"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            NOT_CHECKED,
        ),
        (
            "role_trust_star",
            'resource "aws_iam_role" "r" {\n'
            '  name = "bad-role"\n'
            "  assume_role_policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect = "Allow", Principal = "*", Action = "sts:AssumeRole"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            BLOCK,
        ),
        (
            "role_trust_aws_list_star",
            'resource "aws_iam_role" "r" {\n'
            '  name = "bad-role-list"\n'
            "  assume_role_policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect = "Allow", Principal = { AWS = ["*"] }, Action = "sts:AssumeRole"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            BLOCK,
        ),
        (
            "role_trust_ec2_service",
            'resource "aws_iam_role" "r" {\n'
            '  name = "ec2-role"\n'
            "  assume_role_policy = jsonencode({\n"
            '    Version = "2012-10-17"\n'
            "    Statement = [{\n"
            '      Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, '
            'Action = "sts:AssumeRole"\n'
            "    }]\n"
            "  })\n"
            "}\n",
            PASS,
        ),
        (
            "administrator_access_attached",
            'resource "aws_iam_role_policy_attachment" "a" {\n'
            '  role       = "my-role"\n'
            '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n'
            "}\n",
            BLOCK,
        ),
    ]
    for name, iam_hcl, expected in cases:
        old = _copy_tf(PATCH_SAFE, tmp_path / f"{name}_old")
        new = _copy_tf(PATCH_SAFE, tmp_path / f"{name}_new")
        if name == "admin_json_string":
            iam_hcl = (
                'resource "aws_iam_policy" "p" {\n'
                '  name   = "admin"\n'
                "  policy = jsonencode({\n"
                '    Version = "2012-10-17"\n'
                '    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n'
                "  })\n"
                "}\n"
            )
            # Also test literal JSON heredoc string
            iam_hcl = (
                'resource "aws_iam_policy" "p" {\n'
                '  name   = "admin"\n'
                "  policy = <<EOF\n"
                f"{admin_json}\n"
                "EOF\n"
                "}\n"
            )
        (new / "iam.tf").write_text(iam_hcl, encoding="utf-8")
        report = check_folders(old, new)
        assert report.outcome == expected, f"{name}: {report.format_plain()}"


def test_unchanged_public_bucket_is_existing_problem_and_does_not_block_ssh_fix(
    tmp_path: Path,
) -> None:
    old = _copy_tf(BASELINE, tmp_path / "old")
    new = _copy_tf(PATCH_SAFE, tmp_path / "new")
    bad_pab = (
        'resource "aws_s3_bucket_public_access_block" "old_bad" {\n'
        '  bucket                  = "legacy-bucket"\n'
        "  block_public_acls       = false\n"
        "  block_public_policy     = true\n"
        "  ignore_public_acls      = true\n"
        "  restrict_public_buckets = true\n"
        "}\n"
    )
    (old / "s3.tf").write_text(bad_pab, encoding="utf-8")
    (new / "s3.tf").write_text(bad_pab, encoding="utf-8")

    report = check_folders(old, new)
    assert report.outcome == PASS, report.format_plain()
    assert any("old_bad" in ep for ep in report.existing_problems), report.format_plain()
