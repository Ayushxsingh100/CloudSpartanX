"""Step 7c test: S3 and IAM scan findings matched to real file and line (1 case)."""

from __future__ import annotations

from pathlib import Path

from moto import mock_aws

from cloudspartanx.fake_aws import simulated_deploy
from cloudspartanx.scan import match_findings, scan_aws
from cloudspartanx.state_map import load_state_map


def _find_line(path: Path, needle: str) -> int:
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if needle in line:
            return idx
    raise AssertionError(f"{needle!r} not found in {path}")


def test_scan_finds_unprotected_bucket_and_admin_policy_only(tmp_path: Path) -> None:
    code = tmp_path / "code"
    code.mkdir()
    main_tf = code / "main.tf"
    main_tf.write_text(
        'resource "aws_s3_bucket" "open_bucket" {\n'
        '  bucket = "demo-open-bucket-12345"\n'
        "}\n\n"
        'resource "aws_s3_bucket" "safe_bucket" {\n'
        '  bucket = "demo-safe-bucket-12345"\n'
        "}\n\n"
        'resource "aws_s3_bucket_public_access_block" "safe_pab" {\n'
        "  bucket                  = aws_s3_bucket.safe_bucket.id\n"
        "  block_public_acls       = true\n"
        "  block_public_policy     = true\n"
        "  ignore_public_acls      = true\n"
        "  restrict_public_buckets = true\n"
        "}\n\n"
        'resource "aws_iam_policy" "admin_pol" {\n'
        '  name = "demo-admin-pol"\n'
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        '    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n'
        "  })\n"
        "}\n\n"
        'resource "aws_iam_policy" "narrow_pol" {\n'
        '  name = "demo-narrow-pol"\n'
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [{\n"
        '      Effect   = "Allow"\n'
        '      Action   = ["s3:GetObject"]\n'
        '      Resource = "arn:aws:s3:::demo-safe-bucket-12345/data.txt"\n'
        "    }]\n"
        "  })\n"
        "}\n",
        encoding="utf-8",
    )

    with mock_aws():
        deployed = simulated_deploy(code, state_dir=tmp_path / "state")
        scan = scan_aws(deployed.session)
        smap = load_state_map(deployed.state_path)
        matched, _ = match_findings(scan, smap, code)

    by_type = {m.finding.finding_type: m for m in matched}
    assert len(matched) == 2, matched
    assert "S3_PUBLIC_ACCESS_NOT_BLOCKED" in by_type
    assert "IAM_FULL_ADMIN" in by_type

    s3_m = by_type["S3_PUBLIC_ACCESS_NOT_BLOCKED"]
    assert s3_m.status == "matched"
    assert s3_m.address == "aws_s3_bucket.open_bucket"
    assert s3_m.file == "main.tf"
    assert s3_m.line == _find_line(main_tf, 'resource "aws_s3_bucket" "open_bucket"')

    iam_m = by_type["IAM_FULL_ADMIN"]
    assert iam_m.status == "matched"
    assert iam_m.finding.severity == "High"
    assert iam_m.address == "aws_iam_policy.admin_pol"
    assert iam_m.file == "main.tf"
    assert iam_m.line == _find_line(main_tf, 'resource "aws_iam_policy" "admin_pol"')
