"""Tests for rule-based S3 fixes without AI (Part G)."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
from moto import mock_aws

from cloudspartanx.checker import PASS
from cloudspartanx.s3_fix import S3_FIX_LABEL, fix_s3_public_access, verify_s3_bucket_protected


def test_existing_pab_block_changed_to_all_true(tmp_path: Path) -> None:
    code = tmp_path / "code"
    code.mkdir()
    (code / "main.tf").write_text(
        'resource "aws_s3_bucket" "data" {\n'
        '  bucket = "example-data-bucket"\n'
        "}\n"
        'resource "aws_s3_bucket_public_access_block" "data" {\n'
        "  bucket                  = aws_s3_bucket.data.id\n"
        "  block_public_acls       = false\n"
        "  block_public_policy     = true\n"
        "  ignore_public_acls      = true\n"
        "  restrict_public_buckets = true\n"
        "}\n",
        encoding="utf-8",
    )
    res = fix_s3_public_access(code, "aws_s3_bucket.data", dst_dir=tmp_path / "fixed")
    assert res.outcome == PASS, res.reasons
    assert res.label == S3_FIX_LABEL
    assert res.fixed_dir is not None
    updated = (res.fixed_dir / "main.tf").read_text(encoding="utf-8")
    assert "block_public_acls       = true" in updated
    assert "false" not in updated


def test_missing_pab_block_is_added(tmp_path: Path) -> None:
    code = tmp_path / "code"
    code.mkdir()
    (code / "main.tf").write_text(
        'resource "aws_s3_bucket" "logs" {\n  bucket = "example-logs-bucket"\n}\n',
        encoding="utf-8",
    )
    res = fix_s3_public_access(code, "aws_s3_bucket.logs", dst_dir=tmp_path / "fixed")
    assert res.outcome == PASS, res.reasons
    assert res.fixed_dir is not None
    added = (res.fixed_dir / "s3_public_access_block.tf").read_text(encoding="utf-8")
    assert "aws_s3_bucket_public_access_block" in added
    assert "restrict_public_buckets = true" in added


def test_website_bucket_goes_to_person(tmp_path: Path) -> None:
    code = tmp_path / "code"
    code.mkdir()
    (code / "main.tf").write_text(
        'resource "aws_s3_bucket" "site" {\n'
        '  bucket = "example-site-bucket"\n'
        "}\n"
        'resource "aws_s3_bucket_website_configuration" "site" {\n'
        "  bucket = aws_s3_bucket.site.id\n"
        "  index_document {\n"
        '    suffix = "index.html"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    res = fix_s3_public_access(code, "aws_s3_bucket.site", dst_dir=tmp_path / "fixed")
    assert res.outcome == "NEEDS_PERSON"
    assert any("website" in r.lower() for r in res.reasons)


def test_second_scan_trusted_only_when_all_four_on(tmp_path: Path) -> None:
    state = tmp_path / "terraform.tfstate"
    state.write_text(
        json.dumps(
            {
                "version": 4,
                "resources": [
                    {
                        "type": "aws_s3_bucket",
                        "name": "data",
                        "instances": [{"attributes": {"id": "verify-bucket"}}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="verify-bucket")
        assert verify_s3_bucket_protected(session, state, "aws_s3_bucket.data").trusted is False

        s3.put_public_access_block(
            Bucket="verify-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": False,
            },
        )
        assert verify_s3_bucket_protected(session, state, "aws_s3_bucket.data").trusted is False

        s3.put_public_access_block(
            Bucket="verify-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            },
        )
        assert verify_s3_bucket_protected(session, state, "aws_s3_bucket.data").trusted is True
