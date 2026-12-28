"""Rule-based (no AI) fixes for S3_PUBLIC_ACCESS_NOT_BLOCKED findings (Part G).

Refuses to touch buckets that may be public on purpose (website configuration,
public policy, public ACL, or unknown attributes) and hands them to a person.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import boto3
from core.terraform_model.hcl.ast import Block
from core.terraform_model.hcl.parser import parse_file

from cloudspartanx.checker import PASS, CheckReport, check_folders
from cloudspartanx.rules import BLOCK as RULE_BLOCK
from cloudspartanx.rules import evaluate_policy_value, normalize_for_rules
from cloudspartanx.state_map import load_state_map
from cloudspartanx.verify import VerifyResult

S3_FIX_LABEL: Final = "made by a rule, not by AI"
_PUBLIC_ACLS: Final = frozenset({"public-read", "public-read-write", "authenticated-read"})
_PAB_FLAGS: Final = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)


@dataclass(frozen=True)
class S3FixResult:
    outcome: str  # "PASS" | "NEEDS_PERSON" | "BLOCK" | "NOT_CHECKED"
    label: str = S3_FIX_LABEL
    bucket_address: str = ""
    fixed_dir: Path | None = None
    report: CheckReport | None = None
    reasons: list[str] = field(default_factory=list)


def _attr_ref_address(val: object) -> str | None:
    if isinstance(val, Mapping):
        if val.get("form") == "ATTRIBUTE":
            val = val.get("value")
        if isinstance(val, Mapping) and (val.get("$dail") == "ref" or val.get("kind") == "REF"):
            addr = val.get("address")
            if isinstance(addr, str):
                return addr
    return None


def _is_unknown(val: object) -> bool:
    if isinstance(val, Mapping):
        if val.get("$dail") in ("unknown", "unsupported") or val.get("form") in (
            "UNKNOWN",
            "UNSUPPORTED",
        ):
            return True
        return any(_is_unknown(v) for v in val.values())
    if isinstance(val, (list, tuple)):
        return any(_is_unknown(v) for v in val)
    return False


def _bucket_matches(attr_val: object, bucket_addr: str) -> bool:
    ref = _attr_ref_address(attr_val)
    if ref is None:
        return False
    return ref == bucket_addr or ref.startswith(bucket_addr + ".")


def _pab_block_hcl(res_name: str, bucket_addr: str) -> str:
    return (
        f'resource "aws_s3_bucket_public_access_block" "{res_name}" {{\n'
        f"  bucket                  = {bucket_addr}.id\n"
        "  block_public_acls       = true\n"
        "  block_public_policy     = true\n"
        "  ignore_public_acls      = true\n"
        "  restrict_public_buckets = true\n"
        "}\n"
    )


def fix_s3_public_access(
    code_dir: Path,
    bucket_address: str,
    *,
    dst_dir: Path | None = None,
) -> S3FixResult:
    """Fix one S3 bucket's public access block using fixed rules (never AI)."""
    src = Path(code_dir)
    resources = normalize_for_rules(src)
    by_addr = {r.address: r for r in resources}

    target_bucket = bucket_address
    existing_pab = None
    if bucket_address in by_addr:
        target_res = by_addr[bucket_address]
        if target_res.resource_type == "aws_s3_bucket_public_access_block":
            existing_pab = target_res
            ref = _attr_ref_address(target_res.attributes.get("bucket"))
            if ref is None:
                return S3FixResult(
                    outcome="NEEDS_PERSON",
                    bucket_address=bucket_address,
                    reasons=["public access block bucket target is unknown"],
                )
            target_bucket = ref.rsplit(".", 1)[0] if ref.endswith((".id", ".bucket")) else ref
    else:
        return S3FixResult(
            outcome="NEEDS_PERSON",
            bucket_address=bucket_address,
            reasons=[f"resource {bucket_address} not found in code"],
        )

    bucket_res = by_addr.get(target_bucket)
    if bucket_res is None or bucket_res.resource_type != "aws_s3_bucket":
        return S3FixResult(
            outcome="NEEDS_PERSON",
            bucket_address=target_bucket,
            reasons=[f"bucket {target_bucket} not found in code"],
        )

    if "website" in bucket_res.attributes:
        return S3FixResult(
            outcome="NEEDS_PERSON",
            bucket_address=target_bucket,
            reasons=["bucket has a website configuration; may be public on purpose"],
        )

    for res in resources:
        if res.resource_type == "aws_s3_bucket_website_configuration" and _bucket_matches(
            res.attributes.get("bucket"), target_bucket
        ):
            return S3FixResult(
                outcome="NEEDS_PERSON",
                bucket_address=target_bucket,
                reasons=["bucket has a website configuration; may be public on purpose"],
            )
        if res.resource_type == "aws_s3_bucket_acl" and _bucket_matches(
            res.attributes.get("bucket"), target_bucket
        ):
            acl = res.attributes.get("acl")
            if _is_unknown(acl) or (isinstance(acl, str) and acl in _PUBLIC_ACLS):
                return S3FixResult(
                    outcome="NEEDS_PERSON",
                    bucket_address=target_bucket,
                    reasons=[f"bucket has public or unknown ACL ({acl!r}); send to a person"],
                )
        if res.resource_type == "aws_s3_bucket_policy" and _bucket_matches(
            res.attributes.get("bucket"), target_bucket
        ):
            pol = res.attributes.get("policy")
            outcome, _ = evaluate_policy_value(pol, "s3")
            if outcome != "PASS":
                return S3FixResult(
                    outcome="NEEDS_PERSON",
                    bucket_address=target_bucket,
                    reasons=["bucket policy is public or cannot be proven private"],
                )
        if (
            existing_pab is None
            and res.resource_type == "aws_s3_bucket_public_access_block"
            and _bucket_matches(res.attributes.get("bucket"), target_bucket)
        ):
            existing_pab = res

    if existing_pab is not None:
        for flag in _PAB_FLAGS:
            if flag in existing_pab.attributes and _is_unknown(existing_pab.attributes[flag]):
                return S3FixResult(
                    outcome="NEEDS_PERSON",
                    bucket_address=target_bucket,
                    reasons=[f"public access block flag {flag} is unknown; send to a person"],
                )

    out = Path(dst_dir) if dst_dir is not None else Path(tempfile.mkdtemp(prefix="csx-s3fix-"))
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(src, out, ignore=shutil.ignore_patterns(".git", ".terraform"))

    if existing_pab is not None:
        pab_type, pab_name = existing_pab.address.split(".", 1)
        replaced = False
        new_block = _pab_block_hcl(pab_name, target_bucket)
        for tf in sorted(out.glob("*.tf")):
            raw = tf.read_bytes().replace(b"\r\n", b"\n")
            body = parse_file(raw.decode("utf-8"), tf.name)
            for item in body.items:
                if (
                    isinstance(item, Block)
                    and item.type == "resource"
                    and [lbl.value for lbl in item.labels] == [pab_type, pab_name]
                ):
                    raw = (
                        raw[: item.range.start_byte]
                        + new_block.encode("utf-8")
                        + raw[item.range.end_byte :]
                    )
                    tf.write_bytes(raw)
                    replaced = True
                    break
            if replaced:
                break
        if not replaced:
            return S3FixResult(
                outcome="NEEDS_PERSON",
                bucket_address=target_bucket,
                reasons=[f"could not locate {existing_pab.address} in source files"],
            )
    else:
        bname = target_bucket.split(".", 1)[1]
        pab_file = out / "s3_public_access_block.tf"
        content = pab_file.read_text(encoding="utf-8") + "\n" if pab_file.exists() else ""
        pab_file.write_text(
            content + _pab_block_hcl(f"{bname}_public_access_block", target_bucket),
            encoding="utf-8",
        )

    report = check_folders(src, out)
    if report.outcome == RULE_BLOCK or report.outcome != PASS:
        return S3FixResult(
            outcome=report.outcome,
            bucket_address=target_bucket,
            fixed_dir=out,
            report=report,
            reasons=list(report.reasons or report.not_checked),
        )
    return S3FixResult(
        outcome=PASS,
        bucket_address=target_bucket,
        fixed_dir=out,
        report=report,
        reasons=[f"all four public access block flags set to true ({S3_FIX_LABEL})"],
    )


def verify_s3_bucket_protected(
    session: boto3.Session,
    state_path: Path,
    bucket_address: str,
) -> VerifyResult:
    """Second scan for an S3 bucket: Trusted only when all four protections are True."""
    try:
        smap = load_state_map(state_path)
    except Exception as exc:
        return VerifyResult(False, bucket_address, "", [f"cannot read state file: {exc}"])
    entry = smap.by_address.get(bucket_address)
    if entry is None:
        return VerifyResult(False, bucket_address, "", ["bucket not found in state file"])
    bucket_name = entry.aws_id
    s3 = session.client("s3")
    try:
        cfg = s3.get_public_access_block(Bucket=bucket_name).get(
            "PublicAccessBlockConfiguration", {}
        )
    except Exception as exc:
        return VerifyResult(
            False,
            bucket_address,
            bucket_name,
            [f"public access block missing or unreadable: {type(exc).__name__}"],
        )
    flags = {
        "BlockPublicAcls": cfg.get("BlockPublicAcls"),
        "BlockPublicPolicy": cfg.get("BlockPublicPolicy"),
        "IgnorePublicAcls": cfg.get("IgnorePublicAcls"),
        "RestrictPublicBuckets": cfg.get("RestrictPublicBuckets"),
    }
    if all(v is True for v in flags.values()):
        return VerifyResult(
            True,
            bucket_address,
            bucket_name,
            ["all four S3 public access block protections are enabled in AWS"],
        )
    off = [k for k, v in flags.items() if v is not True]
    return VerifyResult(
        False,
        bucket_address,
        bucket_name,
        [f"S3 protections still off or missing: {', '.join(off)}"],
    )
