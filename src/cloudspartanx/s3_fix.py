"""Rule-based (no AI) fixes for S3_PUBLIC_ACCESS_NOT_BLOCKED findings (Part G).

Refuses to touch buckets that may be public on purpose (website configuration,
public policy, public ACL, count/for_each, or unknown attributes) and hands them
to a person.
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

from cloudspartanx.aws_session import has_read_only_guard
from cloudspartanx.checker import PASS, CheckReport, check_folders
from cloudspartanx.fake_aws import is_moto_active
from cloudspartanx.rules import BLOCK as RULE_BLOCK
from cloudspartanx.rules import evaluate_policy_value, normalize_for_rules
from cloudspartanx.state_map import load_state_map
from cloudspartanx.verify import VerifyResult

S3_FIX_LABEL: Final = "made by a rule, not by AI"
_PUBLIC_ACLS: Final = frozenset({"public-read", "public-read-write", "authenticated-read"})
_PUBLIC_GRANTEE_URIS: Final = ("allusers", "authenticatedusers")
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


def _unwrap_str(val: object) -> str | None:
    if isinstance(val, Mapping) and val.get("form") == "ATTRIBUTE":
        val = val.get("value")
    if isinstance(val, str):
        return val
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


def _bucket_target_state(attr_val: object, bucket_addr: str, bucket_name: str | None) -> str:
    """Return ``'match'``, ``'other'``, or ``'unknown'`` for a resource's ``bucket`` attr."""
    if attr_val is None or _is_unknown(attr_val):
        return "unknown"
    ref = _attr_ref_address(attr_val)
    if ref is not None:
        base = ref.rsplit(".", 1)[0] if ref.endswith((".id", ".bucket", ".arn")) else ref
        if base == bucket_addr:
            return "match"
        return "other" if base.startswith("aws_s3_bucket.") else "unknown"
    lit = _unwrap_str(attr_val)
    if lit is not None:
        if bucket_name is None:  # the bucket's own name is not known, so it may be this one
            return "unknown"
        return "match" if lit == bucket_name else "other"
    return "unknown"


def _has_public_grant(val: object) -> bool:
    if isinstance(val, Mapping):
        for k, v in val.items():
            if (
                k.lower() == "uri"
                and isinstance(v, str)
                and any(u in v.lower() for u in _PUBLIC_GRANTEE_URIS)
            ):
                return True
            if _has_public_grant(v):
                return True
    elif isinstance(val, (list, tuple)):
        return any(_has_public_grant(item) for item in val)
    elif isinstance(val, str):
        return any(u in val.lower() for u in _PUBLIC_GRANTEE_URIS)
    return False


def _pab_block_hcl(res_name: str, bucket_expr: str) -> str:
    return (
        f'resource "aws_s3_bucket_public_access_block" "{res_name}" {{\n'
        f"  bucket                  = {bucket_expr}\n"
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

    # Refuse count/for_each buckets cleanly with a clear reason (never an invalid label).
    if "[" in bucket_address:
        return S3FixResult(
            outcome="NEEDS_PERSON",
            bucket_address=bucket_address,
            reasons=["bucket uses count or for_each; send to a person"],
        )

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
            target_bucket = (
                ref.rsplit(".", 1)[0] if ref.endswith((".id", ".bucket", ".arn")) else ref
            )
    else:
        indexed = [a for a in by_addr if a.startswith(f"{bucket_address}[")]
        if indexed:
            return S3FixResult(
                outcome="NEEDS_PERSON",
                bucket_address=bucket_address,
                reasons=["bucket uses count or for_each; send to a person"],
            )
        return S3FixResult(
            outcome="NEEDS_PERSON",
            bucket_address=bucket_address,
            reasons=[f"resource {bucket_address} not found in code"],
        )

    if "[" in target_bucket or any(a.startswith(f"{target_bucket}[") for a in by_addr):
        return S3FixResult(
            outcome="NEEDS_PERSON",
            bucket_address=target_bucket,
            reasons=["bucket uses count or for_each; send to a person"],
        )

    bucket_res = by_addr.get(target_bucket)
    if bucket_res is None or bucket_res.resource_type != "aws_s3_bucket":
        return S3FixResult(
            outcome="NEEDS_PERSON",
            bucket_address=target_bucket,
            reasons=[f"bucket {target_bucket} not found in code"],
        )

    bucket_name = _unwrap_str(bucket_res.attributes.get("bucket"))

    if "website" in bucket_res.attributes:
        return S3FixResult(
            outcome="NEEDS_PERSON",
            bucket_address=target_bucket,
            reasons=["bucket has a website configuration; may be public on purpose"],
        )

    # Inline ACL on aws_s3_bucket
    if "acl" in bucket_res.attributes:
        inline_acl = bucket_res.attributes["acl"]
        acl_str = _unwrap_str(inline_acl)
        if _is_unknown(inline_acl) or (acl_str is not None and acl_str in _PUBLIC_ACLS):
            return S3FixResult(
                outcome="NEEDS_PERSON",
                bucket_address=target_bucket,
                reasons=["bucket has public or unknown ACL; send to a person"],
            )
    if "grant" in bucket_res.attributes:
        grants = bucket_res.attributes["grant"]
        if _is_unknown(grants) or _has_public_grant(grants):
            return S3FixResult(
                outcome="NEEDS_PERSON",
                bucket_address=target_bucket,
                reasons=["bucket has public or unknown grant; send to a person"],
            )

    # Inline policy directly on aws_s3_bucket
    if "policy" in bucket_res.attributes:
        inline_pol = bucket_res.attributes["policy"]
        outcome, _ = evaluate_policy_value(inline_pol, "s3")
        if outcome != "PASS":
            return S3FixResult(
                outcome="NEEDS_PERSON",
                bucket_address=target_bucket,
                reasons=["inline bucket policy is public or cannot be proven private"],
            )

    for res in resources:
        if res.resource_type == "aws_s3_bucket_website_configuration":
            state = _bucket_target_state(res.attributes.get("bucket"), target_bucket, bucket_name)
            if state == "unknown":
                return S3FixResult(
                    outcome="NEEDS_PERSON",
                    bucket_address=target_bucket,
                    reasons=[
                        f"website configuration {res.address} has unknown bucket target; "
                        "send to a person"
                    ],
                )
            if state == "match":
                return S3FixResult(
                    outcome="NEEDS_PERSON",
                    bucket_address=target_bucket,
                    reasons=["bucket has a website configuration; may be public on purpose"],
                )
        elif res.resource_type == "aws_s3_bucket_acl":
            state = _bucket_target_state(res.attributes.get("bucket"), target_bucket, bucket_name)
            if state == "unknown":
                return S3FixResult(
                    outcome="NEEDS_PERSON",
                    bucket_address=target_bucket,
                    reasons=[
                        f"bucket ACL {res.address} has unknown bucket target; send to a person"
                    ],
                )
            if state == "match":
                acl = res.attributes.get("acl")
                acl_str = _unwrap_str(acl)
                if _is_unknown(acl) or (acl_str is not None and acl_str in _PUBLIC_ACLS):
                    return S3FixResult(
                        outcome="NEEDS_PERSON",
                        bucket_address=target_bucket,
                        reasons=["bucket has public or unknown ACL; send to a person"],
                    )
                acp = res.attributes.get("access_control_policy")
                if acp is not None and (_is_unknown(acp) or _has_public_grant(acp)):
                    return S3FixResult(
                        outcome="NEEDS_PERSON",
                        bucket_address=target_bucket,
                        reasons=["bucket ACL grants access to AllUsers/AuthenticatedUsers"],
                    )
        elif res.resource_type == "aws_s3_bucket_policy":
            state = _bucket_target_state(res.attributes.get("bucket"), target_bucket, bucket_name)
            if state == "unknown":
                return S3FixResult(
                    outcome="NEEDS_PERSON",
                    bucket_address=target_bucket,
                    reasons=[
                        f"bucket policy {res.address} has unknown bucket target; send to a person"
                    ],
                )
            if state == "match":
                pol = res.attributes.get("policy")
                outcome, _ = evaluate_policy_value(pol, "s3")
                if outcome != "PASS":
                    return S3FixResult(
                        outcome="NEEDS_PERSON",
                        bucket_address=target_bucket,
                        reasons=["bucket policy is public or cannot be proven private"],
                    )
        elif (
            existing_pab is None
            and res.resource_type == "aws_s3_bucket_public_access_block"
            and _bucket_target_state(res.attributes.get("bucket"), target_bucket, bucket_name)
            == "match"
        ):
            existing_pab = res

    if existing_pab is not None:
        if "[" in existing_pab.address:
            return S3FixResult(
                outcome="NEEDS_PERSON",
                bucket_address=target_bucket,
                reasons=["existing public access block uses count or for_each; send to a person"],
            )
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
        existing_bucket_ref = _attr_ref_address(existing_pab.attributes.get("bucket"))
        existing_bucket_lit = _unwrap_str(existing_pab.attributes.get("bucket"))
        if existing_bucket_ref is not None:
            bucket_expr = (
                existing_bucket_ref
                if existing_bucket_ref.endswith((".id", ".bucket", ".arn"))
                else f"{existing_bucket_ref}.id"
            )
        elif existing_bucket_lit is not None:
            bucket_expr = f'"{existing_bucket_lit}"'
        else:
            bucket_expr = f"{target_bucket}.id"
        new_block = _pab_block_hcl(pab_name, bucket_expr)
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
        parts = target_bucket.split(".", 1)
        if len(parts) != 2 or not parts[1].isidentifier():
            return S3FixResult(
                outcome="NEEDS_PERSON",
                bucket_address=target_bucket,
                reasons=[f"cannot generate safe resource label for {target_bucket}"],
            )
        bname = parts[1]
        pab_file = out / "s3_public_access_block.tf"
        content = pab_file.read_text(encoding="utf-8") + "\n" if pab_file.exists() else ""
        pab_file.write_text(
            content + _pab_block_hcl(f"{bname}_public_access_block", f"{target_bucket}.id"),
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
    *,
    allow_real_aws: bool = False,
) -> VerifyResult:
    """Second scan for an S3 bucket: Trusted only when all four protections are True."""
    if not allow_real_aws:
        if not is_moto_active():
            raise RuntimeError(
                "verify_s3_bucket_protected refused outside moto mock_aws "
                "(pass allow_real_aws=True only via --aws)."
            )
    elif not has_read_only_guard(session):
        raise RuntimeError(
            "verify_s3_bucket_protected refused real AWS session without read-only guard."
        )

    try:
        smap = load_state_map(state_path)
    except Exception as exc:
        return VerifyResult(False, bucket_address, "", [f"cannot read state file: {exc}"])

    if bucket_address in smap.by_address:
        entry = smap.by_address[bucket_address]
        if entry.aws_id in smap.duplicate_ids:
            return VerifyResult(
                False,
                bucket_address,
                entry.aws_id,
                [f"duplicate state ID {entry.aws_id}; cannot trust match"],
            )
    else:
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
