"""Product-level rules for S3, IAM, RDS encryption, and wide sensitive ingress ports.

These rules run outside the frozen DAIL engine, using the engine's evaluated values
on a separate judge-only copy (where ``jsonencode(X)`` is unwrapped to ``X`` and
``data.aws_iam_policy_document`` blocks are turned into objects). The AI never decides
anything here.
"""

from __future__ import annotations

import ipaddress
import json
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from core.domain.resource import Resource
from core.terraform_model.hcl.ast import Attribute, Block, FunctionCall, ScopeTraversal
from core.terraform_model.hcl.errors import HclLimitError, HclSyntaxError
from core.terraform_model.hcl.parser import parse_file
from core.terraform_model.normalization import normalize_directory
from core.terraform_model.security_rules import CanonicalSecurityRule, index_rules

PASS: Final = "PASS"
BLOCK: Final = "BLOCK"
NOT_CHECKED: Final = "NOT_CHECKED"

_NOW: Final = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)

S3_FLAGS: Final = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)
S3_PUBLIC_ACLS: Final = frozenset({"public-read", "public-read-write", "authenticated-read"})
IAM_POLICY_TYPES: Final = frozenset(
    {
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
    }
)
S3_TYPES: Final = frozenset(
    {
        "aws_s3_bucket",
        "aws_s3_bucket_public_access_block",
        "aws_s3_bucket_acl",
        "aws_s3_bucket_policy",
    }
)
IAM_SENSITIVE_SERVICES: Final = frozenset({"iam", "sts", "organizations", "kms", "lambda"})
ADMIN_ARN: Final = "arn:aws:iam::aws:policy/AdministratorAccess"
SENSITIVE_PORTS: Final = frozenset({22, 1433, 1521, 3306, 3389, 5432, 6379, 27017})
ALLOWED_PRIVATE_NETWORKS: Final = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

_ALLOWED_EXTRA_ATTRS: Final[dict[str, frozenset[str]]] = {
    "aws_s3_bucket_public_access_block": frozenset({"bucket", *S3_FLAGS}),
    "aws_s3_bucket_acl": frozenset({"bucket", "acl"}),
    "aws_s3_bucket_policy": frozenset({"bucket", "policy"}),
    "aws_s3_bucket": frozenset({"bucket", "bucket_prefix"}),
    "aws_iam_policy": frozenset({"name", "name_prefix", "path", "description", "policy"}),
    "aws_iam_role_policy": frozenset({"name", "name_prefix", "role", "policy"}),
    "aws_iam_user_policy": frozenset({"name", "name_prefix", "user", "policy"}),
    "aws_iam_group_policy": frozenset({"name", "name_prefix", "group", "policy"}),
    "aws_iam_role": frozenset({"name", "name_prefix", "path", "description", "assume_role_policy"}),
}


@dataclass(frozen=True)
class ProductRuleResult:
    target: str
    outcome: str  # PASS | BLOCK | NOT_CHECKED
    reason: str
    already_broken: bool = False


@dataclass
class ProductRulesReport:
    results: list[ProductRuleResult] = field(default_factory=list)
    existing_problems: list[str] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    judged_addresses: set[str] = field(default_factory=set)


def is_product_managed_type(resource_type: str) -> bool:
    return (
        resource_type in S3_TYPES
        or resource_type in IAM_POLICY_TYPES
        or resource_type == "aws_iam_role"
        or (resource_type.startswith("aws_iam_") and resource_type.endswith("_policy_attachment"))
    )


def allowed_attrs_for_product_type(resource_type: str) -> frozenset[str]:
    if resource_type in _ALLOWED_EXTRA_ATTRS:
        return _ALLOWED_EXTRA_ATTRS[resource_type]
    if resource_type.startswith("aws_iam_") and resource_type.endswith("_policy_attachment"):
        return frozenset(
            {"policy_arn", "role", "user", "group", "roles", "users", "groups", "name"}
        )
    return frozenset()


def _thaw(val: Any) -> Any:
    if isinstance(val, Mapping):
        return {k: _thaw(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_thaw(v) for v in val]
    return val


def _is_unknown(val: Any) -> bool:
    if isinstance(val, Mapping):
        if val.get("form") in ("UNKNOWN", "UNSUPPORTED"):
            return True
        return val.get("$dail") in ("unknown", "unsupported")
    return False


def _as_list(val: Any) -> list[Any]:
    return list(val) if isinstance(val, (list, tuple)) else [val]


def _attr_val(resource: Resource, name: str) -> Any:
    raw = _thaw(resource.attributes).get(name)
    if raw is None:
        return None
    if isinstance(raw, dict) and raw.get("form") == "ATTRIBUTE":
        return raw.get("value")
    return {"$dail": "unknown"}


def _policy_doc_to_hcl(block: Block, raw: bytes) -> str | None:
    def tx(expr: Any) -> str:
        return raw[expr.range.start_byte : expr.range.end_byte].decode("utf-8")

    stmts: list[str] = []
    for item in block.body.items:
        if isinstance(item, Attribute):
            if item.name in (
                "version",
                "policy_id",
                "override_policy_documents",
                "source_policy_documents",
            ):
                if item.name in ("override_policy_documents", "source_policy_documents"):
                    return None
                continue
            return None
        if not isinstance(item, Block) or item.type != "statement":
            return None
        has_effect = any(isinstance(a, Attribute) and a.name == "effect" for a in item.body.items)
        kv = [] if has_effect else ['Effect = "Allow"']
        principals: list[str] = []
        conditions: list[str] = []
        for sub in item.body.items:
            if isinstance(sub, Attribute):
                key = {
                    "effect": "Effect",
                    "sid": "Sid",
                    "actions": "Action",
                    "resources": "Resource",
                    "not_actions": "NotAction",
                    "not_resources": "NotResource",
                }.get(sub.name)
                if key is None:
                    return None
                kv.append(f"{key} = {tx(sub.expr)}")
            elif isinstance(sub, Block) and sub.type == "condition":
                fields = {a.name: tx(a.expr) for a in sub.body.items if isinstance(a, Attribute)}
                if set(fields) != {"test", "variable", "values"}:
                    return None
                conditions.append(
                    "{" + ", ".join(f"{k} = {fields[k]}" for k in sorted(fields)) + "}"
                )
            elif isinstance(sub, Block) and sub.type == "principals":
                pmap = {a.name: tx(a.expr) for a in sub.body.items if isinstance(a, Attribute)}
                if "type" not in pmap or "identifiers" not in pmap:
                    return None
                principals.append(f"({pmap['type']}) = {pmap['identifiers']}")
            else:
                return None
        if conditions:
            kv.append("Condition = [" + ", ".join(conditions) + "]")
        if principals:
            kv.append("Principal = {" + ", ".join(principals) + "}")
        stmts.append("{" + ", ".join(kv) + "}")
    return "{ Statement = [" + ", ".join(stmts) + "] }"


def _rewrite_jsonencode_calls(
    raw: bytes, filename: str
) -> tuple[bytes, list[tuple[str, str | None]]]:
    """Unwrap ``jsonencode(X)`` -> ``X`` and convert ``aws_iam_policy_document`` in a copy."""
    try:
        body = parse_file(raw.decode("utf-8"), filename)
    except (UnicodeDecodeError, HclSyntaxError, HclLimitError):
        return raw, []

    edits: list[tuple[int, int, bytes]] = []
    docs: list[tuple[str, str | None]] = []

    def visit_expr(expr: Any) -> None:
        # A4: unwrap tostring(jsonencode(X)) -> X (policies passed as string module inputs)
        if (
            isinstance(expr, FunctionCall)
            and expr.name == "tostring"
            and len(expr.args) == 1
            and isinstance(expr.args[0], FunctionCall)
            and expr.args[0].name == "jsonencode"
            and len(expr.args[0].args) == 1
        ):
            inner_arg = expr.args[0].args[0]
            inner = raw[inner_arg.range.start_byte : inner_arg.range.end_byte]
            edits.append((expr.range.start_byte, expr.range.end_byte, inner))
        elif isinstance(expr, FunctionCall) and expr.name == "jsonencode" and len(expr.args) == 1:
            inner = raw[expr.args[0].range.start_byte : expr.args[0].range.end_byte]
            edits.append((expr.range.start_byte, expr.range.end_byte, inner))
        elif (
            isinstance(expr, ScopeTraversal)
            and expr.root == "data"
            and len(expr.steps) == 3
            and getattr(expr.steps[0], "name", None) == "aws_iam_policy_document"
            and getattr(expr.steps[2], "name", None) == "json"
        ):
            doc_name = getattr(expr.steps[1], "name", "")
            edits.append(
                (expr.range.start_byte, expr.range.end_byte, f"local.doc__{doc_name}".encode())
            )

    for item in body.items:
        if not isinstance(item, Block):
            continue
        if (
            item.type == "data"
            and len(item.labels) == 2
            and item.labels[0].value == "aws_iam_policy_document"
        ):
            docs.append((item.labels[1].value, _policy_doc_to_hcl(item, raw)))
            continue
        if item.type == "resource":
            for sub in item.body.items:
                if isinstance(sub, Attribute) and sub.name in ("policy", "assume_role_policy"):
                    visit_expr(sub.expr)
        elif item.type == "locals":
            for sub in item.body.items:
                if isinstance(sub, Attribute):
                    visit_expr(sub.expr)
        elif item.type == "variable":
            for sub in item.body.items:
                if isinstance(sub, Attribute) and sub.name == "default":
                    visit_expr(sub.expr)

    # Sort descending by start_byte and drop overlapping inner edits
    out = raw
    last_start = len(raw) + 1
    for start, end, repl in sorted(edits, key=lambda e: (-e[0], e[1])):
        if end > last_start:
            continue
        out = out[:start] + repl + out[end:]
        last_start = start
    return out, docs


def normalize_for_rules(folder: Path) -> tuple[Resource, ...]:
    """Normalize a flat folder with jsonencode unwrapped and policy docs as objects."""
    src = Path(folder)
    with tempfile.TemporaryDirectory(prefix="cloudspartanx-rules-") as tmp:
        dst = Path(tmp) / "cfg"
        dst.mkdir()
        docs: list[tuple[str, str | None]] = []
        for p in sorted(src.glob("*.tf")):
            if not p.is_file():
                continue
            raw = p.read_bytes().replace(b"\r\n", b"\n")
            rewritten, file_docs = _rewrite_jsonencode_calls(raw, p.name)
            docs.extend(file_docs)
            (dst / p.name).write_bytes(rewritten)
        if docs:
            lines = [
                f"locals {{\n  doc__{name} = {hcl if hcl is not None else 'var.unknown__doc'}\n}}"
                for name, hcl in docs
            ]
            lines.append('variable "unknown__doc" {\n  type = any\n}\n')
            (dst / "zz_policy_docs.tf").write_text("\n".join(lines), encoding="utf-8", newline="\n")
        norm = normalize_directory(dst, now=_NOW)
        return norm.resources or ()


def _rank(outcome: str) -> int:
    return {PASS: 0, NOT_CHECKED: 1, BLOCK: 2}.get(outcome, 1)


def _worst(current: tuple[str, str], candidate: tuple[str, str]) -> tuple[str, str]:
    return candidate if _rank(candidate[0]) > _rank(current[0]) else current


def _principal_allows_everyone(principal: Any) -> tuple[bool, bool]:
    """Return (allows_everyone, has_unknown)."""
    if _is_unknown(principal):
        return False, True
    if isinstance(principal, str):
        return principal == "*", False
    if isinstance(principal, (list, tuple)):
        has_unk = any(_is_unknown(x) for x in principal)
        return any(x == "*" for x in principal), has_unk
    if isinstance(principal, dict):
        if "$dail" in principal:
            return False, True
        aws = principal.get("AWS")
        if aws is not None:
            return _principal_allows_everyone(aws)
        # Check if any value contains "*"
        for v in principal.values():
            ea, unk = _principal_allows_everyone(v)
            if ea:
                return True, unk
            if unk:
                return False, True
        return False, False
    return False, True


def evaluate_policy_value(policy_val: Any, kind: str) -> tuple[str, str]:
    """Evaluate a policy (kind: 'identity' | 's3' | 'trust')."""
    if isinstance(policy_val, str):
        try:
            policy_val = json.loads(policy_val)
        except ValueError:
            return NOT_CHECKED, "policy is not readable JSON"
    if not isinstance(policy_val, dict) or "$dail" in policy_val:
        return NOT_CHECKED, "policy value is not known"
    if "Statement" not in policy_val:
        return NOT_CHECKED, "policy has no Statement"

    worst = (PASS, "every statement was read")
    statements = _as_list(policy_val["Statement"])
    for st in statements:
        if not isinstance(st, dict) or _is_unknown(st):
            worst = _worst(worst, (NOT_CHECKED, "statement is not known"))
            continue
        effect = st.get("Effect")
        if _is_unknown(effect):
            worst = _worst(worst, (NOT_CHECKED, "statement Effect is not known"))
            continue
        if effect == "Deny":
            continue
        if effect != "Allow":
            worst = _worst(worst, (NOT_CHECKED, f"unknown statement Effect: {effect!r}"))
            continue

        has_condition = "Condition" in st
        extra_keys = set(st) - {"Sid", "Effect", "Action", "Resource", "Principal", "Condition"}
        if extra_keys:
            worst = _worst(
                worst,
                (NOT_CHECKED, f"statement uses {', '.join(sorted(extra_keys))}"),
            )

        if kind == "identity":
            actions = _as_list(st.get("Action")) if "Action" in st else []
            resources = _as_list(st.get("Resource")) if "Resource" in st else []
            full_action = any(isinstance(a, str) and a in ("*", "*:*") for a in actions)
            full_res = any(isinstance(r, str) and r == "*" for r in resources)
            if full_action and full_res and not has_condition:
                return BLOCK, "allows every action on every resource"
            if not actions or not resources:
                worst = _worst(worst, (NOT_CHECKED, "statement missing Action or Resource"))
            for act in actions:
                if not isinstance(act, str) or "*" in act or "?" in act:
                    label = act if isinstance(act, str) else "unknown"
                    worst = _worst(worst, (NOT_CHECKED, f"action {label} is too wide to judge"))
                else:
                    svc = act.split(":", 1)[0].lower()
                    if svc in IAM_SENSITIVE_SERVICES:
                        worst = _worst(
                            worst, (NOT_CHECKED, f"action {act} can grant or alter access")
                        )
            if full_res:
                worst = _worst(worst, (NOT_CHECKED, "statement allows every resource (*)"))
        else:
            principal = st.get("Principal")
            allows_all, has_unk = _principal_allows_everyone(principal)
            if allows_all:
                if has_condition:
                    worst = _worst(worst, (NOT_CHECKED, "allows everyone with a condition"))
                else:
                    return BLOCK, "allows everyone without a condition"
            elif has_unk:
                worst = _worst(worst, (NOT_CHECKED, "principal is not known"))
            elif kind == "trust":
                if isinstance(principal, dict) and set(principal) == {"Service"}:
                    continue
                worst = _worst(worst, (NOT_CHECKED, "trusts a named account or federated identity"))
            else:
                # S3 bucket policy with Allow not matching "*" -> NOT_CHECKED
                worst = _worst(worst, (NOT_CHECKED, "S3 bucket policy has an Allow statement"))

    return worst


def _bucket_ref_or_name(resource: Resource) -> str | None:
    raw = _attr_val(resource, "bucket")
    if isinstance(raw, str):
        return f"name:{raw}"
    if isinstance(raw, dict) and raw.get("$dail") == "ref":
        return f"ref:{raw.get('address')}"
    return None


def _evaluate_snapshot(resources: tuple[Resource, ...]) -> dict[str, tuple[str, str]]:
    """Evaluate every S3, IAM, and RDS storage_encrypted rule on a single snapshot."""
    out: dict[str, tuple[str, str]] = {}

    # Pre-evaluate aws_iam_policy resources so attachments can check referenced policies
    iam_policy_results: dict[str, tuple[str, str]] = {}
    for res in resources:
        if res.resource_type == "aws_iam_policy":
            iam_policy_results[res.address] = evaluate_policy_value(
                _attr_val(res, "policy"), "identity"
            )

    # Pre-evaluate S3 public access blocks per bucket ref/name
    passing_pabs: set[str] = set()
    pab_buckets: set[str] = set()
    for res in resources:
        if res.resource_type == "aws_s3_bucket_public_access_block":
            flags = [_attr_val(res, k) for k in S3_FLAGS]
            key = _bucket_ref_or_name(res)
            if key:
                pab_buckets.add(key)
            if any(x is False or x is None for x in flags):
                out[res.address] = (BLOCK, "a public access protection flag is false or missing")
            elif all(x is True for x in flags):
                out[res.address] = (PASS, "all four public access protections are on")
                if key:
                    passing_pabs.add(key)
            else:
                out[res.address] = (NOT_CHECKED, "a public access protection flag is unknown")

    for res in resources:
        t, addr = res.resource_type, res.address
        if t == "aws_s3_bucket_public_access_block":
            continue
        elif t == "aws_s3_bucket_acl":
            acl = _attr_val(res, "acl")
            if acl in S3_PUBLIC_ACLS:
                out[addr] = (BLOCK, f"public bucket ACL: {acl}")
            elif acl == "private":
                out[addr] = (PASS, "bucket ACL is private")
            else:
                out[addr] = (NOT_CHECKED, f"bucket ACL not judged: {acl!r}")
        elif t == "aws_s3_bucket_policy":
            out[addr] = evaluate_policy_value(_attr_val(res, "policy"), "s3")
        elif t == "aws_s3_bucket":
            attrs = set(res.attributes) - {"tags"}
            extra = attrs - {"bucket", "bucket_prefix"}
            bname = _attr_val(res, "bucket")
            has_passing_pab = f"ref:{addr}" in passing_pabs or (
                isinstance(bname, str) and f"name:{bname}" in passing_pabs
            )
            if not extra and has_passing_pab:
                out[addr] = (PASS, "bucket has passing public access block")
            else:
                out[addr] = (
                    NOT_CHECKED,
                    "bucket lacks a passing public access block or has extra settings",
                )
        elif t in IAM_POLICY_TYPES:
            out[addr] = iam_policy_results.get(
                addr, evaluate_policy_value(_attr_val(res, "policy"), "identity")
            )
        elif t == "aws_iam_role":
            if "inline_policy" in res.attributes or "managed_policy_arns" in res.attributes:
                out[addr] = (NOT_CHECKED, "role uses inline_policy or managed_policy_arns")
            else:
                out[addr] = evaluate_policy_value(_attr_val(res, "assume_role_policy"), "trust")
        elif t.startswith("aws_iam_") and t.endswith("_policy_attachment"):
            arn = _attr_val(res, "policy_arn")
            if arn == ADMIN_ARN:
                out[addr] = (BLOCK, "attaches AdministratorAccess")
            elif isinstance(arn, dict) and arn.get("$dail") == "ref":
                ref_addr = str(arn.get("address", ""))
                ref_res = iam_policy_results.get(ref_addr)
                if ref_res is not None and ref_res[0] == PASS:
                    out[addr] = (PASS, f"attaches passing policy {ref_addr}")
                else:
                    out[addr] = (NOT_CHECKED, f"attached policy {ref_addr} did not pass")
            else:
                out[addr] = (NOT_CHECKED, "attached policy cannot be judged")
        elif t == "aws_db_instance":
            enc = _attr_val(res, "storage_encrypted")
            if enc is True:
                out[f"{addr} encryption"] = (PASS, "storage_encrypted is true")
            elif enc is False:
                out[f"{addr} encryption"] = (BLOCK, "storage_encrypted is false")
            elif enc is None:
                out[f"{addr} encryption"] = (
                    BLOCK,
                    "storage_encrypted is not set (defaults to false)",
                )
            else:
                out[f"{addr} encryption"] = (NOT_CHECKED, "storage_encrypted is unknown")

    return out


def _rule_covers_sensitive_port(rule: CanonicalSecurityRule) -> int | None:
    if rule.protocol is None or rule.protocol.upper() == "ALL":
        return 22
    if rule.protocol.upper() != "TCP":
        return None
    if rule.from_port is None or rule.to_port is None:
        return 22
    for port in SENSITIVE_PORTS:
        if rule.from_port <= port <= rule.to_port:
            return port
    return None


def _is_cidr_private(cidr_str: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return False
    return any(
        isinstance(net, type(allowed)) and net.subnet_of(allowed)
        for allowed in ALLOWED_PRIVATE_NETWORKS
    )


def _is_wide_public_cidr(cidr_str: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return False
    if _is_cidr_private(cidr_str):
        return False
    if isinstance(net, ipaddress.IPv4Network):
        return net.prefixlen <= 8
    return net.prefixlen <= 32


def _rule_sig(rule: CanonicalSecurityRule) -> str:
    return json.dumps(rule.core_json(), sort_keys=True, separators=(",", ":"))


def evaluate_wide_sensitive_ingress(
    old_resources: tuple[Resource, ...],
    new_resources: tuple[Resource, ...],
) -> list[ProductRuleResult]:
    """Block new/changed ingress on sensitive ports from IPv4 /8+ or IPv6 /32+ public ranges."""
    old_index = index_rules(old_resources)
    new_index = index_rules(new_resources)
    old_sigs: dict[str, set[str]] = {
        sg: {_rule_sig(r) for r in grp.ingress} for sg, grp in old_index.items()
    }
    results: list[ProductRuleResult] = []
    for sg_addr, grp in sorted(new_index.items()):
        known = old_sigs.get(sg_addr, set())
        for rule in grp.ingress:
            if _rule_sig(rule) in known:
                continue
            if not rule.determinate or rule.unsupported:
                continue
            port = _rule_covers_sensitive_port(rule)
            if port is None:
                continue
            for cidr in (*rule.ipv4_sources, *rule.ipv6_sources):
                if _is_wide_public_cidr(cidr):
                    results.append(
                        ProductRuleResult(
                            target=rule.source_address,
                            outcome=BLOCK,
                            reason=(
                                f"opens sensitive port {port} to wide public range {cidr} "
                                f"on {sg_addr}"
                            ),
                        )
                    )
    return results


def evaluate_product_rules(old_flat: Path, new_flat: Path) -> ProductRulesReport:
    """Compare old_flat and new_flat with the Step 7b S3, IAM, encryption, and port rules."""
    old_res = normalize_for_rules(old_flat)
    new_res = normalize_for_rules(new_flat)
    old_map = {r.address: r for r in old_res}
    new_map = {r.address: r for r in new_res}

    old_eval = _evaluate_snapshot(old_res)
    new_eval = _evaluate_snapshot(new_res)

    report = ProductRulesReport()

    # Check changed and new S3 / IAM / DB resources
    for addr in sorted(set(old_map) | set(new_map)):
        old_r = old_map.get(addr)
        new_r = new_map.get(addr)
        rtype = (new_r or old_r).resource_type

        if rtype == "aws_db_instance":
            enc_key = f"{addr} encryption"
            if (
                old_r is not None
                and new_r is not None
                and _attr_val(old_r, "storage_encrypted") == _attr_val(new_r, "storage_encrypted")
            ):
                continue
            if new_r is not None and enc_key in new_eval:
                outcome, reason = new_eval[enc_key]
                old_bad = enc_key in old_eval and old_eval[enc_key][0] == BLOCK
                report.judged_addresses.add(f"{addr}.storage_encrypted")
                report.results.append(
                    ProductRuleResult(
                        target=enc_key,
                        outcome=outcome,
                        reason=reason,
                        already_broken=(outcome == BLOCK and old_bad),
                    )
                )
            continue

        if not is_product_managed_type(rtype):
            continue

        report.judged_addresses.add(addr)

        # Removal handling
        if old_r is not None and new_r is None:
            if rtype == "aws_s3_bucket_public_access_block":
                bkey = _bucket_ref_or_name(old_r)
                bucket_still_exists = any(
                    r.resource_type == "aws_s3_bucket"
                    and ((bkey == f"ref:{r.address}") or (bkey == f"name:{_attr_val(r, 'bucket')}"))
                    for r in new_res
                )
                if bucket_still_exists:
                    report.results.append(
                        ProductRuleResult(
                            target=addr,
                            outcome=BLOCK,
                            reason="S3 public access block removed while its bucket still exists",
                        )
                    )
                    continue
            report.not_checked.append(f"removed resource not judged: {addr} ({rtype})")
            continue

        # Did this resource's own values change?
        unchanged = (
            old_r is not None
            and new_r is not None
            and dict(old_r.attributes) == dict(new_r.attributes)
        )
        if unchanged:
            # Existing problem: list it, do not block unrelated fixes
            if addr in new_eval and new_eval[addr][0] == BLOCK:
                report.existing_problems.append(f"existing problem: {addr} — {new_eval[addr][1]}")
            continue

        if addr in new_eval:
            outcome, reason = new_eval[addr]
            old_bad = addr in old_eval and old_eval[addr][0] == BLOCK
            report.results.append(
                ProductRuleResult(
                    target=addr,
                    outcome=outcome,
                    reason=reason,
                    already_broken=(outcome == BLOCK and old_bad),
                )
            )
            # Check for unjudged attributes on S3/IAM resources
            allowed = allowed_attrs_for_product_type(rtype)
            old_attrs = dict(old_r.attributes) if old_r else {}
            new_attrs = dict(new_r.attributes) if new_r else {}
            for attr_name in sorted(set(old_attrs) | set(new_attrs)):
                if attr_name == "tags" or attr_name in allowed:
                    continue
                if old_attrs.get(attr_name) != new_attrs.get(attr_name):
                    report.not_checked.append(f"changed attribute not judged: {addr}.{attr_name}")

    # A2: compare public access blocks per bucket so moving/removing/count=0 is BLOCK
    old_pab_by_bucket: dict[str, str] = {}
    for r in old_res:
        if r.resource_type == "aws_s3_bucket_public_access_block":
            bkey = _bucket_ref_or_name(r)
            if bkey:
                old_pab_by_bucket[bkey] = r.address
    new_pab_buckets = {
        _bucket_ref_or_name(r)
        for r in new_res
        if r.resource_type == "aws_s3_bucket_public_access_block" and _bucket_ref_or_name(r)
    }
    new_bucket_keys: set[str] = set()
    for r in new_res:
        if r.resource_type == "aws_s3_bucket":
            new_bucket_keys.add(f"ref:{r.address}")
            bname = _attr_val(r, "bucket")
            if isinstance(bname, str):
                new_bucket_keys.add(f"name:{bname}")

    for bkey, old_pab_addr in sorted(old_pab_by_bucket.items()):
        if bkey in new_bucket_keys and bkey not in new_pab_buckets:
            report.results.append(
                ProductRuleResult(
                    target=old_pab_addr,
                    outcome=BLOCK,
                    reason=(
                        f"S3 bucket ({bkey}) lost its public access block "
                        f"(previously {old_pab_addr})"
                    ),
                )
            )

    # Wide public sensitive ingress ports (new or changed)
    report.results.extend(evaluate_wide_sensitive_ingress(old_res, new_res))
    return report
