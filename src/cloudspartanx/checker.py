"""Deterministic Terraform change checker wrapping the DAIL engine.

Returns one of three outcomes: PASS (0), BLOCK (1), NOT_CHECKED (2).
Tool errors raise/return exit code 3 at the CLI boundary.
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import re
import tempfile
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from core.application.baseline import BaselineRefused, BaselineRequest, establish_baseline
from core.application.orchestrator import EvaluationOrchestrator, EvaluationRequest, ResultKind
from core.application.scope_policy import StatefulFullScopePolicy
from core.dependency.errors import DependencyInputError
from core.dependency.invariants import SemanticBinding
from core.domain.enums import (
    CandidateSource,
    InvariantStatus,
    ResourceSupport,
    VerificationResult,
)
from core.domain.patch import Patch
from core.domain.registry_v1 import registry_v1_invariants
from core.domain.registry_v1_1 import REGISTRY_VERSION_V1_1, registry_v1_1_invariants
from core.persistence.schema import initialize_database
from core.persistence.sqlite import SqliteUnitOfWork
from core.promotion.commit import PromotionContext
from core.promotion.policy import stateful_full_policy
from core.terraform_model.config import ParseStatus, load_configuration
from core.terraform_model.hcl.ast import Attribute, Block, Expression
from core.terraform_model.hcl.errors import HclLimitError, HclSyntaxError
from core.terraform_model.hcl.parser import parse_file
from core.terraform_model.normalization import normalize_directory
from core.terraform_model.normalize import (
    NAMING_FIELDS,
    SECURITY_FIELDS,
    SEMANTIC_FIELDS,
    SUPPORTED_TYPES,
)
from core.terraform_model.security_rules import _FIELDS as SG_RULE_FIELDS
from core.terraform_model.security_rules import CanonicalSecurityRule, index_rules

from cloudspartanx import azure_check, gcp_check
from cloudspartanx.capacity import CapacityReport, judge_capacity, still_open
from cloudspartanx.direction_rules import DirectionReport, judge_directions
from cloudspartanx.engine_view import engine_view, real_names
from cloudspartanx.expand import ExpandedFolder, expand_folder
from cloudspartanx.pass_table import judge_pass_table
from cloudspartanx.rules import (
    allowed_attrs_for_product_type,
    evaluate_product_rules,
    is_product_managed_type,
    normalize_for_rules,
)
from cloudspartanx.source_copy import is_private_or_generated

PASS: Final = "PASS"
BLOCK: Final = "BLOCK"
NOT_CHECKED: Final = "NOT_CHECKED"

EXIT_CODES: Final[dict[str, int]] = {
    PASS: 0,
    BLOCK: 1,
    NOT_CHECKED: 2,
}

_NOW: Final = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
_LINEAGE_NS: Final = uuid.UUID("a3f0c8d2-5b7e-4a9c-9d1f-2e4b6c8a0f12")

ALLOWED_PRIVATE_NETWORKS: Final = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

_SG_RULE_ALLOWED_ATTRS: Final = frozenset(SG_RULE_FIELDS) | frozenset({"type", "security_group_id"})
_EXTRA_ALLOWED_ATTRS: Final = frozenset({"ingress", "egress", "route"})
_ALLOWED_BLOCK_TYPES: Final = frozenset({"resource", "variable", "locals", "output"})
_SENSITIVE_BLOCK_TYPES: Final = frozenset({"provider", "data", "module", "terraform"})
_VAR_OR_LOCAL_RE: Final = re.compile(r"\b(?:var|local)\.[A-Za-z_][A-Za-z0-9_-]*")
_NETWORK_RESOURCE_TYPES: Final = frozenset(
    {
        "aws_vpc",
        "aws_subnet",
        "aws_route_table",
        "aws_route_table_association",
        "aws_internet_gateway",
        "aws_security_group",
        "aws_security_group_rule",
        "aws_instance",
        "aws_db_instance",
    }
)


class _AutoPromotionConfig:
    """Minimal config object for EvaluationOrchestrator (temporary DB only; merges nothing)."""

    def get(self, key: str, default: Any = None) -> Any:
        if key == "promotion.automatic_enabled":
            return True
        return default


def _deterministic_clock() -> datetime:
    return _NOW


def _make_context(seed: int) -> PromotionContext:
    def _u(tag: str) -> str:
        return str(uuid.uuid5(_LINEAGE_NS, f"{seed}:{tag}"))

    return PromotionContext(
        run_id=_u("run"),
        correlation_id=_u("corr"),
        operation_id=_u("op"),
        attempt_id=_u("attempt"),
        actor_id=None,
    )


def _allowed_attrs_for(resource_type: str) -> frozenset[str]:
    allowed = set(_EXTRA_ALLOWED_ATTRS)
    allowed.update(NAMING_FIELDS.get(resource_type, ()))
    allowed.update(SEMANTIC_FIELDS.get(resource_type, ()))
    allowed.update(SECURITY_FIELDS.get(resource_type, ()))
    if resource_type == "aws_security_group_rule":
        allowed.update(_SG_RULE_ALLOWED_ATTRS)
    if resource_type == "aws_db_instance":
        allowed.add("storage_encrypted")
    allowed.update(allowed_attrs_for_product_type(resource_type))
    return frozenset(allowed)


def folder_hash(folder: Path) -> str:
    """SHA-256 hash over relative file paths and raw bytes of a directory."""
    h = hashlib.sha256()
    root = Path(folder)
    files = sorted(
        (p for p in root.rglob("*") if p.is_file() and ".terraform" not in p.parts),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    for path in files:
        rel = path.relative_to(root).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(path.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


@dataclass(frozen=True)
class RuleOutcome:
    invariant_id: str
    pair: str
    outcome: str
    old_status: str
    reason: str
    resource: str = ""
    file: str = ""
    line: int = 0


@dataclass
class CheckReport:
    outcome: str
    old_dir: str
    new_dir: str
    old_hash: str
    new_hash: str
    rules: list[RuleOutcome] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    existing_problems: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    cost: dict[str, Any] | None = None  # information only, it never changes the outcome

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.outcome]

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "exit_code": self.exit_code,
            "old_dir": self.old_dir,
            "new_dir": self.new_dir,
            "old_hash": self.old_hash,
            "new_hash": self.new_hash,
            "rules": [asdict(r) for r in self.rules],
            "not_checked": list(self.not_checked),
            "existing_problems": list(self.existing_problems),
            "reasons": list(self.reasons),
            "warnings": list(self.warnings),
            "cost": self.cost,
        }

    def format_plain(self) -> str:
        lines = [f"Result: {self.outcome}"]
        for reason in self.reasons:
            lines.append(f"Reason: {reason}")
        for warning in self.warnings:
            lines.append(f"Warning: {warning}")
        if self.cost:
            lines.append(f"Cost: {self.cost['label']}")
        if self.existing_problems:
            lines.append("Existing problems:")
            for ep in self.existing_problems:
                lines.append(f"  - {ep}")
        if self.rules:
            lines.append("Rules:")
            for r in self.rules:
                loc = ""
                if r.resource or r.file:
                    parts = [p for p in (r.resource, f"{r.file}:{r.line}" if r.file else "") if p]
                    loc = f" [{', '.join(parts)}]"
                pair_label = f" ({r.pair})" if r.pair else ""
                lines.append(f"  - {r.invariant_id}{pair_label}: {r.outcome}{loc} — {r.reason}")
        if self.not_checked:
            lines.append("Not checked:")
            for item in self.not_checked:
                lines.append(f"  - {item}")
        return "\n".join(lines)


def _expr_source(expr: Expression, file_bytes: Mapping[str, bytes]) -> str:
    """Extract normalized source text for an HCL expression AST node."""
    rng = expr.range
    raw = file_bytes.get(rng.file, b"")
    if not raw:
        return repr(expr)
    return raw[rng.start_byte : rng.end_byte].replace(b"\r\n", b"\n").decode("utf-8").strip()


def _block_source(block: Block, file_bytes: Mapping[str, bytes]) -> str:
    rng = block.range
    raw = file_bytes.get(rng.file, b"")
    if not raw:
        return repr(block)
    return raw[rng.start_byte : rng.end_byte].replace(b"\r\n", b"\n").decode("utf-8").strip()


def _read_tf_bytes(folder: Path) -> dict[str, bytes]:
    data: dict[str, bytes] = {}
    for path in sorted(Path(folder).glob("*.tf")):
        if path.is_file():
            data[path.name] = path.read_bytes()
    return data


def _extract_attrs_and_blocks(body: Any, file_bytes: Mapping[str, bytes]) -> dict[str, str]:
    out: dict[str, str] = {}
    sub_counts: dict[str, int] = {}
    for item in body.items:
        if isinstance(item, Attribute):
            out[item.name] = _expr_source(item.expr, file_bytes)
        elif isinstance(item, Block):
            idx = sub_counts.get(item.type, 0)
            sub_counts[item.type] = idx + 1
            key = f"{item.type}[{idx}]"
            out[key] = _block_source(item, file_bytes)
    return out


def _is_cidr_private(cidr_str: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return False
    return any(
        isinstance(net, type(allowed)) and net.subnet_of(allowed)
        for allowed in ALLOWED_PRIVATE_NETWORKS
    )


def _is_http_or_https_only(rule: CanonicalSecurityRule) -> bool:
    if rule.protocol is None or rule.protocol.upper() != "TCP":
        return False
    if rule.from_port is None or rule.to_port is None:
        return False
    return (rule.from_port == 80 and rule.to_port == 80) or (
        rule.from_port == 443 and rule.to_port == 443
    )


def _rule_signature(rule: CanonicalSecurityRule) -> str:
    return json.dumps(rule.core_json(), sort_keys=True, separators=(",", ":"))


def _check_public_ingress_changes(old_dir: Path, new_dir: Path) -> list[str]:
    """A3: flag new or changed ingress rules opening non-80/443 ports to public ranges."""
    old_norm = normalize_directory(old_dir, now=_NOW)
    new_norm = normalize_directory(new_dir, now=_NOW)
    if old_norm.resources is None or new_norm.resources is None:
        return []

    old_index = index_rules(old_norm.resources)
    new_index = index_rules(new_norm.resources)
    old_sigs: dict[str, set[str]] = {
        sg: {_rule_signature(r) for r in grp.ingress} for sg, grp in old_index.items()
    }

    findings: list[str] = []
    for sg_addr, grp in sorted(new_index.items()):
        known = old_sigs.get(sg_addr, set())
        for rule in (*grp.ingress, *grp.unresolved_direction):
            if _rule_signature(rule) in known:
                continue
            if not rule.determinate or rule.unsupported:
                findings.append(
                    f"opens a port to a public range that no rule judges: "
                    f"{rule.source_address} (unknown/unsupported rule on {sg_addr})"
                )
                continue
            if _is_http_or_https_only(rule):
                continue
            for cidr in (*rule.ipv4_sources, *rule.ipv6_sources):
                if not _is_cidr_private(cidr):
                    ports = (
                        f"{rule.from_port}-{rule.to_port}"
                        if rule.from_port is not None and rule.to_port is not None
                        else "all"
                    )
                    findings.append(
                        f"opens a port to a public range that no rule judges: "
                        f"{rule.source_address} ({cidr}, {rule.protocol} {ports} on {sg_addr})"
                    )
    return findings


def _snapshot_folder(
    folder: Path,
) -> tuple[
    dict[str, tuple[str, dict[str, str], str, int]],
    dict[str, str],
    dict[str, str],
    dict[str, tuple[str, int]],
    list[str],
]:
    """Parse a Terraform directory into comparable resource, block, var/local, and file maps.

    Returns (resources, other_blocks, var_local_blocks, resource_locations, parse_errors).
    """
    outcome = load_configuration(folder)
    if outcome.status != ParseStatus.OK or outcome.configuration is None:
        errors = [
            f"{d.file}:{d.line}: {d.message}" if d.file else d.message for d in outcome.diagnostics
        ]
        return {}, {}, {}, {}, errors or [f"cannot parse {folder}: {outcome.status}"]

    file_bytes = _read_tf_bytes(folder)
    resources: dict[str, tuple[str, dict[str, str], str, int]] = {}
    other_blocks: dict[str, str] = {}
    var_local_blocks: dict[str, str] = {}
    locations: dict[str, tuple[str, int]] = {}

    for body in outcome.configuration.bodies.values():
        for block in body.items:
            if not isinstance(block, Block):
                continue
            if block.type == "resource" and len(block.labels) == 2:
                rtype = block.labels[0].value
                rname = block.labels[1].value
                addr = f"{rtype}.{rname}"
                attrs = _extract_attrs_and_blocks(block.body, file_bytes)
                resources[addr] = (rtype, attrs, block.range.file, block.range.start_line)
                locations[addr] = (block.range.file, block.range.start_line)
            elif block.type == "variable" and len(block.labels) == 1:
                var_local_blocks[f"var.{block.labels[0].value}"] = _block_source(block, file_bytes)
            elif block.type == "locals":
                for item in block.body.items:
                    if isinstance(item, Attribute):
                        var_local_blocks[f"local.{item.name}"] = _expr_source(item.expr, file_bytes)
            elif block.type not in _ALLOWED_BLOCK_TYPES:
                labels = ".".join(lbl.value for lbl in block.labels)
                key = f"{block.type}" + (f" {labels}" if labels else "")
                if key in other_blocks:
                    i = 2
                    while f"{key}#{i}" in other_blocks:
                        i += 1
                    key = f"{key}#{i}"
                other_blocks[key] = _block_source(block, file_bytes)

    return resources, other_blocks, var_local_blocks, locations, []


def _outside_resources(folder: Path) -> list[str]:
    """Every file without its resource blocks, so that a change anywhere else is seen."""
    out = []
    outcome = load_configuration(folder)
    bodies = outcome.configuration.bodies.values() if outcome.configuration else ()
    cut: dict[str, list[tuple[int, int]]] = {}
    for body in bodies:
        for block in body.items:
            if isinstance(block, Block) and block.type == "resource":
                rng = block.range
                cut.setdefault(Path(rng.file).name, []).append((rng.start_byte, rng.end_byte))
    for path in sorted(p for p in Path(folder).rglob("*") if p.is_file()):
        raw = path.read_bytes().replace(b"\r\n", b"\n")
        if path.suffix == ".tf" and path.parent == Path(folder):
            for start, end in sorted(cut.get(path.name, []), reverse=True):
                raw = raw[:start] + raw[end:]
            raw = b" ".join(raw.split())
            if not raw:
                continue
        out.append(f"{path.relative_to(folder).as_posix()}:{raw.decode('utf-8', 'replace')}")
    return out


_DATABASES = tuple(
    f"aws_{name}"
    for name in [
        "db_",
        "rds_",
        "dynamodb_",
        "docdb_",
        "neptune_",
        "redshift",
        "elasticache_",
        "memorydb_",
        "opensearch",
        "elasticsearch_",
        "timestream",
        "keyspaces_",
        "qldb_",
        "dax_",
        "dsql_",
    ]
)


def change_kinds(old_dir: Path, new_dir: Path) -> list[str]:
    """What a change holds: ``tags``, ``description``, ``database``, or ``other``.

    Used for automatic approval. Anything that is not plainly tags or a description is ``other``.
    """
    old, new = _snapshot_folder(old_dir), _snapshot_folder(new_dir)
    if old[4] or new[4] or set(old[0]) != set(new[0]) or old[1:3] != new[1:3]:
        return ["other"]
    if _outside_resources(old_dir) != _outside_resources(new_dir):
        return ["other"]
    kinds: set[str] = set()
    for address, (rtype, attrs, _file, _line) in old[0].items():
        after = new[0][address][1]
        changed = {n for n in set(attrs) | set(after) if attrs.get(n) != after.get(n)}
        if not changed:
            continue
        if rtype.startswith(_DATABASES):
            kinds.add("database")
        for name in changed:
            # A new description of a security group replaces the group.
            simple = name == "tags" or (name == "description" and "security_group" not in rtype)
            kinds.add(name if simple else "other")
    return sorted(kinds)


def _attr_is_unknown(val: Any) -> bool:
    if isinstance(val, Mapping):
        if val.get("form") in ("UNKNOWN", "UNSUPPORTED"):
            return True
        if val.get("$dail") in ("unknown", "unsupported"):
            return True
        return any(_attr_is_unknown(v) for v in val.values())
    if isinstance(val, (list, tuple)):
        return any(_attr_is_unknown(v) for v in val)
    return False


def _diff_evaluated_resources(
    old_dir: Path, new_dir: Path, changed_vars_locals: set[str]
) -> tuple[list[str], bool]:
    """A1: compare evaluated resource attributes from normalize_directory."""
    not_checked: list[str] = []
    touched_network = False

    old_norm = normalize_directory(old_dir, now=_NOW)
    new_norm = normalize_directory(new_dir, now=_NOW)
    if old_norm.resources is None or new_norm.resources is None:
        return not_checked, touched_network

    old_map = {r.address: r for r in old_norm.resources}
    new_map = {r.address: r for r in new_norm.resources}

    for addr in sorted(set(old_map) | set(new_map)):
        old_r = old_map.get(addr)
        new_r = new_map.get(addr)
        rtype = (new_r or old_r).resource_type
        old_attrs = dict(old_r.attributes) if old_r else {}
        new_attrs = dict(new_r.attributes) if new_r else {}
        if old_r is not None and new_r is not None and old_attrs == new_attrs:
            if changed_vars_locals:
                judged = (
                    _allowed_attrs_for(rtype)
                    if rtype in SUPPORTED_TYPES or is_product_managed_type(rtype)
                    else frozenset()
                )
                # Unknown values in unjudged attributes may depend on changed vars/locals
                for attr_name, val in new_attrs.items():
                    if attr_name == "tags":
                        continue
                    if attr_name in judged and attr_name != "storage_encrypted":
                        continue
                    if _attr_is_unknown(val):
                        not_checked.append(
                            f"attribute may depend on changed variable/local: {addr}.{attr_name}"
                        )
            continue

        if rtype in _NETWORK_RESOURCE_TYPES:
            touched_network = True

        if rtype not in SUPPORTED_TYPES and not is_product_managed_type(rtype):
            action = "added" if old_r is None else "removed" if new_r is None else "changed"
            not_checked.append(f"unsupported resource {action}: {addr} ({rtype})")
            continue

        allowed = _allowed_attrs_for(rtype)
        for attr_name in sorted(set(old_attrs) | set(new_attrs)):
            if attr_name == "tags" or attr_name in allowed:
                continue
            if old_attrs.get(attr_name) != new_attrs.get(attr_name):
                not_checked.append(f"changed attribute not judged: {addr}.{attr_name}")
            elif changed_vars_locals and _attr_is_unknown(new_attrs.get(attr_name)):
                not_checked.append(
                    f"attribute may depend on changed variable/local: {addr}.{attr_name}"
                )

    return not_checked, touched_network


def _unknown_reasons(val: Any) -> set[str]:
    if isinstance(val, Mapping):
        if val.get("$dail") in ("unknown", "unsupported"):
            return {str(val.get("reason", ""))}
        return set().union(*(_unknown_reasons(v) for v in val.values())) if val else set()
    if isinstance(val, (list, tuple)):
        return set().union(*(_unknown_reasons(v) for v in val)) if val else set()
    return set()


def _changed_unknown_values(
    old_res: Mapping[str, Any], new_res: Mapping[str, Any], vars_changed: bool, new_dir: Path
) -> list[str]:
    items: list[str] = []
    for res in normalize_for_rules(new_dir):
        base = res.address.split("[", 1)[0]
        old_attrs = old_res[base][1] if base in old_res else {}
        new_attrs = new_res[base][1] if base in new_res else {}
        for name, val in res.attributes.items():
            if name == "tags":
                continue
            reasons = _unknown_reasons(val)
            if name in ("policy", "assume_role_policy"):
                reasons = {x for x in reasons if not x.startswith("resource.computed")}
            if not reasons:
                continue
            old_src = {k: v for k, v in old_attrs.items() if k.split("[", 1)[0] == name}
            new_src = {k: v for k, v in new_attrs.items() if k.split("[", 1)[0] == name}
            if vars_changed or old_src != new_src:
                items.append(f"changed value is not known: {res.address}.{name}")
    return items


def _policy_docs_only_used_by_judged(old_dir: Path, new_dir: Path) -> set[str]:
    """A4: return data.aws_iam_policy_document block keys used only in judged policy attrs."""
    all_uses: dict[str, list[bool]] = {}
    pat = re.compile(r"\bdata\.aws_iam_policy_document\.([A-Za-z_][A-Za-z0-9_-]*)\b")
    for folder in (old_dir, new_dir):
        outcome = load_configuration(folder)
        if outcome.status != ParseStatus.OK or outcome.configuration is None:
            continue
        file_bytes = _read_tf_bytes(folder)
        for body in outcome.configuration.bodies.values():
            for blk in body.items:
                if not isinstance(blk, Block):
                    continue
                if blk.type == "resource" and len(blk.labels) == 2:
                    rtype = blk.labels[0].value
                    for item in blk.body.items:
                        if not isinstance(item, Attribute):
                            continue
                        src = _expr_source(item.expr, file_bytes)
                        for m in pat.finditer(src):
                            doc_name = m.group(1)
                            ok = is_product_managed_type(rtype) and item.name in (
                                "policy",
                                "assume_role_policy",
                            )
                            all_uses.setdefault(doc_name, []).append(ok)
                else:
                    src = _block_source(blk, file_bytes)
                    for m in pat.finditer(src):
                        if (
                            blk.type == "data"
                            and len(blk.labels) == 2
                            and blk.labels[0].value == "aws_iam_policy_document"
                            and blk.labels[1].value == m.group(1)
                        ):
                            continue
                        all_uses.setdefault(m.group(1), []).append(False)
    return {
        f"data aws_iam_policy_document.{name}"
        for name, flags in all_uses.items()
        if flags and all(flags)
    }


def _changed_other_files(old_dir: Path, new_dir: Path) -> list[str]:
    """Changed files that no rule reads, such as ``terraform.tfvars``.

    State files, ``.env`` and our own output are not Terraform code and are left out of a fix.
    """
    seen: list[dict[str, bytes]] = []
    for base in (old_dir, new_dir):
        files: dict[str, bytes] = {}
        for p in sorted(base.rglob("*")):
            rel = p.relative_to(base)
            if not p.is_file() or is_private_or_generated(rel.parts):
                continue
            if rel.name.lower().endswith((".tf", ".md")):
                continue
            files[rel.as_posix()] = p.read_bytes()
        seen.append(files)
    old_files, new_files = seen
    return [
        f"changed file not judged: {rel}"
        for rel in sorted(set(old_files) | set(new_files))
        if old_files.get(rel) != new_files.get(rel)
    ]


def _variable_file_values(folder: Path) -> dict[str, str]:
    """Variables that a ``.tfvars`` file of this folder sets, with the name of the file."""
    found: dict[str, str] = {}
    for p in sorted(folder.iterdir()):
        name = p.name.lower()
        if not p.is_file() or not name.endswith((".tfvars", ".tfvars.json")):
            continue
        try:
            text = p.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
            if name.endswith(".json"):
                names = list(json.loads(text))
            else:
                names = [i.name for i in parse_file(text, p.name).items if isinstance(i, Attribute)]
        except (UnicodeDecodeError, ValueError, TypeError, HclSyntaxError, HclLimitError):
            names = ["*"]
        for var in names:
            found[var] = p.name
    return found


def _values_from_variable_files(
    old_dir: Path, new_dir: Path, old_flat: Path, new_flat: Path
) -> list[str]:
    """Used variables whose real value is in a ``.tfvars`` file.

    The rules read only the default of a variable. When the code changes, a default that a
    ``.tfvars`` file replaces must never lead to a Pass.
    """

    def tf_files(folder: Path) -> dict[str, bytes]:
        return {
            p.relative_to(folder).as_posix(): p.read_bytes().replace(b"\r\n", b"\n")
            for p in folder.rglob("*.tf")
            if p.is_file() and ".terraform" not in p.relative_to(folder).parts
        }

    if tf_files(old_dir) == tf_files(new_dir) and tf_files(old_flat) == tf_files(new_flat):
        return []
    items: set[str] = set()
    for folder in (old_dir, new_dir):
        values = _variable_file_values(folder)
        if not values:
            continue
        text = b"\n".join(_read_tf_bytes(folder).values()).decode("utf-8", errors="replace")
        for var, file_name in values.items():
            if var == "*":
                items.add(f"variable file could not be read: {file_name}")
            elif re.search(rf"\bvar\s*\.\s*{re.escape(var)}(?![\w-])", text):
                items.add(f"value of var.{var} comes from {file_name}, which is not judged")
    return sorted(items)


def _evaluated(folder: Path) -> dict[str, tuple[bool, dict[str, Any]]]:
    norm = normalize_directory(folder, now=_NOW)
    return {
        r.address: (r.support_status != ResourceSupport.UNKNOWN, dict(r.attributes))
        for r in norm.resources or ()
    }


def _judge_capacity_changes(
    old_dir: Path, new_dir: Path, items: list[str], touched_network: bool
) -> tuple[list[str], bool, CapacityReport]:
    """Take server, type and disk changes off the open list when the capacity rules judged them."""
    old_res, _, old_vl, _, old_errs = _snapshot_folder(old_dir)
    new_res, _, new_vl, _, new_errs = _snapshot_folder(new_dir)
    if old_errs or new_errs:
        return items, touched_network, CapacityReport()
    old_ev, new_ev = _evaluated(old_dir), _evaluated(new_dir)
    report = judge_capacity(old_res, new_res, old_ev, new_ev)
    if not report.judged:
        return items, touched_network, report
    # More servers with the same network settings do not touch any connection that is there.
    names = old_res.keys() | new_res.keys()
    changed = {a for a in names if old_res.get(a, ())[:2] != new_res.get(a, ())[:2]}
    changed |= {
        a.split("[", 1)[0] for a in old_ev.keys() | new_ev.keys() if old_ev.get(a) != new_ev.get(a)
    }
    if changed <= report.judged:
        touched_network = False
    return still_open(items, report, values_changed=old_vl != new_vl), touched_network, report


def _diff_unjudged(old_dir: Path, new_dir: Path) -> tuple[list[str], bool]:
    """Return (not_checked_items, touched_network_resource)."""
    not_checked: list[str] = []
    touched_network = False

    # 1. Check non-.tf changed files (ignoring .md files and .terraform/)
    not_checked.extend(_changed_other_files(old_dir, new_dir))

    # 2. Parse HCL in both folders
    old_res, old_blocks, old_vl, _, old_errs = _snapshot_folder(old_dir)
    new_res, new_blocks, new_vl, _, new_errs = _snapshot_folder(new_dir)
    for err in old_errs:
        not_checked.append(f"old folder parse issue: {err}")
    for err in new_errs:
        not_checked.append(f"new folder parse issue: {err}")

    if old_errs or new_errs:
        return not_checked, touched_network

    changed_vars_locals = {k for k in (set(old_vl) | set(new_vl)) if old_vl.get(k) != new_vl.get(k)}

    # A4: aws_iam_policy_document blocks used solely in judged policy attributes
    judged_policy_docs = _policy_docs_only_used_by_judged(old_dir, new_dir)
    changed_policy_docs = {
        k
        for k in (set(old_blocks) | set(new_blocks))
        if k.startswith("data aws_iam_policy_document.") and old_blocks.get(k) != new_blocks.get(k)
    }
    vars_or_docs_changed = bool(changed_vars_locals or changed_policy_docs)

    # 3. Check changed non-(resource/variable/locals/output) blocks
    for key in sorted(set(old_blocks) | set(new_blocks)):
        if old_blocks.get(key) != new_blocks.get(key):
            if key in judged_policy_docs:
                continue
            not_checked.append(f"changed block not judged: {key}")
        elif changed_vars_locals:
            blk_type = key.split(" ", 1)[0].split("#", 1)[0]
            if blk_type in _SENSITIVE_BLOCK_TYPES and _VAR_OR_LOCAL_RE.search(
                new_blocks.get(key, "")
            ):
                not_checked.append(f"block uses variable/local while variable/local changed: {key}")

    # 4. Check source-level resources and their attributes
    seen: set[str] = set()
    for addr in sorted(set(old_res) | set(new_res)):
        old_entry = old_res.get(addr)
        new_entry = new_res.get(addr)
        if old_entry is not None and new_entry is not None and old_entry[:2] == new_entry[:2]:
            continue

        rtype = (new_entry or old_entry)[0]
        if rtype in _NETWORK_RESOURCE_TYPES:
            touched_network = True

        if rtype not in SUPPORTED_TYPES and not is_product_managed_type(rtype):
            if old_entry is None:
                action = "added"
            elif new_entry is None:
                action = "removed"
            else:
                action = "changed"
            msg = f"unsupported resource {action}: {addr} ({rtype})"
            not_checked.append(msg)
            seen.add(msg)
            continue

        old_attrs = old_entry[1] if old_entry else {}
        new_attrs = new_entry[1] if new_entry else {}
        allowed = _allowed_attrs_for(rtype)

        for attr_key in sorted(set(old_attrs) | set(new_attrs)):
            base_name = attr_key.split("[", 1)[0]
            if base_name == "tags" or base_name in allowed:
                continue
            if old_attrs.get(attr_key) != new_attrs.get(attr_key):
                if old_entry is None:
                    msg = f"attribute on new resource not judged: {addr}.{base_name}"
                elif new_entry is None:
                    msg = f"attribute on removed resource not judged: {addr}.{base_name}"
                else:
                    msg = f"changed attribute not judged: {addr}.{base_name}"
                not_checked.append(msg)
                seen.add(msg)

    # 5. A1: compare evaluated resource attributes (catches vars/locals changes)
    eval_nc, eval_net = _diff_evaluated_resources(old_dir, new_dir, changed_vars_locals)
    touched_network = touched_network or eval_net
    for item in eval_nc:
        if item not in seen:
            not_checked.append(item)
            seen.add(item)

    # Any attribute whose source changed, or that may depend on a changed variable or local,
    # must have a known value. An unknown is never a pass, whoever judges the attribute.
    for item in _changed_unknown_values(old_res, new_res, vars_or_docs_changed, new_dir):
        if item not in seen:
            not_checked.append(item)
            seen.add(item)

    # 6. A3: flag new/changed ingress rules opening non-80/443 ports to public ranges
    for item in _check_public_ingress_changes(old_dir, new_dir):
        if item not in seen:
            not_checked.append(item)
            seen.add(item)

    return not_checked, touched_network


def _non_postgres_5432_dbs(folder: Path) -> list[str]:
    """Return addresses of aws_db_instance resources not using postgres on port 5432."""
    norm = normalize_directory(folder, now=_NOW)
    if norm.resources is None:
        return []
    bad: list[str] = []
    for res in norm.resources:
        if res.resource_type != "aws_db_instance":
            continue
        engine_raw = res.semantic_attributes.get("engine")
        port_raw = res.semantic_attributes.get("port")
        engine = engine_raw.lower() if isinstance(engine_raw, str) else ""
        port = port_raw if isinstance(port_raw, int) else 5432 if port_raw is None else port_raw
        if engine != "postgres" or port != 5432:
            bad.append(res.address)
    return sorted(bad)


def _find_pairs(
    folder: Path,
) -> tuple[list[tuple[str, str]], dict[str, tuple[str, int]], list[str]]:
    """A2: build (aws_instance, aws_db_instance) pairs from normalized resources."""
    _, _, _, locations, errors = _snapshot_folder(folder)
    if errors:
        return [], {}, []
    norm = normalize_directory(folder, now=_NOW)
    if norm.resources is None:
        return [], locations, []
    instances: list[str] = []
    dbs: list[str] = []
    unknown_count: list[str] = []
    for res in norm.resources:
        if res.resource_type == "aws_instance":
            if res.support_status == ResourceSupport.UNKNOWN:
                unknown_count.append(f"unknown number of instances for {res.address}")
            else:
                instances.append(res.address)
        elif res.resource_type == "aws_db_instance":
            if res.support_status == ResourceSupport.UNKNOWN:
                unknown_count.append(f"unknown number of instances for {res.address}")
            else:
                dbs.append(res.address)
    instances.sort()
    dbs.sort()
    return [(i, d) for i in instances for d in dbs], locations, unknown_count


def _register_v1_definitions(db_path: Path, source: str, destination: str) -> None:
    """Register registry v1.0 definitions first so v1.1 (version 2) has no version gap."""
    defs_v1 = registry_v1_invariants(_NOW, source=source, destination=destination)
    with SqliteUnitOfWork(db_path) as uow:
        for d in defs_v1:
            uow.invariants.register_definition(d)


def _format_rule_reason(
    invariant_id: str,
    res_status: VerificationResult,
    old_status: InvariantStatus | None,
    detail: str,
) -> str:
    prefix = f"{detail}" if detail else f"{invariant_id} returned {res_status.value}"
    if res_status == VerificationResult.FAIL and old_status == InvariantStatus.VIOLATED:
        return f"already broken before this change ({prefix})"
    return prefix


def _engine_pair(
    old_dir: Path,
    new_dir: Path,
    source: str,
    destination: str,
    *,
    include_func: bool,
    seed: int,
) -> tuple[str, list[RuleOutcome], list[str], dict[str, InvariantStatus]]:
    """Run one baseline + evaluate cycle in a temporary SQLite database.

    Returns (outcome, rule_outcomes, not_checked_reasons, old_statuses).
    """
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "check.db"
        initialize_database(db_path)
        _register_v1_definitions(db_path, source=source, destination=destination)

        all_defs = registry_v1_1_invariants(_NOW, source=source, destination=destination)
        if include_func:
            definitions = all_defs
            bindings: tuple[SemanticBinding, ...] = (
                SemanticBinding("INV-FUNC-001", source, destination, "TCP", 5432),
            )
        else:
            definitions = tuple(d for d in all_defs if d.invariant_id != "INV-FUNC-001")
            bindings = ()

        def factory() -> SqliteUnitOfWork:
            return SqliteUnitOfWork(db_path)

        lineage_id = str(uuid.uuid5(_LINEAGE_NS, f"lineage:{seed}:{source}:{destination}"))
        baseline_id = str(uuid.uuid5(_LINEAGE_NS, f"baseline:{seed}:{source}:{destination}"))
        candidate_id = str(uuid.uuid5(_LINEAGE_NS, f"candidate:{seed}:{source}:{destination}"))
        patch_id = str(uuid.uuid5(_LINEAGE_NS, f"patch:{seed}:{source}:{destination}"))

        try:
            baseline_result = establish_baseline(
                factory,
                BaselineRequest(
                    baseline_id=baseline_id,
                    lineage_id=lineage_id,
                    baseline_dir=old_dir,
                    variables=None,
                    definitions=definitions,
                    bindings=bindings,
                    context=_make_context(seed * 10),
                    now=_NOW,
                    eligible=True,
                    registry_version=REGISTRY_VERSION_V1_1,
                ),
            )
        except BaselineRefused as exc:
            return NOT_CHECKED, [], [f"engine refused old folder: {'; '.join(exc.reasons)}"], {}

        old_statuses: dict[str, InvariantStatus] = {
            ref.invariant_id: ref.status for ref in baseline_result.state.invariant_refs
        }

        orch = EvaluationOrchestrator(
            factory,
            config=_AutoPromotionConfig(),
            scope_policy=StatefulFullScopePolicy(),
            policy_factory=functools.partial(
                stateful_full_policy, invariant_registry_version=REGISTRY_VERSION_V1_1
            ),
            clock=_deterministic_clock,
            policy_version="cloudspartanx-phase1",
        )

        request = EvaluationRequest(
            lineage_id=lineage_id,
            candidate_id=candidate_id,
            candidate_sequence=1,
            attempt_number=1,
            patch=Patch.create(
                source=CandidateSource.FIXED_PATCH,
                content=f"check {old_dir.name} -> {new_dir.name}\n",
                parent_state_id=baseline_result.state.state_id,
                now=_NOW,
                patch_id=patch_id,
            ),
            candidate_dir=new_dir,
            variables=None,
            definitions=definitions,
            bindings=bindings,
            context=_make_context(seed * 10 + 1),
        )

        result = orch.evaluate(request)
        pair_label = f"{source} -> {destination}" if include_func else ""
        rule_outcomes: list[RuleOutcome] = []
        extra_not_checked: list[str] = []
        has_block = False
        has_not_checked = False

        if result.verification is not None:
            for vr in result.verification.results:
                inv_id = vr.target_id.split(":")[1] if ":" in vr.target_id else vr.target_id
                old_st = old_statuses.get(inv_id)
                detail = vr.reason.value if vr.reason is not None else ""
                if inv_id == "INV-FUNC-001" and vr.result == VerificationResult.FAIL:
                    detail = (
                        f"app-to-database connection lost ({source} -> {destination}; {detail})"
                    )
                reason = _format_rule_reason(inv_id, vr.result, old_st, detail)
                if vr.result == VerificationResult.FAIL:
                    has_block = True
                elif vr.result in (
                    VerificationResult.UNKNOWN,
                    VerificationResult.UNSUPPORTED,
                    VerificationResult.VERIFIER_ERROR,
                ):
                    has_not_checked = True
                    extra_not_checked.append(f"{inv_id} returned {vr.result.value}: {reason}")
                rule_outcomes.append(
                    RuleOutcome(
                        invariant_id=inv_id,
                        pair=pair_label,
                        outcome=vr.result.value,
                        old_status=old_st.value if old_st else "",
                        reason=reason,
                    )
                )

        if has_block:
            return BLOCK, rule_outcomes, extra_not_checked, old_statuses
        if has_not_checked or result.kind != ResultKind.PROMOTED:
            dec_reason = result.decision.reason if result.decision else str(result.kind.value)
            extra_not_checked.append(f"engine returned {result.kind.value}: {dec_reason}")
            return NOT_CHECKED, rule_outcomes, extra_not_checked, old_statuses
        return PASS, rule_outcomes, extra_not_checked, old_statuses


def _run_one_pair(
    old_dir: Path, new_dir: Path, source: str, destination: str, **more: Any
) -> tuple[str, list[RuleOutcome], list[str], dict[str, InvariantStatus]]:
    """``_engine_pair``, where a change the engine cannot take is Not checked and not a crash."""
    try:
        return _engine_pair(old_dir, new_dir, source, destination, **more)
    except DependencyInputError:
        # For example: the change leaves no resource at all.
        return NOT_CHECKED, [], ["the engine cannot judge this change: no resource is left"], {}


def _attach_locations(
    rules: list[RuleOutcome], locations: Mapping[str, tuple[str, int]]
) -> list[RuleOutcome]:
    updated: list[RuleOutcome] = []
    for r in rules:
        resource = r.resource
        file_name = r.file
        line = r.line
        if not resource:
            for addr in sorted(locations, key=len, reverse=True):
                if addr in r.reason:
                    resource = addr
                    file_name, line = locations[addr]
                    break
        if not resource and " -> " in r.pair:
            candidate = r.pair.split(" -> ", 1)[0]
            base_cand = candidate.split("[", 1)[0]
            if candidate in locations:
                resource = candidate
                file_name, line = locations[candidate]
            elif base_cand in locations:
                resource = candidate
                file_name, line = locations[base_cand]
        updated.append(
            RuleOutcome(
                invariant_id=r.invariant_id,
                pair=r.pair,
                outcome=r.outcome,
                old_status=r.old_status,
                reason=r.reason,
                resource=resource,
                file=file_name,
                line=line,
            )
        )
    return updated


def _collect_expand_not_checked(old_exp: ExpandedFolder, new_exp: ExpandedFolder) -> list[str]:
    items: list[str] = []
    for mod, reason in sorted(old_exp.opaque.items()):
        items.append(f"module {mod}, because {reason}")
    for mod, reason in sorted(new_exp.opaque.items()):
        msg = f"module {mod}, because {reason}"
        if msg not in items:
            items.append(msg)
    for key in sorted(set(old_exp.notes) | set(new_exp.notes)):
        if old_exp.notes.get(key) != new_exp.notes.get(key):
            items.append(f"changed unjudged module block or argument: {key}")
    for rel in sorted(set(old_exp.extra_files) | set(new_exp.extra_files)):
        if old_exp.extra_files.get(rel) != new_exp.extra_files.get(rel):
            items.append(f"changed file in module not judged: {rel}")
    for arg in sorted(set(old_exp.unsupported_rule_args) | set(new_exp.unsupported_rule_args)):
        items.append(f"unsupported argument on newer security group rule: {arg}")
    return items


def _translate_report(
    report: CheckReport, old_exp: ExpandedFolder, new_exp: ExpandedFolder
) -> None:
    """Replace all plain expanded addresses and locations with real addresses/files/lines."""
    if not old_exp.has_transforms and not new_exp.has_transforms:
        return

    merged = {**new_exp.address_map, **old_exp.address_map}

    def tr_addr(addr: str) -> str:
        if addr in merged:
            return merged[addr].real_address
        base = addr.split("[", 1)[0]
        if base in merged:
            return merged[base].real_address + addr[len(base) :]
        return addr

    def tr_text(text: str) -> str:
        if not text:
            return text
        out = text
        for plain in sorted(merged, key=len, reverse=True):
            if plain.startswith("local."):
                continue
            real = merged[plain].real_address
            if plain != real and plain in out:
                out = out.replace(plain, real)
        return out

    translated_rules: list[RuleOutcome] = []
    for r in report.rules:
        info = merged.get(r.resource) or merged.get(r.resource.split("[", 1)[0])
        new_file = info.rel_file if info is not None else r.file
        new_line = info.line if info is not None else r.line
        translated_rules.append(
            RuleOutcome(
                invariant_id=tr_text(r.invariant_id),
                pair=tr_text(r.pair),
                outcome=r.outcome,
                old_status=r.old_status,
                reason=tr_text(r.reason),
                resource=tr_addr(r.resource) if r.resource else "",
                file=new_file,
                line=new_line,
            )
        )
    report.rules = translated_rules
    report.not_checked = [tr_text(item) for item in report.not_checked]
    report.existing_problems = [tr_text(item) for item in report.existing_problems]
    report.reasons = [tr_text(item) for item in report.reasons]
    report.warnings = [tr_text(item) for item in report.warnings]


def check_folders(old_dir: Path, new_dir: Path) -> CheckReport:
    """Compare old_dir and new_dir and return a CheckReport (PASS, BLOCK, or NOT_CHECKED)."""
    old_raw = Path(old_dir)
    new_raw = Path(new_dir)
    report = CheckReport(
        outcome=NOT_CHECKED,
        old_dir=str(old_raw),
        new_dir=str(new_raw),
        old_hash=folder_hash(old_raw),
        new_hash=folder_hash(new_raw),
    )

    if not old_raw.is_dir():
        report.not_checked.append(f"old folder does not exist: {old_raw}")
        report.reasons.append("old folder could not be read")
        return report
    if not new_raw.is_dir():
        report.not_checked.append(f"new folder does not exist: {new_raw}")
        report.reasons.append("new folder could not be read")
        return report

    with tempfile.TemporaryDirectory(prefix="cloudspartanx-exp-") as exp_tmp:
        exp_root = Path(exp_tmp)
        old_exp = expand_folder(old_raw, out_dir=exp_root / "old")
        new_exp = expand_folder(new_raw, out_dir=exp_root / "new")
        old_path = old_exp.effective_dir
        new_path = new_exp.effective_dir

        if old_exp.has_transforms or new_exp.has_transforms:
            report.not_checked.extend(_collect_expand_not_checked(old_exp, new_exp))
            # The expanded folders hold only .tf files, so compare the others in the real ones.
            report.not_checked.extend(_changed_other_files(old_raw, new_raw))
        report.not_checked.extend(_values_from_variable_files(old_raw, new_raw, old_path, new_path))

        some_azure, only_azure = azure_check.is_azure(old_path, new_path)
        some_google, only_google = gcp_check.is_google(old_path, new_path)
        if only_azure:  # the rules of AWS say nothing about Azure
            _check_other_cloud(old_path, new_path, report, azure_check, "AZURE-RULE", "Azure")
        elif only_google:  # nor about Google
            _check_other_cloud(old_path, new_path, report, gcp_check, "GCP-RULE", "Google")
        else:
            _check_effective_folders(old_path, new_path, report)
            if some_azure:
                _add_cloud_blocks(azure_check.judge(old_path, new_path), report, "AZURE-RULE")
            if some_google:
                _add_cloud_blocks(gcp_check.judge(old_path, new_path), report, "GCP-RULE")
            report.cost = _cost_of_change(old_path, new_path)
        if report.cost and "label" in report.cost:
            # Names inside the expanded copy mean nothing to a person.
            for exp in (new_exp, old_exp):
                report.cost["label"] = exp.replace_addresses_in_text(report.cost["label"])
        _translate_report(report, old_exp, new_exp)

    return report


def _add_cloud_blocks(verdict: azure_check.Verdict, report: CheckReport, rule: str) -> None:
    report.existing_problems.extend(verdict.existing)
    for address, why in verdict.blocks:
        report.rules.append(RuleOutcome(rule, "", BLOCK, "", why, resource=address))
        report.reasons.insert(0, f"{rule}: {address}: {why}")
        report.outcome = BLOCK


def _check_other_cloud(
    old_path: Path, new_path: Path, report: CheckReport, cloud: Any, rule: str, name: str
) -> None:
    # Everything outside the resources. Other files are looked at by _changed_other_files.
    verdict = cloud.judge(old_path, new_path, lambda d: _snapshot_folder(d)[1:3])
    report.not_checked.extend(_changed_other_files(old_path, new_path))
    report.not_checked.extend(verdict.not_checked)
    _add_cloud_blocks(verdict, report, rule)
    if report.outcome == BLOCK:
        return
    if report.not_checked:
        report.outcome = NOT_CHECKED
        report.reasons.append(report.not_checked[0])
    else:
        report.outcome = PASS
        report.reasons.append(f"only changes that the {name} table allows, and no port opened")


def _cost_of_change(old_path: Path, new_path: Path) -> dict[str, Any] | None:
    """The estimated cost per month. Information only: a failure here never changes the check."""
    from cloudspartanx.cost import estimate_folders, unknown_estimate

    try:
        estimate = estimate_folders(old_path, new_path)
    except Exception as exc:
        estimate = unknown_estimate(f"the cost could not be estimated ({type(exc).__name__})")
    return estimate.to_dict() if estimate else None


def _check_effective_folders(old_path: Path, new_path: Path, report: CheckReport) -> None:
    unjudged, touched_network = _diff_unjudged(old_path, new_path)
    unjudged, touched_network, capacity = _judge_capacity_changes(
        old_path, new_path, unjudged, touched_network
    )
    old_source, new_source = _snapshot_folder(old_path), _snapshot_folder(new_path)
    directions = DirectionReport()
    if not old_source[4] and not new_source[4]:
        directions = judge_directions(old_source[0], new_source[0], old_path, new_path)
    unjudged = [item for item in unjudged if item not in directions.judged]
    if touched_network and directions.quiet and old_source[2] == new_source[2]:
        old_res, new_res = old_source[0], new_source[0]
        moved = {
            addr
            for addr in old_res.keys() | new_res.keys()
            if old_res.get(addr, ())[:2] != new_res.get(addr, ())[:2]
            and (new_res.get(addr) or old_res[addr])[0] in _NETWORK_RESOURCE_TYPES
        }
        touched_network = not moved <= directions.quiet
    report.not_checked.extend(unjudged)
    report.warnings.extend(capacity.warnings)
    if not old_source[4] and not new_source[4]:
        report.not_checked.extend(
            item
            for item in judge_pass_table(
                old_source[0], new_source[0], old_path, new_path, _allowed_attrs_for
            )
            if item not in report.not_checked
        )

    # Step 7b: product rules for S3, IAM, RDS storage_encrypted, and wide sensitive ingress ports
    product_report = evaluate_product_rules(old_path, new_path)
    report.existing_problems.extend(product_report.existing_problems)
    report.not_checked.extend(product_report.not_checked)
    has_product_block = False
    judged = [("CAPACITY-RULE", item) for item in capacity.results]
    judged += [("DIRECTION-RULE", item) for item in directions.results]
    for rule_id, (addr, outcome, reason) in judged:
        report.rules.append(
            RuleOutcome(rule_id, "", outcome, "", f"{addr}: {reason}", resource=addr)
        )
        if outcome == BLOCK:
            has_product_block = True
        elif outcome == NOT_CHECKED:
            report.not_checked.append(f"{addr}: {reason}")
    for pr in product_report.results:
        reason = (
            f"already broken before this change ({pr.reason})"
            if pr.already_broken and pr.outcome == BLOCK
            else pr.reason
        )
        report.rules.append(
            RuleOutcome(
                invariant_id="PRODUCT-RULE",
                pair="",
                outcome=pr.outcome,
                old_status="VIOLATED" if pr.already_broken else "",
                reason=reason,
                resource=pr.target,
            )
        )
        if pr.outcome == BLOCK:
            has_product_block = True
        elif pr.outcome == NOT_CHECKED:
            report.not_checked.append(f"{pr.target}: {reason}")

    # Fact 6: non-PostgreSQL or non-5432 DB when change touches any network resource
    non_pg_dbs = _non_postgres_5432_dbs(old_path)
    if non_pg_dbs and touched_network:
        for db_addr in non_pg_dbs:
            report.not_checked.append(
                f"the connection to this database cannot be judged: {db_addr}"
            )

    pairs, locations, unknown_counts = _find_pairs(old_path)
    report.not_checked.extend(unknown_counts)
    has_block = has_product_block
    has_not_checked = bool(report.not_checked)
    connected_pairs: list[tuple[str, str]] = []

    # Probe each pair to classify INV-FUNC-001 in the old folder
    for idx, (source, destination) in enumerate(pairs, start=1):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "probe.db"
            initialize_database(db_path)
            _register_v1_definitions(db_path, source=source, destination=destination)
            defs = registry_v1_1_invariants(_NOW, source=source, destination=destination)
            bindings = (SemanticBinding("INV-FUNC-001", source, destination, "TCP", 5432),)
            try:
                res = establish_baseline(
                    lambda p=db_path: SqliteUnitOfWork(p),
                    BaselineRequest(
                        baseline_id=str(uuid.uuid5(_LINEAGE_NS, f"probe-b:{idx}")),
                        lineage_id=str(uuid.uuid5(_LINEAGE_NS, f"probe-l:{idx}")),
                        baseline_dir=old_path,
                        variables=None,
                        definitions=defs,
                        bindings=bindings,
                        context=_make_context(idx),
                        now=_NOW,
                        eligible=True,
                        registry_version=REGISTRY_VERSION_V1_1,
                    ),
                )
            except BaselineRefused as exc:
                has_not_checked = True
                report.not_checked.append(
                    f"engine refused old folder for pair {source} -> {destination}: "
                    f"{'; '.join(exc.reasons)}"
                )
                continue

            func_ref = next(
                (r for r in res.state.invariant_refs if r.invariant_id == "INV-FUNC-001"),
                None,
            )
            if func_ref is None or func_ref.status == InvariantStatus.UNCERTAIN:
                has_not_checked = True
                report.not_checked.append(
                    f"app-to-database connection is uncertain in old folder: "
                    f"{source} -> {destination}"
                )
            elif func_ref.status == InvariantStatus.PROTECTED:
                connected_pairs.append((source, destination))
            # VIOLATED: not connected today, leave INV-FUNC-001 out for this pair

    if connected_pairs:
        for idx, (source, destination) in enumerate(connected_pairs, start=1):
            pair_outcome, pair_rules, pair_nc, _ = _run_one_pair(
                old_path, new_path, source, destination, include_func=True, seed=100 + idx
            )
            report.rules.extend(_attach_locations(pair_rules, locations))
            report.not_checked.extend(pair_nc)
            if pair_outcome == BLOCK:
                has_block = True
            elif pair_outcome == NOT_CHECKED:
                has_not_checked = True
    elif pairs:
        # A4: always run the engine even if other items are unjudged, so Block wins.
        source, destination = pairs[0]
        pair_outcome, pair_rules, pair_nc, _ = _run_one_pair(
            old_path, new_path, source, destination, include_func=False, seed=200
        )
        report.rules.extend(_attach_locations(pair_rules, locations))
        report.not_checked.extend(pair_nc)
        if pair_outcome == BLOCK:
            has_block = True
        elif pair_outcome == NOT_CHECKED:
            has_not_checked = True
    else:
        # A4: always run security checks even if other items are unjudged.
        with tempfile.TemporaryDirectory(prefix="cloudspartanx-view-") as view:
            old_view, new_view = engine_view(old_path, new_path, Path(view))
            pair_outcome, pair_rules, pair_nc, _ = _run_one_pair(
                old_view,
                new_view,
                "aws_instance._none",
                "aws_db_instance._none",
                include_func=False,
                seed=300,
            )
        pair_rules = [
            replace(r, reason=real_names(r.reason), resource=real_names(r.resource))
            for r in pair_rules
        ]
        pair_nc = [real_names(item) for item in pair_nc]
        report.rules.extend(_attach_locations(pair_rules, locations))
        report.not_checked.extend(pair_nc)
        if pair_outcome == BLOCK:
            has_block = True
        elif pair_outcome == NOT_CHECKED:
            has_not_checked = True

    if has_block:
        report.outcome = BLOCK
        failed = [r for r in report.rules if r.outcome in (VerificationResult.FAIL.value, BLOCK)]
        for f in failed:
            target = f"{f.resource}: " if f.resource and f.invariant_id == "PRODUCT-RULE" else ""
            report.reasons.append(f"{f.invariant_id}: {target}{f.reason}")
    elif has_not_checked:
        report.outcome = NOT_CHECKED
        if report.not_checked:
            report.reasons.append(report.not_checked[0])
    else:
        report.outcome = PASS
        report.reasons.append("all required rules passed and nothing was left unjudged")


def write_report_json(report: CheckReport, path: Path) -> None:
    """Write the check report JSON to path."""
    Path(path).write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
