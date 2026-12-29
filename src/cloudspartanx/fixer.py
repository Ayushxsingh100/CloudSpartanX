"""AI fixer loop (at most 3 tries) reusing the engine's llm package.

The model only proposes patches. Only the deterministic engine check and the extra SSH
guard decide Pass, Block, or Not checked.
"""

from __future__ import annotations

import ipaddress
import json
import shutil
import tempfile
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from core.application.baseline import BaselineRequest, establish_baseline
from core.dependency.invariants import SemanticBinding
from core.domain.change_scope import AllowedChangeScope, OperationType
from core.domain.enums import InvariantStatus
from core.domain.hashing import content_hash
from core.domain.registry_v1 import registry_v1_invariants
from core.domain.registry_v1_1 import REGISTRY_VERSION_V1_1, registry_v1_1_invariants
from core.domain.resource import Resource
from core.persistence.schema import initialize_database
from core.persistence.sqlite import SqliteUnitOfWork
from core.promotion.commit import PromotionContext
from core.terraform_model.normalization import normalize_directory
from core.terraform_model.security_rules import INGRESS, index_rules
from llm.adapter.context import ContextInputs, build_context
from llm.adapter.fake import FakeProvider
from llm.adapter.generate import Generator
from llm.adapter.ollama import OllamaProvider
from llm.adapter.provider import LLMProvider, ProviderReply
from llm.prompts.templates import PROMPT_VERSION
from llm.schemas.records import (
    BudgetConfig,
    GenerationStatus,
    LLMConfig,
    RetryPolicy,
)
from llm.schemas.repair_response import RESPONSE_SCHEMA_VERSION, RepairStatus
from llm.validation.patch import PatchValidator, TerraformCheck

from cloudspartanx.assistant import ai_enabled
from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS, CheckReport, check_folders
from cloudspartanx.gemini_provider import GEMINI_FREE_TIER_WARNING, GeminiProvider
from cloudspartanx.guide import GUIDE_VERSION, GuidedProvider, code_for
from cloudspartanx.rag import RAG_DEFAULT, build_query
from cloudspartanx.source_copy import ignore_private
from cloudspartanx.terraform_validate import RunnerError, TerraformValidateRunner

MAX_TRIES: Final = 3
LOCAL_CONTEXT_TOKENS: Final = 16384
LOCAL_TIMEOUT_SECONDS: Final = 600.0
FIXER_PROMPT_VERSION: Final = f"{PROMPT_VERSION}+{GUIDE_VERSION}"
SCRIPTED_NOTICE: Final = "scripted model, not a real AI"
_NOW: Final = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
_NS: Final = uuid.UUID("c7e1a2b3-4d5e-6f70-8a9b-0c1d2e3f4a5b")

# Exact allowed private ranges for port 22 ingress (never use Python's is_private).
ALLOWED_SSH_NETWORKS: Final = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

TerraformValidateFn = Callable[[Path], TerraformCheck]


@dataclass(frozen=True)
class TryRecord:
    attempt: int
    model: str
    prompt_version: str
    patch: str
    result: str  # "PASS" | "BLOCK" | "NOT_CHECKED" | "REFUSED"
    reason: str
    candidate_dir: str = ""
    documents: tuple[str, ...] = ()


@dataclass
class FixResult:
    outcome: str  # "PASS" | "BLOCK" | "NOT_CHECKED"
    model: str
    model_notice: str
    target_sg_address: str
    allowed_scope: tuple[str, ...]
    tries: list[TryRecord] = field(default_factory=list)
    winning_dir: Path | None = None
    winning_report: CheckReport | None = None
    winning_patch: str = ""
    reasons: list[str] = field(default_factory=list)
    changed_files: tuple[str, ...] = ()
    affected_instances: int = 1
    source_root: str = ""
    code_subdir: str = "."

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "model": self.model,
            "model_notice": self.model_notice,
            "target_sg_address": self.target_sg_address,
            "allowed_scope": list(self.allowed_scope),
            "tries": [asdict(t) for t in self.tries],
            "winning_patch": self.winning_patch,
            "reasons": list(self.reasons),
            "changed_files": list(self.changed_files),
            "affected_instances": self.affected_instances,
            "source_root": self.source_root,
            "code_subdir": self.code_subdir,
        }

    def format_plain(self) -> str:
        lines = [f"Fix result: {self.outcome} (model: {self.model})"]
        if self.model_notice:
            lines.append(f"Note: {self.model_notice}")
        if self.affected_instances > 1:
            lines.append(f"Note: this edit changes {self.affected_instances} module instances.")
        for t in self.tries:
            lines.append(f"  Try {t.attempt}: {t.result} — {t.reason}")
        if self.outcome != PASS and self.reasons:
            lines.append("Handed to a person with reasons:")
            for r in self.reasons:
                lines.append(f"  - {r}")
        return "\n".join(lines)


def _cidr_fully_inside_allowed(cidr_str: str) -> bool:
    """True only if cidr_str is a valid CIDR fully contained inside one of ALLOWED_SSH_NETWORKS."""
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return False
    return any(
        isinstance(net, type(allowed)) and net.subnet_of(allowed)
        for allowed in ALLOWED_SSH_NETWORKS
    )


def _rule_covers_port_22(protocol: str | None, from_port: int | None, to_port: int | None) -> bool:
    if protocol is None:
        return True  # unknown protocol -> fail closed
    p = protocol.upper()
    if p == "ALL":
        return True
    if p != "TCP":
        return False
    if from_port is None or to_port is None:
        return True  # unknown ports -> fail closed
    return from_port <= 22 <= to_port


def _rule_sig(rule: Any) -> str:
    return json.dumps(rule.core_json(), sort_keys=True, separators=(",", ":"))


def _has_source(rule: Any) -> bool:
    return bool(
        rule.ipv4_sources
        or rule.ipv6_sources
        or rule.source_security_groups
        or rule.prefix_list_ids
        or rule.self_reference
    )


def _is_private_ssh_22_only(rule: Any) -> bool:
    if rule.protocol is None or rule.protocol.upper() != "TCP":
        return False
    if rule.from_port != 22 or rule.to_port != 22:
        return False
    if rule.prefix_list_ids:
        return False
    for cidr in (*rule.ipv4_sources, *rule.ipv6_sources):
        if not _cidr_fully_inside_allowed(cidr):
            return False
    return True


def _lost_access(old_grp: Any, new_grp: Any) -> list[str]:
    """Access of the old group, other than public SSH, that the fix takes away."""
    lost: list[str] = []
    kept = {_rule_sig(r) for r in (*new_grp.ingress, *new_grp.egress)}
    ssh_now = [
        r for r in new_grp.ingress if _rule_covers_port_22(r.protocol, r.from_port, r.to_port)
    ]
    for rule in (*old_grp.ingress, *old_grp.egress):
        if rule.direction == INGRESS and _rule_covers_port_22(
            rule.protocol, rule.from_port, rule.to_port
        ):
            private = [
                cidr
                for cidr in (*rule.ipv4_sources, *rule.ipv6_sources)
                if _cidr_fully_inside_allowed(cidr)
            ]
            lost.extend(
                f"SSH from the private range {cidr} must stay"
                for cidr in private
                if not any(
                    _cidr_covers(wide, cidr)
                    for r in ssh_now
                    for wide in (*r.ipv4_sources, *r.ipv6_sources)
                )
            )
            groups = set(rule.source_security_groups)
            groups -= {g for r in ssh_now for g in r.source_security_groups}
            lost.extend(
                f"SSH from the security group {group} must stay" for group in sorted(groups)
            )
            if rule.self_reference and not any(r.self_reference for r in ssh_now):
                lost.append("SSH inside the security group itself must stay")
        elif _rule_sig(rule) not in kept:
            lost.append(
                f"the {str(rule.direction).lower()} rule for {rule.protocol} ports "
                f"{rule.from_port}-{rule.to_port} must stay as it was"
            )
    return lost


def _cidr_covers(wide: str, narrow: str) -> bool:
    try:
        outer = ipaddress.ip_network(wide, strict=False)
        inner = ipaddress.ip_network(narrow, strict=False)
    except ValueError:
        return False
    return isinstance(inner, type(outer)) and inner.subnet_of(outer)


def check_ssh_extra_guard(
    folder: Path, sg_address: str, *, old_dir: Path | None = None
) -> tuple[bool, list[str]]:
    """Extra guard across all security groups (Part B).

    A fix may only remove or narrow access. When ``old_dir`` is provided, compare
    every security group in ``old_dir`` against ``folder`` and block if:
    - a new security group is created;
    - an ingress rule is added or changed unless it is on ``sg_address``, TCP/22 only,
      and from private ranges (RFC1918 / fc00::/7) or security groups only;
    - an egress rule is added or changed;
    - ``sg_address`` loses access that is not public SSH, such as HTTPS or SSH from a private range;
    - any rule's target group or source is unknown/indeterminate/unsupported.
    """
    from cloudspartanx.expand import expand_folder

    cand_exp = expand_folder(Path(folder))
    norm = normalize_directory(cand_exp.effective_dir, now=_NOW)
    if norm.resources is None:
        return False, ["cannot parse candidate Terraform folder for SSH extra guard"]

    plain_sg = sg_address
    if cand_exp.has_transforms and sg_address not in {r.address for r in norm.resources}:
        plain_sg = next(
            (p for p, info in cand_exp.address_map.items() if info.real_address == sg_address),
            sg_address,
        )

    index = index_rules(norm.resources)
    violations: list[str] = []
    group_rules = index.get(plain_sg)
    if group_rules is None:
        return False, [f"security group {sg_address} not found in candidate folder"]

    # Check port-22 SSH rules on the finding's security group
    for rule in (*group_rules.ingress, *group_rules.unresolved_direction):
        if rule.direction is None:
            violations.append(
                f"{cand_exp.real_address(rule.source_address)}: rule direction is unknown"
            )
            continue
        if rule.direction != INGRESS:
            continue
        if not rule.determinate or rule.unsupported:
            problems = ", ".join(rule.problems)
            violations.append(
                f"{cand_exp.real_address(rule.source_address)}: "
                f"rule is indeterminate or unsupported ({problems})"
            )
            continue
        if not _rule_covers_port_22(rule.protocol, rule.from_port, rule.to_port):
            continue
        if rule.prefix_list_ids:
            violations.append(
                f"{cand_exp.real_address(rule.source_address)}: "
                f"SSH allowed via prefix list {rule.prefix_list_ids}"
            )
            continue
        for cidr in (*rule.ipv4_sources, *rule.ipv6_sources):
            if not _cidr_fully_inside_allowed(cidr):
                violations.append(
                    f"{cand_exp.real_address(rule.source_address)}: SSH allowed from {cidr} "
                    "(outside allowed private ranges)"
                )

    if old_dir is None:
        return not violations, violations

    old_exp = expand_folder(Path(old_dir))
    old_norm = normalize_directory(old_exp.effective_dir, now=_NOW)
    if old_norm.resources is None:
        return False, ["cannot parse old Terraform folder for extra guard"]

    old_sgs = {r.address for r in old_norm.resources if r.resource_type == "aws_security_group"}
    new_sgs = {r.address for r in norm.resources if r.resource_type == "aws_security_group"}
    for created_sg in sorted(new_sgs - old_sgs):
        violations.append(f"new security group created: {cand_exp.real_address(created_sg)}")

    old_index = index_rules(old_norm.resources)
    if plain_sg in old_index:
        violations.extend(
            f"{sg_address}: this fix removes access that is not the problem: {item}"
            for item in _lost_access(old_index[plain_sg], group_rules)
        )
    for target_sg, grp in sorted(index.items()):
        old_grp = old_index.get(target_sg)
        old_ingress = {_rule_sig(r) for r in old_grp.ingress} if old_grp else set()
        old_egress = {_rule_sig(r) for r in old_grp.egress} if old_grp else set()

        for rule in (*grp.ingress, *grp.egress, *grp.unresolved_direction):
            if target_sg.startswith(("UNRESOLVED:", "EXTERNAL:")):
                violations.append(
                    f"{cand_exp.real_address(rule.source_address)}: "
                    f"target security group is unknown ({target_sg})"
                )
                continue
            if rule.direction is None or not rule.determinate or rule.unsupported:
                problems = ", ".join(rule.problems) if rule.problems else "unknown direction"
                violations.append(
                    f"{cand_exp.real_address(rule.source_address)}: "
                    f"rule is indeterminate or unsupported ({problems})"
                )
                continue

        for rule in grp.ingress:
            if _rule_sig(rule) in old_ingress:
                continue
            if target_sg != plain_sg:
                violations.append(
                    f"{cand_exp.real_address(rule.source_address)}: adds/changes ingress rule on "
                    f"{cand_exp.real_address(target_sg)} (only {sg_address} may be narrowed)"
                )
            elif not _has_source(rule):
                violations.append(
                    f"{cand_exp.real_address(rule.source_address)}: this ingress rule has no "
                    "source left, so AWS would refuse it. Delete the rule instead"
                )
            elif not _is_private_ssh_22_only(rule):
                violations.append(
                    f"{cand_exp.real_address(rule.source_address)}: "
                    f"adds/changes non-private or non-TCP/22 "
                    f"ingress rule on {cand_exp.real_address(target_sg)}"
                )

        for rule in grp.egress:
            if _rule_sig(rule) in old_egress:
                continue
            violations.append(
                f"{cand_exp.real_address(rule.source_address)}: "
                f"adds or widens egress rule on {cand_exp.real_address(target_sg)}"
            )

    return not violations, violations


def _owning_sg_address(resources: tuple[Resource, ...], matched_address: str) -> str:
    """Resolve the owning aws_security_group Terraform address for a matched rule or SG."""
    by_addr = {r.address: r for r in resources}
    res = by_addr.get(matched_address)
    if res is None:
        return matched_address
    if res.resource_type == "aws_security_group":
        return res.address
    if res.resource_type == "aws_security_group_rule":
        raw = res.attributes.get("security_group_id")
        if isinstance(raw, Mapping):
            val = raw.get("value") if raw.get("form") == "ATTRIBUTE" else raw
            if isinstance(val, Mapping) and (val.get("$dail") == "ref" or val.get("kind") == "REF"):
                addr = val.get("address")
                if isinstance(addr, str) and addr.startswith("aws_security_group."):
                    return addr
    return matched_address


def compute_allowed_scope(resources: tuple[Resource, ...], sg_address: str) -> AllowedChangeScope:
    """Allow only sg_address and its own aws_security_group_rule resources. DB SG is excluded."""
    allowed_addrs: set[str] = {sg_address}
    for res in resources:
        if res.resource_type != "aws_security_group_rule":
            continue
        if _owning_sg_address(resources, res.address) == sg_address:
            allowed_addrs.add(res.address)

    return AllowedChangeScope(
        resource_addresses=tuple(sorted(allowed_addrs)),
        resource_types=("aws_security_group", "aws_security_group_rule"),
        attributes=(),
        operation_types=(
            OperationType.CREATE,
            OperationType.MODIFY,
            OperationType.DELETE,
        ),
    )


def _scripted_demo_replies(
    sg_address: str = "aws_security_group.app",
    *,
    plain_matched: str | None = None,
) -> list[ProviderReply]:
    """Default scripted replies: Try 1 breaks DB egress (blocked); Try 2 deletes SSH only (pass)."""
    if sg_address == "aws_security_group.sec__app":
        bad_patch = {
            "schema_version": RESPONSE_SCHEMA_VERSION,
            "status": RepairStatus.PATCH.value,
            "summary": "Remove public SSH rule and app egress rule",
            "patch": (
                'resource "aws_security_group" "sec__app" {\n'
                '  name        = "app"\n'
                '  description = "Application security group"\n'
                "  vpc_id      = local.sec__var_vpc_id\n"
                "  ingress     = []\n"
                "  egress      = []\n"
                "}\n"
            ),
            "changed_addresses": [
                "aws_security_group.sec__app",
                "aws_security_group_rule.sec__app_ssh_public",
                "aws_security_group_rule.sec__app_egress_all",
            ],
            "assumptions": ["Deleting both rules closes SSH"],
            "rationale": f"Modifies {sg_address} rules",
        }
        good_patch = {
            "schema_version": RESPONSE_SCHEMA_VERSION,
            "status": RepairStatus.PATCH.value,
            "summary": "Remove only the public SSH ingress rule",
            "patch": (
                'resource "aws_security_group" "sec__app" {\n'
                '  name        = "app"\n'
                '  description = "Application security group"\n'
                "  vpc_id      = local.sec__var_vpc_id\n"
                "  ingress     = []\n"
                "}\n"
            ),
            "changed_addresses": [
                "aws_security_group.sec__app",
                "aws_security_group_rule.sec__app_ssh_public",
            ],
            "assumptions": ["Removing app_ssh_public keeps app-to-db traffic intact"],
            "rationale": "Deletes only the open SSH rule",
        }
        return [
            ProviderReply(text=json.dumps(bad_patch), latency_ms=1.0),
            ProviderReply(text=json.dumps(good_patch), latency_ms=1.0),
        ]
    target_rule = plain_matched or "aws_security_group_rule.app_ssh_public"
    bad_patch = {
        "schema_version": RESPONSE_SCHEMA_VERSION,
        "status": RepairStatus.PATCH.value,
        "summary": "Remove public SSH rule and app egress rule",
        "patch": (
            'resource "aws_security_group" "app" {\n'
            '  name        = "app"\n'
            '  description = "Application security group"\n'
            "  vpc_id      = aws_vpc.main.id\n"
            "  ingress     = []\n"
            "  egress      = []\n"
            "}\n"
        ),
        "changed_addresses": [
            "aws_security_group.app",
            target_rule,
            "aws_security_group_rule.app_egress_all",
        ],
        "assumptions": ["Deleting both rules closes SSH"],
        "rationale": f"Modifies {sg_address} rules",
    }
    good_patch = {
        "schema_version": RESPONSE_SCHEMA_VERSION,
        "status": RepairStatus.PATCH.value,
        "summary": "Remove only the public SSH ingress rule",
        "patch": (
            'resource "aws_security_group" "app" {\n'
            '  name        = "app"\n'
            '  description = "Application security group"\n'
            "  vpc_id      = aws_vpc.main.id\n"
            "  ingress     = []\n"
            "}\n"
        ),
        "changed_addresses": [
            "aws_security_group.app",
            target_rule,
        ],
        "assumptions": ["Removing app_ssh_public keeps app-to-db traffic intact"],
        "rationale": "Deletes only the open SSH rule",
    }
    return [
        ProviderReply(text=json.dumps(bad_patch), latency_ms=1.0),
        ProviderReply(text=json.dumps(good_patch), latency_ms=1.0),
    ]


def make_provider(
    model_spec: str,
    *,
    scripted_replies: list[ProviderReply] | None = None,
) -> tuple[LLMProvider, str, str, str]:
    """Build (provider, provider_name, model_name, user_notice) from --model spec."""
    if model_spec == "scripted":
        replies = scripted_replies if scripted_replies is not None else _scripted_demo_replies()
        return FakeProvider(replies), "fake", "scripted", SCRIPTED_NOTICE
    if not ai_enabled():
        raise ValueError("AI is switched off (CSX_AI_ENABLED). Everything else works without it.")
    if model_spec.startswith("ollama:"):
        model_name = model_spec.split(":", 1)[1].strip()
        if not model_name:
            raise ValueError("--model ollama:<model> requires a model name")
        return OllamaProvider(), "ollama", model_name, ""
    if model_spec.startswith("gemini:"):
        model_name = model_spec.split(":", 1)[1].strip()
        if not model_name:
            raise ValueError("--model gemini:<model> requires a model name")
        return GeminiProvider(model=model_name), "gemini", model_name, GEMINI_FREE_TIER_WARNING
    raise ValueError(
        f"unsupported --model {model_spec!r}; use 'scripted', 'ollama:<model>', or 'gemini:<model>'"
    )


def default_terraform_validate(mirror_dir: Path | None = None) -> TerraformValidateFn:
    """Create the real TerraformValidateRunner, or raise RunnerError with a clear message."""
    tf = shutil.which("terraform")
    if not tf:
        raise RunnerError("terraform CLI not found on PATH; cannot validate candidate patches")
    if mirror_dir is None:
        # Check common sibling mirror location outside the repo
        candidate = Path(__file__).resolve().parents[3] / ".tf-mirror"
        if candidate.is_dir():
            mirror_dir = candidate
    if mirror_dir is None or not Path(mirror_dir).is_dir():
        raise RunnerError(
            "Terraform provider mirror not found; pass --mirror <folder> with hashicorp/aws 6.53.0"
        )
    work_root = Path(tempfile.mkdtemp(prefix="cloudspartanx-tfval-"))
    return TerraformValidateRunner(terraform=tf, mirror=Path(mirror_dir), work_root=work_root)


def _establish_parent_state(code_dir: Path, work_dir: Path):
    """Establish a baseline TrustedState in a scratch SQLite DB for PatchValidator and context."""
    norm = normalize_directory(code_dir, now=_NOW)
    if norm.resources is None:
        raise RuntimeError(f"cannot normalize {code_dir}")
    instances = sorted(r.address for r in norm.resources if r.resource_type == "aws_instance")
    dbs = sorted(r.address for r in norm.resources if r.resource_type == "aws_db_instance")
    source = instances[0] if instances else "aws_instance._none"
    dest = dbs[0] if dbs else "aws_db_instance._none"

    db_path = work_dir / "fixer_parent.db"
    initialize_database(db_path)
    with SqliteUnitOfWork(db_path) as uow:
        for d in registry_v1_invariants(_NOW, source=source, destination=dest):
            uow.invariants.register_definition(d)

    defs = registry_v1_1_invariants(_NOW, source=source, destination=dest)
    bindings: tuple[SemanticBinding, ...] = (
        (SemanticBinding("INV-FUNC-001", source, dest, "TCP", 5432),) if instances and dbs else ()
    )
    if not bindings:
        defs = tuple(d for d in defs if d.invariant_id != "INV-FUNC-001")

    def _u(tag: str) -> str:
        return str(uuid.uuid5(_NS, tag))

    result = establish_baseline(
        lambda: SqliteUnitOfWork(db_path),
        BaselineRequest(
            baseline_id=_u("baseline"),
            lineage_id=_u("lineage"),
            baseline_dir=code_dir,
            variables=None,
            definitions=defs,
            bindings=bindings,
            context=PromotionContext(
                run_id=_u("run"),
                correlation_id=_u("corr"),
                operation_id=_u("op"),
                attempt_id=_u("attempt"),
                actor_id=None,
            ),
            now=_NOW,
            eligible=True,
            registry_version=REGISTRY_VERSION_V1_1,
        ),
    )
    return result.state, norm.resources, defs


def run_fix_loop(
    code_dir: Path,
    matched_address: str,
    *,
    model_spec: str = "scripted",
    provider: LLMProvider | None = None,
    scripted_replies: list[ProviderReply] | None = None,
    terraform_validate: TerraformValidateFn | None = None,
    mirror_dir: Path | None = None,
    work_root: Path | None = None,
    max_tries: int = MAX_TRIES,
    rag: bool = RAG_DEFAULT,
    tell_reason: bool = True,
) -> FixResult:
    """Run at most max_tries (default 3) propose -> validate -> check -> extra guard attempts.

    ``rag`` shows matching documentation notes to the model. ``tell_reason=False`` hides why a
    try failed; only the AI tests use it, to measure whether the reason helps.
    """
    code_path = Path(code_dir)
    from cloudspartanx.expand import expand_folder

    # Step 7c: no automatic fix for S3 and IAM in this phase
    if (
        any(matched_address.startswith(p) for p in ("aws_s3_", "aws_iam_"))
        or ".aws_s3_" in matched_address
        or ".aws_iam_" in matched_address
    ):
        return FixResult(
            outcome=NOT_CHECKED,
            model=model_spec,
            model_notice="",
            target_sg_address=matched_address,
            allowed_scope=(),
            tries=[],
            reasons=[
                "no automatic fix for S3 and IAM in this phase; "
                "hand to a person to change and run cloudspartanx check"
            ],
        )

    # Step 6c: expand once; if finding lives in a downloaded module, hand to a person
    exp = expand_folder(code_path)
    plain_matched = matched_address
    matched_info = exp.address_map.get(matched_address)
    if matched_info is None:
        for p_addr, info in exp.address_map.items():
            if info.real_address == matched_address:
                plain_matched = p_addr
                matched_info = info
                break
    if matched_info is not None and matched_info.is_downloaded:
        msg = "the fix belongs in the module call or in the module's own repository"
        return FixResult(
            outcome=NOT_CHECKED,
            model=model_spec,
            model_notice="",
            target_sg_address=matched_address,
            allowed_scope=(),
            tries=[],
            reasons=[msg],
        )

    plain_dir = exp.effective_dir
    translate = exp.replace_addresses_in_text

    def _display_patch(raw_patch: str) -> str:
        if not exp.has_transforms or not raw_patch.strip():
            return translate(raw_patch)
        from cloudspartanx.writeback import (
            WritebackRefusedError,
            _extract_patch_blocks,
            _nested_module_names,
            _reverse_block,
        )

        try:
            blocks = _extract_patch_blocks(raw_patch)
            if not blocks:
                return translate(raw_patch)
            parts: list[str] = []
            for p_addr, b_text in blocks.items():
                info = exp.address_map.get(p_addr)
                if info is None:
                    parts.append(b_text)
                    continue
                plain_type, plain_name = p_addr.split(".", 1)
                orig_parts = info.real_address.rsplit(".", 2)
                orig_type, orig_name = orig_parts[-2], orig_parts[-1]
                prefix = (
                    plain_name[: len(plain_name) - len(orig_name)]
                    if orig_type == plain_type and plain_name.endswith(orig_name)
                    else ""
                )
                nested = _nested_module_names(exp, prefix) if prefix else set()
                parts.append(_reverse_block(b_text, prefix, nested))
            return "\n\n".join(parts) + "\n"
        except WritebackRefusedError:
            return translate(raw_patch)

    if terraform_validate is None:
        terraform_validate = default_terraform_validate(mirror_dir)

    own_work = work_root is None
    base_work = Path(tempfile.mkdtemp(prefix="cloudspartanx-fix-")) if own_work else Path(work_root)
    base_work.mkdir(parents=True, exist_ok=True)

    trusted, resources, defs = _establish_parent_state(plain_dir, base_work)
    plain_sg_address = _owning_sg_address(resources, plain_matched)
    real_sg_address = exp.real_address(plain_sg_address)
    scope = compute_allowed_scope(resources, plain_sg_address)

    if provider is None:
        effective_replies = scripted_replies
        if model_spec == "scripted" and effective_replies is None:
            effective_replies = _scripted_demo_replies(
                plain_sg_address, plain_matched=plain_matched
            )
        provider, provider_name, model_name, notice = make_provider(
            model_spec, scripted_replies=effective_replies
        )
    else:
        provider_name = provider.name
        # "ollama:phi4-mini:3.8b" is our spelling; the server knows the model as "phi4-mini:3.8b".
        model_name = model_spec.removeprefix(f"{provider_name}:")
        notice = SCRIPTED_NOTICE if model_spec == "scripted" else ""

    provider = GuidedProvider(provider, code_for(plain_dir, scope.resource_addresses), notes=rag)

    statuses = {ref.invariant_id: ref.status.value for ref in trusted.invariant_refs}
    repair_targets = tuple(
        ref.invariant_id for ref in trusted.invariant_refs if ref.status == InvariantStatus.VIOLATED
    ) or ("INV-SEC-001",)
    objective = (
        f"Close public SSH (TCP/22 from 0.0.0.0/0 or ::/0) on {real_sg_address} "
        f"by fixing {matched_address}, without breaking any working database connection."
    )

    history: list[str] = []
    tries: list[TryRecord] = []
    reasons: list[str] = []

    llm_config = LLMConfig(
        provider=provider_name,
        model_name=model_name,
        model_version="phase1",
        temperature=0.0,
        top_p=1.0,
        seed=0,
        max_output_tokens=2048,
        timeout_seconds=LOCAL_TIMEOUT_SECONDS if provider_name == "ollama" else 120.0,
        # Without this, Ollama may cut the prompt to a small default window without saying so.
        num_ctx=LOCAL_CONTEXT_TOKENS if provider_name == "ollama" else None,
        retry_policy_id="cloudspartanx-single",
        prompt_version=PROMPT_VERSION,
        response_schema_version=RESPONSE_SCHEMA_VERSION,
    )
    retry_policy = RetryPolicy(
        policy_id="cloudspartanx-single",
        max_attempts=1,
        retry_on=(),
        backoff_seconds=0.0,
        prompt_adjustment_policy="none",
    )
    budget = BudgetConfig(
        max_context_tokens=12000,
        reserved_output_tokens=2048,
        safety_margin=512,
    )

    validator = PatchValidator(
        parent_dir=plain_dir,
        trusted=trusted,
        scope=scope,
        work_root=base_work / "candidates",
        variables=None,
        now=_NOW,
        terraform_validate=terraform_validate,
    )

    gen = Generator(
        provider=provider,
        config=llm_config,
        retry_policy=retry_policy,
        budget=budget,
        generation_enabled=True,
        clock=lambda: _NOW,
        validator=validator,
    )

    trusted_state_hash = content_hash(
        {
            "state_id": trusted.state_id,
            "resource_set_hash": trusted.resource_set_hash(),
        }
    )

    real_scope = tuple(sorted({exp.real_address(a) for a in scope.resource_addresses}))
    all_local_modules = not any(i.is_downloaded for i in exp.address_map.values())

    for attempt_num in range(1, max_tries + 1):
        ctx = build_context(
            ContextInputs(
                parent_state_id=trusted.state_id,
                trusted_state_hash=trusted_state_hash,
                resources=resources,
                invariants=defs,
                statuses=statuses,
                objective=objective,
                repair_targets=repair_targets,
                scope=scope,
                focus=tuple(sorted(scope.resource_addresses)),
                history=(
                    tuple(history)
                    if tell_reason
                    else tuple(f"Try {n} was not accepted." for n in range(1, attempt_num))
                ),
            )
        )
        provider.query = build_query(
            resources, tuple(scope.resource_addresses), history if tell_reason else ()
        )

        gen_result = gen.generate(ctx)
        patch_text = gen_result.patch or ""
        last_resp = gen_result.attempts[-1].response if gen_result.attempts else None

        if gen_result.status != GenerationStatus.PATCH:
            parts: list[str] = []
            if last_resp and last_resp.validation_errors:
                parts.extend(last_resp.validation_errors)
            elif last_resp and last_resp.parse_errors:
                parts.extend(last_resp.parse_errors)
            elif gen_result.detail:
                parts.append(gen_result.detail)
            elif gen_result.failure_class:
                parts.append(gen_result.failure_class.value)
            else:
                parts.append(gen_result.status.value)
            if gen_result.failure_class:
                detail = f"{gen_result.failure_class.value}: {'; '.join(parts)}"
            else:
                detail = "; ".join(parts)
            reason = translate(f"patch refused ({detail})")
            tries.append(
                TryRecord(
                    attempt=attempt_num,
                    model=model_name,
                    prompt_version=FIXER_PROMPT_VERSION,
                    documents=provider.used,
                    patch=_display_patch(patch_text),
                    result="REFUSED",
                    reason=reason,
                )
            )
            history.append(f"Try {attempt_num} failed: {reason}")
            reasons.append(reason)
            continue

        build = gen_result.build
        if build is None:
            reason = "patch validator produced no candidate directory"
            tries.append(
                TryRecord(
                    attempt=attempt_num,
                    model=model_name,
                    prompt_version=FIXER_PROMPT_VERSION,
                    documents=provider.used,
                    patch=_display_patch(patch_text),
                    result="REFUSED",
                    reason=reason,
                )
            )
            history.append(f"Try {attempt_num} failed: {reason}")
            reasons.append(reason)
            continue

        cand_dir = Path(build.candidate_dir)
        # B2: write back into real source copy when modules or newer rule types are present;
        # only the written-back source copy counts.
        changed_plain_addresses: list[str] = []
        if last_resp is not None and last_resp.raw_response:
            try:
                raw_obj = json.loads(last_resp.raw_response)
                if isinstance(raw_obj, dict) and isinstance(raw_obj.get("changed_addresses"), list):
                    changed_plain_addresses = [str(a) for a in raw_obj["changed_addresses"]]
            except (json.JSONDecodeError, TypeError, ValueError):
                changed_plain_addresses = []

        wb_code_dir = cand_dir
        win_dir = cand_dir
        win_changed: tuple[str, ...] = ()
        win_affected = 1
        win_src_root = str(code_path.resolve())
        win_code_subdir = "."

        if exp.has_transforms:
            from cloudspartanx.writeback import WritebackRefusedError, apply_patch_to_source

            wb_dst = base_work / f"writeback_{attempt_num}"
            try:
                wb = apply_patch_to_source(
                    code_path, wb_dst, exp, patch_text, changed_plain_addresses
                )
            except WritebackRefusedError as exc:
                reason = translate(f"module writeback refused: {exc}")
                tries.append(
                    TryRecord(
                        attempt=attempt_num,
                        model=model_name,
                        prompt_version=PROMPT_VERSION,
                        documents=provider.used,
                        patch=_display_patch(patch_text),
                        result="REFUSED",
                        reason=reason,
                        candidate_dir=str(cand_dir),
                    )
                )
                history.append(f"Try {attempt_num} was refused: {reason}")
                reasons.append(reason)
                continue
            wb_code_dir = wb.dst_dir / wb.code_subdir if wb.code_subdir != "." else wb.dst_dir
            win_dir = wb.dst_dir
            win_changed = wb.changed_files
            win_affected = wb.affected_instances
            win_src_root = (
                str(wb.source_root) if wb.source_root is not None else str(code_path.resolve())
            )
            win_code_subdir = wb.code_subdir

        # Extra guard (Part B): run before returning NOT_CHECKED so Block always wins.
        guard_ok, guard_violations = check_ssh_extra_guard(
            wb_code_dir, real_sg_address, old_dir=code_path
        )
        if not guard_ok:
            reason = translate("SSH extra guard blocked candidate: " + "; ".join(guard_violations))
            tries.append(
                TryRecord(
                    attempt=attempt_num,
                    model=model_name,
                    prompt_version=FIXER_PROMPT_VERSION,
                    documents=provider.used,
                    patch=_display_patch(patch_text),
                    result=BLOCK,
                    reason=reason,
                    candidate_dir=str(wb_code_dir),
                )
            )
            history.append(f"Try {attempt_num} was blocked: {reason}")
            reasons.append(reason)
            continue

        check_report = check_folders(code_path, wb_code_dir)

        if check_report.outcome == NOT_CHECKED:
            reason = translate("; ".join(check_report.not_checked or check_report.reasons))
            tries.append(
                TryRecord(
                    attempt=attempt_num,
                    model=model_name,
                    prompt_version=FIXER_PROMPT_VERSION,
                    documents=provider.used,
                    patch=_display_patch(patch_text),
                    result=NOT_CHECKED,
                    reason=reason,
                    candidate_dir=str(wb_code_dir),
                )
            )
            reasons.append(reason)
            return FixResult(
                outcome=NOT_CHECKED,
                model=model_name,
                model_notice=notice,
                target_sg_address=real_sg_address,
                allowed_scope=real_scope,
                tries=tries,
                reasons=reasons,
            )

        if check_report.outcome == BLOCK:
            reason = translate("; ".join(check_report.reasons) or "engine blocked candidate")
            tries.append(
                TryRecord(
                    attempt=attempt_num,
                    model=model_name,
                    prompt_version=FIXER_PROMPT_VERSION,
                    documents=provider.used,
                    patch=_display_patch(patch_text),
                    result=BLOCK,
                    reason=reason,
                    candidate_dir=str(wb_code_dir),
                )
            )
            history.append(f"Try {attempt_num} was blocked by the engine: {reason}")
            reasons.append(reason)
            continue

        # B2: if all modules are local, run terraform validate once on the final source copy
        if (
            exp.has_transforms
            and all_local_modules
            and isinstance(terraform_validate, TerraformValidateRunner)
        ):
            tf_res = terraform_validate.validate_source_tree(win_dir, code_subdir=win_code_subdir)
            if not tf_res.ok:
                diag = tf_res.error or "validation failed"
                reason = translate(f"terraform validate failed on source copy: {diag}")
                tries.append(
                    TryRecord(
                        attempt=attempt_num,
                        model=model_name,
                        prompt_version=PROMPT_VERSION,
                        documents=provider.used,
                        patch=_display_patch(patch_text),
                        result="REFUSED",
                        reason=reason,
                        candidate_dir=str(wb_code_dir),
                    )
                )
                history.append(f"Try {attempt_num} failed terraform validate: {reason}")
                reasons.append(reason)
                continue

        tries.append(
            TryRecord(
                attempt=attempt_num,
                model=model_name,
                prompt_version=FIXER_PROMPT_VERSION,
                documents=provider.used,
                patch=_display_patch(patch_text),
                result=PASS,
                reason="all rules passed and SSH extra guard passed",
                candidate_dir=str(wb_code_dir),
            )
        )
        return FixResult(
            outcome=PASS,
            model=model_name,
            model_notice=notice,
            target_sg_address=real_sg_address,
            allowed_scope=real_scope,
            tries=tries,
            winning_dir=win_dir,
            winning_report=check_report,
            winning_patch=_display_patch(patch_text),
            reasons=[],
            changed_files=win_changed,
            affected_instances=win_affected,
            source_root=win_src_root,
            code_subdir=win_code_subdir,
        )

    return FixResult(
        outcome=BLOCK,
        model=model_name,
        model_notice=notice,
        target_sg_address=real_sg_address,
        allowed_scope=real_scope,
        tries=tries,
        reasons=reasons,
    )


def save_fix_artifact(
    result: FixResult,
    old_dir: Path,
    *,
    address: str,
    base_dir: Path = Path(".cloudspartanx") / "fixes",
) -> Path:
    """D1: save fixed folder and result.json to .cloudspartanx/fixes/<id>/."""
    from cloudspartanx.checker import folder_hash

    fix_id = uuid.uuid4().hex[:12]
    out_dir = Path(base_dir) / fix_id
    out_dir.mkdir(parents=True, exist_ok=True)
    fixed_hash = ""
    if result.winning_dir is not None and result.winning_dir.is_dir():
        fixed_dst = out_dir / "fixed"
        shutil.copytree(result.winning_dir, fixed_dst, ignore=ignore_private)
        fixed_hash = folder_hash(fixed_dst)

    payload = {
        **result.to_dict(),
        "fix_id": fix_id,
        "finding_address": address,
        "prompt_version": FIXER_PROMPT_VERSION,
        "old_dir": str(Path(old_dir)),
        "old_hash": folder_hash(old_dir),
        "fixed_hash": fixed_hash,
    }
    (out_dir / "result.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    # What the dashboard needs, saved now because the old code changes once the fix is merged.
    from cloudspartanx.export import build_export, write_export
    from cloudspartanx.propose import _unified_diff
    from cloudspartanx.source_copy import source_dirs

    diff_text = ""
    if fixed_hash:
        old_root = Path(result.source_root or old_dir).resolve()
        dirs = source_dirs(old_root, old_root / result.code_subdir)
        diff_text = _unified_diff(old_root, out_dir / "fixed", dirs)
    write_export(
        build_export(
            fix_result=result,
            address=address,
            report=result.winning_report,
            diff_text=diff_text,
            second_scan=None,
            created_at=datetime.now(UTC).isoformat(timespec="seconds"),
        ),
        out_dir / "run.json",
    )
    return out_dir


def load_fix_artifact(fix_dir: Path) -> tuple[FixResult, Path, str, str]:
    """D1: load (FixResult, fixed_dir, finding_address, old_hash) from a saved fix artifact."""
    root = Path(fix_dir)
    doc = json.loads((root / "result.json").read_text(encoding="utf-8"))
    tries = [
        TryRecord(
            attempt=int(t["attempt"]),
            model=str(t["model"]),
            prompt_version=str(t["prompt_version"]),
            patch=str(t.get("patch", "")),
            result=str(t["result"]),
            reason=str(t["reason"]),
            candidate_dir=str(t.get("candidate_dir", "")),
            documents=tuple(t.get("documents", ())),
        )
        for t in doc.get("tries", [])
    ]
    result = FixResult(
        outcome=str(doc["outcome"]),
        model=str(doc["model"]),
        model_notice=str(doc.get("model_notice", "")),
        target_sg_address=str(doc["target_sg_address"]),
        allowed_scope=tuple(doc.get("allowed_scope", [])),
        tries=tries,
        winning_patch=str(doc.get("winning_patch", "")),
        reasons=list(doc.get("reasons", [])),
        changed_files=tuple(doc.get("changed_files", [])),
        affected_instances=int(doc.get("affected_instances", 1)),
        source_root=str(doc.get("source_root", "")),
        code_subdir=str(doc.get("code_subdir", ".")),
    )
    return result, root / "fixed", str(doc.get("finding_address", "")), str(doc.get("old_hash", ""))
