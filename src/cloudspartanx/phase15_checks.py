"""Phase 15 sanitizers and checks for ECS, ELBv2/ELB, IAM trust policies, and tags.

Sensitive values (container env vars, secrets, commands, arbitrary tags) are dropped
immediately and never returned or logged.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from core.domain.redaction import Redactor

from cloudspartanx.identity import mask_account_numbers

DEFAULT_ALLOWED_TAGS: Final[frozenset[str]] = frozenset(
    {"Name", "Owner", "Environment", "Project", "ExpiresOn"}
)
MAX_TAG_VALUE_LEN: Final = 128
_REDACTOR: Final = Redactor()
_EMAIL_RE: Final = re.compile(r"([\w.+-]+)@[\w-]+(?:\.[\w-]+)+")


@dataclass(frozen=True)
class Phase15Finding:
    finding_type: str
    severity: str
    service: str
    resource_type: str
    aws_id: str
    cause: str
    description: str
    required_reads: tuple[str, ...]
    internet_reachable: bool | None = None
    reaches_db: bool | None = None
    sensitive_data: bool | None = None


@dataclass(frozen=True)
class CheckOutcome:
    """Three-valued result for one check: ``problem``, ``clean``, or ``not_checked``."""

    state: str  # "problem" | "clean" | "not_checked"
    finding: Phase15Finding | None = None
    reason: str = ""


def _redact_and_cap(value: Any, max_len: int = MAX_TAG_VALUE_LEN) -> str:
    text = str(value if value is not None else "")
    redacted = str(_REDACTOR.redact(text).payload)
    redacted = mask_account_numbers(redacted)
    # A tag often names a person. The name before the @ is kept, the rest of the address is not.
    redacted = _EMAIL_RE.sub(r"\1@***", redacted)
    return redacted[:max_len]


_SECRET_NAME_RE: Final = re.compile(
    r"passw|passphrase|secret|token|credential|api.?key|private.?key", re.IGNORECASE
)


def filter_allowed_tags(
    tags: Any,
    *,
    allowed: Iterable[str] = DEFAULT_ALLOWED_TAGS,
) -> dict[str, str]:
    """Keep only allowlisted tag names, redacted and capped at 128 characters."""
    allowed_set = {str(k) for k in allowed}
    out: dict[str, str] = {}
    if not isinstance(tags, list):
        return out
    for item in tags:
        if not isinstance(item, Mapping):
            continue
        key = str(item.get("Key") or "")
        # Environment decides what may be stopped, so it is kept in every spelling.
        wanted = "environment" if key.casefold() == "environment" else None
        if key not in allowed_set and (
            wanted is None or all(a.casefold() != wanted for a in allowed_set)
        ):
            continue
        # A tag that says it holds a secret is never copied, whatever its value looks like.
        if _SECRET_NAME_RE.search(key):
            out[key] = "[REDACTED]"
        else:
            out[key] = _redact_and_cap(item.get("Value"))
    return dict(sorted(out.items()))


def sanitize_task_definition(task_def: Mapping[str, Any]) -> dict[str, Any]:
    """Keep only non-secret ECS task definition attributes.

    Drops ``environment``, ``environmentFiles``, ``secrets``, ``command``,
    ``entryPoint``, ``dockerLabels``, ``logConfiguration``, and ``extraHosts``.
    """
    containers = task_def.get("containerDefinitions") or []
    privileged: bool | None = False
    if not isinstance(containers, list):
        privileged = None
    else:
        for c in containers:
            if not isinstance(c, Mapping):
                privileged = None
                break
            if c.get("privileged") is True:
                privileged = True
                break
            if "privileged" not in c:
                # Default in ECS is False when explicitly omitted in a valid container dict.
                continue

    task_role = str(task_def.get("taskRoleArn") or "").rsplit("/", 1)[-1] or None
    exec_role = str(task_def.get("executionRoleArn") or "").rsplit("/", 1)[-1] or None
    requires = task_def.get("requiresCompatibilities") or []
    launch_type = str(requires[0]) if isinstance(requires, list) and requires else None
    network_mode = str(task_def.get("networkMode")) if task_def.get("networkMode") else None

    return {
        "launch_type": launch_type,
        "network_mode": network_mode,
        "task_role": task_role,
        "execution_role": exec_role,
        "privileged": privileged,
    }


def serves_http(actions: Any) -> bool:
    """True when these actions of an HTTP listener answer or pass on plain HTTP."""
    for action in actions or []:
        kind = str(action.get("Type") or "").lower()
        if kind == "forward":
            return True
        if kind == "redirect":
            protocol = str((action.get("RedirectConfig") or {}).get("Protocol") or "").upper()
            if protocol != "HTTPS":
                return True
    return False


def check_elb_http_no_https_redirect(
    lb: Mapping[str, Any],
    listeners: list[Mapping[str, Any]] | None,
) -> CheckOutcome:
    """Flag an internet-facing load balancer accepting HTTP without redirecting to HTTPS."""
    lb_id = str(lb.get("LoadBalancerArn") or lb.get("LoadBalancerName") or "")
    scheme = lb.get("Scheme")
    if not scheme:
        return CheckOutcome(state="not_checked", reason=f"load balancer {lb_id} missing scheme")
    if str(scheme) != "internet-facing":
        return CheckOutcome(state="clean")
    if listeners is None:
        return CheckOutcome(
            state="not_checked",
            reason=f"listeners could not be read for load balancer {lb_id}",
        )
    unjudged = ""
    for lst in listeners:
        proto = str(lst.get("Protocol") or "").upper()
        if not proto:
            unjudged = f"a listener of load balancer {lb_id} has no protocol"
            continue
        if proto != "HTTP":
            # A network balancer passes bytes on. What runs on port 80 behind it is unknown.
            if proto in ("TCP", "TCP_UDP") and lst.get("Port") == 80:
                unjudged = f"load balancer {lb_id} passes port 80 on, and may carry plain HTTP"
            continue
        actions = lst.get("DefaultActions")
        if not isinstance(actions, list) or not actions:
            unjudged = f"HTTP listener on {lb_id} has missing DefaultActions"
            continue
        rules = lst.get("Rules", [])
        extra = [r.get("Actions") or [] for r in rules or [] if not r.get("IsDefault")]
        if any(serves_http(a) for a in (actions, *extra)):
            return CheckOutcome(state="problem", finding=_http_finding(lb, lb_id))
        if rules is None:
            unjudged = f"the listener rules of load balancer {lb_id} could not be read"
    if unjudged:
        return CheckOutcome(state="not_checked", reason=unjudged)
    return CheckOutcome(state="clean")


def _http_finding(lb: Mapping[str, Any], lb_id: str) -> Phase15Finding:
    classic = not lb.get("LoadBalancerArn")
    return Phase15Finding(
        finding_type="ELB_HTTP_NO_HTTPS_REDIRECT",
        severity="Medium",
        service="elb" if classic else "elbv2",
        resource_type="classic_load_balancer" if classic else "load_balancer",
        aws_id=lb_id,
        cause="http_listener_without_https_redirect",
        description=(
            f"Internet-facing load balancer {lb.get('LoadBalancerName') or lb_id} "
            "serves HTTP without redirecting to HTTPS"
        ),
        required_reads=(
            ("elb:load_balancers",)
            if classic
            else ("elbv2:load_balancers", "elbv2:listeners", "elbv2:rules")
        ),
        internet_reachable=True,
        reaches_db=None,
        sensitive_data=None,
    )


def check_ecs_task_privileged(task_def_id: str, task_attrs: Mapping[str, Any]) -> CheckOutcome:
    """Flag an ECS task definition running a privileged container."""
    priv = task_attrs.get("privileged")
    if priv is None:
        return CheckOutcome(
            state="not_checked",
            reason=f"ECS task definition {task_def_id} privileged setting is unknown",
        )
    if priv is True:
        return CheckOutcome(
            state="problem",
            finding=Phase15Finding(
                finding_type="ECS_TASK_PRIVILEGED",
                severity="High",
                service="ecs",
                resource_type="task_definition",
                aws_id=task_def_id,
                cause="privileged=true",
                description=f"ECS task definition {task_def_id} runs with privileged=true",
                required_reads=("ecs:task_definitions",),
                internet_reachable=None,
                reaches_db=None,
                sensitive_data=None,
            ),
        )
    return CheckOutcome(state="clean")


def check_ecs_service_public_ip(service_id: str, service_attrs: Mapping[str, Any]) -> CheckOutcome:
    """Flag an ECS service configured with assign_public_ip=True."""
    pub = service_attrs.get("assign_public_ip")
    if pub is None:
        return CheckOutcome(
            state="not_checked",
            reason=f"ECS service {service_id} public IP setting is unknown",
        )
    if pub is True:
        return CheckOutcome(
            state="problem",
            finding=Phase15Finding(
                finding_type="ECS_SERVICE_PUBLIC_IP",
                severity="Medium",
                service="ecs",
                resource_type="service",
                aws_id=service_id,
                cause="assign_public_ip=true",
                description=f"ECS service {service_id} assigns a public IP address",
                required_reads=("ecs:services",),
                internet_reachable=True,
                reaches_db=None,
                sensitive_data=None,
            ),
        )
    return CheckOutcome(state="clean")


def trust_state(role_name: str, trust_policy: Any) -> bool | None:
    """True: everyone may take the role. False: not everyone. None: it cannot be judged."""
    state = check_iam_role_public_trust(role_name, trust_policy).state
    return {"problem": True, "clean": False}.get(state)


def _principal_is_wildcard(principal: Any) -> bool:
    values = principal.values() if isinstance(principal, Mapping) else [principal]
    return any(v == "*" or (isinstance(v, list) and "*" in v) for v in values)


def check_iam_role_public_trust(role_name: str, trust_policy: Any) -> CheckOutcome:
    """Flag an IAM role whose trust policy allows anyone to assume it.

    If an Allow statement with a wildcard principal carries a Condition that we cannot
    judge, return ``not_checked`` (never ``clean``).
    """
    if trust_policy is None:
        return CheckOutcome(
            state="not_checked",
            reason=f"IAM role {role_name} trust policy is missing",
        )
    if isinstance(trust_policy, str):
        try:
            doc = json.loads(trust_policy)
        except json.JSONDecodeError:
            return CheckOutcome(
                state="not_checked",
                reason=f"IAM role {role_name} trust policy could not be parsed",
            )
    elif isinstance(trust_policy, Mapping):
        doc = trust_policy
    else:
        return CheckOutcome(
            state="not_checked",
            reason=f"IAM role {role_name} trust policy has an unexpected type",
        )

    stmts = doc.get("Statement")
    if isinstance(stmts, Mapping):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return CheckOutcome(
            state="not_checked",
            reason=f"IAM role {role_name} trust policy has no Statement list",
        )

    unjudged = ""
    for stmt in stmts:
        if not isinstance(stmt, Mapping) or stmt.get("Effect") not in ("Allow", "Deny"):
            unjudged = f"IAM role {role_name} trust policy has an invalid statement"
            continue
        if stmt["Effect"] != "Allow":
            continue
        if "NotPrincipal" in stmt:
            unjudged = f"IAM role {role_name} trust policy uses NotPrincipal"
            continue
        if not _principal_is_wildcard(stmt.get("Principal")):
            continue
        if stmt.get("Condition"):
            unjudged = (
                f"IAM role {role_name} trust policy has wildcard principal "
                "with unjudged condition"
            )
            continue
        if any(isinstance(s, Mapping) and s.get("Effect") == "Deny" for s in stmts):
            unjudged = f"IAM role {role_name} trust policy allows everyone and also denies some"
            continue
        return CheckOutcome(
            state="problem",
            finding=Phase15Finding(
                finding_type="IAM_ROLE_PUBLIC_TRUST",
                severity="High",
                service="iam",
                resource_type="role",
                aws_id=role_name,
                cause="trust_principal=*",
                description=f"IAM role {role_name} allows any AWS principal to assume it",
                required_reads=("iam:roles",),
                internet_reachable=True,
                reaches_db=None,
                sensitive_data=None,
            ),
        )
    if unjudged:
        return CheckOutcome(state="not_checked", reason=unjudged)
    return CheckOutcome(state="clean")


# The four checks, and the reads that each one needs for its answer about the whole region.
_CHECK_READS: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    (
        "HTTP without HTTPS",
        ("elbv2:load_balancers", "elbv2:listeners", "elbv2:rules", "elb:load_balancers"),
    ),
    ("ECS task with full rights", ("ecs:task_definitions",)),
    ("ECS service with public address", ("ecs:clusters", "ecs:services")),
    ("Role that everyone may take", ("iam:roles",)),
)


def _classic_outcome(lb: Mapping[str, Any]) -> CheckOutcome:
    """A classic load balancer cannot redirect, so every HTTP listener serves plain HTTP."""
    name = str(lb.get("LoadBalancerName") or "")
    scheme = lb.get("Scheme")
    described = lb.get("ListenerDescriptions")
    if scheme == "internal":
        return CheckOutcome(state="clean")
    if scheme != "internet-facing" or described is None:
        return CheckOutcome(state="not_checked", reason=f"load balancer {name} missing scheme")
    for item in described:
        if str((item.get("Listener") or {}).get("Protocol") or "").upper() == "HTTP":
            return CheckOutcome(state="problem", finding=_http_finding(lb, name))
    return CheckOutcome(state="clean")


def run_checks(
    parts: Mapping[str, Any], coverage: Mapping[str, str]
) -> tuple[list[Phase15Finding], list[str]]:
    """Run the four checks on what was read. Returns (problems, what could not be judged)."""
    found: list[Phase15Finding] = []
    unjudged: list[str] = []

    def _take(check: str, what: str, outcome: CheckOutcome) -> None:
        if outcome.finding is not None:
            found.append(outcome.finding)
        elif outcome.state == "not_checked":
            unjudged.append(f"{check}: {what} : {outcome.reason}")

    by_balancer: dict[str, list[Mapping[str, Any]]] = {}
    for listener in parts.get("listeners") or []:
        by_balancer.setdefault(str(listener.get("LoadBalancerArn")), []).append(listener)
    for lb in parts.get("load_balancers") or []:
        listeners = by_balancer.get(str(lb.get("LoadBalancerArn")), [])
        if not lb.get("listeners_read", True):
            listeners = None
        outcome = check_elb_http_no_https_redirect(lb, listeners)
        _take("HTTP without HTTPS", str(lb.get("LoadBalancerName")), outcome)
    for lb in parts.get("classic_load_balancers") or []:
        _take("HTTP without HTTPS", str(lb.get("LoadBalancerName")), _classic_outcome(lb))
    for td in parts.get("ecs_task_definitions") or []:
        arn = str(td.get("taskDefinitionArn"))
        outcome = check_ecs_task_privileged(arn, td)
        _take("ECS task with full rights", str(td.get("family")), outcome)
    for svc in parts.get("ecs_services") or []:
        outcome = check_ecs_service_public_ip(str(svc.get("serviceArn")), svc)
        _take("ECS service with public address", str(svc.get("serviceName")), outcome)
    for role in parts.get("iam_roles") or []:
        name = str(role.get("RoleName"))
        outcome = check_iam_role_public_trust(name, role.get("trust_policy"))
        _take("Role that everyone may take", name, outcome)

    for check, reads in _CHECK_READS:
        missing = [r for r in reads if coverage.get(r) in ("partial", "failed")]
        if missing:
            unjudged.append(
                f"{check}: not checked for everything, because a read is incomplete "
                f"({', '.join(missing)})"
            )
    return found, unjudged
