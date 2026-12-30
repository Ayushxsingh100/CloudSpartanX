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
        if key not in allowed_set:
            continue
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
    if not listeners:
        return CheckOutcome(
            state="not_checked",
            reason=f"no listener data returned for load balancer {lb_id}",
        )
    for lst in listeners:
        proto = str(lst.get("Protocol") or "").upper()
        port = lst.get("Port")
        if proto == "HTTP" or port == 80:
            actions = lst.get("DefaultActions")
            if not isinstance(actions, list) or not actions:
                return CheckOutcome(
                    state="not_checked",
                    reason=f"HTTP listener on {lb_id} has missing DefaultActions",
                )
            redirects_https = any(
                isinstance(a, Mapping)
                and str(a.get("Type") or "").lower() == "redirect"
                and str((a.get("RedirectConfig") or {}).get("Protocol") or "").upper() == "HTTPS"
                for a in actions
            )
            if not redirects_https:
                return CheckOutcome(
                    state="problem",
                    finding=Phase15Finding(
                        finding_type="ELB_HTTP_NO_HTTPS_REDIRECT",
                        severity="Medium",
                        service="elbv2",
                        resource_type="load_balancer",
                        aws_id=lb_id,
                        cause="http_listener_without_https_redirect",
                        description=(
                            f"Internet-facing load balancer {lb.get('LoadBalancerName') or lb_id} "
                            "serves HTTP without redirecting to HTTPS"
                        ),
                        required_reads=("elbv2:load_balancers", "elbv2:listeners"),
                        internet_reachable=True,
                        reaches_db=None,
                        sensitive_data=None,
                    ),
                )
    return CheckOutcome(state="clean")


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
    if principal == "*":
        return True
    if isinstance(principal, Mapping):
        aws_p = principal.get("AWS")
        if aws_p == "*":
            return True
        if isinstance(aws_p, list) and "*" in aws_p:
            return True
    return False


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

    for stmt in stmts:
        if not isinstance(stmt, Mapping):
            return CheckOutcome(
                state="not_checked",
                reason=f"IAM role {role_name} trust policy has an invalid statement",
            )
        if str(stmt.get("Effect") or "") != "Allow":
            continue
        if not _principal_is_wildcard(stmt.get("Principal")):
            continue
        if stmt.get("Condition"):
            return CheckOutcome(
                state="not_checked",
                reason=(
                    f"IAM role {role_name} trust policy has wildcard principal "
                    "with unjudged condition"
                ),
            )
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
                required_reads=("iam:policies",),
                internet_reachable=True,
                reaches_db=None,
                sensitive_data=None,
            ),
        )
    return CheckOutcome(state="clean")
