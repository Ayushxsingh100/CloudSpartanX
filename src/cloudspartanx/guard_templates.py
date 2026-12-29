"""Typed guard rule templates (no AI required) for Phase 9C."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from cloudspartanx.guard_policy import validate_policy

UNCHECKABLE_PHRASES: Final[tuple[str, ...]] = (
    "not used",
    "unused",
    "idle",
    "cpu usage",
    "memory usage",
    "traffic",
)


# Server families with a GPU or another AI chip, for example g5, gr6, p5, trn1, inf2.
GPU_TYPES_REGEX: Final = r"^(p|g|gr|trn|inf|dl|vt)[0-9]"


@dataclass(frozen=True)
class GuardTemplateResult:
    status: str  # "ok" | "refused" | "question"
    policy: dict[str, Any] | None = None
    spec: dict[str, Any] | None = None
    message: str = ""


def build_from_template(template_id: str, params: dict[str, Any]) -> GuardTemplateResult:
    """Build a validated guard policy and typed spec from a known template."""
    tid = str(template_id or "").strip().lower()

    if tid == "gpu_max_hours":
        hours = float(params["hours"])
        if not 0 < hours < 100_000:
            raise ValueError("hours must be above 0")
        policy = {
            "name": f"gpu-max-{hours:g}h",
            "resource": "aws.ec2",
            "description": f"Flag running GPU instances older than {hours:g} hours",
            "filters": [
                {
                    "type": "value",
                    "key": "InstanceType",
                    "op": "regex",
                    "value": GPU_TYPES_REGEX,
                },
                {"type": "instance-age", "op": "gt", "hours": hours},
                {"State": "running"},
            ],
        }
        spec = {"template": tid, "hours": hours}
    elif tid == "max_instance_type":
        allowed = params["allowed_types"]
        if not isinstance(allowed, list) or not allowed:
            raise ValueError("allowed_types must be a list with at least one server type")
        policy = {
            "name": "allowed-instance-types",
            "resource": "aws.ec2",
            "description": f"Flag EC2 instance types outside {allowed}",
            "filters": [{"type": "value", "key": "InstanceType", "op": "not-in", "value": allowed}],
        }
        spec = {"template": tid, "allowed_types": allowed}
    elif tid == "no_open_port":
        port = int(params["port"])
        if not 0 <= port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        policy = {
            "name": f"no-open-port-{port}",
            "resource": "aws.security-group",
            "description": f"Flag security groups that open port {port} to the internet",
            "filters": [
                {
                    "or": [
                        {"type": "ingress", "Ports": [port], "Cidr": "0.0.0.0/0"},
                        {"type": "ingress", "Ports": [port], "CidrV6": "::/0"},
                    ]
                }
            ],
        }
        spec = {"template": tid, "port": port}
    elif tid == "rds_encrypted":
        policy = {
            "name": "rds-storage-encrypted",
            "resource": "aws.rds",
            "description": "Flag RDS instances with unencrypted storage",
            "filters": [{"StorageEncrypted": False}],
        }
        spec = {"template": tid}
    elif tid == "rds_min_backup_days":
        days = int(params["min_days"])
        if not 1 <= days <= 35:
            raise ValueError("min_days must be between 1 and 35")
        policy = {
            "name": f"rds-backups-min-{days}d",
            "resource": "aws.rds",
            "description": f"Flag RDS instances with backup retention below {days} days",
            "filters": [
                {"type": "value", "key": "BackupRetentionPeriod", "op": "lt", "value": days}
            ],
        }
        spec = {"template": tid, "min_days": days}
    elif tid == "unattached_volume":
        policy = {
            "name": "unattached-ebs-volume",
            "resource": "aws.ebs",
            "description": "Flag EBS volumes not attached to any instance",
            "filters": [{"type": "value", "key": "State", "op": "equal", "value": "available"}],
        }
        spec = {"template": tid}
    elif tid == "no_public_rds":
        policy = {
            "name": "no-public-rds",
            "resource": "aws.rds",
            "description": "Flag publicly accessible RDS instances",
            "filters": [{"PubliclyAccessible": True}],
        }
        spec = {"template": tid}
    elif tid == "name_matches_pattern":
        pattern = str(params["pattern"])
        policy = {
            "name": "ec2-name-pattern",
            "resource": "aws.ec2",
            "description": f"Flag EC2 instances whose Name does not match {pattern}",
            "filters": [
                {"not": [{"type": "value", "key": "Name", "op": "regex", "value": pattern}]}
            ],
        }
        spec = {"template": tid, "pattern": pattern}
    else:
        return GuardTemplateResult(status="refused", message=f"unknown template: {template_id}")

    validate_policy(policy)
    return GuardTemplateResult(status="ok", policy=policy, spec=spec, message="ok")


def check_rule_text_feasibility(rule_text: str) -> GuardTemplateResult | None:
    """Refuse uncheckable rules (e.g. idle/unused metrics) before calling any model."""
    low = str(rule_text or "").lower()
    if any(p in low for p in UNCHECKABLE_PHRASES):
        return GuardTemplateResult(
            status="refused",
            message=(
                "Cannot be checked with snapshot settings alone "
                "(no utilization or traffic metrics are collected)."
            ),
        )
    if len(low.strip()) < 8:
        return GuardTemplateResult(
            status="question",
            message="Please describe the resource type and the exact condition to check.",
        )
    return None
