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
        policy = {
            "name": f"gpu-max-{hours:g}h",
            "resource": "aws.ec2",
            "description": f"Flag GPU instances running longer than {hours:g} hours",
            "filters": [
                {
                    "type": "value",
                    "key": "InstanceType",
                    "op": "regex",
                    "value": r"^(p|g|trn|inf)[0-9]",
                },
                {"type": "instance-age", "op": "gt", "hours": hours},
            ],
        }
        spec = {"template": tid, "hours": hours}
    elif tid == "max_instance_type":
        allowed = list(params["allowed_types"])
        policy = {
            "name": "allowed-instance-types",
            "resource": "aws.ec2",
            "description": f"Flag EC2 instance types outside {allowed}",
            "filters": [{"type": "value", "key": "InstanceType", "op": "not-in", "value": allowed}],
        }
        spec = {"template": tid, "allowed_types": allowed}
    elif tid == "no_open_port":
        port = int(params["port"])
        policy = {
            "name": f"no-open-port-{port}",
            "resource": "aws.security-group",
            "description": f"Flag security groups allowing port {port} from 0.0.0.0/0",
            "filters": [{"type": "ingress", "Ports": [port], "Cidr": "0.0.0.0/0"}],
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
