"""Typed guard rule templates (no AI required) for Phase 9C."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from cloudspartanx.guard_policy import ID_FIELDS, validate_policy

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


# Rules about one yes-or-no setting: name, resource, field, the value that breaks the rule.
FLAG_TEMPLATES: Final[dict[str, tuple[str, str, str, bool, str]]] = {
    "rds_encrypted": (
        "rds-storage-encrypted",
        "aws.rds",
        "StorageEncrypted",
        False,
        "Flag databases with unencrypted storage",
    ),
    "no_public_rds": (
        "no-public-rds",
        "aws.rds",
        "PubliclyAccessible",
        True,
        "Flag databases that can be reached from the internet",
    ),
    "rds_deletion_protection": (
        "rds-deletion-protection",
        "aws.rds",
        "DeletionProtection",
        False,
        "Flag databases without deletion protection",
    ),
    "ebs_encrypted": (
        "ebs-encrypted",
        "aws.ebs",
        "Encrypted",
        False,
        "Flag disks that are not encrypted",
    ),
    "s3_block_public": (
        "s3-block-public",
        "aws.s3",
        "public_access_blocked",
        False,
        "Flag buckets that do not block all public access",
    ),
    "s3_encrypted": (
        "s3-default-encryption",
        "aws.s3",
        "default_encryption",
        False,
        "Flag buckets without default encryption",
    ),
}
# Which values each template needs. "only_ids" is allowed everywhere.
TEMPLATE_PARAMS: Final[dict[str, tuple[str, ...]]] = {
    "gpu_max_hours": ("hours",),
    "max_hours": ("hours",),
    "max_instance_type": ("allowed_types",),
    "no_open_port": ("port",),
    "rds_min_backup_days": ("min_days",),
    "unattached_volume": (),
    "name_matches_pattern": ("pattern",),
    "runs_at_night": ("timezone",),
    "runs_on_weekends": ("timezone",),
    "missing_tag": ("resource", "tag"),
    "expired_tag": ("resource", "tag"),
    "outside_regions": ("resource", "regions"),
    **dict.fromkeys(FLAG_TEMPLATES, ()),
}


# Rules that can leave out servers whose Environment tag says production.
CAN_SKIP_PRODUCTION: Final = frozenset(
    {"max_hours", "gpu_max_hours", "runs_at_night", "runs_on_weekends"}
)
_TAGGED: Final[dict[str, str]] = {
    "aws.ec2": "servers",
    "aws.rds": "databases",
    "aws.ebs": "disks",
}


@dataclass(frozen=True)
class GuardTemplateResult:
    status: str  # "ok" | "refused" | "question"
    policy: dict[str, Any] | None = None
    spec: dict[str, Any] | None = None
    message: str = ""


def build_from_template(template_id: str, params: dict[str, Any]) -> GuardTemplateResult:
    """Build a validated guard policy and typed spec from a known template."""
    tid = str(template_id or "").strip().lower()

    if tid in ("gpu_max_hours", "max_hours"):
        hours = float(params["hours"])
        if not 0 < hours < 100_000:
            raise ValueError("hours must be above 0 and below 100000")
        gpu = tid == "gpu_max_hours"
        gpu_filter = {
            "type": "value",
            "key": "InstanceType",
            "op": "regex",
            "value": GPU_TYPES_REGEX,
        }
        policy = {
            "name": f"{'gpu' if gpu else 'server'}-max-{hours:g}h",
            "resource": "aws.ec2",
            "description": f"Flag {'GPU ' if gpu else ''}servers running over {hours:g} hours",
            "filters": [
                *([gpu_filter] if gpu else []),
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
    elif tid in FLAG_TEMPLATES:
        name, resource, field_name, bad, description = FLAG_TEMPLATES[tid]
        policy = {
            "name": name,
            "resource": resource,
            "description": description,
            "filters": [{field_name: bad}],
        }
        spec = {"template": tid}
    elif tid in ("runs_at_night", "runs_on_weekends"):
        zone = str(params["timezone"])
        night = tid == "runs_at_night"
        flt: dict[str, Any] = {
            "type": "runs-at-night" if night else "runs-on-weekend",
            "timezone": zone,
        }
        if night:
            flt |= {"start": 22, "end": 6}
        when = "at night" if night else "on weekends"
        policy = {
            "name": f"no-servers-{'at-night' if night else 'on-weekends'}",
            "resource": "aws.ec2",
            "description": f"Flag servers running {when} ({zone})",
            "filters": [flt],
        }
        spec = {"template": tid, "timezone": zone}
    elif tid in ("missing_tag", "expired_tag", "outside_regions"):
        resource = str(params["resource"])
        if resource not in _TAGGED:
            raise ValueError("this rule is for servers, databases or disks")
        kind = _TAGGED[resource]
        if tid == "outside_regions":
            regions = sorted({str(r) for r in params["regions"]})
            flt = {"type": "outside-regions", "regions": regions}
            name, value = f"{kind}-only-in-{'-'.join(regions)}", regions
            text = f"Flag {kind} outside {', '.join(regions)}"
            spec = {"template": tid, "resource": resource, "regions": value}
        else:
            tag = str(params["tag"])
            flt = {"type": tid.replace("_", "-"), "tag": tag}
            missing = tid == "missing_tag"
            name = f"{kind}-{'without' if missing else 'expired'}-{tag.lower()}-tag"
            text = (
                f"Flag {kind} without an {tag} tag"
                if missing
                else f"Flag {kind} whose {tag} date has passed"
            )
            spec = {"template": tid, "resource": resource, "tag": tag}
        policy = {"name": name, "resource": resource, "description": text, "filters": [flt]}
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

    if params.get("non_production"):
        if tid not in CAN_SKIP_PRODUCTION:
            raise ValueError("this rule cannot leave out production")
        policy["filters"] = [*policy["filters"], {"type": "not-production"}]
        policy["name"] += "-not-production"
        policy["description"] += ", except production"
        spec["non_production"] = True

    only_ids = params.get("only_ids")
    if only_ids:
        if not isinstance(only_ids, list) or not all(isinstance(i, str) and i for i in only_ids):
            raise ValueError("only_ids must be a list of resource IDs")
        # The rule is about these resources and about nothing else.
        scope = {
            "type": "value",
            "key": ID_FIELDS[policy["resource"]],
            "op": "in",
            "value": sorted(set(only_ids)),
        }
        policy["filters"] = [scope, *policy["filters"]]
        policy["name"] += "-named"
        spec["only_ids"] = sorted(set(only_ids))

    if "clouds" in params:
        clouds = params["clouds"]
        if not isinstance(clouds, list) or not clouds:
            raise ValueError("clouds is a list of aws, azure and gcp")
        policy["clouds"] = sorted({str(c) for c in clouds})
        spec["clouds"] = policy["clouds"]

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
