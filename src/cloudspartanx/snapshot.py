"""Read-only AWS inventory snapshots (``cloudspartanx-snapshot-1``) and safe diffing.

Only allowlisted resource attributes are ever written to a snapshot:
no arbitrary tags except ``Name``, no user data, no IAM/bucket policy text,
and no Lambda environment variables.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from cloudspartanx.identity import (
    GLOBAL_SERVICES,
    AccountRef,
    build_resource_key,
    hide_accounts,
)
from cloudspartanx.phase15_checks import filter_allowed_tags, serves_http

SNAPSHOT_SCHEMA: Final = "cloudspartanx-snapshot-1"
# The tags that a snapshot keeps when the user names no other list. ``Name`` has its own field.
SNAPSHOT_TAGS: Final[tuple[str, ...]] = ("Environment", "ExpiresOn", "Owner", "Project")
COVERAGE_STATES: Final[frozenset[str]] = frozenset(
    {"complete", "partial", "failed", "not_asked", "off"}
)
DEFAULT_FRESHNESS_HOURS: Final = 24


MAX_FUTURE_MINUTES: Final = 10

OPTIONAL_COVERAGE: Final = frozenset({"ec2:ebs_snapshots"})

# Attributes that were added for the money guard. Older snapshots do not have them.
_ADDED_LATER: Final = frozenset(
    {
        "platform",
        "lifecycle",
        "db_instance_class",
        "allocated_storage",
        "storage_type",
        "multi_az",
        "status",
    }
)

# The only resource types, reads and attributes a snapshot may hold.
SNAPSHOT_SHAPE: Final[dict[tuple[str, str], tuple[str, frozenset[str]]]] = {
    ("ec2", "vpc"): ("ec2:vpcs", frozenset({"cidr_block", "is_default"})),
    ("ec2", "subnet"): (
        "ec2:subnets",
        frozenset({"vpc_id", "cidr_block", "availability_zone", "map_public_ip_on_launch"}),
    ),
    ("ec2", "route_table"): (
        "ec2:route_tables",
        frozenset({"vpc_id", "subnet_ids", "gateway_ids", "is_main"}),
    ),
    ("ec2", "internet_gateway"): ("ec2:internet_gateways", frozenset({"vpc_ids"})),
    ("ec2", "instance"): (
        "ec2:instances",
        frozenset(
            {
                "instance_type",
                "state",
                "launch_time",
                "vpc_id",
                "subnet_id",
                "security_group_ids",
                "instance_profile",
                "platform",
                "lifecycle",
            }
        ),
    ),
    ("ec2", "security_group"): ("ec2:security_groups", frozenset({"vpc_id"})),
    ("ec2", "security_group_rule"): (
        "ec2:security_group_rules",
        frozenset(
            {
                "group_id",
                "is_egress",
                "ip_protocol",
                "from_port",
                "to_port",
                "cidr_ipv4",
                "cidr_ipv6",
                "referenced_group_id",
                "prefix_list_id",
            }
        ),
    ),
    ("ec2", "volume"): (
        "ec2:volumes",
        frozenset({"size", "volume_type", "encrypted", "state", "attached_instance_ids"}),
    ),
    ("rds", "db_instance"): (
        "rds:db_instances",
        frozenset(
            {
                "engine",
                "publicly_accessible",
                "storage_encrypted",
                "backup_retention_period",
                "deletion_protection",
                "security_group_ids",
                "db_subnet_group",
                "db_instance_class",
                "allocated_storage",
                "storage_type",
                "multi_az",
                "status",
            }
        ),
    ),
    ("rds", "db_subnet_group"): ("rds:db_subnet_groups", frozenset({"vpc_id", "subnet_ids"})),
    ("lambda", "function"): (
        "lambda:functions",
        frozenset(
            {
                "runtime",
                "url_auth_type",
                "public_policy",
                "iam_role",
                "subnet_ids",
                "security_group_ids",
            }
        ),
    ),
    ("kms", "key"): (
        "kms:keys",
        frozenset({"key_manager", "key_spec", "key_state", "rotation_enabled"}),
    ),
    ("cloudtrail", "trail"): (
        "cloudtrail:trails",
        frozenset({"is_multi_region_trail", "is_logging"}),
    ),
    ("s3", "bucket"): (
        "s3:buckets",
        frozenset({"public_access_blocked", "default_encryption", "access_logging"}),
    ),
    ("ec2", "nat_gateway"): (
        "ec2:nat_gateways",
        frozenset({"vpc_id", "subnet_id", "state", "connectivity_type"}),
    ),
    ("ec2", "ebs_snapshot"): ("ec2:ebs_snapshots", frozenset({"volume_id", "size", "public"})),
    ("ec2", "eip"): (
        "ec2:addresses",
        frozenset({"allocation_id", "instance_id", "association_id", "public_ip"}),
    ),
    ("ecs", "cluster"): ("ecs:clusters", frozenset({"status", "running_tasks_count"})),
    ("ecs", "service"): (
        "ecs:services",
        frozenset(
            {
                "cluster_arn",
                "launch_type",
                "desired_count",
                "running_count",
                "task_definition",
                "subnet_ids",
                "security_group_ids",
                "assign_public_ip",
                "target_group_arns",
            }
        ),
    ),
    ("ecs", "task_definition"): (
        "ecs:task_definitions",
        frozenset({"launch_type", "network_mode", "task_role", "execution_role", "privileged"}),
    ),
    ("elbv2", "load_balancer"): (
        "elbv2:load_balancers",
        frozenset({"scheme", "type", "vpc_id", "subnet_ids", "security_group_ids", "state"}),
    ),
    ("elbv2", "listener"): (
        "elbv2:listeners",
        frozenset({"load_balancer_arn", "port", "protocol", "redirects_https", "forwards_http"}),
    ),
    ("elbv2", "target_group"): (
        "elbv2:target_groups",
        frozenset(
            {
                "vpc_id",
                "protocol",
                "port",
                "target_type",
                "healthy_targets",
                "targets",
                "load_balancer_arns",
            }
        ),
    ),
    ("elb", "classic_load_balancer"): (
        "elb:load_balancers",
        frozenset({"scheme", "vpc_id", "subnet_ids", "security_group_ids", "instance_ids"}),
    ),
    ("autoscaling", "group"): (
        "autoscaling:groups",
        frozenset({"min_size", "max_size", "desired_capacity", "subnet_ids", "instance_ids"}),
    ),
    ("cloudwatch", "alarm"): (
        "cloudwatch:alarms",
        frozenset({"state_value", "has_action", "metric_name"}),
    ),
    ("iam", "instance_profile"): (
        "iam:instance_profiles",
        frozenset({"role_names"}),
    ),
    ("iam", "role"): (
        "iam:roles",
        frozenset({"inline_policies", "policy_arns", "public_trust"}),
    ),
}
# The same for Azure. What a read of Azure may put into a snapshot.
AZURE_SHAPE: Final[dict[tuple[str, str], tuple[str, frozenset[str]]]] = {
    (service, kind): (read, frozenset(names.split()))
    for service, kind, read, names in (
        ("network", "virtual_network", "network:virtual_networks", "address_prefixes"),
        (
            "network",
            "subnet",
            "network:virtual_networks",
            "network_id address_prefixes security_group_id",
        ),
        (
            "network",
            "security_group",
            "network:security_groups",
            "subnet_ids interface_ids rules_told",
        ),
        (
            "network",
            "security_rule",
            "network:security_groups",
            "group_id direction access priority protocol source_prefixes source_ports "
            "source_groups destination_prefixes destination_ports destination_groups is_default",
        ),
        (
            "network",
            "interface",
            "network:interfaces",
            "security_group_id subnet_ids public_address_ids private_addresses "
            "application_group_ids machine_id",
        ),
        (
            "network",
            "public_address",
            "network:public_addresses",
            "ip_address allocation sku attached_to",
        ),
        (
            "compute",
            "virtual_machine",
            "compute:virtual_machines",
            "vm_size os_type interface_ids disk_ids power_state purchase",
        ),
        ("compute", "disk", "compute:disks", "size_gb sku encryption_type state machine_id"),
        (
            "storage",
            "account",
            "storage:accounts",
            "public_blob_access https_only public_network_access network_default_action sku",
        ),
        ("sql", "server", "sql:servers", "public_network_access rules_told"),
        ("sql", "firewall_rule", "sql:firewall_rules", "server_id start_address end_address"),
        (
            "postgresql",
            "server",
            "postgresql:servers",
            "public_network_access rules_told",
        ),
        (
            "postgresql",
            "firewall_rule",
            "postgresql:firewall_rules",
            "server_id start_address end_address",
        ),
        (
            "authorization",
            "role_assignment",
            "authorization:role_assignments",
            "role_id principal principal_type scope_level scope",
        ),
    )
}
GCP_SHAPE: Final[dict[tuple[str, str], tuple[str, frozenset[str]]]] = {
    (service, kind): (read, frozenset(names.split()))
    for service, kind, read, names in (
        ("compute", "network", "compute:networks", "auto_subnets"),
        ("compute", "subnetwork", "compute:subnetworks", "network_id range"),
        (
            "compute",
            "firewall",
            "compute:firewalls",
            "network_id direction priority disabled allowed denied source_ranges "
            "destination_ranges source_tags target_tags source_accounts target_accounts",
        ),
        (
            "compute",
            "instance",
            "compute:instances",
            "machine_type status purchase network_ids subnetwork_ids private_addresses "
            "public_addresses tags accounts disk_ids interfaces policy_told started_at "
            "accelerators",
        ),
        (
            "compute",
            "policy_rule",
            "compute:effective_firewalls",
            "instance_id policy_type direction action disabled source_ranges protocols",
        ),
        ("compute", "disk", "compute:disks", "size_gb type own_key status instance_ids"),
        ("compute", "address", "compute:addresses", "ip_address address_type status user_ids"),
        (
            "storage",
            "bucket",
            "storage:buckets",
            "public_access_prevention uniform_access public_acl rights_told public_roles "
            "public_with_condition",
        ),
        (
            "sql",
            "instance",
            "sql:instances",
            "engine tier disk_gb disk_type availability state public_ip networks ssl_mode "
            "require_ssl",
        ),
        ("iam", "service_account", "iam:service_accounts", "kind disabled"),
        (
            "project",
            "binding",
            "project:rights",
            "role member_kind member default_account consumer_address in_organization conditional",
        ),
    )
}
SHAPES: Final = {"aws": SNAPSHOT_SHAPE, "azure": AZURE_SHAPE, "gcp": GCP_SHAPE}


def canonical_tags(tags: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Azure reads a tag name in any spelling, and a label of Google is in small letters. The names
    that rules ask for are written the one way the rules write them."""
    known = {name.casefold(): name for name in SNAPSHOT_TAGS}
    return [{**t, "Key": known.get(str(t["Key"]).casefold(), t["Key"])} for t in tags]


def cloud_of(snapshot: dict[str, Any]) -> str:
    """Which cloud a snapshot is from. One that names none is from before Azure: AWS."""
    return str(snapshot.get("cloud") or "aws")


_RECORD_FIELDS: Final[frozenset[str]] = frozenset(
    {"key", "service", "resource_type", "aws_id", "region", "name", "read", "attributes"}
)


def check_resource_record(
    rec: Any, *, account_hash: str, region: str, cloud: str = "aws"
) -> str | None:
    """Return why an uploaded resource record is refused, or None when it is fine.

    Values are never repeated in the message, because a refused value may be a secret.
    """
    # ``tags`` is newer than the other fields, so a record without it is still accepted.
    if not isinstance(rec, dict) or set(rec) - {"tags"} != _RECORD_FIELDS:
        return "a resource record has missing or unknown fields"
    shape = SHAPES.get(cloud, {}).get((str(rec["service"]), str(rec["resource_type"])))
    if shape is None:
        return "a resource record has an unknown service or type"
    read_name, allowed = shape
    if rec["read"] != read_name:
        return "a resource record names the wrong read"
    # An id of Azure is a whole path of names, so it is longer than one of AWS.
    longest = 300 if cloud == "aws" else 700
    for name, limit in (("aws_id", longest), ("region", 64), ("name", 300)):
        if not isinstance(rec[name], str) or len(rec[name]) > limit:
            return f"a resource record has an invalid {name}"
    tags = rec.get("tags")
    if tags is not None and not (
        isinstance(tags, dict)
        and len(tags) <= 50
        and all(isinstance(v, str) and len(k) <= 128 and len(v) <= 300 for k, v in tags.items())
    ):
        return "a resource record has invalid tags"
    attrs = rec["attributes"]
    if not isinstance(attrs, dict) or not set(attrs) <= allowed:
        return f"a {rec['service']}:{rec['resource_type']} record has attributes that are refused"
    for value in attrs.values():
        parts = value if isinstance(value, list) else [value]
        if len(parts) > 1000:
            return "a resource record has a list that is too long"
        for part in parts:
            if part is not None and not isinstance(part, str | int | float | bool):
                return "a resource record has a nested value"
            if isinstance(part, str) and len(part) > longest:
                return "a resource record has a value that is too long"
    expected = build_resource_key(
        provider=cloud,
        account_hash=account_hash,
        region=region,
        service=rec["service"],
        resource_type=rec["resource_type"],
        aws_id=rec["aws_id"],
    )
    if rec["key"] != expected:
        return "a resource key does not fit the account and region of the snapshot"
    return None


def _last_part(arn: Any) -> str | None:
    """Name at the end of an ARN. The account number in the ARN is never kept."""
    text = str(arn or "")
    return text.rsplit("/", 1)[-1].rsplit(":", 1)[-1] or None


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        value = value if value.tzinfo else value.replace(tzinfo=UTC)
        return value.astimezone(UTC).isoformat()
    return str(value) if value else None


def _strings(values: Any) -> list[str]:
    return sorted({str(v) for v in values if v})


def _unread_or(values: Any) -> list[str] | None:
    """A sorted list, or None when the list was not read."""
    return None if values is None else _strings(values)


def _listener_sends(listener: Any) -> tuple[bool | None, bool | None]:
    """(sends HTTP to HTTPS, passes plain HTTP on). None when the rules were not read."""
    actions = listener.get("DefaultActions")
    if not isinstance(actions, list) or not actions:
        return None, None
    rules = listener.get("Rules")
    sets = [actions, *(r.get("Actions") or [] for r in rules or [] if not r.get("IsDefault"))]
    forwards: bool | None = any(map(serves_http, sets))
    if not forwards and rules is None:
        forwards = None
    return not serves_http(actions), forwards


def _tag_name(tags: Any) -> str:
    """The ``Name`` tag, with anything that looks like a secret removed."""
    return filter_allowed_tags(tags, allowed=("Name",)).get("Name", "")


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        return None


def _resource_record(
    *,
    account_ref: AccountRef,
    region: str,
    service: str,
    resource_type: str,
    aws_id: str | None,
    name: str,
    attributes: dict[str, Any],
    read_name: str,
    tags: Any = None,
) -> dict[str, Any]:
    reg = "global" if service in GLOBAL_SERVICES else region
    key = build_resource_key(
        provider="aws",
        account_hash=account_ref.account_hash,
        region=None if service in GLOBAL_SERVICES else region,
        service=service,
        resource_type=resource_type,
        aws_id=aws_id,
    )
    return {
        "key": key,
        "service": service,
        "resource_type": resource_type,
        "aws_id": str(aws_id or ""),
        "region": reg,
        "name": name,
        "read": read_name,
        "attributes": attributes,
        "tags": tags,
    }


def _hidden(
    rec: dict[str, Any], account_ref: AccountRef, region: str, tag_names: tuple[str, ...]
) -> dict[str, Any]:
    own = account_ref.account_hash
    out = {
        **rec,
        "aws_id": hide_accounts(rec["aws_id"], own),
        "name": hide_accounts(rec["name"], own),
        "attributes": hide_accounts(rec["attributes"], own),
    }
    if rec["tags"] is not None:  # None stays None: the tags were not read
        out["tags"] = hide_accounts(filter_allowed_tags(rec["tags"], allowed=tag_names), own)
    out["key"] = build_resource_key(
        account_hash=own,
        region=None if rec["service"] in GLOBAL_SERVICES else region,
        service=rec["service"],
        resource_type=rec["resource_type"],
        aws_id=out["aws_id"],
    )
    return out


def _s3_records(
    inventory: Any, account_ref: AccountRef, region: str
) -> tuple[list[dict[str, Any]], list[str]]:
    resources: list[dict[str, Any]] = []
    not_checked: list[str] = []
    s3_meta = getattr(inventory, "s3_bucket_details", {}) or {}
    for bname in getattr(inventory, "s3_buckets", ()):
        detail = s3_meta.get(bname, {})
        rec = _resource_record(
            account_ref=account_ref,
            region=region,
            service="s3",
            resource_type="bucket",
            aws_id=bname,
            name=str(bname),
            attributes={
                "public_access_blocked": detail.get("public_access_blocked"),
                "default_encryption": detail.get("default_encryption"),
                "access_logging": detail.get("access_logging"),
            },
            read_name="s3:buckets",
            tags=detail.get("tags"),
        )
        if rec["key"] is None:
            not_checked.append("s3 bucket missing required identity field")
        resources.append(rec)
    return resources, not_checked


def build_snapshot(
    inventory: Any,
    *,
    account_ref: AccountRef,
    region: str,
    coverage: dict[str, str],
    captured_at: datetime | None = None,
    not_checked: list[str] | tuple[str, ...] = (),
    tag_names: tuple[str, ...] = SNAPSHOT_TAGS,
) -> dict[str, Any]:
    """Build a ``cloudspartanx-snapshot-1`` dict using strictly allowlisted fields."""
    ts = (captured_at or datetime.now(UTC)).astimezone(UTC).isoformat()
    kept = {} if tag_names == SNAPSHOT_TAGS else {"tags_kept": sorted(tag_names)}
    norm_coverage: dict[str, str] = {}
    for k, v in sorted(coverage.items()):
        norm_coverage[str(k)] = v if v in COVERAGE_STATES else "failed"

    resources: list[dict[str, Any]] = []
    extra_nc: list[str] = list(not_checked)

    for v in getattr(inventory, "vpcs", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="vpc",
                aws_id=v.get("VpcId"),
                name=_tag_name(v.get("Tags")),
                attributes={"cidr_block": v.get("CidrBlock"), "is_default": v.get("IsDefault")},
                read_name="ec2:vpcs",
                tags=v.get("Tags", []),
            )
        )

    for s in getattr(inventory, "subnets", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="subnet",
                aws_id=s.get("SubnetId"),
                name=_tag_name(s.get("Tags")),
                attributes={
                    "vpc_id": s.get("VpcId"),
                    "cidr_block": s.get("CidrBlock"),
                    "availability_zone": s.get("AvailabilityZone"),
                    "map_public_ip_on_launch": s.get("MapPublicIpOnLaunch"),
                },
                read_name="ec2:subnets",
                tags=s.get("Tags", []),
            )
        )

    for rt in getattr(inventory, "route_tables", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="route_table",
                aws_id=rt.get("RouteTableId"),
                name=_tag_name(rt.get("Tags")),
                attributes={
                    "vpc_id": rt.get("VpcId"),
                    "subnet_ids": _strings(
                        a.get("SubnetId") for a in (rt.get("Associations") or [])
                    ),
                    "gateway_ids": _strings(
                        r.get("GatewayId")
                        for r in (rt.get("Routes") or [])
                        if str(r.get("GatewayId") or "").startswith("igw-")
                    ),
                    "is_main": any(a.get("Main") for a in (rt.get("Associations") or [])),
                },
                read_name="ec2:route_tables",
                tags=rt.get("Tags", []),
            )
        )

    for igw in getattr(inventory, "internet_gateways", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="internet_gateway",
                aws_id=igw.get("InternetGatewayId"),
                name=_tag_name(igw.get("Tags")),
                attributes={
                    "vpc_ids": sorted(
                        str(a.get("VpcId"))
                        for a in (igw.get("Attachments") or [])
                        if a.get("VpcId")
                    )
                },
                read_name="ec2:internet_gateways",
                tags=igw.get("Tags", []),
            )
        )

    for inst in getattr(inventory, "instances", ()):
        # Never copy UserData or arbitrary tags.
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="instance",
                aws_id=inst.get("InstanceId"),
                name=_tag_name(inst.get("Tags")),
                attributes={
                    "instance_type": inst.get("InstanceType"),
                    "state": (inst.get("State") or {}).get("Name"),
                    "launch_time": _iso(inst.get("LaunchTime")),
                    "instance_profile": _last_part(
                        (inst.get("IamInstanceProfile") or {}).get("Arn")
                    ),
                    "vpc_id": inst.get("VpcId"),
                    "subnet_id": inst.get("SubnetId"),
                    "security_group_ids": sorted(
                        str(sg.get("GroupId"))
                        for sg in (inst.get("SecurityGroups") or [])
                        if sg.get("GroupId")
                    ),
                    "platform": inst.get("PlatformDetails"),
                    "lifecycle": inst.get("InstanceLifecycle"),
                },
                read_name="ec2:instances",
                tags=inst.get("Tags", []),
            )
        )

    for sg in getattr(inventory, "security_groups", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="security_group",
                aws_id=sg.get("GroupId"),
                name=str(sg.get("GroupName") or ""),
                attributes={"vpc_id": sg.get("VpcId")},
                read_name="ec2:security_groups",
                tags=sg.get("Tags", []),
            )
        )

    for rule in getattr(inventory, "security_group_rules", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="security_group_rule",
                aws_id=rule.get("SecurityGroupRuleId"),
                name="",
                attributes={
                    "group_id": rule.get("GroupId"),
                    "is_egress": bool(rule.get("IsEgress", False)),
                    "ip_protocol": rule.get("IpProtocol"),
                    "from_port": rule.get("FromPort"),
                    "to_port": rule.get("ToPort"),
                    "cidr_ipv4": rule.get("CidrIpv4"),
                    "cidr_ipv6": rule.get("CidrIpv6"),
                    "referenced_group_id": (rule.get("ReferencedGroupInfo") or {}).get("GroupId"),
                    "prefix_list_id": rule.get("PrefixListId"),
                },
                read_name="ec2:security_group_rules",
                tags=rule.get("Tags", []),
            )
        )

    for db in getattr(inventory, "db_instances", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="rds",
                resource_type="db_instance",
                aws_id=db.get("DBInstanceIdentifier"),
                name=str(db.get("DBInstanceIdentifier") or ""),
                attributes={
                    "engine": db.get("Engine"),
                    "publicly_accessible": db.get("PubliclyAccessible"),
                    "storage_encrypted": db.get("StorageEncrypted"),
                    "backup_retention_period": db.get("BackupRetentionPeriod"),
                    "deletion_protection": db.get("DeletionProtection"),
                    "db_subnet_group": (db.get("DBSubnetGroup") or {}).get("DBSubnetGroupName"),
                    "security_group_ids": sorted(
                        str(sg.get("VpcSecurityGroupId"))
                        for sg in (db.get("VpcSecurityGroups") or [])
                        if sg.get("VpcSecurityGroupId")
                    ),
                    "db_instance_class": db.get("DBInstanceClass"),
                    "allocated_storage": db.get("AllocatedStorage"),
                    "storage_type": db.get("StorageType"),
                    "multi_az": db.get("MultiAZ"),
                    "status": db.get("DBInstanceStatus"),
                },
                read_name="rds:db_instances",
                tags=db.get("TagList", []),
            )
        )

    for grp in getattr(inventory, "db_subnet_groups", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="rds",
                resource_type="db_subnet_group",
                aws_id=grp.get("DBSubnetGroupName"),
                name=str(grp.get("DBSubnetGroupName") or ""),
                attributes={
                    "vpc_id": grp.get("VpcId"),
                    "subnet_ids": _strings(
                        s.get("SubnetIdentifier") for s in (grp.get("Subnets") or [])
                    ),
                },
                read_name="rds:db_subnet_groups",
                tags=None,
            )
        )

    for vol in getattr(inventory, "volumes", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="volume",
                aws_id=vol.get("VolumeId"),
                name=_tag_name(vol.get("Tags")),
                attributes={
                    "size": vol.get("Size"),
                    "volume_type": vol.get("VolumeType"),
                    "encrypted": vol.get("Encrypted"),
                    "state": vol.get("State"),
                    "attached_instance_ids": _strings(
                        a.get("InstanceId") for a in (vol.get("Attachments") or [])
                    ),
                },
                read_name="ec2:volumes",
                tags=vol.get("Tags", []),
            )
        )

    for fn in getattr(inventory, "lambda_functions", ()):
        # Environment variables are NEVER included in snapshots.
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="lambda",
                resource_type="function",
                aws_id=fn.get("FunctionName"),
                name=str(fn.get("FunctionName") or ""),
                attributes={
                    "runtime": fn.get("Runtime"),
                    "url_auth_type": fn.get("UrlAuthType"),
                    "public_policy": fn.get("PublicPolicy"),
                    "iam_role": fn.get("RoleName"),
                    "subnet_ids": _strings(fn.get("SubnetIds") or []),
                    "security_group_ids": _strings(fn.get("SecurityGroupIds") or []),
                },
                read_name="lambda:functions",
                tags=fn.get("Tags"),
            )
        )

    for key_rec in getattr(inventory, "kms_keys", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="kms",
                resource_type="key",
                aws_id=key_rec.get("KeyId"),
                name="",
                attributes={
                    "key_manager": key_rec.get("KeyManager"),
                    "key_spec": key_rec.get("KeySpec"),
                    "key_state": key_rec.get("KeyState"),
                    "rotation_enabled": key_rec.get("RotationEnabled"),
                },
                read_name="kms:keys",
                tags=key_rec.get("Tags"),
            )
        )

    for trail in getattr(inventory, "cloudtrails", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="cloudtrail",
                resource_type="trail",
                aws_id=trail.get("Name"),
                name=str(trail.get("Name") or ""),
                attributes={
                    "is_multi_region_trail": trail.get("IsMultiRegionTrail"),
                    "is_logging": trail.get("IsLogging"),
                },
                read_name="cloudtrail:trails",
                tags=trail.get("Tags"),
            )
        )

    s3_recs, s3_nc = _s3_records(inventory, account_ref, region)
    resources.extend(s3_recs)
    extra_nc.extend(s3_nc)

    for nat in getattr(inventory, "nat_gateways", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="nat_gateway",
                aws_id=nat.get("NatGatewayId"),
                name=_tag_name(nat.get("Tags")),
                attributes={
                    "vpc_id": nat.get("VpcId"),
                    "subnet_id": nat.get("SubnetId"),
                    "state": nat.get("State"),
                    "connectivity_type": nat.get("ConnectivityType"),
                },
                read_name="ec2:nat_gateways",
                tags=nat.get("Tags", []),
            )
        )

    for copy in getattr(inventory, "ebs_snapshots", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="ebs_snapshot",
                aws_id=copy.get("SnapshotId"),
                name=_tag_name(copy.get("Tags")),
                attributes={
                    "volume_id": copy.get("VolumeId"),
                    "size": copy.get("VolumeSize"),
                    "public": copy.get("Public"),
                },
                read_name="ec2:ebs_snapshots",
                tags=copy.get("Tags", []),
            )
        )

    for eip in getattr(inventory, "eips", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ec2",
                resource_type="eip",
                aws_id=eip.get("AllocationId") or eip.get("PublicIp"),
                name=_tag_name(eip.get("Tags")),
                attributes={
                    "allocation_id": eip.get("AllocationId"),
                    "instance_id": eip.get("InstanceId"),
                    "association_id": eip.get("AssociationId"),
                    "public_ip": eip.get("PublicIp"),
                },
                read_name="ec2:addresses",
                tags=eip.get("Tags", []),
            )
        )

    for cluster in getattr(inventory, "ecs_clusters", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ecs",
                resource_type="cluster",
                aws_id=cluster.get("clusterArn") or cluster.get("clusterName"),
                name=str(cluster.get("clusterName") or ""),
                attributes={
                    "status": cluster.get("status"),
                    "running_tasks_count": cluster.get("runningTasksCount"),
                },
                read_name="ecs:clusters",
                tags=cluster.get("Tags"),
            )
        )

    for svc in getattr(inventory, "ecs_services", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ecs",
                resource_type="service",
                aws_id=svc.get("serviceArn") or svc.get("serviceName"),
                name=str(svc.get("serviceName") or ""),
                attributes={
                    "cluster_arn": svc.get("clusterArn"),
                    "launch_type": svc.get("launchType"),
                    "desired_count": svc.get("desiredCount"),
                    "running_count": svc.get("runningCount"),
                    "task_definition": svc.get("taskDefinition"),
                    "subnet_ids": _strings(svc.get("subnet_ids") or []),
                    "security_group_ids": _strings(svc.get("security_group_ids") or []),
                    "assign_public_ip": svc.get("assign_public_ip"),
                    "target_group_arns": _strings(svc.get("target_group_arns") or []),
                },
                read_name="ecs:services",
                tags=svc.get("Tags"),
            )
        )

    for td in getattr(inventory, "ecs_task_definitions", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="ecs",
                resource_type="task_definition",
                aws_id=td.get("taskDefinitionArn"),
                name=str(td.get("family") or ""),
                attributes={
                    "launch_type": td.get("launch_type"),
                    "network_mode": td.get("network_mode"),
                    "task_role": td.get("task_role"),
                    "execution_role": td.get("execution_role"),
                    "privileged": td.get("privileged"),
                },
                read_name="ecs:task_definitions",
                tags=td.get("Tags"),
            )
        )

    for lb in getattr(inventory, "load_balancers", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="elbv2",
                resource_type="load_balancer",
                aws_id=lb.get("LoadBalancerArn") or lb.get("LoadBalancerName"),
                name=str(lb.get("LoadBalancerName") or ""),
                attributes={
                    "scheme": lb.get("Scheme"),
                    "type": lb.get("Type"),
                    "vpc_id": lb.get("VpcId"),
                    "subnet_ids": _strings(
                        az.get("SubnetId") for az in (lb.get("AvailabilityZones") or [])
                    ),
                    "security_group_ids": _strings(lb.get("SecurityGroups") or []),
                    "state": (lb.get("State") or {}).get("Code"),
                },
                read_name="elbv2:load_balancers",
                tags=lb.get("Tags"),
            )
        )

    for lst in getattr(inventory, "listeners", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="elbv2",
                resource_type="listener",
                aws_id=lst.get("ListenerArn"),
                name="",
                attributes={
                    "load_balancer_arn": lst.get("LoadBalancerArn"),
                    "port": lst.get("Port"),
                    "protocol": lst.get("Protocol"),
                    "redirects_https": _listener_sends(lst)[0],
                    "forwards_http": _listener_sends(lst)[1],
                },
                read_name="elbv2:listeners",
                tags=lst.get("Tags"),
            )
        )

    for tg in getattr(inventory, "target_groups", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="elbv2",
                resource_type="target_group",
                aws_id=tg.get("TargetGroupArn") or tg.get("TargetGroupName"),
                name=str(tg.get("TargetGroupName") or ""),
                attributes={
                    "vpc_id": tg.get("VpcId"),
                    "protocol": tg.get("Protocol"),
                    "port": tg.get("Port"),
                    "target_type": tg.get("TargetType"),
                    "healthy_targets": tg.get("healthy_targets"),
                    "targets": _unread_or(tg.get("targets")),
                    "load_balancer_arns": _strings(tg.get("LoadBalancerArns") or []),
                },
                read_name="elbv2:target_groups",
                tags=tg.get("Tags"),
            )
        )

    for clb in getattr(inventory, "classic_load_balancers", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="elb",
                resource_type="classic_load_balancer",
                aws_id=clb.get("LoadBalancerName"),
                name=str(clb.get("LoadBalancerName") or ""),
                attributes={
                    "scheme": clb.get("Scheme"),
                    "vpc_id": clb.get("VPCId"),
                    "subnet_ids": _strings(clb.get("Subnets") or []),
                    "security_group_ids": _strings(clb.get("SecurityGroups") or []),
                    "instance_ids": _strings(
                        i.get("InstanceId") for i in (clb.get("Instances") or [])
                    ),
                },
                read_name="elb:load_balancers",
                tags=clb.get("Tags"),
            )
        )

    for asg in getattr(inventory, "auto_scaling_groups", ()):
        vpc_zones = str(asg.get("VPCZoneIdentifier") or "")
        subnet_ids = _strings(z.strip() for z in vpc_zones.split(",") if z.strip())
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="autoscaling",
                resource_type="group",
                aws_id=asg.get("AutoScalingGroupName"),
                name=str(asg.get("AutoScalingGroupName") or ""),
                attributes={
                    "min_size": asg.get("MinSize"),
                    "max_size": asg.get("MaxSize"),
                    "desired_capacity": asg.get("DesiredCapacity"),
                    "subnet_ids": subnet_ids,
                    "instance_ids": _strings(
                        i.get("InstanceId") for i in (asg.get("Instances") or [])
                    ),
                },
                read_name="autoscaling:groups",
                tags=asg.get("Tags"),
            )
        )

    for alarm in getattr(inventory, "cloudwatch_alarms", ()):
        has_action = bool(
            (alarm.get("AlarmActions") or [])
            or (alarm.get("OKActions") or [])
            or (alarm.get("InsufficientDataActions") or [])
        )
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="cloudwatch",
                resource_type="alarm",
                aws_id=alarm.get("AlarmName"),
                name=str(alarm.get("AlarmName") or ""),
                attributes={
                    "state_value": alarm.get("StateValue"),
                    "has_action": has_action,
                    "metric_name": alarm.get("MetricName"),
                },
                read_name="cloudwatch:alarms",
                tags=alarm.get("Tags"),
            )
        )

    for iprof in getattr(inventory, "instance_profiles", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="iam",
                resource_type="instance_profile",
                aws_id=iprof.get("InstanceProfileName"),
                name=str(iprof.get("InstanceProfileName") or ""),
                attributes={
                    "role_names": _strings(r.get("RoleName") for r in (iprof.get("Roles") or [])),
                },
                read_name="iam:instance_profiles",
                tags=iprof.get("Tags"),
            )
        )

    for role in getattr(inventory, "iam_roles", ()):
        resources.append(
            _resource_record(
                account_ref=account_ref,
                region=region,
                service="iam",
                resource_type="role",
                aws_id=role.get("RoleName"),
                name=str(role.get("RoleName") or ""),
                attributes={
                    "inline_policies": _unread_or(role.get("inline_policies")),
                    "policy_arns": _unread_or(role.get("policy_arns")),
                    "public_trust": role.get("public_trust"),
                },
                read_name="iam:roles",
                tags=role.get("Tags"),
            )
        )

    # No account number leaves this function, and the keys are made from the hidden names.
    resources = [_hidden(rec, account_ref, region, tag_names) for rec in resources]
    for rec in resources:
        if rec["key"] is None:
            extra_nc.append(
                f"{rec['service']}:{rec['resource_type']} missing required identity field"
            )

    # Stable deterministic ordering
    resources.sort(key=lambda r: (r["key"] or "", r["service"], r["resource_type"], r["aws_id"]))

    return {
        "schema": SNAPSHOT_SCHEMA,
        "cloud": "aws",
        "captured_at": ts,
        "account_hash": account_ref.account_hash,
        "account_last4": account_ref.account_last4,
        "region": region,
        "coverage": norm_coverage,
        "resources": resources,
        "not_checked": sorted(set(hide_accounts(extra_nc, account_ref.account_hash))),
        **kept,
    }


def observed_findings(
    scan: Any, *, account_ref: AccountRef, region: str, describe: bool = False
) -> list[dict[str, Any]]:
    """Turn the findings of a scan into the ``findings`` list that the API accepts.

    With ``describe`` each one also says in words what it is, for the scan set.
    """
    out: list[dict[str, Any]] = []

    def _add(service: str, rtype: str, aws_id: str, rule: str, cause: str, **more: Any) -> None:
        aws_id = hide_accounts(aws_id, account_ref.account_hash)
        cause = hide_accounts(cause, account_ref.account_hash)
        key = build_resource_key(
            account_hash=account_ref.account_hash,
            region=region,
            service=service,
            resource_type=rtype,
            aws_id=aws_id,
        )
        text = hide_accounts(str(more.pop("description", "")), account_ref.account_hash)
        if describe:
            more["description"] = text
        if key is not None:
            out.append({"resource_key": key, "rule": rule, "cause": cause, **more})

    extended_types = {f.finding_type for f in scan.extended_findings}
    sg_rules = {str(r.get("SecurityGroupRuleId")): r for r in scan.inventory.security_group_rules}
    for f in scan.findings:
        if f.finding_type == "SSH_OPEN_TO_INTERNET":
            rule = sg_rules.get(f.rule_id, {})
            _add(
                "ec2",
                "security_group_rule",
                f.rule_id,
                f.finding_type,
                f"source={rule.get('CidrIpv4') or rule.get('CidrIpv6') or 'internet'}",
                description=f.description,
                severity=f.severity,
                required_reads=["ec2:security_group_rules"],
                internet_reachable=True,
                reaches_db=True if f.can_reach_db else None,
                sensitive_data=None,
            )
        elif f.finding_type == "S3_PUBLIC_ACCESS_NOT_BLOCKED":
            _add(
                "s3",
                "bucket",
                f.rule_id,
                f.finding_type,
                "public_access_block=incomplete",
                description=f.description,
                severity=f.severity,
                required_reads=["s3:buckets", "s3:public_access"],
                internet_reachable=None,
                reaches_db=False,
                sensitive_data=None,
            )
        elif f.finding_type == "IAM_FULL_ADMIN":
            _add(
                "iam",
                "policy",
                f.rule_id,
                f.finding_type,
                "full_admin=true",
                description=f.description,
                severity=f.severity,
                required_reads=["iam:policies"],
                internet_reachable=None,
                reaches_db=None,
                sensitive_data=None,
            )
        elif f.finding_type not in extended_types:
            raise ValueError(f"no snapshot form for finding type {f.finding_type}")
    for f in scan.extended_findings:
        _add(
            f.service,
            f.resource_type,
            f.aws_id,
            f.finding_type,
            f.cause,
            description=f.description,
            severity=f.severity,
            required_reads=list(f.required_reads),
            internet_reachable=f.internet_reachable,
            reaches_db=f.reaches_db,
            sensitive_data=f.sensitive_data,
        )
    return sorted(out, key=lambda f: (f["resource_key"], f["rule"], f["cause"]))


def write_snapshot(snapshot: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def load_snapshot(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT_SCHEMA:
        raise ValueError(f"expected {SNAPSHOT_SCHEMA} JSON object")
    return data


def states_that_count(coverage: dict[str, Any]) -> set[str]:
    """The read states that say whether a snapshot is whole.

    A region outside the home region does not ask for S3 and IAM, because the home region reads
    them. That is not a gap, as long as the snapshot has regional reads of its own.
    """
    services = {name: str(name).split(":")[0] for name in coverage}
    regional = any(service not in GLOBAL_SERVICES for service in services.values())
    return {
        state
        for name, state in coverage.items()
        # A read with an optional permission does not make the rest of a snapshot incomplete.
        if name not in OPTIONAL_COVERAGE
        and not (regional and state == "not_asked" and services[name] in GLOBAL_SERVICES)
    }


def snapshot_freshness(
    snapshot: dict[str, Any],
    *,
    now: datetime,
    max_age_hours: int = DEFAULT_FRESHNESS_HOURS,
) -> str:
    """Return one of: ``fresh``, ``stale``, ``partial``, ``unknown``."""
    coverage = snapshot.get("coverage")
    if not isinstance(coverage, dict) or not coverage:
        return "unknown"
    states = states_that_count(coverage)
    if states & {"partial", "failed", "off"}:
        return "partial"
    if states - {"complete", "not_asked"} or "complete" not in states:
        return "unknown"
    if "not_asked" in states:
        return "partial"
    captured = _parse_iso(snapshot.get("captured_at"))
    if captured is None:
        return "unknown"
    if captured - now.astimezone(UTC) > timedelta(minutes=MAX_FUTURE_MINUTES):
        return "unknown"
    if now.astimezone(UTC) - captured > timedelta(hours=max_age_hours):
        return "stale"
    return "fresh"


@dataclass(frozen=True)
class SnapshotDiff:
    state: str  # fresh | stale | partial | unknown
    added: tuple[dict[str, Any], ...]
    removed: tuple[dict[str, Any], ...]
    changed: tuple[dict[str, Any], ...]
    unchanged: tuple[dict[str, Any], ...]
    unknown: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "counts": {
                "added": len(self.added),
                "removed": len(self.removed),
                "changed": len(self.changed),
                "unchanged": len(self.unchanged),
                "unknown": len(self.unknown),
            },
            "added": list(self.added),
            "removed": list(self.removed),
            "changed": list(self.changed),
            "unchanged": list(self.unchanged),
            "unknown": list(self.unknown),
        }


def diff_snapshots(
    old_snapshot: dict[str, Any],
    new_snapshot: dict[str, Any],
    *,
    now: datetime,
    max_age_hours: int = DEFAULT_FRESHNESS_HOURS,
) -> SnapshotDiff:
    """Compare two snapshots for the same account and region.

    A resource is marked ``removed`` ONLY if its read coverage in ``new_snapshot``
    is ``complete``. Otherwise it is placed in ``unknown``.
    """
    if old_snapshot.get("account_hash") != new_snapshot.get("account_hash"):
        raise ValueError("cannot compare snapshots from different AWS accounts")
    if old_snapshot.get("region") != new_snapshot.get("region"):
        raise ValueError("cannot compare snapshots from different AWS regions")

    new_cov = new_snapshot.get("coverage") if isinstance(new_snapshot.get("coverage"), dict) else {}
    old_map: dict[str, dict[str, Any]] = {}
    new_map: dict[str, dict[str, Any]] = {}
    unknown: list[dict[str, Any]] = []

    for rec in old_snapshot.get("resources") or []:
        key = rec.get("key")
        if not key:
            unknown.append({"reason": "missing_key_in_old", "resource": rec})
            continue
        old_map[str(key)] = rec

    for rec in new_snapshot.get("resources") or []:
        key = rec.get("key")
        if not key:
            unknown.append({"reason": "missing_key_in_new", "resource": rec})
            continue
        new_map[str(key)] = rec

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []

    for key in sorted(set(old_map) | set(new_map)):
        in_old = key in old_map
        in_new = key in new_map
        if in_new and not in_old:
            added.append({"key": key, "resource": new_map[key]})
        elif in_old and not in_new:
            old_rec = old_map[key]
            read_name = str(old_rec.get("read") or "")
            cov = new_cov.get(read_name, "not_asked")
            if cov == "complete":
                removed.append({"key": key, "resource": old_rec})
            else:
                unknown.append(
                    {
                        "key": key,
                        "reason": f"read_{cov}",
                        "read": read_name,
                        "resource": old_rec,
                    }
                )
        else:
            old_attrs = old_map[key].get("attributes") or {}
            new_attrs = new_map[key].get("attributes") or {}
            # A field that older snapshots never had is not a change.
            new_attrs = {
                k: v for k, v in new_attrs.items() if k in old_attrs or k not in _ADDED_LATER
            }
            old_tags, new_tags = old_map[key].get("tags"), new_map[key].get("tags")
            tags_differ = None not in (old_tags, new_tags) and old_tags != new_tags
            renamed = old_map[key].get("name") != new_map[key].get("name")
            if old_attrs != new_attrs or renamed or tags_differ:
                changed.append(
                    {
                        "key": key,
                        "old_attributes": old_attrs,
                        "new_attributes": new_attrs,
                    }
                )
            else:
                unchanged.append({"key": key})

    state = snapshot_freshness(new_snapshot, now=now, max_age_hours=max_age_hours)
    return SnapshotDiff(
        state=state,
        added=tuple(added),
        removed=tuple(removed),
        changed=tuple(changed),
        unchanged=tuple(unchanged),
        unknown=tuple(unknown),
    )
