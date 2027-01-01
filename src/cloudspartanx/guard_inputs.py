"""Turn a stored snapshot into the AWS field names that guard rules use.

A rule may only answer "clean" when every read that it needs is complete, so the
state of the snapshot is judged for exactly those reads.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Final

from cloudspartanx.guard_clouds import clouds_of, evaluate_other, not_counted, regions_not_of
from cloudspartanx.guard_eval import _parse_iso, evaluate_guard_policy
from cloudspartanx.guard_policy import validate_policy
from cloudspartanx.snapshot import SNAPSHOT_TAGS, cloud_of, snapshot_freshness

READS_FOR_RESOURCE: Final[dict[str, tuple[str, ...]]] = {
    "aws.ec2": ("ec2:instances",),
    "aws.security-group": ("ec2:security_groups", "ec2:security_group_rules"),
    "aws.rds": ("rds:db_instances",),
    "aws.ebs": ("ec2:volumes",),
    "aws.s3": ("s3:buckets",),
}
# Bucket settings are separate reads.
_S3_FIELD_READS: Final[dict[str, str]] = {
    "public_access_blocked": "s3:public_access",
    "default_encryption": "s3:encryption",
    "access_logging": "s3:logging",
}
_TYPES: Final[dict[str, tuple[str, str]]] = {
    "aws.ec2": ("ec2", "instance"),
    "aws.security-group": ("ec2", "security_group"),
    "aws.rds": ("rds", "db_instance"),
    "aws.ebs": ("ec2", "volume"),
    "aws.s3": ("s3", "bucket"),
}


def _ingress_by_group(records: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        if (rec.get("service"), rec.get("resource_type")) != ("ec2", "security_group_rule"):
            continue
        a = rec.get("attributes") or {}
        if a.get("is_egress"):
            continue
        out.setdefault(str(a.get("group_id")), []).append(
            {
                "IpProtocol": a.get("ip_protocol"),
                "FromPort": a.get("from_port"),
                "ToPort": a.get("to_port"),
                "IpRanges": [{"CidrIp": a["cidr_ipv4"]}] if a.get("cidr_ipv4") else [],
                "Ipv6Ranges": [{"CidrIpv6": a["cidr_ipv6"]}] if a.get("cidr_ipv6") else [],
                "UserIdGroupPairs": (
                    [{"GroupId": a["referenced_group_id"]}] if a.get("referenced_group_id") else []
                ),
                "PrefixListIds": (
                    [{"PrefixListId": a["prefix_list_id"]}] if a.get("prefix_list_id") else []
                ),
            }
        )
    return out


def guard_resources(snapshot: dict[str, Any], resource: str) -> list[dict[str, Any]]:
    """Resources of one guard type with AWS field names. Unread values stay ``None``."""
    want = _TYPES.get(resource)
    records = [r for r in (snapshot.get("resources") or []) if isinstance(r, dict)]
    ingress = _ingress_by_group(records) if resource == "aws.security-group" else {}
    out: list[dict[str, Any]] = []
    for rec in records:
        if (rec.get("service"), rec.get("resource_type")) != want:
            continue
        key = {"ResourceKey": rec.get("key")}
        a = rec.get("attributes") or {}
        rid = rec.get("aws_id")
        if resource == "aws.ec2":
            if a.get("state") == "terminated":
                continue  # AWS still lists a deleted server for about an hour.
            out.append(
                {
                    **key,
                    "InstanceId": rid,
                    "InstanceType": a.get("instance_type"),
                    "State": a.get("state"),
                    "LaunchTime": a.get("launch_time"),
                    "Name": rec.get("name"),
                    "VpcId": a.get("vpc_id"),
                    "SubnetId": a.get("subnet_id"),
                    "Tags": rec.get("tags"),
                    "Region": rec.get("region") or snapshot.get("region"),
                }
            )
        elif resource == "aws.security-group":
            out.append(
                {
                    **key,
                    "GroupId": rid,
                    "GroupName": rec.get("name"),
                    "VpcId": a.get("vpc_id"),
                    "IpPermissions": ingress.get(str(rid), []),
                }
            )
        elif resource == "aws.rds":
            out.append(
                {
                    **key,
                    "DBInstanceIdentifier": rid,
                    "Engine": a.get("engine"),
                    "PubliclyAccessible": a.get("publicly_accessible"),
                    "StorageEncrypted": a.get("storage_encrypted"),
                    "BackupRetentionPeriod": a.get("backup_retention_period"),
                    "DeletionProtection": a.get("deletion_protection"),
                    "Tags": rec.get("tags"),
                    "Region": rec.get("region") or snapshot.get("region"),
                }
            )
        elif resource == "aws.ebs":
            out.append(
                {
                    **key,
                    "VolumeId": rid,
                    "Size": a.get("size"),
                    "VolumeType": a.get("volume_type"),
                    "Encrypted": a.get("encrypted"),
                    "State": a.get("state"),
                    "Attachments": a.get("attached_instance_ids"),
                    "Tags": rec.get("tags"),
                    "Region": rec.get("region") or snapshot.get("region"),
                }
            )
        else:
            out.append({**key, "Name": rid, **{k: a.get(k) for k in _S3_FIELD_READS}})
    return out


def _tags_needed(filters: list[dict[str, Any]]) -> set[str]:
    needed: set[str] = set()
    for flt in filters:
        for key in ("and", "or", "not"):
            needed |= _tags_needed(flt.get(key, []))
        if flt.get("type") in ("missing-tag", "expired-tag"):
            needed.add(str(flt["tag"]))
        elif flt.get("type") == "not-production":
            needed.add("Environment")
    return needed


def check_policy_on_snapshot(
    policy: dict[str, Any], snapshot: dict[str, Any], *, now: datetime
) -> dict[str, Any]:
    """Evaluate one guard rule on a stored snapshot."""
    fields = validate_policy(policy)
    resource = str(policy["resource"])
    if cloud_of(snapshot) not in clouds_of(policy):
        return not_counted(policy, snapshot)
    if cloud_of(snapshot) != "aws":
        return evaluate_other(policy, snapshot, now=now)
    needed = [
        *READS_FOR_RESOURCE[resource],
        *(_S3_FIELD_READS[f] for f in fields if resource == "aws.s3" and f in _S3_FIELD_READS),
    ]
    given = snapshot.get("coverage")
    coverage = given if isinstance(given, dict) else {}
    reads = {name: coverage.get(name, "not_asked") for name in needed}
    state = snapshot_freshness({**snapshot, "coverage": reads}, now=now)
    # A server is as old as it was when the snapshot was taken. What happened later is unknown.
    taken = _parse_iso(snapshot.get("captured_at"))
    resources = guard_resources(snapshot, resource)
    # A tag that the scan did not keep is not a missing tag: it was not read.
    if _tags_needed(policy["filters"]) - set(snapshot.get("tags_kept") or SNAPSHOT_TAGS):
        resources = [{**r, "Tags": None} for r in resources]
    result = evaluate_guard_policy(
        policy,
        resources,
        now=min(taken, now) if taken else now,
        snapshot_state=state,
    )
    if regions_not_of(policy, "aws"):  # every server would be "outside": that is no answer
        why = "the rule names no region of AWS"
        result["not_checked"] = [
            {"resource": r, "missing_fields": [], "reason": why} for r in resources
        ]
        result["breaches"], result["status"] = [], "not_checked"
    result["reads"] = reads
    result["captured_at"] = snapshot.get("captured_at")
    return result
