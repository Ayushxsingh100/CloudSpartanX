"""Phase 20 Guardian: ready waste/settings checks, habits, and weekly top 3.

Public databases, buckets, or snapshots are NEVER held back for the weekly digest;
they are always marked ``immediate=True`` for the watcher.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

OLD_INSTANCE_PREFIXES: Final[tuple[str, ...]] = ("t2.", "m4.", "c4.", "r4.")
IMMEDIATE_FINDING_TYPES: Final[frozenset[str]] = frozenset(
    {
        "RDS_PUBLICLY_ACCESSIBLE",
        "S3_PUBLIC_ACCESS_NOT_BLOCKED",
        "EBS_SNAPSHOT_PUBLIC",
        "SSH_OPEN_TO_INTERNET",
    }
)


@dataclass(frozen=True)
class GuardianCheckSpec:
    check_id: str
    group: str  # "security" | "waste" | "settings"
    severity: str
    needed_reads: tuple[str, ...]
    title: str
    why: str
    what_to_do: str


GUARDIAN_CHECKS: Final[tuple[GuardianCheckSpec, ...]] = (
    GuardianCheckSpec(
        check_id="WASTE_UNATTACHED_VOLUME",
        group="waste",
        severity="Low",
        needed_reads=("ec2:volumes",),
        title="Unattached disk",
        why="An unattached EBS volume bills every hour without serving any server.",
        what_to_do="Take a snapshot if needed, then delete the volume.",
    ),
    GuardianCheckSpec(
        check_id="WASTE_UNUSED_EIP",
        group="waste",
        severity="Low",
        needed_reads=("ec2:addresses",),
        title="Unused public IP address",
        why="AWS charges for idle Elastic IP addresses.",
        what_to_do="Release the address if no server needs it.",
    ),
    GuardianCheckSpec(
        check_id="WASTE_LB_NO_HEALTHY_TARGETS",
        group="waste",
        severity="Medium",
        needed_reads=("elbv2:target_groups",),
        title="Load balancer target group with no healthy targets",
        why="It bills hourly while serving no healthy backend.",
        what_to_do="Check target health or remove the unused load balancer.",
    ),
    GuardianCheckSpec(
        check_id="WASTE_STOPPED_SERVER_LARGE_DISK",
        group="waste",
        severity="Low",
        needed_reads=("ec2:instances", "ec2:volumes"),
        title="Stopped server with a large disk (>= 100 GB)",
        why="Stopped EC2 instances still pay for attached EBS storage.",
        what_to_do="Archive the disk or confirm the server is still needed.",
    ),
    GuardianCheckSpec(
        check_id="WASTE_NAT_EMPTY_SUBNET",
        group="waste",
        severity="Medium",
        needed_reads=("ec2:nat_gateways", "ec2:instances"),
        title="NAT gateway in a VPC with no running servers",
        why="NAT gateways incur a fixed hourly cost even with zero traffic.",
        what_to_do="Verify whether anything uses the NAT gateway before removing it.",
    ),
    GuardianCheckSpec(
        check_id="SETTINGS_OLD_INSTANCE_TYPE",
        group="settings",
        severity="Low",
        needed_reads=("ec2:instances",),
        title="Older generation server type",
        why="Newer families (e.g. t3/m6i) are usually faster and cheaper.",
        what_to_do="Plan a resize to the current generation family.",
    ),
    GuardianCheckSpec(
        check_id="SETTINGS_MISSING_OWNER_TAG",
        group="settings",
        severity="Low",
        needed_reads=("ec2:instances",),
        title="Missing Owner tag",
        why="Unowned resources are hard to review when costs spike.",
        what_to_do="Add an Owner tag matching the responsible person or team.",
    ),
)

_SEVERITY_WEIGHT: Final[dict[str, int]] = {"High": 30, "Medium": 20, "Low": 10}


def run_guardian_checks(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Run ready waste and settings checks. Missing reads become ``not_checked``."""
    cov = snapshot.get("coverage") if isinstance(snapshot.get("coverage"), Mapping) else {}
    resources = [r for r in (snapshot.get("resources") or []) if isinstance(r, Mapping)]
    findings: list[dict[str, Any]] = []
    not_checked: list[dict[str, str]] = []

    for spec in GUARDIAN_CHECKS:
        missing = [r for r in spec.needed_reads if cov.get(r) != "complete"]
        if missing:
            not_checked.append(
                {
                    "check_id": spec.check_id,
                    "reason": f"incomplete reads: {', '.join(missing)}",
                }
            )

    vols_by_inst: dict[str, int] = {}
    running_vpcs: set[str] = set()
    for r in resources:
        svc, rtype = str(r.get("service") or ""), str(r.get("resource_type") or "")
        attrs = r.get("attributes") if isinstance(r.get("attributes"), Mapping) else {}
        if svc == "ec2" and rtype == "volume":
            attached = attrs.get("attached_instance_ids") or []
            if not attached and cov.get("ec2:volumes") == "complete":
                findings.append(
                    {
                        "check_id": "WASTE_UNATTACHED_VOLUME",
                        "group": "waste",
                        "severity": "Low",
                        "resource_key": str(r.get("key") or ""),
                        "immediate": False,
                        "message": f"Unattached volume {r.get('aws_id')}",
                    }
                )
            for iid in attached:
                size = attrs.get("size")
                if isinstance(size, int):
                    vols_by_inst[str(iid)] = vols_by_inst.get(str(iid), 0) + size
        elif (
            svc == "ec2"
            and rtype == "instance"
            and str(attrs.get("state") or "") == "running"
            and attrs.get("vpc_id")
        ):
            running_vpcs.add(str(attrs["vpc_id"]))

    for r in resources:
        svc, rtype = str(r.get("service") or ""), str(r.get("resource_type") or "")
        attrs = r.get("attributes") if isinstance(r.get("attributes"), Mapping) else {}
        key = str(r.get("key") or "")
        if svc == "ec2" and rtype == "eip" and cov.get("ec2:addresses") == "complete":
            if not attrs.get("association_id") and not attrs.get("instance_id"):
                findings.append(
                    {
                        "check_id": "WASTE_UNUSED_EIP",
                        "group": "waste",
                        "severity": "Low",
                        "resource_key": key,
                        "immediate": False,
                        "message": f"Unused public IP {r.get('aws_id')}",
                    }
                )
        elif (
            svc == "elbv2"
            and rtype == "target_group"
            and cov.get("elbv2:target_groups") == "complete"
        ):
            if attrs.get("healthy_targets") == 0:
                findings.append(
                    {
                        "check_id": "WASTE_LB_NO_HEALTHY_TARGETS",
                        "group": "waste",
                        "severity": "Medium",
                        "resource_key": key,
                        "immediate": False,
                        "message": f"Target group {r.get('aws_id')} has 0 healthy targets",
                    }
                )
        elif svc == "ec2" and rtype == "instance" and cov.get("ec2:instances") == "complete":
            itype = str(attrs.get("instance_type") or "")
            if itype.startswith(OLD_INSTANCE_PREFIXES):
                findings.append(
                    {
                        "check_id": "SETTINGS_OLD_INSTANCE_TYPE",
                        "group": "settings",
                        "severity": "Low",
                        "resource_key": key,
                        "immediate": False,
                        "message": f"Instance {r.get('aws_id')} uses older type {itype}",
                    }
                )
            tags = r.get("tags") if isinstance(r.get("tags"), Mapping) else {}
            if not tags.get("Owner"):
                findings.append(
                    {
                        "check_id": "SETTINGS_MISSING_OWNER_TAG",
                        "group": "settings",
                        "severity": "Low",
                        "resource_key": key,
                        "immediate": False,
                        "message": f"Instance {r.get('aws_id')} has no Owner tag",
                    }
                )
            if (
                str(attrs.get("state") or "") == "stopped"
                and cov.get("ec2:volumes") == "complete"
                and vols_by_inst.get(str(r.get("aws_id") or ""), 0) >= 100
            ):
                findings.append(
                    {
                        "check_id": "WASTE_STOPPED_SERVER_LARGE_DISK",
                        "group": "waste",
                        "severity": "Low",
                        "resource_key": key,
                        "immediate": False,
                        "message": f"Stopped instance {r.get('aws_id')} has >=100 GB attached disk",
                    }
                )
        elif (
            svc == "ec2"
            and rtype == "nat_gateway"
            and cov.get("ec2:nat_gateways") == "complete"
            and cov.get("ec2:instances") == "complete"
            and str(attrs.get("vpc_id") or "") not in running_vpcs
        ):
            findings.append(
                {
                    "check_id": "WASTE_NAT_EMPTY_SUBNET",
                    "group": "waste",
                    "severity": "Medium",
                    "resource_key": key,
                    "immediate": False,
                    "message": f"NAT gateway {r.get('aws_id')} is in a VPC with no running servers",
                }
            )

    findings.sort(
        key=lambda f: (-_SEVERITY_WEIGHT.get(f["severity"], 0), f["check_id"], f["resource_key"])
    )
    return {"findings": findings, "not_checked": not_checked}


def detect_habits(
    weekend_running_counts: Sequence[int | None],
    *,
    resource_id: str,
) -> dict[str, Any]:
    """Detect ``left_on_weekends`` from the last 4 weekends (needs >= 3 complete weekends)."""
    last4 = list(weekend_running_counts[-4:])
    complete = [x for x in last4 if x is not None]
    if len(complete) < 3:
        return {"status": "not enough data", "resource_id": resource_id, "habits": []}
    habits: list[dict[str, Any]] = []
    if sum(1 for x in complete if x > 0) >= 3:
        habits.append(
            {
                "habit": "left_on_weekends",
                "resource_id": resource_id,
                "weekends_running": sum(1 for x in complete if x > 0),
                "weekends_observed": len(complete),
                "suggested_rule": {
                    "kind": "runs_on_weekend",
                    "resource_id": resource_id,
                    "enabled": False,
                },
            }
        )
    return {"status": "ok", "resource_id": resource_id, "habits": habits}


def weekly_top_three(
    items: Sequence[Mapping[str, Any]],
    *,
    shown_counts: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Split items into immediate public-exposure alerts and top 3 weekly digest items."""
    counts = shown_counts or {}
    immediate: list[dict[str, Any]] = []
    weekly_pool: list[dict[str, Any]] = []

    for item in items:
        cid = str(item.get("check_id") or item.get("finding_type") or "")
        is_imm = bool(item.get("immediate")) or cid in IMMEDIATE_FINDING_TYPES
        if is_imm:
            immediate.append(dict(item))
        else:
            weekly_pool.append(dict(item))

    def _score(it: Mapping[str, Any]) -> tuple[int, int, str]:
        cid = str(it.get("check_id") or it.get("finding_type") or "")
        key = str(it.get("resource_key") or cid)
        shown = int(counts.get(key, 0))
        demoted = 1 if shown >= 3 else 0
        weight = int(it.get("weight") or _SEVERITY_WEIGHT.get(str(it.get("severity")), 10))
        return (demoted, -weight, key)

    weekly_pool.sort(key=_score)
    top3 = weekly_pool[:3]
    rest = weekly_pool[3:]
    return {
        "immediate": immediate,
        "top_three": top3,
        "remaining_count": len(rest),
        "remaining": rest,
    }
