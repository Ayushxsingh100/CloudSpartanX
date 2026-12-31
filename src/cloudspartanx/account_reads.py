"""Read the services beside the first nine types: ECS, load balancers, server groups, alarms,
NAT gateways, public addresses, instance profiles and roles.

Every read has its own coverage. ``failed`` means that nothing is known, ``partial`` that a part is
missing. Only the values that the product needs are kept: no environment values, no commands and no
policy text. Tags stay in ``Tags``. ``Tags: None`` means that they could not be read, which is not
the same as a resource without tags.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Final

from cloudspartanx.aws_session import error_code
from cloudspartanx.phase15_checks import sanitize_task_definition, trust_state

# S3 and IAM are one thing for the whole account, so one region of a scan set reads them.
GLOBAL_READS: Final[tuple[str, ...]] = (
    "s3:buckets",
    "s3:public_access",
    "s3:encryption",
    "s3:logging",
    "s3:tags",
    "iam:policies",
    "iam:instance_profiles",
    "iam:roles",
    "iam:tags",
)


class Reader:
    """Calls AWS and keeps track of what could be read."""

    def __init__(self, session: Any) -> None:
        self.session = session
        self.coverage: dict[str, str] = {}
        self.not_checked: list[str] = []

    def client(self, service: str) -> Any:
        from cloudspartanx.connections import DEFAULT_BOTO_CONFIG

        return self.session.client(service, config=DEFAULT_BOTO_CONFIG)

    def mark(self, read: str, state: str) -> None:
        """A read only ever gets worse: complete, then partial, then failed."""
        rank = {"complete": 0, "partial": 1, "failed": 2}
        if rank[state] >= rank.get(self.coverage.get(read, "complete"), 0):
            self.coverage[read] = state

    def problem(self, read: str, call: str, exc: BaseException, *, got: Any) -> None:
        self.mark(read, "partial" if got else "failed")
        self.not_checked.append(f"{call} could not be read ({error_code(exc)})")

    def pages(
        self, read: str, service: str, op: str, key: str, *, got: Any = None, **kwargs: Any
    ) -> list[Any]:
        """All items of a list call. ``got`` says that other parts of this read already worked."""
        items: list[Any] = []
        self.mark(read, "complete")
        try:
            client = self.client(service)
            if client.can_paginate(op):
                for page in client.get_paginator(op).paginate(**kwargs):
                    items.extend(page.get(key) or [])
            else:
                token: dict[str, str] = {}
                while True:
                    page = getattr(client, op)(**kwargs, **token)
                    items.extend(page.get(key) or [])
                    if page.get("NextToken"):
                        token = {"NextToken": page["NextToken"]}
                    elif page.get("NextMarker"):
                        token = {"Marker": page["NextMarker"]}
                    else:
                        break
        except Exception as exc:
            self.problem(read, f"{service}:{op}", exc, got=items or got)
        return items

    def call(self, read: str, service: str, op: str, *, got: Any = True, **kwargs: Any) -> Any:
        """One call about one resource. None when it failed."""
        self.mark(read, "complete")
        try:
            return getattr(self.client(service), op)(**kwargs)
        except Exception as exc:
            self.problem(read, f"{service}:{op}", exc, got=got)
            return None

    def blocked_by(self, read: str, parent: str) -> None:
        """A read that depends on another one is never better than that one."""
        self.mark(read, self.coverage.get(parent, "failed"))


def _chunks(items: list[Any], size: int) -> list[list[Any]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def _ecs_tags(tags: Any) -> list[dict[str, Any]]:
    return [{"Key": t.get("key"), "Value": t.get("value")} for t in tags or []]


def _read_ecs(r: Reader) -> dict[str, list[dict[str, Any]]]:
    clusters: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    definitions: list[dict[str, Any]] = []

    arns = r.pages("ecs:clusters", "ecs", "list_clusters", "clusterArns")
    for batch in _chunks(arns, 100):
        answer = r.call(
            "ecs:clusters",
            "ecs",
            "describe_clusters",
            clusters=batch,
            include=["TAGS"],
            got=clusters,
        )
        for item in (answer or {}).get("clusters") or []:
            clusters.append({**item, "Tags": _ecs_tags(item.get("tags"))})
        if answer and answer.get("failures"):
            r.mark("ecs:clusters", "partial")
            r.not_checked.append("ecs:describe_clusters did not return every cluster")

    r.mark("ecs:services", "complete")
    r.blocked_by("ecs:services", "ecs:clusters")
    for cluster in arns:
        found = r.pages(
            "ecs:services", "ecs", "list_services", "serviceArns", cluster=cluster, got=services
        )
        for batch in _chunks(found, 10):
            answer = r.call(
                "ecs:services",
                "ecs",
                "describe_services",
                cluster=cluster,
                services=batch,
                include=["TAGS"],
                got=services,
            )
            if answer and answer.get("failures"):
                r.mark("ecs:services", "partial")
                r.not_checked.append("ecs:describe_services did not return every service")
            for item in (answer or {}).get("services") or []:
                net = (item.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
                services.append(
                    {
                        "serviceArn": item.get("serviceArn"),
                        "serviceName": item.get("serviceName"),
                        "clusterArn": item.get("clusterArn"),
                        "launchType": item.get("launchType"),
                        "desiredCount": item.get("desiredCount"),
                        "runningCount": item.get("runningCount"),
                        "taskDefinition": item.get("taskDefinition"),
                        "subnet_ids": net.get("subnets") or [],
                        "security_group_ids": net.get("securityGroups") or [],
                        # Without this setting AWS gives a task no public address.
                        "assign_public_ip": net.get("assignPublicIp") == "ENABLED",
                        "target_group_arns": [
                            lb.get("targetGroupArn") for lb in item.get("loadBalancers") or []
                        ],
                        "Tags": _ecs_tags(item.get("tags")),
                    }
                )

    listed = r.pages(
        "ecs:task_definitions",
        "ecs",
        "list_task_definitions",
        "taskDefinitionArns",
        status="ACTIVE",
    )
    # The newest revision of each family, and every revision that a service runs.
    newest: dict[str, tuple[int, str]] = {}
    for arn in listed:
        family, _, number = str(arn).rpartition(":")
        if number.isdigit() and int(number) >= newest.get(family, (0, ""))[0]:
            newest[family] = (int(number), str(arn))
    wanted = {arn for _, arn in newest.values()}
    wanted |= {str(s["taskDefinition"]) for s in services if s.get("taskDefinition")}
    for arn in sorted(wanted):
        answer = r.call(
            "ecs:task_definitions",
            "ecs",
            "describe_task_definition",
            taskDefinition=arn,
            include=["TAGS"],
            got=definitions or len(wanted) > 1,
        )
        if not answer:
            continue
        item = answer["taskDefinition"]
        definitions.append(
            {
                "taskDefinitionArn": item.get("taskDefinitionArn"),
                "family": item.get("family"),
                **sanitize_task_definition(item),
                "Tags": _ecs_tags(answer.get("tags")),
            }
        )
    return {
        "ecs_clusters": clusters,
        "ecs_services": services,
        "ecs_task_definitions": definitions,
    }


def _tag_map(
    r: Reader, read: str, service: str, key: str, name: str, ids: list[str]
) -> dict[str, list[dict[str, Any]]]:
    """Tags of many load balancers, 20 at a time. A name that is missing was not read."""
    out: dict[str, list[dict[str, Any]]] = {}
    for batch in _chunks(ids, 20):
        answer = r.call(read, service, "describe_tags", got=out, **{key: batch})
        for item in (answer or {}).get("TagDescriptions") or []:
            out[str(item.get(name))] = item.get("Tags") or []
    return out


def _read_load_balancers(r: Reader) -> dict[str, list[dict[str, Any]]]:
    balancers = r.pages("elbv2:load_balancers", "elbv2", "describe_load_balancers", "LoadBalancers")
    listeners: list[dict[str, Any]] = []
    r.mark("elbv2:listeners", "complete")
    r.mark("elbv2:rules", "complete")
    r.blocked_by("elbv2:listeners", "elbv2:load_balancers")
    for balancer in balancers:
        before = r.coverage["elbv2:listeners"]
        r.coverage["elbv2:listeners"] = "complete"
        found = r.pages(
            "elbv2:listeners",
            "elbv2",
            "describe_listeners",
            "Listeners",
            LoadBalancerArn=balancer["LoadBalancerArn"],
            got=listeners,
        )
        balancer["listeners_read"] = r.coverage["elbv2:listeners"] == "complete"
        r.mark("elbv2:listeners", before)
        for listener in found:
            refusals = len(r.not_checked)
            rules = r.pages(
                "elbv2:rules",
                "elbv2",
                "describe_rules",
                "Rules",
                ListenerArn=listener["ListenerArn"],
                got=listeners,
            )
            # A half-read list of rules is as good as none.
            listener["Rules"] = rules if len(r.not_checked) == refusals else None
            listeners.append(listener)
    r.blocked_by("elbv2:rules", "elbv2:listeners")

    groups = r.pages("elbv2:target_groups", "elbv2", "describe_target_groups", "TargetGroups")
    r.mark("elbv2:target_health", "complete")
    r.blocked_by("elbv2:target_health", "elbv2:target_groups")
    for group in groups:
        health = r.call(
            "elbv2:target_health",
            "elbv2",
            "describe_target_health",
            TargetGroupArn=group["TargetGroupArn"],
            got=len(groups) > 1,
        )
        group["targets"] = group["healthy_targets"] = None
        if health is not None:
            described = health.get("TargetHealthDescriptions") or []
            group["targets"] = [d["Target"]["Id"] for d in described]
            group["healthy_targets"] = sum(
                (d.get("TargetHealth") or {}).get("State") == "healthy" for d in described
            )

    arns = [b["LoadBalancerArn"] for b in balancers]
    arns += [x["ListenerArn"] for x in listeners] + [g["TargetGroupArn"] for g in groups]
    tags = _tag_map(r, "elbv2:tags", "elbv2", "ResourceArns", "ResourceArn", arns)
    for item, name in (
        *((b, "LoadBalancerArn") for b in balancers),
        *((x, "ListenerArn") for x in listeners),
        *((g, "TargetGroupArn") for g in groups),
    ):
        item["Tags"] = tags.get(str(item[name]))

    classic = r.pages(
        "elb:load_balancers", "elb", "describe_load_balancers", "LoadBalancerDescriptions"
    )
    names = [c["LoadBalancerName"] for c in classic]
    tags = _tag_map(r, "elb:tags", "elb", "LoadBalancerNames", "LoadBalancerName", names)
    for item in classic:
        item["Tags"] = tags.get(str(item["LoadBalancerName"]))
    return {
        "load_balancers": balancers,
        "listeners": listeners,
        "target_groups": groups,
        "classic_load_balancers": classic,
    }


def _read_groups_alarms_network(r: Reader) -> dict[str, list[dict[str, Any]]]:
    groups = r.pages(
        "autoscaling:groups", "autoscaling", "describe_auto_scaling_groups", "AutoScalingGroups"
    )
    for group in groups:
        group.setdefault("Tags", [])
    alarms = r.pages("cloudwatch:alarms", "cloudwatch", "describe_alarms", "MetricAlarms")
    for alarm in alarms:
        answer = r.call(
            "cloudwatch:tags",
            "cloudwatch",
            "list_tags_for_resource",
            ResourceARN=alarm.get("AlarmArn"),
            got=len(alarms) > 1,
        )
        alarm["Tags"] = None if answer is None else answer.get("Tags") or []
    nats = r.pages("ec2:nat_gateways", "ec2", "describe_nat_gateways", "NatGateways")
    addresses = r.pages("ec2:addresses", "ec2", "describe_addresses", "Addresses")
    return {
        "auto_scaling_groups": groups,
        "cloudwatch_alarms": alarms,
        "nat_gateways": [n for n in nats if n.get("State") != "deleted"],
        "eips": addresses,
    }


_MOST_COPIES = 500


def _read_disk_copies(r: Reader) -> dict[str, list[dict[str, Any]]]:
    """The account's own disk copies, and whether everyone may use each one.

    The permission is optional. A refusal marks this read only, so that the rest stays whole.
    """
    read = "ec2:ebs_snapshots"
    r.mark(read, "complete")
    copies: list[dict[str, Any]] = []
    try:
        account = str(r.client("sts").get_caller_identity().get("Account") or "")
        client = r.client("ec2")
        for page in client.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
            # Only the account's own: a copy of someone else is not this account's risk.
            mine = (c for c in page.get("Snapshots") or [] if c.get("OwnerId") == account)
            copies.extend(mine)
    except Exception:
        r.mark(read, "partial" if copies else "failed")
    if len(copies) > _MOST_COPIES:
        r.mark(read, "partial")
    for copy in copies[:_MOST_COPIES]:
        try:
            answer = r.client("ec2").describe_snapshot_attribute(
                SnapshotId=copy.get("SnapshotId"), Attribute="createVolumePermission"
            )
            allowed = answer.get("CreateVolumePermissions") or []
            copy["Public"] = any(p.get("Group") == "all" for p in allowed)
        except Exception:
            copy["Public"] = None
            r.mark(read, "partial")
    return {"ebs_snapshots": copies[:_MOST_COPIES]}


def _iam_tags(r: Reader, op: str, key: str, name: str) -> list[dict[str, Any]] | None:
    answer = r.call("iam:tags", "iam", op, **{key: name})
    return None if answer is None else answer.get("Tags") or []


def _read_iam(r: Reader) -> dict[str, list[dict[str, Any]]]:
    profiles = r.pages("iam:instance_profiles", "iam", "list_instance_profiles", "InstanceProfiles")
    for profile in profiles:
        # The list does not hold the tags of a profile. The single read does.
        answer = r.call(
            "iam:tags",
            "iam",
            "get_instance_profile",
            InstanceProfileName=profile["InstanceProfileName"],
        )
        profile["Tags"] = None if answer is None else answer["InstanceProfile"].get("Tags") or []
    roles: list[dict[str, Any]] = []
    listed = r.pages("iam:roles", "iam", "list_roles", "Roles")
    for item in listed:
        name = str(item["RoleName"])
        record: dict[str, Any] = {
            "RoleName": name,
            "public_trust": trust_state(name, item.get("AssumeRolePolicyDocument")),
            # Only for the check. The snapshot never holds the text of a policy.
            "trust_policy": item.get("AssumeRolePolicyDocument"),
            "Tags": _iam_tags(r, "list_role_tags", "RoleName", name),
        }
        for read_key, op, key, field in (
            ("inline_policies", "list_role_policies", "PolicyNames", None),
            ("policy_arns", "list_attached_role_policies", "AttachedPolicies", "PolicyArn"),
        ):
            before = r.coverage["iam:roles"]
            r.coverage["iam:roles"] = "complete"
            found = r.pages("iam:roles", "iam", op, key, RoleName=name, got=listed)
            worked = r.coverage["iam:roles"] == "complete"
            r.mark("iam:roles", before)
            record[read_key] = None
            if worked:
                record[read_key] = [x[field] for x in found] if field else found
        roles.append(record)
    return {"instance_profiles": profiles, "iam_roles": roles}


def read_account_services(
    session: Any, *, global_services: bool
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str], list[str]]:
    """Read the services. Returns (inventory parts, coverage, what could not be read)."""
    r = Reader(session)
    parts: dict[str, list[dict[str, Any]]] = {}
    steps: list[Callable[[Reader], dict[str, list[dict[str, Any]]]]] = [
        _read_ecs,
        _read_load_balancers,
        _read_groups_alarms_network,
        _read_disk_copies,
    ]
    if global_services:
        steps.append(_read_iam)
    for step in steps:
        parts.update(step(r))
    return parts, r.coverage, r.not_checked
