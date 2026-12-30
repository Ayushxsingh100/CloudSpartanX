"""Try every read that the scan uses, so that ``connect check`` can say which ones are refused."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Final

from cloudspartanx.aws_session import error_code

_REFUSED: Final = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"}
)
# These answers come only after AWS allowed the call: the thing that was asked for is not there.
_ABSENT: Final = frozenset(
    {
        "NoSuchPublicAccessBlockConfiguration",
        "NoSuchBucketPolicy",
        "NoSuchTagSet",
        "ServerSideEncryptionConfigurationNotFoundError",
        "ResourceNotFoundException",
    }
)


class _Probes:
    def __init__(self, session: Any, config: Any) -> None:
        self.session = session
        self.config = config
        self.refused: list[str] = []
        self.not_tested: list[str] = []

    def call(self, action: str, method: str, **kwargs: Any) -> Any:
        """The answer of one read, or None."""
        try:
            client = self.session.client(action.split(":")[0], config=self.config)
            return getattr(client, method)(**kwargs)
        except Exception as exc:
            code = error_code(exc)
            if code in _REFUSED:
                self.refused.append(action)
            elif code not in _ABSENT:
                self.not_tested.append(f"{action} ({code})")
            return None

    def listed(self, action: str, method: str, key: str, **kwargs: Any) -> list[Any]:
        return (self.call(action, method, **kwargs) or {}).get(key) or []

    def needs(
        self,
        items: list[Any],
        what: str,
        reads: tuple[tuple[str, str, Callable[[Any], dict[str, Any]]], ...],
    ) -> list[Any]:
        """Run the reads on the first item. Without an item they are not tested."""
        answers = []
        for action, method, arguments in reads:
            if not items:
                self.not_tested.append(f"{action} (no {what} exists)")
                answers.append(None)
            else:
                answers.append(self.call(action, method, **arguments(items[0])))
        return answers


def probe_reads(session: Any, config: Any) -> tuple[list[str], list[str]]:
    """Returns (refused reads, reads that could not be tested)."""
    p = _Probes(session, config)
    p.call("ec2:DescribeRegions", "describe_regions", AllRegions=True)
    for name in (
        "Vpcs",
        "Subnets",
        "RouteTables",
        "InternetGateways",
        "NatGateways",
        "Addresses",
        "Instances",
        "SecurityGroups",
        "SecurityGroupRules",
        "Volumes",
        "FlowLogs",
    ):
        method = "describe_" + "".join(f"_{c.lower()}" if c.isupper() else c for c in name)[1:]
        p.call(f"ec2:Describe{name}", method)
    p.call("rds:DescribeDBInstances", "describe_db_instances")
    p.call("rds:DescribeDBSubnetGroups", "describe_db_subnet_groups")

    buckets = p.listed("s3:ListBuckets", "list_buckets", "Buckets")
    bucket = lambda b: {"Bucket": b["Name"]}  # noqa: E731
    p.needs(
        buckets,
        "bucket",
        tuple(
            (f"s3:{op}", method, bucket)
            for op, method in (
                ("GetPublicAccessBlock", "get_public_access_block"),
                ("GetBucketPolicy", "get_bucket_policy"),
                ("GetBucketEncryption", "get_bucket_encryption"),
                ("GetBucketLogging", "get_bucket_logging"),
                ("GetBucketTagging", "get_bucket_tagging"),
            )
        ),
    )

    functions = p.listed("lambda:ListFunctions", "list_functions", "Functions")
    name_of = lambda f: {"FunctionName": f["FunctionName"]}  # noqa: E731
    p.needs(
        functions,
        "function",
        (
            ("lambda:GetFunctionUrlConfig", "get_function_url_config", name_of),
            ("lambda:GetPolicy", "get_policy", name_of),
            ("lambda:ListTags", "list_tags", lambda f: {"Resource": f["FunctionArn"]}),
        ),
    )

    keys = p.listed("kms:ListKeys", "list_keys", "Keys")
    key_of = lambda k: {"KeyId": k["KeyId"]}  # noqa: E731
    p.needs(
        keys,
        "key",
        (
            ("kms:DescribeKey", "describe_key", key_of),
            ("kms:GetKeyRotationStatus", "get_key_rotation_status", key_of),
            ("kms:ListResourceTags", "list_resource_tags", key_of),
        ),
    )

    trails = p.listed("cloudtrail:DescribeTrails", "describe_trails", "trailList")
    p.needs(
        trails,
        "trail",
        (
            ("cloudtrail:GetTrailStatus", "get_trail_status", lambda t: {"Name": t["TrailARN"]}),
            ("cloudtrail:ListTags", "list_tags", lambda t: {"ResourceIdList": [t["TrailARN"]]}),
        ),
    )

    clusters = p.listed("ecs:ListClusters", "list_clusters", "clusterArns")
    p.needs(
        clusters,
        "cluster",
        (("ecs:DescribeClusters", "describe_clusters", lambda c: {"clusters": [c]}),),
    )
    services: list[Any] = []
    for cluster in clusters:
        for arn in p.listed("ecs:ListServices", "list_services", "serviceArns", cluster=cluster):
            services.append((cluster, arn))
        if services:
            break
    if not clusters:
        p.not_tested.append("ecs:ListServices (no cluster exists)")
    p.needs(
        services,
        "service",
        (
            (
                "ecs:DescribeServices",
                "describe_services",
                lambda s: {"cluster": s[0], "services": [s[1]]},
            ),
        ),
    )
    definitions = p.listed("ecs:ListTaskDefinitions", "list_task_definitions", "taskDefinitionArns")
    p.needs(
        definitions,
        "task definition",
        (
            (
                "ecs:DescribeTaskDefinition",
                "describe_task_definition",
                lambda d: {"taskDefinition": d},
            ),
        ),
    )

    balancers = p.listed("elbv2:DescribeLoadBalancers", "describe_load_balancers", "LoadBalancers")
    listeners = p.needs(
        balancers,
        "load balancer",
        (
            (
                "elbv2:DescribeListeners",
                "describe_listeners",
                lambda b: {"LoadBalancerArn": b["LoadBalancerArn"]},
            ),
            (
                "elbv2:DescribeTags",
                "describe_tags",
                lambda b: {"ResourceArns": [b["LoadBalancerArn"]]},
            ),
        ),
    )[0]
    p.needs(
        (listeners or {}).get("Listeners") or [],
        "listener",
        (
            (
                "elbv2:DescribeRules",
                "describe_rules",
                lambda x: {"ListenerArn": x["ListenerArn"]},
            ),
        ),
    )
    groups = p.listed("elbv2:DescribeTargetGroups", "describe_target_groups", "TargetGroups")
    p.needs(
        groups,
        "target group",
        (
            (
                "elbv2:DescribeTargetHealth",
                "describe_target_health",
                lambda g: {"TargetGroupArn": g["TargetGroupArn"]},
            ),
        ),
    )
    classic = p.listed(
        "elb:DescribeLoadBalancers", "describe_load_balancers", "LoadBalancerDescriptions"
    )
    p.needs(
        classic,
        "classic load balancer",
        (
            (
                "elb:DescribeTags",
                "describe_tags",
                lambda c: {"LoadBalancerNames": [c["LoadBalancerName"]]},
            ),
        ),
    )
    p.call("autoscaling:DescribeAutoScalingGroups", "describe_auto_scaling_groups")
    alarms = p.listed("cloudwatch:DescribeAlarms", "describe_alarms", "MetricAlarms")
    p.needs(
        alarms,
        "alarm",
        (
            (
                "cloudwatch:ListTagsForResource",
                "list_tags_for_resource",
                lambda a: {"ResourceARN": a["AlarmArn"]},
            ),
        ),
    )

    policies = p.listed("iam:ListPolicies", "list_policies", "Policies", Scope="Local")
    p.needs(
        policies,
        "policy",
        (
            (
                "iam:GetPolicyVersion",
                "get_policy_version",
                lambda x: {"PolicyArn": x["Arn"], "VersionId": x["DefaultVersionId"]},
            ),
        ),
    )
    for action, method, key, kind, inline, get in (
        ("iam:ListRoles", "list_roles", "Roles", "Role", "Role", "Role"),
        ("iam:ListUsers", "list_users", "Users", "User", "User", "User"),
        ("iam:ListGroups", "list_groups", "Groups", "Group", "Group", "Group"),
    ):
        owners = p.listed(action, method, key)
        owner_args = lambda o, k=f"{kind}Name": {k: o[k]}  # noqa: E731
        low = kind.lower()
        listed = p.needs(
            owners,
            low,
            ((f"iam:List{inline}Policies", f"list_{low}_policies", owner_args),),
        )[0]
        if kind == "Role":
            p.needs(
                owners,
                low,
                (
                    ("iam:ListAttachedRolePolicies", "list_attached_role_policies", owner_args),
                    ("iam:ListRoleTags", "list_role_tags", owner_args),
                ),
            )
        # An inline policy may belong to another owner than the first one.
        owner, names = (
            (owners[0], (listed or {}).get("PolicyNames") or []) if owners else (None, [])
        )
        for other in owners[1:]:
            if names or listed is None:
                break
            answer = p.call(
                f"iam:List{inline}Policies", f"list_{low}_policies", **owner_args(other)
            )
            owner, names = other, (answer or {}).get("PolicyNames") or []
        p.needs(
            [(owner, names[0])] if names else [],
            f"inline policy of a {low}",
            (
                (
                    f"iam:Get{get}Policy",
                    f"get_{low}_policy",
                    lambda pair, k=f"{kind}Name": {k: pair[0][k], "PolicyName": pair[1]},
                ),
            ),
        )
    profiles = p.listed("iam:ListInstanceProfiles", "list_instance_profiles", "InstanceProfiles")
    p.needs(
        profiles,
        "instance profile",
        (
            (
                "iam:GetInstanceProfile",
                "get_instance_profile",
                lambda x: {"InstanceProfileName": x["InstanceProfileName"]},
            ),
        ),
    )
    return sorted(set(p.refused)), sorted(set(p.not_tested))
