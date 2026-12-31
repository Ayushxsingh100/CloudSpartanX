"""Read-only AWS session helper with a before-call allowlist guard.

The guard refuses every AWS API operation not listed in ``READ_ONLY_OPERATIONS``
before the call leaves the client.
"""

from __future__ import annotations

import re
from typing import Any, Final

import boto3
from botocore.config import Config

# Exact read-only operations used by scan_aws and account identification.
READ_ONLY_OPERATIONS: Final[frozenset[str]] = frozenset(
    {
        "sts:GetCallerIdentity",
        "ec2:DescribeRegions",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeNatGateways",
        "ec2:DescribeAddresses",
        "ec2:DescribeInstances",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeVolumes",
        "ec2:DescribeFlowLogs",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSubnetGroups",
        "s3:ListBuckets",
        "s3:GetPublicAccessBlock",
        "s3:GetBucketPolicy",
        "s3:GetBucketEncryption",
        "s3:GetBucketLogging",
        "lambda:ListFunctions",
        "lambda:GetFunctionUrlConfig",
        "lambda:GetPolicy",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "ecs:ListClusters",
        "ecs:ListServices",
        "ecs:DescribeServices",
        "ecs:DescribeTaskDefinition",
        "elbv2:DescribeLoadBalancers",
        "elbv2:DescribeListeners",
        "elbv2:DescribeTargetGroups",
        "elbv2:DescribeTargetHealth",
        "elb:DescribeLoadBalancers",
        "autoscaling:DescribeAutoScalingGroups",
        "cloudwatch:DescribeAlarms",
        "iam:ListPolicies",
        "iam:GetPolicyVersion",
        "iam:ListRoles",
        "iam:ListUsers",
        "iam:ListGroups",
        "iam:ListRolePolicies",
        "iam:ListUserPolicies",
        "iam:ListGroupPolicies",
        "iam:GetRolePolicy",
        "iam:GetUserPolicy",
        "iam:GetGroupPolicy",
        "iam:ListInstanceProfiles",
        "iam:ListAttachedRolePolicies",
        "iam:ListRoleTags",
        "iam:GetInstanceProfile",
        "ecs:DescribeClusters",
        "ecs:ListTaskDefinitions",
        "elbv2:DescribeRules",
        "elbv2:DescribeTags",
        "elb:DescribeTags",
        "cloudwatch:ListTagsForResource",
        "lambda:ListTags",
        "kms:ListResourceTags",
        "cloudtrail:ListTags",
        "s3:GetBucketTagging",
    }
)

# Read-only calls with a permission of their own that is not part of the scan role. Without it,
# only the check for public disk copies is "not checked"; see docs/AWS_SETUP.md.
OPTIONAL_READ_OPERATIONS: Final[frozenset[str]] = frozenset(
    {"ec2:DescribeSnapshots", "ec2:DescribeSnapshotAttribute"}
)

# Calls that the AWS login itself makes for role, web identity and SSO profiles. They only hand
# out temporary credentials and are not part of the scan.
LOGIN_OPERATIONS: Final[frozenset[str]] = frozenset(
    {
        "sts:AssumeRole",
        "sts:AssumeRoleWithWebIdentity",
        "sso:GetRoleCredentials",
        "sso-oidc:CreateToken",
    }
)

# Some calls need a permission with another name than the call.
_IAM_ACTION_NAMES: Final = {
    "s3:ListBuckets": "s3:ListAllMyBuckets",
    "s3:GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketEncryption": "s3:GetEncryptionConfiguration",
}
# Both kinds of load balancer use one permission prefix.
_IAM_SERVICE_NAMES: Final = {"elbv2": "elasticloadbalancing", "elb": "elasticloadbalancing"}


def iam_action(operation: str) -> str:
    """The IAM permission that one call needs."""
    named = _IAM_ACTION_NAMES.get(operation, operation)
    service, name = named.split(":", 1)
    return f"{_IAM_SERVICE_NAMES.get(service, service)}:{name}"


READ_ONLY_IAM_ACTIONS: Final[frozenset[str]] = frozenset(map(iam_action, READ_ONLY_OPERATIONS))
_ACCOUNT_IN_ARN: Final = re.compile(r"(arn:aws[\w-]*:[\w-]*:[\w-]*:)\d{8}(\d{4})(?=:)")


def mask_accounts(text: str) -> str:
    """Hide the account number in every ARN, except its last 4 digits."""
    return _ACCOUNT_IN_ARN.sub(r"\1********\2", text)


def error_code(exc: BaseException) -> str:
    """A short word for a failed call. Never the message, which may hold names or secrets."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = str(response.get("Error", {}).get("Code") or "")
        if re.fullmatch(r"[A-Za-z0-9._-]{1,80}", code):
            return code
    return type(exc).__name__


class ReadOnlyViolationError(Exception):
    """Raised when code tries to call an AWS operation not in READ_ONLY_OPERATIONS."""


def _guard_handler(model: Any, **_kwargs: Any) -> None:
    service = getattr(getattr(model, "service_model", None), "service_name", "")
    op_name = getattr(model, "name", "")
    action = f"{service}:{op_name}"
    allowed = READ_ONLY_OPERATIONS | OPTIONAL_READ_OPERATIONS | LOGIN_OPERATIONS
    if action not in allowed:
        raise ReadOnlyViolationError(f"blocked non-read-only AWS call: {action}")


def allow_state_object(session: boto3.Session, bucket: str, key: str) -> None:
    """Let the guarded ``session`` read one S3 object, the Terraform state, and no other."""

    def only_this_object(params: dict[str, Any], **_kwargs: Any) -> None:
        if (params.get("Bucket"), params.get("Key")) != (bucket, key):
            raise ReadOnlyViolationError("blocked reading an S3 object other than the state file")

    def guard(model: Any, **kwargs: Any) -> None:
        if (model.service_model.service_name, model.name) != ("s3", "GetObject"):
            _guard_handler(model, **kwargs)

    install_read_only_guard(session)
    session.events.register("before-parameter-build.s3.GetObject", only_this_object)
    session.events.unregister("before-call.*.*", _guard_handler)
    session.events.register("before-call.*.*", guard)


def install_read_only_guard(session: boto3.Session) -> None:
    """Attach the read-only allowlist guard to ``session`` before any client is created."""
    if getattr(session, "_csx_read_only_guard", False):
        return
    session.events.register("before-call.*.*", _guard_handler)
    session._csx_read_only_guard = True  # type: ignore[attr-defined]


def has_read_only_guard(session: boto3.Session) -> bool:
    return bool(getattr(session, "_csx_read_only_guard", False))


def create_read_only_session(
    *,
    profile: str | None = None,
    region: str | None = None,
) -> boto3.Session:
    """Create a boto3 Session using local AWS config and install the read-only guard."""
    kwargs: dict[str, Any] = {}
    if profile:
        kwargs["profile_name"] = profile
    if region:
        kwargs["region_name"] = region
    session = boto3.Session(**kwargs)
    install_read_only_guard(session)
    return session


_BILL_CALL: Final = "ce:GetCostAndUsage"


def _bill_guard(model: Any, **_kwargs: Any) -> None:
    action = f"{model.service_model.service_name}:{model.name}"
    if action != _BILL_CALL and action not in LOGIN_OPERATIONS:
        raise ReadOnlyViolationError(f"blocked: only {_BILL_CALL} is allowed here, not {action}")


def create_cost_explorer_session(
    *,
    profile: str | None = None,
    region: str | None = None,
) -> boto3.Session:
    """A session for ``money bill`` alone: one call, and no repeat, because AWS charges for it."""
    kwargs: dict[str, Any] = {}
    if profile:
        kwargs["profile_name"] = profile
    if region:
        kwargs["region_name"] = region
    session = boto3.Session(**kwargs)
    session.events.register("before-call.*.*", _bill_guard)
    session._session.set_default_client_config(Config(retries={"total_max_attempts": 1}))
    return session


def account_last4_and_region(session: boto3.Session) -> tuple[str, str]:
    """Return only the last 4 digits of the AWS account ID and the region."""
    install_read_only_guard(session)
    sts = session.client("sts")
    ident = sts.get_caller_identity()
    account = str(ident.get("Account", ""))
    last4 = account[-4:] if len(account) >= 4 else "????"
    region = session.region_name or "unknown"
    return last4, region
