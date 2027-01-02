"""Strict allowlist validator and safe YAML loader for Phase 9 guard policies."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any, Final
from zoneinfo import ZoneInfo

ALLOWED_POLICY_FIELDS: Final[frozenset[str]] = frozenset(
    {"name", "resource", "filters", "description", "clouds"}
)
FORBIDDEN_POLICY_FIELDS: Final[frozenset[str]] = frozenset({"actions", "mode", "vars", "query"})
ALLOWED_RESOURCES: Final[frozenset[str]] = frozenset(
    {"aws.ec2", "aws.security-group", "aws.rds", "aws.ebs", "aws.s3"}
)
ALLOWED_OPS: Final[frozenset[str]] = frozenset(
    {
        "equal",
        "eq",
        "not-equal",
        "ne",
        "greater-than",
        "gt",
        "greater-than-or-equal",
        "gte",
        "less-than",
        "lt",
        "less-than-or-equal",
        "lte",
        "in",
        "not-in",
        "regex",
        "glob",
        "absent",
        "present",
    }
)
# Filters about time, tags and regions. Each lists the other keys it takes.
_EXTRA_FILTERS: Final[dict[str, frozenset[str]]] = {
    "runs-at-night": frozenset({"timezone", "start", "end"}),
    "runs-on-weekend": frozenset({"timezone"}),
    "missing-tag": frozenset({"tag"}),
    "expired-tag": frozenset({"tag"}),
    "outside-regions": frozenset({"regions"}),
    "not-production": frozenset(),
}
ALLOWED_FILTER_TYPES: Final[frozenset[str]] = frozenset(
    {"value", "instance-age", "ingress", *_EXTRA_FILTERS}
)
ALLOWED_RESOURCE_FIELDS: Final[dict[str, frozenset[str]]] = {
    "aws.ec2": frozenset(
        {
            "InstanceId",
            "InstanceType",
            "State",
            "LaunchTime",
            "Name",
            "VpcId",
            "SubnetId",
            "Tags",
            "Region",
        }
    ),
    "aws.security-group": frozenset({"GroupId", "GroupName", "VpcId", "IpPermissions"}),
    "aws.rds": frozenset(
        {
            "DBInstanceIdentifier",
            "Engine",
            "PubliclyAccessible",
            "StorageEncrypted",
            "BackupRetentionPeriod",
            "DeletionProtection",
            "Tags",
            "Region",
        }
    ),
    "aws.ebs": frozenset(
        {"VolumeId", "Size", "VolumeType", "Encrypted", "State", "Attachments", "Tags", "Region"}
    ),
    "aws.s3": frozenset({"Name", "public_access_blocked", "default_encryption", "access_logging"}),
}

_ORDER_OPS: Final[frozenset[str]] = frozenset(
    {
        "greater-than",
        "gt",
        "greater-than-or-equal",
        "gte",
        "less-than",
        "lt",
        "less-than-or-equal",
        "lte",
    }
)

MAX_NESTING_DEPTH: Final = 4
# The field that names one resource.
ID_FIELDS: Final[dict[str, str]] = {
    "aws.ec2": "InstanceId",
    "aws.security-group": "GroupId",
    "aws.rds": "DBInstanceIdentifier",
    "aws.ebs": "VolumeId",
    "aws.s3": "Name",
}
MAX_REGEX_LEN: Final = 128
MAX_POLICY_BYTES: Final = 1_000_000

# Reject nested quantifiers that can trigger catastrophic backtracking (ReDoS).
_REDOS_RE: Final = re.compile(r"\([^)]*[+*][^)]*\)[+*]|\{[0-9,]+\}\+|\+\+")


class PolicyRejectedError(ValueError):
    """Raised when a guard policy violates the strict allowlist."""


def load_policy_yaml(text: str) -> dict[str, Any]:
    """Safely load a single guard policy YAML without aliases or duplicate keys."""
    if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
        raise PolicyRejectedError("policy exceeds 1 MB limit")
    # Imported lazily so the API container (which handles JSON only) does not need PyYAML.
    import yaml

    class _StrictSafeLoader(yaml.SafeLoader):
        pass

    def _no_duplicates_constructor(
        loader: _StrictSafeLoader, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise PolicyRejectedError(f"duplicate YAML key: {key}")
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    _StrictSafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _no_duplicates_constructor,
    )

    def _compose_node_no_alias(self: _StrictSafeLoader, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise PolicyRejectedError("YAML aliases are not allowed")
        return yaml.SafeLoader.compose_node(self, parent, index)

    _StrictSafeLoader.compose_node = _compose_node_no_alias  # type: ignore[method-assign]

    data = yaml.load(text, Loader=_StrictSafeLoader)  # noqa: S506
    if not isinstance(data, dict):
        raise PolicyRejectedError("policy must be a YAML mapping")
    return data


def policy_hash(policy: dict[str, Any]) -> str:
    """Return a stable SHA-256 hash of a normalized policy dict."""
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _check_regex(pattern: Any) -> None:
    if not isinstance(pattern, str):
        raise PolicyRejectedError("regex pattern must be a string")
    if len(pattern) > MAX_REGEX_LEN:
        raise PolicyRejectedError(f"regex exceeds {MAX_REGEX_LEN} characters")
    if _REDOS_RE.search(pattern):
        raise PolicyRejectedError("regex rejected: potential catastrophic backtracking")
    # Look at the shape only: escaped characters and character sets count as one letter.
    if re.search(r"\\[1-9]|\(\?", pattern):
        raise PolicyRejectedError("regex rejected: back references and (?...) are not allowed")
    shape = re.sub(r"\[\^?\]?[^\]]*\]", "x", re.sub(r"\\.", "x", pattern))
    if re.search(r"\)[*+{]", shape) or len(re.findall(r"[*+]|\{\d*,\d*\}", shape)) > 2:
        raise PolicyRejectedError("regex rejected: potential catastrophic backtracking")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise PolicyRejectedError(f"invalid regex: {exc}") from exc


def _validate_extra(flt: dict[str, Any], resource: str, fields_used: set[str]) -> None:
    ftype = str(flt["type"])
    extra = set(flt) - _EXTRA_FILTERS[ftype] - {"type"}
    missing = _EXTRA_FILTERS[ftype] - set(flt)
    if extra or missing:
        raise PolicyRejectedError(f"wrong fields in {ftype}: {sorted(extra | missing)}")
    if ftype in ("runs-at-night", "runs-on-weekend"):
        if resource != "aws.ec2":
            raise PolicyRejectedError(f"{ftype} is only allowed on aws.ec2")
        try:
            ZoneInfo(str(flt["timezone"]))
        except (KeyError, ValueError, OSError) as exc:
            raise PolicyRejectedError("unknown time zone") from exc
        if ftype == "runs-at-night" and not all(
            isinstance(flt[k], int) and 0 <= flt[k] <= 23 for k in ("start", "end")
        ):
            raise PolicyRejectedError("night starts and ends at a whole hour from 0 to 23")
        fields_used.add("State")
        return
    field_name = "Region" if ftype == "outside-regions" else "Tags"
    if field_name not in ALLOWED_RESOURCE_FIELDS[resource]:
        raise PolicyRejectedError(f"{ftype} is not allowed on {resource}")
    if ftype == "outside-regions" and not (
        isinstance(flt["regions"], list)
        and flt["regions"]
        and all(isinstance(r, str) and r for r in flt["regions"])
    ):
        raise PolicyRejectedError("outside-regions needs a list of regions")
    if ftype in ("missing-tag", "expired-tag") and not (
        isinstance(flt["tag"], str) and 0 < len(flt["tag"]) <= 128
    ):
        raise PolicyRejectedError(f"{ftype} needs a tag name")
    fields_used.add(field_name)


def _validate_filter(
    flt: Any,
    resource: str,
    *,
    depth: int,
    fields_used: set[str],
) -> None:
    if depth > MAX_NESTING_DEPTH:
        raise PolicyRejectedError(f"filter nesting exceeds max depth {MAX_NESTING_DEPTH}")
    if not isinstance(flt, dict):
        raise PolicyRejectedError("each filter must be a mapping")

    # Logical combinators: and / or / not
    bool_keys = [k for k in flt if k in ("and", "or", "not")]
    if bool_keys:
        if len(flt) != 1:
            raise PolicyRejectedError("logical combinator must be the sole key in its block")
        key = bool_keys[0]
        children = flt[key]
        if not isinstance(children, list) or not children:
            raise PolicyRejectedError(f"{key} must contain a non-empty list of filters")
        for child in children:
            _validate_filter(child, resource, depth=depth + 1, fields_used=fields_used)
        return

    if "value_from" in flt:
        raise PolicyRejectedError("value_from is forbidden")

    ftype = flt.get("type")
    if ftype is not None:
        if ftype not in ALLOWED_FILTER_TYPES:
            raise PolicyRejectedError(f"filter type not allowed: {ftype}")
        if ftype in _EXTRA_FILTERS:
            _validate_extra(flt, resource, fields_used)
            return
        if ftype == "instance-age":
            if resource != "aws.ec2":
                raise PolicyRejectedError("instance-age is only allowed on aws.ec2")
            allowed_keys = {"type", "hours", "days", "op"}
            extra = set(flt) - allowed_keys
            if extra:
                raise PolicyRejectedError(f"unknown fields in instance-age: {sorted(extra)}")
            op = str(flt.get("op", "gt"))
            if op not in ("gt", "gte", "lt", "lte", "eq"):
                raise PolicyRejectedError(f"operator not allowed: {op}")
            limits = [flt[k] for k in ("hours", "days") if k in flt]
            if len(limits) != 1 or not _is_number(limits[0]) or limits[0] <= 0:
                raise PolicyRejectedError("instance-age needs exactly one limit: hours or days")
            fields_used.add("LaunchTime")
            return
        if ftype == "ingress":
            if resource != "aws.security-group":
                raise PolicyRejectedError("ingress filter is only allowed on aws.security-group")
            allowed_keys = {"type", "Ports", "Cidr", "CidrV6"}
            extra = set(flt) - allowed_keys
            if extra:
                raise PolicyRejectedError(f"unknown fields in ingress: {sorted(extra)}")
            ports = flt.get("Ports", [])
            if not isinstance(ports, list) or not all(
                isinstance(p, int) and not isinstance(p, bool) and 0 <= p <= 65535 for p in ports
            ):
                raise PolicyRejectedError("Ports must be a list of port numbers")
            for name, version in (("Cidr", 4), ("CidrV6", 6)):
                if name not in flt:
                    continue
                try:
                    net = ipaddress.ip_network(str(flt[name]))
                except ValueError as exc:
                    raise PolicyRejectedError(f"{name} is not a network range") from exc
                if net.version != version:
                    raise PolicyRejectedError(f"{name} must be an IPv{version} range")
            fields_used.add("IpPermissions")
            return

    # Value filter
    if "key" in flt:
        allowed_keys = {"type", "key", "value", "op"}
        extra = set(flt) - allowed_keys
        if extra:
            raise PolicyRejectedError(f"unknown fields in value filter: {sorted(extra)}")
        field_name = str(flt["key"])
        if field_name not in ALLOWED_RESOURCE_FIELDS[resource]:
            raise PolicyRejectedError(f"field not allowed for {resource}: {field_name}")
        op = str(flt.get("op", "equal"))
        if op not in ALLOWED_OPS:
            raise PolicyRejectedError(f"operator not allowed: {op}")
        wanted = flt.get("value")
        if op not in ("absent", "present") and wanted is None:
            raise PolicyRejectedError("a value filter needs a value")
        if op in ("in", "not-in") and (not isinstance(wanted, list) or not wanted):
            raise PolicyRejectedError(f"{op} needs a list of values")
        if op in _ORDER_OPS and not _is_number(wanted):
            raise PolicyRejectedError(f"{op} needs a number")
        if op == "regex":
            _check_regex(wanted)
        fields_used.add(field_name)
        return

    # Shorthand field: value filter (e.g. StorageEncrypted: false)
    if len(flt) == 1:
        field_name, _val = next(iter(flt.items()))
        if field_name not in ALLOWED_RESOURCE_FIELDS[resource]:
            raise PolicyRejectedError(f"field or filter not allowed for {resource}: {field_name}")
        fields_used.add(str(field_name))
        return

    raise PolicyRejectedError(f"unrecognized filter shape: {sorted(flt.keys())}")


def validate_policy(policy: dict[str, Any]) -> list[str]:
    """Validate ``policy`` against the strict allowlist.

    Returns the sorted list of resource fields referenced by the policy (including inside ``not``).
    """
    if not isinstance(policy, dict):
        raise PolicyRejectedError("policy must be a mapping")
    forbidden = set(policy) & FORBIDDEN_POLICY_FIELDS
    if forbidden:
        raise PolicyRejectedError(f"forbidden policy field(s): {sorted(forbidden)}")
    unknown = set(policy) - ALLOWED_POLICY_FIELDS
    if unknown:
        raise PolicyRejectedError(f"unknown policy field(s): {sorted(unknown)}")
    name = policy.get("name")
    if not isinstance(name, str) or not name.strip():
        raise PolicyRejectedError("policy name is required")
    resource = policy.get("resource")
    if resource not in ALLOWED_RESOURCES:
        raise PolicyRejectedError(f"resource not allowed: {resource}")
    clouds = policy.get("clouds")
    if "clouds" in policy and not (
        isinstance(clouds, list) and clouds and set(map(str, clouds)) <= {"aws", "azure", "gcp"}
    ):
        raise PolicyRejectedError("clouds is a list of aws, azure and gcp")
    filters = policy.get("filters")
    if not isinstance(filters, list) or not filters:
        raise PolicyRejectedError("policy must have a non-empty filters list")

    fields_used: set[str] = set()
    for flt in filters:
        _validate_filter(flt, str(resource), depth=1, fields_used=fields_used)
    return sorted(fields_used)


def partition_missing_fields(
    resources: list[dict[str, Any]],
    required_fields: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split resources into (checkable, not_checked) based on presence of required fields.

    Runs on our side BEFORE evaluation so a missing field is NEVER treated as clean
    (even inside a ``not`` filter).
    """
    checkable: list[dict[str, Any]] = []
    not_checked: list[dict[str, Any]] = []
    for res in resources:
        missing = [f for f in required_fields if f not in res or res[f] is None]
        if missing:
            not_checked.append({"resource": res, "missing_fields": missing})
        else:
            checkable.append(res)
    return checkable, not_checked
