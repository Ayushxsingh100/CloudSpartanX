"""Compare a Terraform state file with a snapshot, read-only (Phase 12D).

A state file can hold passwords. Only the few fields in ``_FIELDS`` are taken from it, and a finding
names the changed fields and never their values.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from cloudspartanx.drift import DriftItem, detect_drift
from cloudspartanx.state_map import StateFileError, _extract_aws_id, _format_address

STATE_READ: Final = "terraform:state"
RULE_CHANGED: Final = "DRIFT_CHANGED_OUTSIDE_TERRAFORM"
RULE_MISSING: Final = "DRIFT_MISSING_IN_AWS"
RULE_UNMANAGED: Final = "DRIFT_NOT_IN_TERRAFORM"
_SERIOUS: Final = frozenset(
    {"rules", "publicly_accessible", "public_access_blocked", "storage_encrypted", "encrypted"}
)


def _same(value: Any) -> Any:
    return value


def _ids(value: Any) -> Any:
    return sorted(str(v) for v in value) if isinstance(value, list) else None


def _last(value: Any) -> Any:
    return str(value).rsplit("/", 1)[-1] if value else None


def _one(value: Any) -> Any:
    return [str(value)] if value else None


@dataclass(frozen=True)
class _Kind:
    read: str
    service: str
    resource_type: str
    fields: dict[str, tuple[str, Callable[[Any], Any]]]  # snapshot field -> (state field, change)
    id_field: str = ""


_FIELDS: Final[dict[str, _Kind]] = {
    "aws_vpc": _Kind("ec2:vpcs", "ec2", "vpc", {"cidr_block": ("cidr_block", _same)}),
    "aws_subnet": _Kind(
        "ec2:subnets",
        "ec2",
        "subnet",
        {
            n: (n, _same)
            for n in ("vpc_id", "cidr_block", "availability_zone", "map_public_ip_on_launch")
        },
    ),
    "aws_route_table": _Kind(
        "ec2:route_tables", "ec2", "route_table", {"vpc_id": ("vpc_id", _same)}
    ),
    "aws_internet_gateway": _Kind(
        "ec2:internet_gateways", "ec2", "internet_gateway", {"vpc_ids": ("vpc_id", _one)}
    ),
    "aws_instance": _Kind(
        "ec2:instances",
        "ec2",
        "instance",
        {
            "instance_type": ("instance_type", _same),
            "subnet_id": ("subnet_id", _same),
            "instance_profile": ("iam_instance_profile", _last),
            "security_group_ids": ("vpc_security_group_ids", _ids),
        },
    ),
    "aws_security_group": _Kind(
        "ec2:security_groups", "ec2", "security_group", {"vpc_id": ("vpc_id", _same)}
    ),
    "aws_ebs_volume": _Kind(
        "ec2:volumes",
        "ec2",
        "volume",
        {
            "size": ("size", _same),
            "volume_type": ("type", _same),
            "encrypted": ("encrypted", _same),
        },
    ),
    "aws_db_instance": _Kind(
        "rds:db_instances",
        "rds",
        "db_instance",
        {
            **{
                n: (n, _same)
                for n in (
                    "engine",
                    "publicly_accessible",
                    "storage_encrypted",
                    "backup_retention_period",
                    "deletion_protection",
                )
            },
            "db_subnet_group": ("db_subnet_group_name", _same),
            "security_group_ids": ("vpc_security_group_ids", _ids),
        },
        id_field="identifier",
    ),
    "aws_db_subnet_group": _Kind(
        "rds:db_subnet_groups",
        "rds",
        "db_subnet_group",
        {"subnet_ids": ("subnet_ids", _ids)},
        id_field="name",
    ),
    "aws_s3_bucket": _Kind("s3:buckets", "s3", "bucket", {}, id_field="bucket"),
    "aws_lambda_function": _Kind(
        "lambda:functions",
        "lambda",
        "function",
        {"runtime": ("runtime", _same), "iam_role": ("role", _last)},
        id_field="function_name",
    ),
    "aws_kms_key": _Kind(
        "kms:keys",
        "kms",
        "key",
        {"rotation_enabled": ("enable_key_rotation", _same)},
        id_field="key_id",
    ),
    "aws_cloudtrail": _Kind(
        "cloudtrail:trails",
        "cloudtrail",
        "trail",
        {
            "is_multi_region_trail": ("is_multi_region_trail", _same),
            "is_logging": ("enable_logging", _same),
        },
        id_field="name",
    ),
}
_RULE_TYPES: Final = {
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "aws_vpc_security_group_egress_rule",
}
_BLOCK_FLAGS: Final = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)


@dataclass
class DriftReport:
    items: list[DriftItem] = field(default_factory=list)
    not_compared: dict[str, int] = field(default_factory=dict)  # resource type -> how many
    reads: dict[str, str] = field(default_factory=dict)  # AWS ID -> the read that shows it
    matched: bool = True  # False: this state file does not belong to the snapshot

    @property
    def drifted(self) -> list[DriftItem]:
        return [i for i in self.items if i.status in ("changed_outside_tf", "missing_in_aws")]

    def with_status(self, status: str) -> list[DriftItem]:
        return [i for i in self.items if i.status == status]


def _load(path: Path) -> list[tuple[str, str, dict[str, Any]]]:
    """(address, type, attributes) of everything that Terraform manages."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise StateFileError("cannot read the Terraform state file") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("resources"), list):
        raise StateFileError("this is not a Terraform state file")
    return [
        (_format_address(res, inst.get("index_key")), str(res.get("type")), inst["attributes"])
        for res in doc["resources"]
        if isinstance(res, dict) and res.get("mode", "managed") == "managed"
        for inst in res.get("instances") or []
        if isinstance(inst, dict) and isinstance(inst.get("attributes"), dict)
    ]


def _rule(egress: bool, protocol: Any, low: Any, high: Any, source: str) -> str:
    """One comparable text for one rule and one source."""
    proto = {"6": "tcp", "17": "udp", "1": "icmp", "all": "-1"}.get(str(protocol), str(protocol))
    if proto == "-1":
        low = high = None
    return "|".join(("out" if egress else "in", proto, str(low), str(high), source))


def _state_rules(rtype: str, attrs: dict[str, Any]) -> tuple[str, set[str]] | None:
    """(group ID, rules) of a resource that holds rules. None: a value is missing."""
    if rtype == "aws_security_group":
        group = attrs.get("id")
        blocks = []
        for egress, name in ((False, "ingress"), (True, "egress")):
            if not isinstance(attrs.get(name), list):
                return None
            blocks += [(egress, b) for b in attrs[name]]
    elif rtype == "aws_security_group_rule":
        group = attrs.get("security_group_id")
        other = attrs.get("source_security_group_id")
        blocks = [
            (attrs.get("type") == "egress", {**attrs, "security_groups": [other] if other else []})
        ]
    else:
        group = attrs.get("security_group_id")
        source = {
            "cidr_blocks": [attrs["cidr_ipv4"]] if attrs.get("cidr_ipv4") else [],
            "ipv6_cidr_blocks": [attrs["cidr_ipv6"]] if attrs.get("cidr_ipv6") else [],
            "security_groups": (
                [attrs["referenced_security_group_id"]]
                if attrs.get("referenced_security_group_id")
                else []
            ),
            "prefix_list_ids": [attrs["prefix_list_id"]] if attrs.get("prefix_list_id") else [],
            "protocol": attrs.get("ip_protocol"),
        }
        blocks = [(rtype.endswith("egress_rule"), {**attrs, **source})]
    if not group:
        return None
    rules: set[str] = set()
    for egress, block in blocks:
        sources = [
            *(block.get("cidr_blocks") or []),
            *(str(c).lower() for c in block.get("ipv6_cidr_blocks") or []),
            *(str(g).rsplit("/", 1)[-1] for g in block.get("security_groups") or []),
            *(block.get("prefix_list_ids") or []),
            *([group] if block.get("self") is True else []),
        ]
        for source_id in sources:
            rules.add(
                _rule(
                    egress,
                    block.get("protocol"),
                    block.get("from_port"),
                    block.get("to_port"),
                    str(source_id),
                )
            )
    return str(group), rules


def _with_rules(snapshot: dict[str, Any]) -> dict[str, Any]:
    """A copy of the snapshot in which a security group knows its rules."""
    complete = snapshot["coverage"].get("ec2:security_group_rules") == "complete"
    by_group: dict[str, set[str]] = {}
    for res in snapshot["resources"]:
        if res.get("resource_type") != "security_group_rule":
            continue
        a = res["attributes"]
        source = (
            a.get("cidr_ipv4")
            or str(a.get("cidr_ipv6") or "").lower()
            or a.get("referenced_group_id")
            or a.get("prefix_list_id")
            or "unknown"
        )
        by_group.setdefault(str(a.get("group_id")), set()).add(
            _rule(
                bool(a.get("is_egress")),
                a.get("ip_protocol"),
                a.get("from_port"),
                a.get("to_port"),
                str(source),
            )
        )
    resources = []
    for res in snapshot["resources"]:
        if res.get("resource_type") == "security_group_rule":
            continue  # judged as a part of its group
        if res.get("resource_type") == "security_group":
            rules = sorted(by_group.get(str(res["aws_id"]), set())) if complete else None
            res = {**res, "attributes": {**res["attributes"], "rules": rules}}
        resources.append(res)
    return {**snapshot, "resources": resources}


def _elsewhere(attrs: dict[str, Any], snapshot: dict[str, Any]) -> bool:
    """Whether the ARN names another region or another account than the snapshot."""
    parts = str(attrs.get("arn") or "").split(":")
    if len(parts) < 6:
        return False
    region, account = parts[3], parts[4]
    return bool(region and region != snapshot["region"]) or bool(
        account and account[-4:] != snapshot["account_last4"]
    )


def find_drift(snapshot: dict[str, Any], state_path: Path) -> DriftReport:
    if snapshot.get("cloud", "aws") != "aws":
        raise ValueError("drift reads AWS only; an Azure snapshot is not compared")
    entries = _load(state_path)
    snap = _with_rules(snapshot)
    report = DriftReport()
    skipped: Counter[str] = Counter()
    state_by_id: dict[str, dict[str, Any]] = {}
    group_rules: dict[str, set[str]] = {}
    unknown_groups: set[str] = set()
    public_blocks: dict[str, bool] = {}
    foreign: list[DriftItem] = []
    for address, rtype, attrs in entries:
        if rtype in _RULE_TYPES or rtype == "aws_security_group":
            rules = _state_rules(rtype, attrs)
            if rules is not None:
                group_rules.setdefault(rules[0], set()).update(rules[1])
            else:
                unknown_groups.add(str(attrs.get("security_group_id") or attrs.get("id")))
        if rtype in _RULE_TYPES:
            continue
        if rtype == "aws_s3_bucket_public_access_block":
            if all(isinstance(attrs.get(f), bool) for f in _BLOCK_FLAGS):
                public_blocks[str(attrs.get("bucket"))] = all(attrs[f] for f in _BLOCK_FLAGS)
            continue
        kind = _FIELDS.get(rtype)
        if kind is None:
            skipped[rtype] += 1
            continue
        aws_id = str((attrs.get(kind.id_field) if kind.id_field else "") or "")
        aws_id = aws_id or _extract_aws_id(rtype, attrs)
        if not aws_id:
            skipped[rtype] += 1
            continue
        if _elsewhere(attrs, snapshot):
            foreign.append(
                DriftItem("unknown", address, aws_id, reason="in another account or region")
            )
            continue
        expected = {
            name: change(attrs[source])
            for name, (source, change) in kind.fields.items()
            if source in attrs
        }
        state_by_id[aws_id] = {"address": address, "read": kind.read, "attributes": expected}
    for aws_id, entry in state_by_id.items():
        if entry["read"] == "ec2:security_groups" and aws_id not in unknown_groups:
            entry["attributes"]["rules"] = sorted(group_rules.get(aws_id, set()))
        if entry["read"] == "s3:buckets" and aws_id in public_blocks:
            entry["attributes"]["public_access_blocked"] = public_blocks[aws_id]

    present = {str(r["aws_id"]) for r in snap["resources"]}
    if state_by_id and not present & set(state_by_id):
        # Not one match: this is much more likely the wrong state file than a deleted account.
        reason = "nothing in this state file is in the snapshot"
        report.matched = False
        report.items = [
            DriftItem("unknown", str(e["address"]), aws_id, reason=reason)
            for aws_id, e in sorted(state_by_id.items())
        ]
    else:
        by_key = {str(r["key"]): r for r in snap["resources"]}
        report.items = [
            i
            for i in detect_drift(snapshot=snap, state_by_id=state_by_id)
            if i.status != "unmanaged" or not _belongs_to_aws(by_key.get(i.address), state_by_id)
        ]
    report.items += foreign
    report.reads = {i: str(e["read"]) for i, e in state_by_id.items()}
    report.not_compared = dict(sorted(skipped.items()))
    return report


def _belongs_to_aws(res: dict[str, Any] | None, managed: dict[str, Any]) -> bool:
    """Things that AWS makes itself, and the disks of a server that Terraform manages."""
    if res is None:
        return False
    a = res["attributes"]
    return bool(
        a.get("is_default") is True
        or a.get("is_main") is True
        or a.get("key_manager") == "AWS"
        or (res["resource_type"] == "security_group" and res.get("name") == "default")
        or any(i in managed for i in a.get("attached_instance_ids") or [])
    )


def drift_findings(
    report: DriftReport, snapshot: dict[str, Any], *, unmanaged: bool = False
) -> list[dict[str, Any]]:
    """Findings for the snapshot file. They name fields and never values."""
    from cloudspartanx.identity import build_resource_key

    keys = {str(r["aws_id"]): r for r in snapshot["resources"] if r.get("key")}
    shape = {k.read: k for k in _FIELDS.values()}
    out: list[dict[str, Any]] = []
    wanted = [*report.drifted, *(report.with_status("unmanaged") if unmanaged else [])]
    for item in wanted:
        res = keys.get(item.aws_id)
        reads = [str(res["read"])] if res else []
        if item.status == "missing_in_aws":
            read = report.reads[item.aws_id]
            key = str(
                build_resource_key(
                    account_hash=snapshot["account_hash"],
                    region=snapshot["region"],
                    service=shape[read].service,
                    resource_type=shape[read].resource_type,
                    aws_id=item.aws_id,
                )
            )
            rule, cause, severity, reads = RULE_MISSING, "gone from AWS", "Medium", [read]
        elif res is None:
            continue
        elif item.status == "changed_outside_tf":
            names = [str(d["field"]) for d in item.diffs]
            key, rule = str(res["key"]), RULE_CHANGED
            cause = f"different from the Terraform state: {', '.join(names)}"
            severity = "High" if _SERIOUS & set(names) else "Medium"
            if "rules" in names:
                reads.append("ec2:security_group_rules")
            if "public_access_blocked" in names:
                reads.append("s3:public_access")
        else:
            key, rule = str(res["key"]), RULE_UNMANAGED
            cause, severity = "not in the Terraform state", "Low"
        out.append(
            {
                "resource_key": key,
                "rule": rule,
                "cause": cause,
                "severity": severity,
                "required_reads": [*reads, STATE_READ],
                "internet_reachable": None,
                "reaches_db": None,
                "sensitive_data": None,
            }
        )
    return out


def add_drift_to_snapshot(
    snapshot: dict[str, Any], report: DriftReport, *, unmanaged: bool = False
) -> dict[str, Any]:
    """A snapshot with its drift. Without a state file, a later scan does not call drift fixed."""
    own = (RULE_CHANGED, RULE_MISSING, RULE_UNMANAGED)
    findings = [f for f in snapshot.get("findings") or [] if f.get("rule") not in own]
    return {
        **snapshot,
        "coverage": {
            **snapshot["coverage"],
            STATE_READ: "complete" if report.matched else "failed",
        },
        "findings": [*findings, *drift_findings(report, snapshot, unmanaged=unmanaged)],
    }


def format_drift(report: DriftReport) -> str:
    lines = [
        f"Changed outside Terraform: {len(report.with_status('changed_outside_tf'))}",
        f"Missing in AWS: {len(report.with_status('missing_in_aws'))}",
        f"Not in Terraform: {len(report.with_status('unmanaged'))}",
        f"The same: {len(report.with_status('in_sync'))}",
        f"Unknown: {len(report.with_status('unknown'))}",
        "",
    ]
    for item in report.with_status("changed_outside_tf"):
        lines.append(f"- {item.address} was changed outside Terraform:")
        for diff in item.diffs:
            if diff["field"] == "rules":
                old, new = set(diff["expected"]), set(diff["actual"])
                lines += [f"    rule added in AWS:   {_plain(r)}" for r in sorted(new - old)]
                lines += [f"    rule missing in AWS: {_plain(r)}" for r in sorted(old - new)]
            else:
                lines.append(
                    f"    {diff['field']}: Terraform {diff['expected']}, AWS {diff['actual']}"
                )
    for item in report.with_status("missing_in_aws"):
        lines.append(f"- {item.address} ({item.aws_id}) is gone from AWS")
    for item in report.with_status("unmanaged"):
        lines.append(f"- {item.address} is not in Terraform")
    for item in report.with_status("unknown"):
        lines.append(f"- {item.address}: unknown, {item.reason}")
    if report.not_compared:
        kinds = ", ".join(f"{t} ({n})" for t, n in report.not_compared.items())
        lines.append(f"Not compared, because no scan reads them: {kinds}")
    lines.append("Only the fields that a scan reads are compared. Nothing was changed.")
    return "\n".join(lines)


def _plain(rule: str) -> str:
    direction, proto, low, high, source = rule.split("|")
    if proto == "-1":
        what = "everything"
    else:
        what = f"{proto} {low}" if low == high else f"{proto} {low} to {high}"
    return f"{what} {'from' if direction == 'in' else 'to'} {source}"
