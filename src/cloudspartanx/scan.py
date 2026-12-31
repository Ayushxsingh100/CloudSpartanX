"""Read-only AWS scanner and ID-only matcher to Terraform code.

scan_aws runs only while moto is active in this process, or on a session whose read-only guard
refuses every call that is not on a fixed list.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import boto3
from core.terraform_model.config import ParseStatus, load_configuration
from core.terraform_model.hcl.ast import Block
from core.terraform_model.normalization import normalize_directory
from core.terraform_model.security_rules import ORIGIN_INLINE, index_rules

from cloudspartanx.account_reads import GLOBAL_READS
from cloudspartanx.aws_session import has_read_only_guard
from cloudspartanx.expand import expand_folder
from cloudspartanx.fake_aws import is_moto_active
from cloudspartanx.rules import BLOCK as RULE_BLOCK
from cloudspartanx.rules import evaluate_policy_value
from cloudspartanx.state_map import StateMap

_NOW: Final = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)

OPEN_CIDRS_V4: Final = frozenset({"0.0.0.0/0"})
OPEN_CIDRS_V6: Final = frozenset({"::/0"})
ALLOWED_SSH_NETS: Final = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


class RealAwsRefusedError(Exception):
    """Raised when scanning is attempted without moto active in Phase 1."""


@dataclass(frozen=True)
class Inventory:
    vpcs: tuple[dict[str, Any], ...] = ()
    subnets: tuple[dict[str, Any], ...] = ()
    route_tables: tuple[dict[str, Any], ...] = ()
    internet_gateways: tuple[dict[str, Any], ...] = ()
    instances: tuple[dict[str, Any], ...] = ()
    security_groups: tuple[dict[str, Any], ...] = ()
    security_group_rules: tuple[dict[str, Any], ...] = ()
    db_instances: tuple[dict[str, Any], ...] = ()
    db_subnet_groups: tuple[dict[str, Any], ...] = ()
    s3_buckets: tuple[str, ...] = ()
    iam_policies: tuple[str, ...] = ()  # ARNs
    iam_inline_ids: tuple[str, ...] = ()  # owner:policy_name
    volumes: tuple[dict[str, Any], ...] = ()
    flow_logs: tuple[dict[str, Any], ...] = ()
    lambda_functions: tuple[dict[str, Any], ...] = ()
    kms_keys: tuple[dict[str, Any], ...] = ()
    cloudtrails: tuple[dict[str, Any], ...] = ()
    s3_bucket_details: dict[str, dict[str, Any]] = field(default_factory=dict)
    nat_gateways: tuple[dict[str, Any], ...] = ()
    eips: tuple[dict[str, Any], ...] = ()
    ebs_snapshots: tuple[dict[str, Any], ...] = ()
    ecs_clusters: tuple[dict[str, Any], ...] = ()
    ecs_services: tuple[dict[str, Any], ...] = ()
    ecs_task_definitions: tuple[dict[str, Any], ...] = ()
    load_balancers: tuple[dict[str, Any], ...] = ()
    listeners: tuple[dict[str, Any], ...] = ()
    target_groups: tuple[dict[str, Any], ...] = ()
    classic_load_balancers: tuple[dict[str, Any], ...] = ()
    auto_scaling_groups: tuple[dict[str, Any], ...] = ()
    cloudwatch_alarms: tuple[dict[str, Any], ...] = ()
    instance_profiles: tuple[dict[str, Any], ...] = ()
    iam_roles: tuple[dict[str, Any], ...] = ()

    def all_aws_ids(self) -> set[str]:
        ids: set[str] = set()
        for v in self.vpcs:
            if v.get("VpcId"):
                ids.add(v["VpcId"])
        for s in self.subnets:
            if s.get("SubnetId"):
                ids.add(s["SubnetId"])
        for r in self.route_tables:
            if r.get("RouteTableId"):
                ids.add(r["RouteTableId"])
            for assoc in r.get("Associations") or []:
                aid = assoc.get("RouteTableAssociationId")
                if aid:
                    ids.add(aid)
        for i in self.internet_gateways:
            if i.get("InternetGatewayId"):
                ids.add(i["InternetGatewayId"])
        for inst in self.instances:
            if inst.get("InstanceId"):
                ids.add(inst["InstanceId"])
        for sg in self.security_groups:
            if sg.get("GroupId"):
                ids.add(sg["GroupId"])
        for sgr in self.security_group_rules:
            if sgr.get("SecurityGroupRuleId"):
                ids.add(sgr["SecurityGroupRuleId"])
        for db in self.db_instances:
            if db.get("DBInstanceIdentifier"):
                ids.add(db["DBInstanceIdentifier"])
        for dbsg in self.db_subnet_groups:
            name = dbsg.get("DBSubnetGroupName")
            if name:
                ids.add(name)
        ids.update(self.s3_buckets)
        ids.update(self.iam_policies)
        ids.update(self.iam_inline_ids)
        return ids


@dataclass(frozen=True)
class Finding:
    finding_type: str
    severity: str
    rule_id: str
    group_id: str
    instances: tuple[str, ...]
    can_reach_db: bool
    description: str


@dataclass(frozen=True)
class MatchedFinding:
    finding: Finding
    status: str  # "matched" | "unmanaged" | "stale" | "not_checked"
    address: str = ""
    file: str = ""
    line: int = 0
    message: str = ""
    auto_fix_allowed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding": asdict(self.finding),
            "status": self.status,
            "address": self.address,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "auto_fix_allowed": self.auto_fix_allowed,
        }


@dataclass
class ScanResult:
    inventory: Inventory
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    coverage: dict[str, str] = field(default_factory=dict)
    extended_findings: list[Any] = field(default_factory=list)  # checks_ext.ExtendedFinding


def _paginate(client: Any, op_name: str, key: str, **kwargs: Any) -> list[Any]:
    paginator = client.get_paginator(op_name)
    items: list[Any] = []
    for page in paginator.paginate(**kwargs):
        items.extend(page.get(key, []))
    return items


def _rule_covers_tcp_22(rule: dict[str, Any]) -> bool:
    proto = str(rule.get("IpProtocol", "")).lower()
    if proto in ("-1", "all"):
        return True
    if proto not in ("tcp", "6"):
        return False
    from_port = rule.get("FromPort")
    to_port = rule.get("ToPort")
    if from_port is None or to_port is None:
        return True  # C5: TCP rule without ports covers port 22 (fail closed)
    return int(from_port) <= 22 <= int(to_port)


def _rule_is_open_to_internet(rule: dict[str, Any]) -> bool:
    cidr_v4 = rule.get("CidrIpv4")
    if isinstance(cidr_v4, str) and cidr_v4 in OPEN_CIDRS_V4:
        return True
    cidr_v6 = rule.get("CidrIpv6")
    return isinstance(cidr_v6, str) and cidr_v6 in OPEN_CIDRS_V6


def _is_cidr_inside_allowed_private(cidr_str: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return False
    return any(
        isinstance(net, type(allowed)) and net.subnet_of(allowed) for allowed in ALLOWED_SSH_NETS
    )


def check_group_ssh_rules_private(inventory: Inventory, group_id: str) -> tuple[bool, list[str]]:
    """Extra guard on live/fake AWS: port-22 ingress on group_id must only allow
    security-group references or CIDRs fully inside RFC1918 / fc00::/7.
    """
    violations: list[str] = []
    for rule in inventory.security_group_rules:
        if rule.get("GroupId") != group_id or rule.get("IsEgress", False):
            continue
        if not _rule_covers_tcp_22(rule):
            continue
        ref_group = (rule.get("ReferencedGroupInfo") or {}).get("GroupId")
        cidr_v4 = rule.get("CidrIpv4")
        cidr_v6 = rule.get("CidrIpv6")
        prefix_list = rule.get("PrefixListId")
        rid = str(rule.get("SecurityGroupRuleId", "unknown"))
        if prefix_list:
            violations.append(f"rule {rid} allows SSH from prefix list {prefix_list}")
            continue
        if ref_group and not cidr_v4 and not cidr_v6:
            continue
        if cidr_v4 and not _is_cidr_inside_allowed_private(str(cidr_v4)):
            violations.append(f"rule {rid} allows SSH from {cidr_v4}")
            continue
        if cidr_v6 and not _is_cidr_inside_allowed_private(str(cidr_v6)):
            violations.append(f"rule {rid} allows SSH from {cidr_v6}")
            continue
        if not ref_group and not cidr_v4 and not cidr_v6:
            violations.append(f"rule {rid} allows SSH from an unknown source")
    return not violations, violations


def _groups_reaching_db(
    rules: list[dict[str, Any]], db_instances: list[dict[str, Any]]
) -> set[str]:
    """Find security group IDs that can reach any RDS DB instance via a security group rule."""
    db_sg_ids: set[str] = set()
    for db in db_instances:
        for sg in db.get("VpcSecurityGroups") or []:
            if sg.get("VpcSecurityGroupId"):
                db_sg_ids.add(sg["VpcSecurityGroupId"])

    if not db_sg_ids:
        return set()

    reaching: set[str] = set(db_sg_ids)
    # Any SG referenced by an ingress rule on a DB SG (or matching DB port / all)
    for rule in rules:
        if rule.get("IsEgress", False):
            continue
        if rule.get("GroupId") not in db_sg_ids:
            continue
        ref = (rule.get("ReferencedGroupInfo") or {}).get("GroupId")
        if ref:
            reaching.add(ref)
    return reaching


def scan_aws(
    session: boto3.Session,
    *,
    allow_real_aws: bool = False,
    include_extended: bool = False,
    global_services: bool = True,
    extended_checks: bool = True,  # False: read everything, but report only the basic checks
) -> ScanResult:
    """Read-only scan of AWS resources using Describe/List/Get calls with paginators.

    Refuses to run unless moto is active in this process, or ``allow_real_aws=True``
    with the read-only ``before-call`` guard installed on ``session``.
    """
    if allow_real_aws:
        if not has_read_only_guard(session):
            raise RealAwsRefusedError("read-only AWS guard is not installed on session")
    elif not is_moto_active(session):
        raise RealAwsRefusedError("real AWS is not supported yet (moto is not active)")

    scan_warnings: list[str] = []
    not_checked: list[str] = []
    coverage: dict[str, str] = {}

    def _unread(message: str, read_name: str = "") -> None:
        if read_name:
            coverage[read_name] = "partial"
        scan_warnings.append(message)
        not_checked.append(message)

    def _safe_paginate(
        client: Any, service: str, op_name: str, key: str, read_name: str = ""
    ) -> list[dict[str, Any]]:
        try:
            items = _paginate(client, op_name, key)
            if read_name:
                coverage[read_name] = "complete"
            return items
        except Exception as exc:
            if read_name:
                coverage[read_name] = "failed"
            msg = f"{service}:{op_name} could not be read ({type(exc).__name__})"
            scan_warnings.append(msg)
            not_checked.append(msg)
            return []

    ec2 = session.client("ec2")
    rds = session.client("rds")

    vpcs = _safe_paginate(ec2, "ec2", "describe_vpcs", "Vpcs", "ec2:vpcs")
    subnets = _safe_paginate(ec2, "ec2", "describe_subnets", "Subnets", "ec2:subnets")
    route_tables = _safe_paginate(
        ec2, "ec2", "describe_route_tables", "RouteTables", "ec2:route_tables"
    )
    igws = _safe_paginate(
        ec2, "ec2", "describe_internet_gateways", "InternetGateways", "ec2:internet_gateways"
    )
    reservations = _safe_paginate(ec2, "ec2", "describe_instances", "Reservations", "ec2:instances")
    instances = [inst for res in reservations for inst in res.get("Instances", [])]
    sgs = _safe_paginate(
        ec2, "ec2", "describe_security_groups", "SecurityGroups", "ec2:security_groups"
    )
    sg_rules = _safe_paginate(
        ec2,
        "ec2",
        "describe_security_group_rules",
        "SecurityGroupRules",
        "ec2:security_group_rules",
    )
    dbs = _safe_paginate(rds, "rds", "describe_db_instances", "DBInstances", "rds:db_instances")
    db_subnet_groups = _safe_paginate(
        rds, "rds", "describe_db_subnet_groups", "DBSubnetGroups", "rds:db_subnet_groups"
    )
    findings: list[Finding] = []

    instances_by_sg: dict[str, list[str]] = {}
    for inst in instances:
        iid = inst.get("InstanceId")
        if not iid:
            continue
        for sg in inst.get("SecurityGroups") or []:
            gid = sg.get("GroupId")
            if gid:
                instances_by_sg.setdefault(gid, []).append(iid)

    db_reachable_groups = _groups_reaching_db(sg_rules, dbs)

    for rule in sg_rules:
        if rule.get("IsEgress", False):
            continue
        if not _rule_covers_tcp_22(rule):
            continue
        if not _rule_is_open_to_internet(rule):
            continue
        rid = str(rule.get("SecurityGroupRuleId", ""))
        gid = str(rule.get("GroupId", ""))
        inst_ids = tuple(sorted(instances_by_sg.get(gid, ())))
        can_reach_db = gid in db_reachable_groups and bool(inst_ids)
        severity = "High" if can_reach_db else "Medium"
        cidr = rule.get("CidrIpv4") or rule.get("CidrIpv6")
        db_note = " on a server that can reach a database" if can_reach_db else ""
        findings.append(
            Finding(
                finding_type="SSH_OPEN_TO_INTERNET",
                severity=severity,
                rule_id=rid,
                group_id=gid,
                instances=inst_ids,
                can_reach_db=can_reach_db,
                description=f"SSH (TCP/22) open to {cidr} in {gid}{db_note}",
            )
        )

    # Step 7c: S3 public access scan (List/Get only). One region of a scan set reads it.
    s3 = session.client("s3")
    bucket_names: list[str] = []
    s3_pab_map: dict[str, bool | None] = {}
    try:
        resp = s3.list_buckets() if global_services else {}
        bucket_names = [str(b["Name"]) for b in resp.get("Buckets") or [] if b.get("Name")]
        coverage["s3:buckets"] = "complete"
        coverage["s3:public_access"] = "complete"
    except Exception as exc:
        coverage["s3:buckets"] = "failed"
        coverage["s3:public_access"] = "failed"
        msg = f"s3:list_buckets could not be read ({type(exc).__name__})"
        scan_warnings.append(msg)
        not_checked.append(msg)

    for bname in bucket_names:
        unprotected = False
        try:
            pab = s3.get_public_access_block(Bucket=bname).get("PublicAccessBlockConfiguration", {})
            flags = (
                pab.get("BlockPublicAcls"),
                pab.get("BlockPublicPolicy"),
                pab.get("IgnorePublicAcls"),
                pab.get("RestrictPublicBuckets"),
            )
            if not all(f is True for f in flags):
                unprotected = True
            s3_pab_map[bname] = not unprotected
        except s3.exceptions.ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("NoSuchPublicAccessBlockConfiguration", "NoSuchBucket"):
                unprotected = True
                s3_pab_map[bname] = False
            else:
                s3_pab_map[bname] = None
                _unread(
                    f"could not read public access block for bucket {bname}: {code}",
                    "s3:public_access",
                )
                continue
        except Exception as exc:
            s3_pab_map[bname] = None
            _unread(
                f"could not read public access block for bucket {bname}: {type(exc).__name__}",
                "s3:public_access",
            )
            continue

        if not unprotected:
            continue

        severity = "Medium"
        try:
            pol_raw = s3.get_bucket_policy(Bucket=bname).get("Policy", "")
            if pol_raw:
                outcome, _ = evaluate_policy_value(pol_raw, "s3")
                if outcome == RULE_BLOCK:
                    severity = "High"
        except s3.exceptions.ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in ("NoSuchBucketPolicy", "NoSuchBucket"):
                _unread(f"could not read bucket policy for {bname}: {code}")
        except Exception as exc:
            _unread(f"could not read bucket policy for {bname}: {type(exc).__name__}")

        findings.append(
            Finding(
                finding_type="S3_PUBLIC_ACCESS_NOT_BLOCKED",
                severity=severity,
                rule_id=bname,
                group_id=bname,
                instances=(),
                can_reach_db=False,
                description=f"S3 bucket {bname} does not block all public access",
            )
        )

    # Step 7c: IAM full-admin scan (List/Get only; customer-managed + inline only)
    iam = session.client("iam")
    coverage["iam:policies"] = "complete"
    iam_reads = (
        ("list_roles", "Roles", "RoleName", "list_role_policies", "RoleName", "get_role_policy"),
        ("list_users", "Users", "UserName", "list_user_policies", "UserName", "get_user_policy"),
        (
            "list_groups",
            "Groups",
            "GroupName",
            "list_group_policies",
            "GroupName",
            "get_group_policy",
        ),
    )
    iam_policy_arns: list[str] = []
    iam_inline_ids: list[str] = []

    try:
        paginator = iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local") if global_services else ():
            for pol in page.get("Policies") or []:
                arn = str(pol.get("Arn", ""))
                ver = str(pol.get("DefaultVersionId", ""))
                if not arn:
                    continue
                iam_policy_arns.append(arn)
                try:
                    doc = iam.get_policy_version(PolicyArn=arn, VersionId=ver)["PolicyVersion"][
                        "Document"
                    ]
                    outcome, _ = evaluate_policy_value(doc, "identity")
                    if outcome == RULE_BLOCK:
                        findings.append(
                            Finding(
                                finding_type="IAM_FULL_ADMIN",
                                severity="High",
                                rule_id=arn,
                                group_id=arn,
                                instances=(),
                                can_reach_db=False,
                                description=(
                                    f"IAM policy {pol.get('PolicyName', arn)} "
                                    "grants full admin access"
                                ),
                            )
                        )
                except Exception as exc:
                    _unread(
                        f"could not read IAM policy {arn}: {type(exc).__name__}", "iam:policies"
                    )
    except Exception as exc:
        _unread(f"iam:list_policies could not be read ({type(exc).__name__})", "iam:policies")

    for list_op, list_key, name_key, inline_op, inline_kw, get_op in (
        iam_reads if global_services else ()
    ):
        try:
            owners = _paginate(iam, list_op, list_key)
        except Exception as exc:
            _unread(f"could not call {list_op}: {type(exc).__name__}", "iam:policies")
            continue
        for owner in owners:
            oname = str(owner.get(name_key, ""))
            if not oname:
                continue
            try:
                pnames = _paginate(iam, inline_op, "PolicyNames", **{inline_kw: oname})
            except Exception as exc:
                _unread(
                    f"could not list inline policies for {oname}: {type(exc).__name__}",
                    "iam:policies",
                )
                continue
            for pname in pnames:
                inline_id = f"{oname}:{pname}"
                iam_inline_ids.append(inline_id)
                try:
                    doc = getattr(iam, get_op)(**{inline_kw: oname, "PolicyName": pname})[
                        "PolicyDocument"
                    ]
                    outcome, _ = evaluate_policy_value(doc, "identity")
                    if outcome == RULE_BLOCK:
                        findings.append(
                            Finding(
                                finding_type="IAM_FULL_ADMIN",
                                severity="High",
                                rule_id=inline_id,
                                group_id=inline_id,
                                instances=(),
                                can_reach_db=False,
                                description=(
                                    f"IAM inline policy {inline_id} grants full admin access"
                                ),
                            )
                        )
                except Exception as exc:
                    _unread(
                        f"could not read inline policy {inline_id}: {type(exc).__name__}",
                        "iam:policies",
                    )

    volumes: tuple[dict[str, Any], ...] = ()
    flow_logs: tuple[dict[str, Any], ...] = ()
    lambda_functions: tuple[dict[str, Any], ...] = ()
    kms_keys: tuple[dict[str, Any], ...] = ()
    cloudtrails: tuple[dict[str, Any], ...] = ()
    s3_bucket_details: dict[str, dict[str, Any]] = {}
    extended_findings: list[Any] = []
    if include_extended:
        from cloudspartanx.checks_ext import run_extended_checks

        ext = run_extended_checks(
            session,
            vpcs=vpcs,
            db_instances=dbs,
            s3_buckets=bucket_names,
            s3_pab_map=s3_pab_map,
            global_services=global_services,
        )
        for read_name, read_state in ext.coverage.items():
            # A later check never turns a read that failed into a better state.
            if coverage.get(read_name, "complete") == "complete":
                coverage[read_name] = read_state
        extended_findings = list(ext.findings) if extended_checks else []
        not_checked.extend(ext.not_checked)
        for ef in extended_findings:
            findings.append(
                Finding(
                    finding_type=ef.finding_type,
                    severity=ef.severity,
                    rule_id=ef.aws_id,
                    group_id=ef.aws_id,
                    instances=(),
                    can_reach_db=bool(ef.reaches_db),
                    description=ef.description,
                )
            )
        volumes = ext.volumes
        flow_logs = ext.flow_logs
        lambda_functions = ext.lambda_functions
        kms_keys = ext.kms_keys
        cloudtrails = ext.cloudtrails
        s3_bucket_details = ext.s3_bucket_details

        from cloudspartanx.account_reads import read_account_services
        from cloudspartanx.phase15_checks import run_checks

        services, service_coverage, service_problems = read_account_services(
            session, global_services=global_services
        )
        coverage.update(service_coverage)
        not_checked.extend(service_problems)
        problems, unjudged = run_checks(services, coverage)
        not_checked.extend(unjudged)
        for found in problems if extended_checks else []:
            extended_findings.append(found)
            findings.append(
                Finding(
                    finding_type=found.finding_type,
                    severity=found.severity,
                    rule_id=found.aws_id,
                    group_id=found.aws_id,
                    instances=(),
                    can_reach_db=False,
                    description=found.description,
                )
            )
    else:
        services = {}

    if not global_services:
        coverage.update({read: "not_asked" for read in GLOBAL_READS})

    inventory = Inventory(
        vpcs=tuple(vpcs),
        subnets=tuple(subnets),
        route_tables=tuple(route_tables),
        internet_gateways=tuple(igws),
        instances=tuple(instances),
        security_groups=tuple(sgs),
        security_group_rules=tuple(sg_rules),
        db_instances=tuple(dbs),
        db_subnet_groups=tuple(db_subnet_groups),
        s3_buckets=tuple(bucket_names),
        iam_policies=tuple(iam_policy_arns),
        iam_inline_ids=tuple(iam_inline_ids),
        volumes=volumes,
        flow_logs=flow_logs,
        lambda_functions=lambda_functions,
        kms_keys=kms_keys,
        cloudtrails=cloudtrails,
        s3_bucket_details=s3_bucket_details,
        **{name: tuple(items) for name, items in services.items()},
    )

    return ScanResult(
        inventory=inventory,
        findings=findings,
        warnings=scan_warnings,
        not_checked=not_checked,
        coverage=coverage,
        extended_findings=extended_findings,
    )


def _code_locations(code_dir: Path) -> dict[str, tuple[str, int]]:
    expanded = expand_folder(code_dir)
    if expanded.has_transforms:
        return {
            info.real_address: (info.rel_file, info.line) for info in expanded.address_map.values()
        }
    outcome = load_configuration(code_dir)
    if outcome.status != ParseStatus.OK or outcome.configuration is None:
        return {}
    locs: dict[str, tuple[str, int]] = {}
    for body in outcome.configuration.bodies.values():
        for block in body.items:
            if isinstance(block, Block) and block.type == "resource" and len(block.labels) == 2:
                addr = f"{block.labels[0].value}.{block.labels[1].value}"
                locs[addr] = (block.range.file, block.range.start_line)
    return locs


def _aws_rule_matches_inline(
    aws_rule: dict[str, Any],
    tf_rule: Any,
    state_map: StateMap,
) -> bool:
    """C3: exact match of protocol, ports, and source between AWS rule and inline TF rule."""
    if not tf_rule.determinate or tf_rule.unsupported:
        return False
    aws_proto = str(aws_rule.get("IpProtocol", "")).lower()
    norm_proto = {
        "-1": "ALL",
        "all": "ALL",
        "6": "TCP",
        "tcp": "TCP",
        "17": "UDP",
        "udp": "UDP",
    }.get(aws_proto, aws_proto.upper())
    if tf_rule.protocol != norm_proto:
        return False
    if norm_proto != "ALL" and (
        aws_rule.get("FromPort") != tf_rule.from_port or aws_rule.get("ToPort") != tf_rule.to_port
    ):
        return False
    cidr_v4 = aws_rule.get("CidrIpv4")
    cidr_v6 = aws_rule.get("CidrIpv6")
    ref_sg = (aws_rule.get("ReferencedGroupInfo") or {}).get("GroupId")
    if cidr_v4:
        return str(cidr_v4) in tf_rule.ipv4_sources
    if cidr_v6:
        return str(cidr_v6) in tf_rule.ipv6_sources
    if ref_sg:
        for sg_addr in tf_rule.source_security_groups:
            entry = state_map.by_address.get(sg_addr)
            if entry is not None and entry.aws_id == ref_sg:
                return True
        return False
    return False


def match_findings(
    scan_result: ScanResult,
    state_map: StateMap,
    code_dir: Path,
    *,
    inline_rule_groups: dict[str, str] | None = None,  # ignored (kept only for legacy call sites)
) -> tuple[list[MatchedFinding], list[str]]:
    """Match scan findings to Terraform code strictly by AWS resource ID.

    For rules whose ID is not in the state file, match inline ingress rules strictly by
    comparing protocol, ports, and source against the owning security group's inline rules.

    Returns (matched_findings, warnings).
    """
    del inline_rule_groups  # never used (C3)
    locations = _code_locations(code_dir)
    aws_ids = scan_result.inventory.all_aws_ids()
    aws_rules_by_id = {
        str(r.get("SecurityGroupRuleId", "")): r for r in scan_result.inventory.security_group_rules
    }
    expanded = expand_folder(code_dir)
    norm = normalize_directory(expanded.effective_dir, now=_NOW)
    rule_index = index_rules(norm.resources) if norm.resources is not None else {}
    warnings: list[str] = list(scan_result.warnings)

    # Warn if state names IDs not found by the scan or addresses not in code
    stale_ids = sorted(aws_id for aws_id in state_map.by_id if aws_id not in aws_ids)
    if stale_ids:
        warnings.append(
            f"State link may be out of date: {len(stale_ids)} ID(s) in state "
            "were not found in AWS scan"
        )

    matched: list[MatchedFinding] = []
    for finding in scan_result.findings:
        # 1. Duplicate ID claim in state -> Not checked
        if finding.rule_id in state_map.duplicate_ids:
            claims = ", ".join(e.address for e in state_map.by_id[finding.rule_id])
            matched.append(
                MatchedFinding(
                    finding=finding,
                    status="not_checked",
                    message=f"Not checked: two addresses claim {finding.rule_id} ({claims})",
                    auto_fix_allowed=False,
                )
            )
            continue

        # 2. Direct rule ID match in state
        if finding.rule_id in state_map.by_id:
            entry = state_map.by_id[finding.rule_id][0]
            if entry.address in locations:
                file_name, line = locations[entry.address]
                matched.append(
                    MatchedFinding(
                        finding=finding,
                        status="matched",
                        address=entry.address,
                        file=file_name,
                        line=line,
                        message=f"Matched to {entry.address} at {file_name}:{line}",
                        auto_fix_allowed=True,
                    )
                )
            else:
                warnings.append(
                    f"State link may be out of date: {entry.address} is in state but not in code"
                )
                matched.append(
                    MatchedFinding(
                        finding=finding,
                        status="stale",
                        address=entry.address,
                        message=(
                            f"Link may be out of date: {entry.address} "
                            "is in state but not in code"
                        ),
                        auto_fix_allowed=False,
                    )
                )
            continue

        # 3. C3: inline rule match using only AWS rule + state group ID + TF inline ingress rules
        gid = finding.group_id
        if gid in state_map.duplicate_ids:
            claims = ", ".join(e.address for e in state_map.by_id[gid])
            matched.append(
                MatchedFinding(
                    finding=finding,
                    status="not_checked",
                    message=f"Not checked: two addresses claim security group {gid} ({claims})",
                    auto_fix_allowed=False,
                )
            )
            continue
        if gid in state_map.by_id:
            entry = state_map.by_id[gid][0]
            grp = rule_index.get(entry.address)
            aws_rule = aws_rules_by_id.get(finding.rule_id)
            if grp is not None and aws_rule is not None and entry.address in locations:
                inline_ingress = [r for r in grp.ingress if r.origin == ORIGIN_INLINE]
                if any(
                    _aws_rule_matches_inline(aws_rule, tf_r, state_map) for tf_r in inline_ingress
                ):
                    file_name, line = locations[entry.address]
                    matched.append(
                        MatchedFinding(
                            finding=finding,
                            status="matched",
                            address=entry.address,
                            file=file_name,
                            line=line,
                            message=(
                                f"Matched to inline rule in {entry.address} "
                                f"at {file_name}:{line}"
                            ),
                            auto_fix_allowed=True,
                        )
                    )
                    continue

        # 4. Not in state and not matching any inline rule -> Not managed by Terraform
        matched.append(
            MatchedFinding(
                finding=finding,
                status="unmanaged",
                message="Not managed by Terraform",
                auto_fix_allowed=False,
            )
        )

    return matched, warnings


def format_scan_plain(
    matched: list[MatchedFinding], warnings: list[str], not_checked: Sequence[str] = ()
) -> str:
    lines: list[str] = []
    if warnings:
        lines.append("Warnings:")
        for w in warnings:
            lines.append(f"  - {w}")
    if not matched:
        lines.append(
            "Not checked: a part of the account could not be read, so problems may be missing."
            if not_checked
            else "No findings."
        )
        return "\n".join(lines)
    lines.append(f"Findings ({len(matched)}):")
    for m in matched:
        f = m.finding
        loc = f" -> {m.address} ({m.file}:{m.line})" if m.file else f" -> {m.message}"
        lines.append(f"  - [{f.severity}] {f.finding_type}: {f.description}{loc}")
    return "\n".join(lines)
