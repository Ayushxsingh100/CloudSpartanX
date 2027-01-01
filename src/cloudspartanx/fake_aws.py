"""Simulated AWS deploy using moto in-process.

Reads a Terraform folder using the engine's own parser, creates the resources in moto
for the 9 supported types plus aws_db_subnet_group, and writes a version-4 Terraform
state file to a temporary folder with the real IDs that moto returned.

Every user-facing message calls this a "simulated deploy".
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import json
import tempfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import boto3
from core.domain.resource import Resource
from core.terraform_model.normalization import normalize_directory
from core.terraform_model.normalize import SUPPORTED_TYPES, TOLERATED_TYPES

from cloudspartanx.expand import ExpandedFolder, expand_folder
from cloudspartanx.rules import (
    IAM_POLICY_TYPES,
    S3_FLAGS,
    S3_TYPES,
    is_product_managed_type,
    normalize_for_rules,
)

DEPLOYABLE_TYPES: Final = (
    SUPPORTED_TYPES
    | TOLERATED_TYPES
    | S3_TYPES
    | IAM_POLICY_TYPES
    | frozenset(
        {
            "aws_iam_role",
            "aws_iam_role_policy_attachment",
            "aws_iam_user_policy_attachment",
            "aws_iam_group_policy_attachment",
        }
    )
)
_NOW: Final = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
_DEFAULT_REGION: Final = "us-east-1"


class FakeAwsError(Exception):
    """Raised when a simulated deploy cannot create a resource."""


@dataclass(frozen=True)
class SimulatedDeployResult:
    session: boto3.Session
    state_path: Path
    region: str
    resource_ids: dict[str, str]
    inline_rule_groups: dict[str, str]


def is_moto_active(_session: boto3.Session | None = None) -> bool:
    """Return True strictly when moto's MockAWS context manager is active in this process."""
    try:
        from moto.core.models import MockAWS

        nested = getattr(MockAWS, "_nested_count", None)
        if not isinstance(nested, int):
            return False
        return nested > 0
    except Exception:
        return False


def _unwrap_value(raw: Any) -> Any:
    """Unwrap an engine-encoded canonical attribute value into a plain Python value."""
    if isinstance(raw, (list, tuple)):
        return [_unwrap_value(v) for v in raw]
    if not isinstance(raw, Mapping):
        return raw
    form = raw.get("form")
    if form == "ATTRIBUTE":
        return _unwrap_value(raw.get("value"))
    if form == "BLOCKS":
        out = []
        for blk in raw.get("blocks", ()):
            if isinstance(blk, Mapping):
                out.append(_unwrap_value(blk.get("arguments", {})))
        return out
    if form == "UNKNOWN":
        return None
    if form == "UNSUPPORTED":
        return raw.get("text")
    if raw.get("$dail") == "ref" or raw.get("kind") == "REF":
        return {"__ref__": raw.get("address"), "attr": raw.get("attribute")}
    kind = raw.get("kind")
    if kind in ("STRING", "NUMBER", "BOOL", "NULL"):
        return raw.get("value")
    if kind in ("LIST", "TUPLE", "SET"):
        return [_unwrap_value(v) for v in raw.get("value", ())]
    if kind in ("MAP", "OBJECT"):
        return {k: _unwrap_value(v) for k, v in raw.get("value", {}).items()}
    return {k: _unwrap_value(v) for k, v in raw.items()}


def _resolve_ref(val: Any, id_map: dict[str, str], name_map: dict[str, str]) -> Any:
    if isinstance(val, Mapping) and "__ref__" in val:
        ref_addr = val["__ref__"]
        attr = val.get("attr")
        if attr == "name" and ref_addr in name_map:
            return name_map[ref_addr]
        if ref_addr in id_map:
            return id_map[ref_addr]
        return ref_addr
    if isinstance(val, (list, tuple)):
        return [_resolve_ref(item, id_map, name_map) for item in val]
    return val


def _attr(
    res: Resource, name: str, id_map: dict[str, str], name_map: dict[str, str], default: Any = None
) -> Any:
    if name not in res.attributes:
        return default
    val = _unwrap_value(res.attributes[name])
    return _resolve_ref(val, id_map, name_map)


def _ip_permission(
    rule_dict: dict[str, Any], id_map: dict[str, str], name_map: dict[str, str]
) -> dict[str, Any]:
    proto = str(rule_dict.get("protocol", "-1"))
    perm: dict[str, Any] = {"IpProtocol": proto}
    if proto != "-1":
        perm["FromPort"] = int(rule_dict.get("from_port", 0))
        perm["ToPort"] = int(rule_dict.get("to_port", 0))
    cidrs = _resolve_ref(rule_dict.get("cidr_blocks") or [], id_map, name_map)
    if cidrs:
        perm["IpRanges"] = [{"CidrIp": str(c)} for c in cidrs]
    ipv6 = _resolve_ref(rule_dict.get("ipv6_cidr_blocks") or [], id_map, name_map)
    if ipv6:
        perm["Ipv6Ranges"] = [{"CidrIpv6": str(c)} for c in ipv6]
    src_sg = _resolve_ref(rule_dict.get("source_security_group_id"), id_map, name_map)
    if src_sg:
        perm["UserIdGroupPairs"] = [{"GroupId": str(src_sg)}]
    sgs = _resolve_ref(rule_dict.get("security_groups") or [], id_map, name_map)
    if sgs:
        perm.setdefault("UserIdGroupPairs", [])
        for sg_id in sgs:
            perm["UserIdGroupPairs"].append({"GroupId": str(sg_id)})
    return perm


def _state_resource(rtype: str, name: str, attrs: dict[str, Any]) -> dict[str, Any]:
    return {
        "mode": "managed",
        "type": rtype,
        "name": name,
        "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
        "instances": [
            {
                "schema_version": 0,
                "attributes": attrs,
                "private": "",
            }
        ],
    }


def _split_addr(addr: str) -> tuple[str, str]:
    parts = addr.split(".", 1)
    return parts[0], parts[1]


def _state_resource_from_addr(full_addr: str, attrs: dict[str, Any]) -> dict[str, Any]:
    """Build a Terraform v4 state resource block supporting module.x.type.name addresses."""
    parts = full_addr.split(".")
    if len(parts) >= 4 and parts[0] == "module":
        rtype, rname = parts[-2], parts[-1]
        module_prefix = ".".join(parts[:-2])
        return {
            "module": module_prefix,
            "mode": "managed",
            "type": rtype,
            "name": rname,
            "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
            "instances": [{"schema_version": 0, "attributes": attrs, "private": ""}],
        }
    rtype, rname = _split_addr(full_addr)
    return _state_resource(rtype, rname, attrs)


def _seed_ids(name: str) -> None:
    from moto.moto_api._internal import mock_random

    mock_random.seed(int.from_bytes(hashlib.sha256(name.encode("utf-8")).digest()[:8], "big"))


def simulated_deploy(
    code_dir: Path,
    *,
    session: boto3.Session | None = None,
    state_dir: Path | None = None,
    region: str = _DEFAULT_REGION,
    stable_ids: bool = False,
) -> SimulatedDeployResult:
    """Deploy a Terraform folder into an active moto session and write a v4 state file."""
    if not is_moto_active(session):
        raise FakeAwsError("simulated_deploy refused: moto mock_aws is not active")

    raw_folder = Path(code_dir)
    expanded: ExpandedFolder = expand_folder(raw_folder)
    folder = expanded.effective_dir
    resources = normalize_for_rules(folder)
    if not resources:
        norm = normalize_directory(folder, now=_NOW)
        if norm.resources is None:
            raise FakeAwsError(f"cannot parse Terraform folder for simulated deploy: {raw_folder}")
        resources = norm.resources

    def real_addr(plain: str) -> str:
        return expanded.real_address(plain)

    for res in resources:
        if res.resource_type not in DEPLOYABLE_TYPES and not is_product_managed_type(
            res.resource_type
        ):
            raise FakeAwsError(
                f"unsupported resource type for simulated deploy: {res.resource_type} "
                f"({res.address})"
            )

    if session is None:
        session = boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            aws_session_token="testing",
            region_name=region,
        )

    ec2 = session.client("ec2", region_name=region)
    rds = session.client("rds", region_name=region)
    s3 = session.client("s3", region_name=region)
    iam = session.client("iam", region_name=region)

    by_type: dict[str, list[Resource]] = {}
    for res in resources:
        by_type.setdefault(res.resource_type, []).append(res)

    steps = itertools.count()

    def each(resource_type: str) -> Iterator[Resource]:
        """The resources of one type. With stable IDs the same address gets the same IDs."""
        step = next(steps)
        for item in by_type.get(resource_type, []):
            if stable_ids:
                _seed_ids(f"{step}:{item.address}")
            yield item

    if stable_ids:
        _seed_ids("the account itself")
        ec2.describe_vpcs()  # the simulated account makes its default network now

    id_map: dict[str, str] = {}
    name_map: dict[str, str] = {}
    state_resources: list[dict[str, Any]] = []
    inline_rule_groups: dict[str, str] = {}

    # 1. VPCs
    for res in each("aws_vpc"):
        cidr = _attr(res, "cidr_block", id_map, name_map, "10.0.0.0/16")
        resp = ec2.create_vpc(CidrBlock=str(cidr))
        vpc_id = resp["Vpc"]["VpcId"]
        id_map[res.address] = vpc_id
        state_resources.append(
            _state_resource_from_addr(
                real_addr(res.address), {"id": vpc_id, "cidr_block": str(cidr)}
            )
        )

    # 2. Subnets, Internet Gateways, Security Groups
    for res in each("aws_subnet"):
        vpc_id = _attr(res, "vpc_id", id_map, name_map)
        cidr = _attr(res, "cidr_block", id_map, name_map)
        kwargs: dict[str, Any] = {"VpcId": str(vpc_id), "CidrBlock": str(cidr)}
        az = _attr(res, "availability_zone", id_map, name_map)
        if az:
            kwargs["AvailabilityZone"] = str(az)
        resp = ec2.create_subnet(**kwargs)
        subnet_id = resp["Subnet"]["SubnetId"]
        id_map[res.address] = subnet_id
        state_resources.append(
            _state_resource_from_addr(
                real_addr(res.address),
                {"id": subnet_id, "vpc_id": str(vpc_id), "cidr_block": str(cidr)},
            )
        )

    for res in each("aws_internet_gateway"):
        igw_id = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        vpc_id = _attr(res, "vpc_id", id_map, name_map)
        if vpc_id:
            ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=str(vpc_id))
        id_map[res.address] = igw_id
        state_resources.append(
            _state_resource_from_addr(
                real_addr(res.address), {"id": igw_id, "vpc_id": str(vpc_id or "")}
            )
        )

    for res in each("aws_security_group"):
        vpc_id = _attr(res, "vpc_id", id_map, name_map)
        sg_name = _attr(res, "name", id_map, name_map) or res.address.split(".", 1)[1]
        desc = _attr(res, "description", id_map, name_map) or f"Simulated SG {sg_name}"
        kwargs = {"GroupName": str(sg_name), "Description": str(desc)}
        if vpc_id:
            kwargs["VpcId"] = str(vpc_id)
        sg_id = ec2.create_security_group(**kwargs)["GroupId"]
        id_map[res.address] = sg_id
        name_map[res.address] = str(sg_name)

        # Terraform's aws_security_group always removes AWS's default allow-all egress rule.
        with contextlib.suppress(Exception):
            ec2.revoke_security_group_egress(
                GroupId=sg_id,
                IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            )

        state_resources.append(
            _state_resource_from_addr(
                real_addr(res.address),
                {"id": sg_id, "name": str(sg_name), "vpc_id": str(vpc_id or "")},
            )
        )

    # Apply inline SG rules after all SG IDs exist
    for res in each("aws_security_group"):
        sg_id = id_map[res.address]
        for direction, fn in (
            ("ingress", ec2.authorize_security_group_ingress),
            ("egress", ec2.authorize_security_group_egress),
        ):
            rules_raw = _attr(res, direction, id_map, name_map)
            if not isinstance(rules_raw, list):
                continue
            for rdict in rules_raw:
                if not isinstance(rdict, dict):
                    continue
                perm = _ip_permission(rdict, id_map, name_map)
                resp = fn(GroupId=sg_id, IpPermissions=[perm])
                for created in resp.get("SecurityGroupRules", []):
                    rid = created.get("SecurityGroupRuleId")
                    if rid:
                        inline_rule_groups[rid] = sg_id

    # 3. Route tables
    for res in each("aws_route_table"):
        vpc_id = _attr(res, "vpc_id", id_map, name_map)
        rtb_id = ec2.create_route_table(VpcId=str(vpc_id))["RouteTable"]["RouteTableId"]
        routes = _attr(res, "route", id_map, name_map) or []
        if isinstance(routes, dict):
            routes = [routes]
        for route in routes:
            if not isinstance(route, dict):
                continue
            r_kwargs: dict[str, Any] = {"RouteTableId": rtb_id}
            cidr = _resolve_ref(route.get("cidr_block"), id_map, name_map)
            gw = _resolve_ref(route.get("gateway_id"), id_map, name_map)
            if cidr:
                r_kwargs["DestinationCidrBlock"] = str(cidr)
            if gw:
                r_kwargs["GatewayId"] = str(gw)
            if len(r_kwargs) >= 3:
                ec2.create_route(**r_kwargs)
        id_map[res.address] = rtb_id
        state_resources.append(
            _state_resource_from_addr(real_addr(res.address), {"id": rtb_id, "vpc_id": str(vpc_id)})
        )

    # 4. Route table associations, DB subnet groups, Security group rules
    for res in each("aws_route_table_association"):
        subnet_id = _attr(res, "subnet_id", id_map, name_map)
        rtb_id = _attr(res, "route_table_id", id_map, name_map)
        assoc_id = ec2.associate_route_table(SubnetId=str(subnet_id), RouteTableId=str(rtb_id))[
            "AssociationId"
        ]
        id_map[res.address] = assoc_id
        state_resources.append(
            _state_resource_from_addr(
                real_addr(res.address),
                {"id": assoc_id, "subnet_id": str(subnet_id), "route_table_id": str(rtb_id)},
            )
        )

    for res in each("aws_db_subnet_group"):
        sg_name = _attr(res, "name", id_map, name_map) or res.address.split(".", 1)[1]
        subnet_ids = _attr(res, "subnet_ids", id_map, name_map) or []
        rds.create_db_subnet_group(
            DBSubnetGroupName=str(sg_name),
            DBSubnetGroupDescription=f"Simulated DB subnet group {sg_name}",
            SubnetIds=[str(s) for s in subnet_ids],
        )
        id_map[res.address] = str(sg_name)
        name_map[res.address] = str(sg_name)
        state_resources.append(
            _state_resource_from_addr(
                real_addr(res.address), {"id": str(sg_name), "name": str(sg_name)}
            )
        )

    for res in each("aws_security_group_rule"):
        rule_type = str(_attr(res, "type", id_map, name_map, "ingress")).lower()
        sg_id = str(_attr(res, "security_group_id", id_map, name_map))
        rule_dict = {
            "protocol": _attr(res, "protocol", id_map, name_map, "-1"),
            "from_port": _attr(res, "from_port", id_map, name_map, 0),
            "to_port": _attr(res, "to_port", id_map, name_map, 0),
            "cidr_blocks": _attr(res, "cidr_blocks", id_map, name_map),
            "ipv6_cidr_blocks": _attr(res, "ipv6_cidr_blocks", id_map, name_map),
            "source_security_group_id": _attr(res, "source_security_group_id", id_map, name_map),
        }
        perm = _ip_permission(rule_dict, id_map, name_map)
        fn = (
            ec2.authorize_security_group_ingress
            if rule_type == "ingress"
            else ec2.authorize_security_group_egress
        )
        resp = fn(GroupId=sg_id, IpPermissions=[perm])
        sgr_id = ""
        created_rules = resp.get("SecurityGroupRules", [])
        if created_rules:
            sgr_id = str(created_rules[0].get("SecurityGroupRuleId", ""))
        id_map[res.address] = sgr_id
        _, rn = _split_addr(res.address)
        state_resources.append(
            _state_resource_from_addr(
                real_addr(res.address),
                {
                    "id": f"sgrule-{rn}",
                    "security_group_rule_id": sgr_id,
                    "security_group_id": sg_id,
                    "type": rule_type,
                },
            )
        )

    # 5. EC2 instances and RDS DB instances
    for res in each("aws_instance"):
        ami = _attr(res, "ami", id_map, name_map, "ami-0123456789abcdef0")
        itype = _attr(res, "instance_type", id_map, name_map, "t3.micro")
        subnet_id = _attr(res, "subnet_id", id_map, name_map)
        sg_ids = _attr(res, "vpc_security_group_ids", id_map, name_map) or []
        kwargs = {
            "ImageId": str(ami),
            "InstanceType": str(itype),
            "MinCount": 1,
            "MaxCount": 1,
        }
        if subnet_id:
            kwargs["SubnetId"] = str(subnet_id)
        if sg_ids:
            kwargs["SecurityGroupIds"] = [str(s) for s in sg_ids]
        inst_id = ec2.run_instances(**kwargs)["Instances"][0]["InstanceId"]
        id_map[res.address] = inst_id
        state_resources.append(_state_resource_from_addr(real_addr(res.address), {"id": inst_id}))

    for res in each("aws_db_instance"):
        identifier = _attr(res, "identifier", id_map, name_map) or res.address.split(".", 1)[1]
        engine = _attr(res, "engine", id_map, name_map, "postgres")
        db_class = _attr(res, "instance_class", id_map, name_map, "db.t3.micro")
        storage = _attr(res, "allocated_storage", id_map, name_map, 20)
        subnet_group = _attr(res, "db_subnet_group_name", id_map, name_map)
        sg_ids = _attr(res, "vpc_security_group_ids", id_map, name_map) or []
        publicly = bool(_attr(res, "publicly_accessible", id_map, name_map, False))
        port = _attr(res, "port", id_map, name_map)
        kwargs = {
            "DBInstanceIdentifier": str(identifier),
            "Engine": str(engine),
            "DBInstanceClass": str(db_class),
            "AllocatedStorage": int(storage),
            "MasterUsername": "dbadmin",
            "MasterUserPassword": "simulated-only-password",
            "PubliclyAccessible": publicly,
        }
        if subnet_group:
            kwargs["DBSubnetGroupName"] = str(subnet_group)
        if sg_ids:
            kwargs["VpcSecurityGroupIds"] = [str(s) for s in sg_ids]
        if port is not None:
            kwargs["Port"] = int(port)
        rds.create_db_instance(**kwargs)
        id_map[res.address] = str(identifier)
        state_resources.append(
            _state_resource_from_addr(real_addr(res.address), {"id": str(identifier)})
        )

    # 6. S3 buckets, public access blocks, ACLs, policies
    for res in each("aws_s3_bucket"):
        bucket = _attr(res, "bucket", id_map, name_map) or res.address.split(".", 1)[1]
        s3.create_bucket(Bucket=str(bucket))
        id_map[res.address] = str(bucket)
        state_resources.append(
            _state_resource_from_addr(real_addr(res.address), {"id": str(bucket)})
        )

    for res in each("aws_s3_bucket_public_access_block"):
        bucket = str(_attr(res, "bucket", id_map, name_map))
        cfg = {
            "BlockPublicAcls": bool(_attr(res, "block_public_acls", id_map, name_map, False)),
            "IgnorePublicAcls": bool(_attr(res, "ignore_public_acls", id_map, name_map, False)),
            "BlockPublicPolicy": bool(_attr(res, "block_public_policy", id_map, name_map, False)),
            "RestrictPublicBuckets": bool(
                _attr(res, "restrict_public_buckets", id_map, name_map, False)
            ),
        }
        del_flags = {k: bool(_attr(res, k, id_map, name_map, False)) for k in S3_FLAGS}
        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=cfg)
        id_map[res.address] = bucket
        state_resources.append(
            _state_resource_from_addr(real_addr(res.address), {"id": bucket, **del_flags})
        )

    for res in each("aws_s3_bucket_acl"):
        bucket = str(_attr(res, "bucket", id_map, name_map))
        acl = str(_attr(res, "acl", id_map, name_map, "private"))
        with contextlib.suppress(Exception):
            s3.put_bucket_acl(Bucket=bucket, ACL=acl)
        state_resources.append(_state_resource_from_addr(real_addr(res.address), {"id": bucket}))

    for res in each("aws_s3_bucket_policy"):
        bucket = str(_attr(res, "bucket", id_map, name_map))
        pol = _attr(res, "policy", id_map, name_map)
        pol_str = pol if isinstance(pol, str) else json.dumps(pol)
        s3.put_bucket_policy(Bucket=bucket, Policy=pol_str)
        state_resources.append(_state_resource_from_addr(real_addr(res.address), {"id": bucket}))

    # 7. IAM roles, managed policies, inline policies, attachments
    for res in each("aws_iam_role"):
        rname = str(_attr(res, "name", id_map, name_map) or res.address.split(".", 1)[1])
        assume = _attr(res, "assume_role_policy", id_map, name_map)
        assume_str = assume if isinstance(assume, str) else json.dumps(assume)
        iam.create_role(RoleName=rname, AssumeRolePolicyDocument=assume_str)
        id_map[res.address] = rname
        name_map[res.address] = rname
        state_resources.append(_state_resource_from_addr(real_addr(res.address), {"id": rname}))

    for res in each("aws_iam_policy"):
        pname = str(_attr(res, "name", id_map, name_map) or res.address.split(".", 1)[1])
        pol = _attr(res, "policy", id_map, name_map)
        pol_str = pol if isinstance(pol, str) else json.dumps(pol)
        arn = iam.create_policy(PolicyName=pname, PolicyDocument=pol_str)["Policy"]["Arn"]
        id_map[res.address] = arn
        state_resources.append(_state_resource_from_addr(real_addr(res.address), {"id": arn}))

    for rtype, key_attr, put_fn, kw_name in (
        ("aws_iam_role_policy", "role", iam.put_role_policy, "RoleName"),
        ("aws_iam_user_policy", "user", iam.put_user_policy, "UserName"),
        ("aws_iam_group_policy", "group", iam.put_group_policy, "GroupName"),
    ):
        for res in each(rtype):
            owner = str(_attr(res, key_attr, id_map, name_map))
            pname = str(_attr(res, "name", id_map, name_map) or res.address.split(".", 1)[1])
            pol = _attr(res, "policy", id_map, name_map)
            pol_str = pol if isinstance(pol, str) else json.dumps(pol)
            put_fn(**{kw_name: owner, "PolicyName": pname, "PolicyDocument": pol_str})
            state_id = f"{owner}:{pname}"
            id_map[res.address] = state_id
            state_resources.append(
                _state_resource_from_addr(real_addr(res.address), {"id": state_id})
            )

    for res in each("aws_iam_role_policy_attachment"):
        role = str(_attr(res, "role", id_map, name_map))
        arn = str(_attr(res, "policy_arn", id_map, name_map))
        with contextlib.suppress(Exception):
            iam.attach_role_policy(RoleName=role, PolicyArn=arn)
        state_resources.append(
            _state_resource_from_addr(real_addr(res.address), {"id": f"{role}-{arn}"})
        )

    state_doc = {
        "version": 4,
        "terraform_version": "1.15.8",
        "serial": 1,
        "lineage": "00000000-0000-0000-0000-000000000000",
        "outputs": {},
        "resources": state_resources,
    }
    if state_dir is None:
        state_dir = Path(tempfile.mkdtemp(prefix="cloudspartanx-state-"))
    else:
        state_dir = Path(state_dir)
        state_dir.mkdir(parents=True, exist_ok=True)
    state_path = state_dir / "terraform.tfstate"
    state_path.write_text(json.dumps(state_doc, indent=2) + "\n", encoding="utf-8")

    real_id_map = {real_addr(k): v for k, v in id_map.items()}
    return SimulatedDeployResult(
        session=session,
        state_path=state_path,
        region=region,
        resource_ids=real_id_map,
        inline_rule_groups={},
    )
