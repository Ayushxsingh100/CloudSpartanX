"""Every guardian check over one snapshot, in plain words.

A check whose read was refused, or whose field is missing, is ``not_checked``. It is never clean.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from cloudspartanx import azure_checks, gcp_checks
from cloudspartanx.checks_ext import OUTDATED_LAMBDA_RUNTIMES
from cloudspartanx.guard_clouds import NAMES
from cloudspartanx.problems import TITLES
from cloudspartanx.problems import title as problem_title

_OLD_SERVERS: Final = ("t2.", "m4.", "c4.", "r4.")
_OLD_DATABASES: Final = ("db.t2.", "db.m4.", "db.r4.")
_WORLD: Final = frozenset({"0.0.0.0/0", "::/0"})
_WEIGHT: Final = {"Critical": 40, "High": 30, "Medium": 20, "Low": 10}
# Sent by ``watch`` in the same round. Never held back for the weekly list.
PUBLIC_DATA: Final = frozenset(
    {"RDS_PUBLICLY_ACCESSIBLE", "S3_PUBLIC_ACCESS_NOT_BLOCKED", "EBS_SNAPSHOT_PUBLIC"}
)
_IMMEDIATE: Final = PUBLIC_DATA | {"SSH_OPEN_TO_INTERNET"}

Record = Mapping[str, Any]


@dataclass(frozen=True)
class Check:
    check_id: str
    group: str  # security, waste or settings
    severity: str
    reads: tuple[str, ...]
    title: str
    why: str
    what_to_do: str
    # Which resources it looks at. None: the scan itself finds these.
    target: tuple[str, str] | None = None
    fields: tuple[str, ...] = ()  # each must have a value
    present: tuple[str, ...] = ()  # each must be there, and may be empty
    bad: Callable[[Record, Mapping[str, Any]], bool | None] | None = None  # None: unknown


def _attrs(rec: Record) -> Mapping[str, Any]:
    return rec.get("attributes") or {}


def _open_port(*ports: int) -> Callable[[Record, Mapping[str, Any]], bool]:
    def bad(rec: Record, _: Mapping[str, Any]) -> bool:
        a = _attrs(rec)
        if a.get("is_egress") or str(a.get("ip_protocol")) not in ("tcp", "6"):
            return False
        if a.get("cidr_ipv4") not in _WORLD and a.get("cidr_ipv6") not in _WORLD:
            return False
        low, high = a.get("from_port"), a.get("to_port")
        if low is None or high is None:
            return True
        return any(int(low) <= port <= int(high) for port in ports)

    return bad


def _all_open(rec: Record, _: Mapping[str, Any]) -> bool:
    a = _attrs(rec)
    world = a.get("cidr_ipv4") in _WORLD or a.get("cidr_ipv6") in _WORLD
    return not a.get("is_egress") and str(a.get("ip_protocol")) == "-1" and world


def _is(field: str, value: Any) -> Callable[[Record, Mapping[str, Any]], bool]:
    return lambda rec, _: _attrs(rec).get(field) == value


def _starts(field: str, prefixes: tuple[str, ...]) -> Callable[[Record, Mapping[str, Any]], bool]:
    return lambda rec, _: str(_attrs(rec).get(field)).startswith(prefixes)


def _customer_key_not_rotated(rec: Record, _: Mapping[str, Any]) -> bool:
    a = _attrs(rec)
    return (
        a.get("key_manager") == "CUSTOMER"
        and a.get("key_state") == "Enabled"
        and a.get("key_spec") == "SYMMETRIC_DEFAULT"
        and a.get("rotation_enabled") is False
    )


def _plain_http(rec: Record, _: Mapping[str, Any]) -> bool:
    a = _attrs(rec)
    return str(a.get("protocol")) == "HTTP" and a.get("redirects_https") is False


def _stopped_with_large_disk(rec: Record, seen: Mapping[str, Any]) -> bool:
    return (
        _attrs(rec).get("state") == "stopped" and seen["disk_gb"].get(rec.get("aws_id"), 0) >= 100
    )


def _nat_without_servers(rec: Record, seen: Mapping[str, Any]) -> bool:
    return _attrs(rec).get("vpc_id") not in seen["running_vpcs"]


def _no_owner(rec: Record, seen: Mapping[str, Any]) -> bool | None:
    tags = rec.get("tags")
    if not isinstance(tags, Mapping) or not seen["owner_kept"]:
        return None
    return not tags.get("Owner")


def _single_zone_production(rec: Record, seen: Mapping[str, Any]) -> bool | None:
    tags = rec.get("tags")
    if not isinstance(tags, Mapping) or not seen["environment_kept"]:
        return None
    production = any(
        k.casefold() == "environment" and "prod" in str(v).casefold() for k, v in tags.items()
    )
    return production and _attrs(rec).get("multi_az") is False


_SG: Final = ("ec2", "security_group_rule")
_SG_READ: Final = ("ec2:security_group_rules",)
_SG_FIELDS: Final = ("is_egress", "ip_protocol")
_DB: Final = ("rds", "db_instance")
_DB_READ: Final = ("rds:db_instances",)
_SERVER: Final = ("ec2", "instance")
_SERVER_READ: Final = ("ec2:instances",)
_DISK: Final = ("ec2", "volume")
_DISK_READ: Final = ("ec2:volumes",)
_BUCKET: Final = ("s3", "bucket")
_FUNCTION: Final = ("lambda", "function")
_TRAIL: Final = ("cloudtrail", "trail")

CHECKS: Final[tuple[Check, ...]] = (
    Check(
        "SSH_OPEN_TO_INTERNET",
        "security",
        "High",
        _SG_READ,
        "Remote login (SSH) is open to everyone",
        "Anyone on the internet can try to log in to the server.",
        "Allow port 22 only from your own address, or use Session Manager.",
        _SG,
        _SG_FIELDS,
        bad=_open_port(22),
    ),
    Check(
        "RDP_OPEN_TO_INTERNET",
        "security",
        "High",
        _SG_READ,
        "Remote desktop is open to everyone",
        "Anyone on the internet can try to log in to the server.",
        "Allow port 3389 only from your own address.",
        _SG,
        _SG_FIELDS,
        bad=_open_port(3389),
    ),
    Check(
        "DATABASE_PORT_OPEN_TO_INTERNET",
        "security",
        "High",
        _SG_READ,
        "A database port is open to everyone",
        "A database that the internet can reach can be attacked and emptied.",
        "Allow the port only from the security group of your application.",
        _SG,
        _SG_FIELDS,
        bad=_open_port(1433, 1521, 3306, 5432, 6379, 27017),
    ),
    Check(
        "ALL_PORTS_OPEN_TO_INTERNET",
        "security",
        "High",
        _SG_READ,
        "Every port is open to everyone",
        "Every service on the server can be reached from the internet.",
        "Remove the rule and allow only the ports you need.",
        _SG,
        _SG_FIELDS,
        bad=_all_open,
    ),
    Check(
        "RDS_PUBLICLY_ACCESSIBLE",
        "security",
        "High",
        _DB_READ,
        "A database is public",
        "The database has an address that the internet can reach.",
        "Turn public access off.",
        _DB,
        ("publicly_accessible",),
        bad=_is("publicly_accessible", True),
    ),
    Check(
        "RDS_STORAGE_UNENCRYPTED",
        "security",
        "Medium",
        _DB_READ,
        "A database is stored without encryption",
        "Its disks and copies can be read by whoever gets them.",
        "Copy it to an encrypted database. This needs a planned stop.",
        _DB,
        ("storage_encrypted",),
        bad=_is("storage_encrypted", False),
    ),
    Check(
        "RDS_NO_BACKUPS",
        "settings",
        "High",
        _DB_READ,
        "A database has no backups",
        "A mistake or a failure loses the data for good.",
        "Keep backups for at least 7 days.",
        _DB,
        ("backup_retention_period",),
        bad=_is("backup_retention_period", 0),
    ),
    Check(
        "RDS_NO_DELETION_PROTECTION",
        "settings",
        "Medium",
        _DB_READ,
        "A database can be deleted by one call",
        "One wrong command removes it.",
        "Turn deletion protection on.",
        _DB,
        ("deletion_protection",),
        bad=_is("deletion_protection", False),
    ),
    Check(
        "EBS_VOLUME_UNENCRYPTED",
        "security",
        "Medium",
        _DISK_READ,
        "A disk is not encrypted",
        "Its data and copies can be read by whoever gets them.",
        "Make an encrypted copy and use it instead.",
        _DISK,
        ("encrypted",),
        bad=_is("encrypted", False),
    ),
    Check(
        "EBS_SNAPSHOT_PUBLIC",
        "security",
        "High",
        ("ec2:ebs_snapshots",),
        "A disk copy is public",
        "Every AWS account can copy it and read the data.",
        "Make the copy private.",
        ("ec2", "ebs_snapshot"),
        ("public",),
        bad=_is("public", True),
    ),
    Check(
        "S3_PUBLIC_ACCESS_NOT_BLOCKED",
        "security",
        "High",
        ("s3:buckets", "s3:public_access"),
        "A bucket can be made public",
        "Without the block, one policy shows its files to the world.",
        "Turn on all four public access blocks.",
        _BUCKET,
        ("public_access_blocked",),
        bad=_is("public_access_blocked", False),
    ),
    Check(
        "S3_DEFAULT_ENCRYPTION_MISSING",
        "security",
        "Medium",
        ("s3:buckets", "s3:encryption"),
        "A bucket has no default encryption",
        "Files may be stored without encryption.",
        "Turn default encryption on.",
        _BUCKET,
        ("default_encryption",),
        bad=_is("default_encryption", False),
    ),
    Check(
        "S3_ACCESS_LOGS_MISSING",
        "settings",
        "Low",
        ("s3:buckets", "s3:logging"),
        "A bucket keeps no access log",
        "Nobody can tell afterwards who read the files.",
        "Turn access logging on.",
        _BUCKET,
        ("access_logging",),
        bad=_is("access_logging", False),
    ),
    Check(
        "LAMBDA_PUBLIC_URL_NO_AUTH",
        "security",
        "High",
        ("lambda:functions", "lambda:url_config"),
        "A function can be called by anyone",
        "Its web address asks for no sign-in.",
        "Require IAM sign-in or remove the address.",
        _FUNCTION,
        present=("url_auth_type",),
        bad=_is("url_auth_type", "NONE"),
    ),
    Check(
        "LAMBDA_PUBLIC_POLICY",
        "security",
        "High",
        ("lambda:functions", "lambda:policy"),
        "A function policy allows everyone",
        "Any AWS account can run it, and you pay.",
        "Name the callers in the policy.",
        _FUNCTION,
        ("public_policy",),
        bad=_is("public_policy", True),
    ),
    Check(
        "LAMBDA_OUTDATED_RUNTIME",
        "settings",
        "Medium",
        ("lambda:functions",),
        "A function uses a runtime without updates",
        "Security repairs for it have stopped.",
        "Move to a current runtime.",
        _FUNCTION,
        ("runtime",),
        bad=lambda rec, _: _attrs(rec).get("runtime") in OUTDATED_LAMBDA_RUNTIMES,
    ),
    Check(
        "KMS_ROTATION_DISABLED",
        "settings",
        "Low",
        ("kms:keys",),
        "An encryption key is never changed",
        "A leaked key stays useful for ever.",
        "Turn key rotation on.",
        ("kms", "key"),
        ("key_manager", "key_state", "key_spec"),
        ("rotation_enabled",),
        bad=_customer_key_not_rotated,
    ),
    Check(
        "ECS_TASK_PRIVILEGED",
        "security",
        "High",
        ("ecs:task_definitions",),
        "A container runs with full rights on its server",
        "Whoever takes over the container takes over the server.",
        "Remove the privileged setting.",
        ("ecs", "task_definition"),
        ("privileged",),
        bad=_is("privileged", True),
    ),
    Check(
        "ECS_SERVICE_PUBLIC_IP",
        "security",
        "Medium",
        ("ecs:services",),
        "Containers get public addresses",
        "They can be reached without going through a load balancer.",
        "Run them in private subnets without a public address.",
        ("ecs", "service"),
        present=("assign_public_ip",),
        bad=_is("assign_public_ip", "ENABLED"),
    ),
    Check(
        "ELB_HTTP_NO_HTTPS_REDIRECT",
        "security",
        "Medium",
        ("elbv2:listeners",),
        "A load balancer answers without encryption",
        "Passwords and data can be read on the way.",
        "Redirect HTTP to HTTPS.",
        ("elbv2", "listener"),
        ("protocol", "redirects_https"),
        bad=_plain_http,
    ),
    Check(
        "CLOUDTRAIL_MISSING",
        "settings",
        "High",
        ("cloudtrail:trails",),
        "Nothing records what is done in the account",
        "After a break-in nobody can see what happened.",
        "Create a trail for all regions.",
    ),
    Check(
        "CLOUDTRAIL_NOT_LOGGING",
        "settings",
        "High",
        ("cloudtrail:trails",),
        "The record of account actions is switched off",
        "Actions are not written down.",
        "Start logging on the trail.",
        _TRAIL,
        ("is_logging",),
        bad=_is("is_logging", False),
    ),
    Check(
        "CLOUDTRAIL_NOT_MULTI_REGION",
        "settings",
        "Medium",
        ("cloudtrail:trails",),
        "The record covers one region only",
        "Actions in other regions are not written down.",
        "Make the trail cover all regions.",
        _TRAIL,
        ("is_multi_region_trail",),
        bad=_is("is_multi_region_trail", False),
    ),
    Check(
        "VPC_FLOW_LOGS_MISSING",
        "settings",
        "Low",
        ("ec2:vpcs", "ec2:flow_logs"),
        "A network keeps no traffic log",
        "After a problem nobody can see who talked to whom.",
        "Turn flow logs on.",
    ),
    Check(
        "IAM_FULL_ADMIN",
        "security",
        "High",
        ("iam:roles", "iam:policies"),
        "A role or user may do everything",
        "Whoever takes it over controls the whole account.",
        "Give only the permissions that are used.",
    ),
    Check(
        "IAM_ROLE_PUBLIC_TRUST",
        "security",
        "High",
        ("iam:roles",),
        "A role can be taken by any account",
        "Strangers can act inside your account.",
        "Name who may take the role.",
    ),
    Check(
        "WASTE_UNATTACHED_VOLUME",
        "waste",
        "Low",
        _DISK_READ,
        "A disk that no server uses",
        "It costs money every hour.",
        "Take a copy if needed, then delete it.",
        _DISK,
        present=("attached_instance_ids",),
        bad=lambda rec, _: not _attrs(rec).get("attached_instance_ids"),
    ),
    Check(
        "WASTE_UNUSED_EIP",
        "waste",
        "Low",
        ("ec2:addresses",),
        "A public address that nothing uses",
        "AWS charges for it every hour.",
        "Release it if nothing needs it.",
        ("ec2", "eip"),
        present=("association_id", "instance_id"),
        bad=lambda rec, _: (
            not _attrs(rec).get("association_id") and not _attrs(rec).get("instance_id")
        ),
    ),
    Check(
        "WASTE_LB_NO_HEALTHY_TARGETS",
        "waste",
        "Medium",
        ("elbv2:target_groups", "elbv2:target_health"),
        "A load balancer has no healthy server behind it",
        "Visitors get errors and you still pay.",
        "Repair the servers or remove the load balancer.",
        ("elbv2", "target_group"),
        ("healthy_targets",),
        bad=_is("healthy_targets", 0),
    ),
    Check(
        "WASTE_CLASSIC_LB_EMPTY",
        "waste",
        "Medium",
        ("elb:load_balancers",),
        "An old-style load balancer with no server",
        "It costs money every hour and serves nothing.",
        "Delete it if nothing needs it.",
        ("elb", "classic_load_balancer"),
        present=("instance_ids",),
        bad=lambda rec, _: not _attrs(rec).get("instance_ids"),
    ),
    Check(
        "WASTE_STOPPED_SERVER_LARGE_DISK",
        "waste",
        "Low",
        ("ec2:instances", "ec2:volumes"),
        "A stopped server still keeps large disks",
        "Disks are paid also while the server is stopped.",
        "Copy the data and delete the server, or start using it.",
        _SERVER,
        ("state",),
        bad=_stopped_with_large_disk,
    ),
    Check(
        "WASTE_NAT_EMPTY_SUBNET",
        "waste",
        "Medium",
        ("ec2:nat_gateways", "ec2:instances"),
        "A NAT gateway where no server runs",
        "It has a fixed price per hour, also without traffic.",
        "Check that nothing uses it, then delete it.",
        ("ec2", "nat_gateway"),
        ("vpc_id",),
        bad=_nat_without_servers,
    ),
    Check(
        "SETTINGS_OLD_INSTANCE_TYPE",
        "settings",
        "Low",
        _SERVER_READ,
        "A server of an old generation",
        "Newer types are usually faster for the same money.",
        "Plan a change to a current type.",
        _SERVER,
        ("instance_type",),
        bad=_starts("instance_type", _OLD_SERVERS),
    ),
    Check(
        "SETTINGS_OLD_DATABASE_CLASS",
        "settings",
        "Low",
        _DB_READ,
        "A database of an old generation",
        "Newer classes are usually faster for the same money.",
        "Plan a change to a current class.",
        _DB,
        ("db_instance_class",),
        bad=_starts("db_instance_class", _OLD_DATABASES),
    ),
    Check(
        "SETTINGS_OLD_DISK_TYPE",
        "waste",
        "Low",
        _DISK_READ,
        "A disk of the older gp2 type",
        "gp3 costs less per GB.",
        "Change the disk type to gp3.",
        _DISK,
        ("volume_type",),
        bad=_is("volume_type", "gp2"),
    ),
    Check(
        "SETTINGS_PRODUCTION_DATABASE_ONE_ZONE",
        "settings",
        "Medium",
        _DB_READ,
        "A production database in one zone only",
        "When that zone fails, the database is down.",
        "Turn Multi-AZ on.",
        _DB,
        ("multi_az",),
        bad=_single_zone_production,
    ),
    Check(
        "SETTINGS_SUBNET_GIVES_PUBLIC_IP",
        "security",
        "Low",
        ("ec2:subnets",),
        "A subnet gives every new server a public address",
        "A new server is reachable from the internet without anyone deciding it.",
        "Turn automatic public addresses off.",
        ("ec2", "subnet"),
        ("map_public_ip_on_launch",),
        bad=_is("map_public_ip_on_launch", True),
    ),
    Check(
        "SETTINGS_MISSING_OWNER_TAG",
        "settings",
        "Low",
        _SERVER_READ,
        "A server without an owner",
        "Nobody answers for it when it costs money or breaks.",
        "Add an Owner tag.",
        _SERVER,
        bad=_no_owner,
    ),
)

BY_ID: Final = {check.check_id: check for check in CHECKS}


def _context(snapshot: Mapping[str, Any], resources: list[Record]) -> dict[str, Any]:
    disk_gb: dict[Any, int] = {}
    vpcs: set[Any] = set()
    for rec in resources:
        a = _attrs(rec)
        if rec.get("resource_type") == "volume" and isinstance(a.get("size"), int):
            for server in a.get("attached_instance_ids") or []:
                disk_gb[server] = disk_gb.get(server, 0) + a["size"]
        if rec.get("resource_type") == "instance" and a.get("state") == "running":
            vpcs.add(a.get("vpc_id"))
    kept = snapshot.get("tags_kept")
    names = None if kept is None else {str(t).casefold() for t in kept}
    return {
        "disk_gb": disk_gb,
        "running_vpcs": vpcs,
        "owner_kept": names is None or "owner" in names,
        "environment_kept": names is None or "environment" in names,
    }


def _result(check: Check, key: str, name: str) -> dict[str, Any]:
    return {
        "check_id": check.check_id,
        "group": check.group,
        "severity": check.severity,
        "resource_key": key,
        "name": name,
        "immediate": check.check_id in _IMMEDIATE,
        "title": check.title,
        "what": f"{check.title}: {name or key.split(':')[-1]}",
        "why": check.why,
        "what_to_do": check.what_to_do,
    }


def _same(key: str) -> str:
    """A key without provider, account and region, so that one thing is listed once."""
    return ":".join(str(key).split(":")[3:]) or str(key)


def check_table() -> list[dict[str, Any]]:
    """Which check exists for which cloud, made from the checks themselves.

    Checks of different clouds about the same problem are one row. A cloud without a check for it
    has None there.
    """
    rows: dict[str, dict[str, Any]] = {}
    ids = {
        "aws": [check.check_id for check in CHECKS],
        "azure": list(azure_checks.CHECKS),
        "gcp": list(gcp_checks.CHECKS),
    }
    for cloud, rules in ids.items():
        for rule in rules:
            title = TITLES.get(rule) or BY_ID[rule].title
            row = rows.setdefault(title, {"title": title, "aws": None, "azure": None, "gcp": None})
            row[cloud] = rule
    return [rows[title] for title in sorted(rows)]


def table_for_people() -> list[dict[str, Any]]:
    """The same table with yes and no, for the page and the API."""
    return [
        {"title": row["title"], **{cloud: row[cloud] is not None for cloud in NAMES}}
        for row in check_table()
    ]


def table_as_text() -> str:
    lines = [["Check", *NAMES.values()]]
    for row in check_table():
        lines.append([row["title"], *("yes" if row[c] else "missing" for c in NAMES)])
    widths = [max(len(line[i]) for line in lines) for i in range(len(lines[0]))]
    out = [
        " | ".join(cell.ljust(w) for cell, w in zip(line, widths, strict=True)) for line in lines
    ]
    out.insert(1, "-+-".join("-" * w for w in widths))
    return "\n".join(line.rstrip() for line in out)


def missing_checks(cloud: str) -> list[dict[str, str]]:
    """One line for each check of the table that this cloud does not have."""
    if cloud not in NAMES:
        return []
    return [
        {
            "check_id": row["aws"] or row["azure"] or row["gcp"],
            "reason": f"there is no check for {NAMES[cloud]}",
        }
        for row in check_table()
        if row[cloud] is None
    ]


def _found_by_scan(finding: Mapping[str, Any]) -> dict[str, Any]:
    rule, key = str(finding.get("rule") or ""), str(finding.get("resource_key") or "")
    check = BY_ID.get(rule) or Check(
        rule,
        "security",
        str(finding.get("severity") or "Medium"),
        (),
        problem_title(rule),
        str(finding.get("description") or "The scan reported this."),
        "Read the finding and decide what to change.",
    )
    return _result(check, key, key.split(":")[-1])


def _other_cloud(snapshot: Mapping[str, Any], cloud: str) -> dict[str, Any]:
    """The checks of Azure or Google Cloud. What did not run or could not be judged is said."""
    module = {"azure": azure_checks, "gcp": gcp_checks}.get(cloud)
    stored = [f for f in snapshot.get("findings") or [] if isinstance(f, Mapping)]
    not_checked: list[dict[str, str]] = []

    def say(check_id: str, reason: str) -> None:
        not_checked.append({"check_id": check_id, "reason": reason})

    say(
        "GUARDIAN",
        "many of the guardian's own checks are for AWS only, so they did not run: "
        "the table of checks says which",
    )
    judged: list[Mapping[str, Any]] = []
    if module is None:
        say("GUARDIAN", f"there is no check for the cloud {cloud}")
    else:
        coverage = snapshot.get("coverage") or {}
        try:
            judged, lines, unjudged = module.judge(dict(snapshot))
        except (AttributeError, KeyError, TypeError):
            # A saved file that lacks a field is not clean.
            lines, unjudged = [], frozenset()
            for rule in module.CHECKS:
                say(rule, "the saved scan could not be judged")
        for line in lines:
            say("GUARDIAN", line)
        for rule, reads in module.CHECKS.items():
            missing = [r for r in reads if coverage.get(r) != "complete"]
            if rule == "DISK_WITHOUT_OWN_KEY" and coverage.get(module.ASKED_OWN_KEY) != "complete":
                say(rule, "only checked when the connection asks for it, and all disks were read")
            if missing:
                say(rule, f"incomplete reads: {', '.join(missing)}")
                continue
            names = sorted({str(k).split(":")[-1] for k, r in unjudged if r == rule})
            if names:
                say(rule, f"could not be judged for: {', '.join(names[:5])}")
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in [*stored, *judged]:
        pair = (str(finding.get("rule") or ""), _same(str(finding.get("resource_key") or "")))
        found.setdefault(pair, _found_by_scan(finding))
    findings = sorted(
        found.values(),
        key=lambda f: (-_WEIGHT.get(f["severity"], 0), f["check_id"], f["resource_key"]),
    )
    return {"findings": findings, "not_checked": not_checked}


def run_all_checks(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Every check, and the findings of the scan itself, without doubles."""
    cloud = str(snapshot.get("cloud") or "aws")
    if cloud != "aws":
        return _other_cloud(snapshot, cloud)
    coverage = snapshot.get("coverage") or {}
    resources = [r for r in (snapshot.get("resources") or []) if isinstance(r, Mapping)]
    seen = _context(snapshot, resources)
    found: dict[tuple[str, str], dict[str, Any]] = {}
    not_checked: list[dict[str, str]] = []
    for check in CHECKS:
        missing = [r for r in check.reads if coverage.get(r) != "complete"]
        # A region outside the home region does not ask for S3 and IAM; the home region does.
        if missing and all(
            coverage.get(r) == "not_asked" and r.startswith(("s3:", "iam:")) for r in missing
        ):
            continue
        if missing:
            reason = f"incomplete reads: {', '.join(missing)}"
            not_checked.append({"check_id": check.check_id, "reason": reason})
            continue
        if check.target is None or check.bad is None:
            continue
        unknown: list[str] = []
        for rec in resources:
            if (rec.get("service"), rec.get("resource_type")) != check.target:
                continue
            attrs, key = _attrs(rec), str(rec.get("key") or "")
            name = str(rec.get("name") or rec.get("aws_id") or "")
            if any(attrs.get(f) is None for f in check.fields) or any(
                f not in attrs for f in check.present
            ):
                unknown.append(name)
                continue
            verdict = check.bad(rec, seen)
            if verdict is None:
                unknown.append(name)
            elif verdict:
                found[(check.check_id, _same(key))] = _result(check, key, name)
        if unknown:
            reason = f"a field or tag was not read for: {', '.join(sorted(unknown)[:5])}"
            not_checked.append({"check_id": check.check_id, "reason": reason})
    for finding in snapshot.get("findings") or []:
        rule, key = str(finding.get("rule") or ""), str(finding.get("resource_key") or "")
        if (rule, _same(key)) in found:
            continue
        check = BY_ID.get(rule) or Check(
            rule,
            "security",
            str(finding.get("severity") or "Medium"),
            (),
            rule.replace("_", " ").capitalize(),
            str(finding.get("description") or "The scan reported this."),
            "Read the finding and decide what to change.",
        )
        found[(rule, _same(key))] = _result(check, key, key.split(":")[-1])
    findings = sorted(
        found.values(),
        key=lambda f: (-_WEIGHT.get(f["severity"], 0), f["check_id"], f["resource_key"]),
    )
    return {"findings": findings, "not_checked": not_checked}


__all__ = [
    "BY_ID",
    "CHECKS",
    "PUBLIC_DATA",
    "Check",
    "check_table",
    "missing_checks",
    "run_all_checks",
    "table_as_text",
    "table_for_people",
]
