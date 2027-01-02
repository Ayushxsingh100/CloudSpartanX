"""Guard rules on Azure and Google Cloud (second day, E-04).

A rule is written once, in the words of AWS. For another cloud the same question is asked of its
own records. What cannot be answered from them is Not checked, never clean. Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime
from typing import Any, Final

from cloudspartanx import azure_checks, gcp_checks
from cloudspartanx.guard_eval import _parse_iso, evaluate_guard_policy
from cloudspartanx.guard_templates import GPU_TYPES_REGEX
from cloudspartanx.snapshot import SNAPSHOT_TAGS, cloud_of, snapshot_freshness

CLOUDS: Final = ("aws", "azure", "gcp")
NAMES: Final = {"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud"}

# The records that stand for a server, a disk and a database, and the read of each.
_KINDS: Final[dict[str, dict[str, dict[str, str]]]] = {
    "azure": {
        "aws.ec2": {"compute/virtual_machine": "compute:virtual_machines"},
        "aws.ebs": {"compute/disk": "compute:disks"},
        "aws.rds": {"sql/server": "sql:servers", "postgresql/server": "postgresql:servers"},
    },
    "gcp": {
        "aws.ec2": {"compute/instance": "compute:instances"},
        "aws.ebs": {"compute/disk": "compute:disks"},
        "aws.rds": {"sql/instance": "sql:instances"},
    },
}
_PORT_READS: Final = {
    "azure": (
        "network:interfaces",
        "network:public_addresses",
        "network:security_groups",
        "network:virtual_networks",
    ),
    "gcp": ("compute:effective_firewalls", "compute:firewalls", "compute:instances"),
}
_STORE_READS: Final = {
    "azure": ("storage:accounts",),
    "gcp": ("storage:bucket_rights", "storage:buckets"),
}
_DATABASE_READS: Final = {
    "azure": (
        "postgresql:firewall_rules",
        "postgresql:servers",
        "sql:firewall_rules",
        "sql:servers",
    ),
    "gcp": ("sql:instances",),
}
_REGION_FORMS: Final = {
    "aws": re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$"),
    "azure": re.compile(r"^[a-z]+\d?$"),
    "gcp": re.compile(r"^[a-z]+-[a-z]+\d+$"),
}
_GCP_GPU: Final = re.compile(r"^(a2|a3|a4|g2|g4)-")


def clouds_of(policy: dict[str, Any]) -> list[str]:
    """The clouds a rule counts for. A rule that names none counts for all."""
    return list(policy.get("clouds") or CLOUDS)


def _walk(filters: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    for flt in filters:
        yield flt
        for key in ("and", "or", "not"):
            yield from _walk(flt.get(key, []))


def region_clouds(region: str) -> list[str]:
    """The clouds whose regions are written like this one."""
    return [cloud for cloud, form in _REGION_FORMS.items() if form.match(region)]


def regions_not_of(policy: dict[str, Any], cloud: str) -> bool:
    """A rule about regions that names only regions of other clouds cannot judge this one."""
    named = [r for f in _walk(policy["filters"]) for r in f.get("regions", [])]
    others = [form for name, form in _REGION_FORMS.items() if name != cloud]
    own = _REGION_FORMS[cloud]
    return bool(named) and all(
        not own.match(r) and any(form.match(r) for form in others) for r in named
    )


def _answer(
    policy: dict[str, Any],
    state: str,
    reads: dict[str, str],
    breaches: list[dict[str, Any]],
    unjudged: list[dict[str, Any]],
) -> dict[str, Any]:
    status = "breach" if breaches else "clean"
    if not breaches and (unjudged or state != "fresh"):
        status = "not_checked"
    return {
        "status": status,
        "policy_name": policy["name"],
        "snapshot_state": state,
        "breaches": breaches,
        "not_checked": unjudged,
        "notes": [],
        "reads": reads,
    }


def not_counted(policy: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
    out = _answer(policy, "fresh", {}, [], [])
    return {**out, "status": "not_counted", "captured_at": snapshot.get("captured_at")}


def _unjudged(record: dict[str, Any], why: str) -> dict[str, Any]:
    return {"resource": {"ResourceKey": record.get("key")}, "missing_fields": [], "reason": why}


def _port_or_store(
    policy: dict[str, Any], snapshot: dict[str, Any], cloud: str
) -> tuple[tuple[str, ...], list[str], list[str]] | None:
    """(the reads, the keys that break the rule, the keys that cannot be judged), for a rule about
    open ports, public storage or a public database. None for another kind of rule."""
    module = azure_checks if cloud == "azure" else gcp_checks
    ports = sorted(
        {int(p) for f in _walk(policy["filters"]) if f.get("type") == "ingress" for p in f["Ports"]}
    )
    judged = azure_checks._Judged()
    wanted = azure_checks._Estate(snapshot) if cloud == "azure" else snapshot
    if ports:
        codes = {p: f"PORT_{p}" for p in ports}
        module.open_ports(wanted, judged, codes)
        reads, rules = _PORT_READS[cloud], set(codes.values())
    elif {"public_access_blocked": False} in policy["filters"]:
        (azure_checks._storage if cloud == "azure" else gcp_checks.buckets)(wanted, judged)
        reads = _STORE_READS[cloud]
        rules = {"STORAGE_PUBLIC_ACCESS_ALLOWED", "BUCKET_OPEN_TO_EVERYBODY"}
    elif {"PubliclyAccessible": True} in policy["filters"]:
        (azure_checks._databases if cloud == "azure" else gcp_checks.databases)(wanted, judged)
        reads = _DATABASE_READS[cloud]
        rules = {"DATABASE_OPEN_TO_INTERNET", "DATABASE_OPEN_TO_ALL_OF_AZURE"}
    else:
        return None
    found = sorted({f["resource_key"] for f in judged.findings if f["rule"] in rules})
    unknown = sorted({key for key, rule in judged.unjudged if rule in rules} - set(found))
    return reads, found, unknown


def _gpu(cloud: str, attributes: dict[str, Any]) -> bool | None:
    if cloud == "azure":
        size = attributes.get("vm_size")
        return None if size is None else str(size).lower().startswith("standard_n")
    kind = attributes.get("machine_type")
    if kind is None:
        return None
    if _GCP_GPU.match(kind) or attributes.get("accelerators"):
        return True
    # Only a server of the family n1 can have a chip added to it.
    return None if kind.startswith("n1-") and attributes.get("accelerators") is None else False


def _looks_of(cloud: str, size: str) -> bool:
    if cloud == "azure":
        return size.startswith(("Standard_", "Basic_"))
    return "-" in size and "." not in size


def _as_aws(
    policy: dict[str, Any], record: dict[str, Any], cloud: str, captured: Any
) -> dict[str, Any]:
    """One record with the field names of the rules. A value that was not read stays None."""
    a = record.get("attributes") or {}
    out: dict[str, Any] = {
        "ResourceKey": record.get("key"),
        "Tags": record.get("tags"),
        "Region": None if record.get("region") == "unknown" else record.get("region"),
    }
    if policy["resource"] == "aws.ebs":
        return {**out, "VolumeId": record.get("aws_id")}
    if policy["resource"] == "aws.rds":
        return {**out, "DBInstanceIdentifier": record.get("aws_id")}
    state = a.get("power_state") if cloud == "azure" else a.get("status")
    state = None if state is None else str(state).lower()
    # Only a server that runs has a running time: one that does not cannot break such a rule.
    started = a.get("started_at") if state in (None, "running") else captured
    size = a.get("vm_size") if cloud == "azure" else a.get("machine_type")
    filters = list(_walk(policy["filters"]))
    if any(f.get("value") == GPU_TYPES_REGEX for f in filters):
        gpu = _gpu(cloud, a)
        size = None if gpu is None else "g0.with-gpu" if gpu else "t0.without-gpu"
    for flt in filters:  # a list of sizes of another cloud says nothing about this one
        listed = flt.get("key") == "InstanceType" and flt.get("op") == "not-in"
        if listed and not any(_looks_of(cloud, str(v)) for v in flt["value"]):
            size = None
    return {
        **out,
        "InstanceId": record.get("aws_id"),
        "Name": record.get("name"),
        "InstanceType": size,
        "State": state,
        "LaunchTime": started,
    }


def _tags_needed(filters: list[dict[str, Any]]) -> set[str]:
    needed = {
        str(f["tag"]) for f in _walk(filters) if f.get("type") in ("missing-tag", "expired-tag")
    }
    if any(f.get("type") == "not-production" for f in _walk(filters)):
        needed.add("Environment")
    return needed


def evaluate_other(
    policy: dict[str, Any], snapshot: dict[str, Any], *, now: datetime
) -> dict[str, Any]:
    """One rule on a snapshot of Azure or Google Cloud."""
    cloud = cloud_of(snapshot)
    coverage = snapshot.get("coverage") if isinstance(snapshot.get("coverage"), dict) else {}
    kinds = _KINDS[cloud].get(str(policy["resource"]), {})
    judged = _port_or_store(policy, snapshot, cloud)
    reads = judged[0] if judged else tuple(sorted(kinds.values()))
    said = {name: coverage.get(name, "not_asked") for name in reads}
    state = snapshot_freshness({**snapshot, "coverage": said}, now=now) if said else "unknown"
    records = [r for r in snapshot.get("resources") or [] if isinstance(r, dict)]
    taken = _parse_iso(snapshot.get("captured_at"))
    by_key = {r.get("key"): r for r in records}
    if judged:
        breaches = [{"ResourceKey": key, "Reads": list(reads)} for key in judged[1]]
        unjudged = [_unjudged(by_key.get(k, {"key": k}), "cannot be judged") for k in judged[2]]
        out = _answer(policy, state, said, breaches, unjudged)
    else:
        mine = [r for r in records if f"{r.get('service')}/{r.get('resource_type')}" in kinds]
        if not kinds or regions_not_of(policy, cloud):
            why = (
                f"the rule names no region of {NAMES[cloud]}"
                if kinds
                else f"this rule cannot be judged for {NAMES[cloud]}"
            )
            out = _answer(policy, state, said, [], [_unjudged(r, why) for r in mine])
            out["status"] = "not_checked"
        else:
            resources = [_as_aws(policy, r, cloud, snapshot.get("captured_at")) for r in mine]
            if _tags_needed(policy["filters"]) - set(snapshot.get("tags_kept") or SNAPSHOT_TAGS):
                resources = [{**r, "Tags": None} for r in resources]
            out = evaluate_guard_policy(
                policy,
                resources,
                now=min(taken, now) if taken else now,
                snapshot_state=state,
            )
            for found in out["breaches"]:
                found["Reads"] = sorted(kinds.values())
            out["reads"] = said
    out["captured_at"] = snapshot.get("captured_at")
    return out
