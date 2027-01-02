"""Dependency map (``cloudspartanx-graph-1``) and reverse impact analysis.

Edges point from **dependent** (``from``) to **dependency** (``to``).
Impact analysis traverses in reverse (``to`` -> ``from``) to answer:
"who depends on this resource?".

Incomplete, partial, failed, or stale snapshot data never produces a false
"none found" or "limited" answer — it reports ``unknown`` or ``at least ...``.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime
from typing import Any, Final

from cloudspartanx import azure_graph, gcp_graph
from cloudspartanx.identity import GLOBAL_SERVICES
from cloudspartanx.snapshot import cloud_of, snapshot_freshness

GRAPH_SCHEMA: Final = "cloudspartanx-graph-1"
MAX_IMPACT_DEPTH: Final = 6
MAX_IMPACT_NODES: Final = 2000

_NETWORK_USERS: Final = ("ec2:instances", "rds:db_instances", "lambda:functions")
# Reads that must be complete before we can say who uses a resource of this type.
_READS_NEEDED: Final[dict[tuple[str, str], tuple[str, ...]]] = {
    ("ec2", "vpc"): (
        "ec2:subnets",
        "ec2:route_tables",
        "ec2:internet_gateways",
        "ec2:security_groups",
        "rds:db_subnet_groups",
        *_NETWORK_USERS,
    ),
    ("ec2", "subnet"): ("ec2:route_tables", "rds:db_subnet_groups", *_NETWORK_USERS),
    ("ec2", "security_group"): ("ec2:security_group_rules", *_NETWORK_USERS),
    ("ec2", "security_group_rule"): ("ec2:security_groups", *_NETWORK_USERS),
    ("ec2", "route_table"): ("ec2:subnets", "ec2:route_tables", *_NETWORK_USERS),
    ("ec2", "internet_gateway"): ("ec2:route_tables", "ec2:subnets", *_NETWORK_USERS),
    ("ec2", "volume"): ("ec2:instances", "ec2:volumes"),
    ("rds", "db_subnet_group"): ("rds:db_instances",),
    ("iam", "role"): ("ec2:instances", "lambda:functions"),
    ("iam", "instance_profile"): ("ec2:instances", "iam:instance_profiles"),
    ("elbv2", "target_group"): ("elbv2:target_groups", "ecs:services"),
    ("ec2", "instance"): ("ec2:instances",),
}
# Users of a resource that no scan reads yet. They are always named in the answer.
_NEVER_READ: Final[dict[tuple[str, str], str]] = {
    ("ec2", "vpc"): "load balancers, endpoints and other network interfaces",
    ("ec2", "subnet"): "load balancers, endpoints and other network interfaces",
    ("ec2", "security_group"): "load balancers, endpoints and other network interfaces",
    ("ec2", "security_group_rule"): "load balancers, endpoints and other network interfaces",
    ("ec2", "route_table"): "subnets that use the main route table without saying so",
    ("iam", "role"): "roles used by servers (through an instance profile) and other services",
    ("iam", "policy"): "users, groups and roles that have this policy",
    ("kms", "key"): "what is encrypted with this key",
    ("s3", "bucket"): "programs and services that use this bucket",
    ("rds", "db_instance"): "programs that connect to this database",
    ("ec2", "instance"): "load balancers, IP addresses and programs that use this server",
}
_NEVER_READ_DEFAULT: Final = "other services that may use this resource"
# Users that newer scans read. A snapshot without these reads cannot say who they are.
_BALANCED: Final = ("elbv2:load_balancers", "elb:load_balancers")
_PLACED: Final = (*_BALANCED, "ecs:services", "autoscaling:groups")
_NEWER_READS: Final[dict[tuple[str, str], tuple[str, ...]]] = {
    ("ec2", "vpc"): _PLACED,
    ("ec2", "subnet"): _PLACED,
    ("ec2", "security_group"): _PLACED,
    ("ec2", "security_group_rule"): _PLACED,
    ("ec2", "instance"): (
        *_BALANCED,
        "elbv2:target_groups",
        "elbv2:target_health",
        "autoscaling:groups",
        "ec2:addresses",
    ),
    ("iam", "role"): ("iam:instance_profiles", "ecs:task_definitions", "ecs:services"),
}
# What is still not read when the newer reads are complete.
_STILL_NOT_READ: Final[dict[tuple[str, str], str]] = {
    ("ec2", "vpc"): "endpoints and other network interfaces",
    ("ec2", "subnet"): "endpoints and other network interfaces",
    ("ec2", "security_group"): "endpoints and other network interfaces",
    ("ec2", "security_group_rule"): "endpoints and other network interfaces",
    ("ec2", "instance"): "programs that use this server",
    ("iam", "role"): "other services and accounts that use this role",
}


_OTHER_CLOUDS: Final = {"azure": azure_graph, "gcp": gcp_graph}


def _ensure_node(
    nodes: dict[str, dict[str, Any]],
    key: str,
    *,
    kind: str,
    service: str = "unknown",
    resource_type: str = "unknown",
    aws_id: str = "",
    name: str = "",
) -> None:
    if key in nodes:
        # Upgrade unknown placeholder if we later see the real node.
        if nodes[key].get("kind") == "unknown" and kind != "unknown":
            nodes[key] = {
                "key": key,
                "kind": kind,
                "service": service,
                "resource_type": resource_type,
                "aws_id": aws_id,
                "name": name,
            }
        return
    nodes[key] = {
        "key": key,
        "kind": kind,
        "service": service,
        "resource_type": resource_type,
        "aws_id": aws_id,
        "name": name,
    }


def _add_edge(
    edges: list[dict[str, Any]],
    edge_keys: set[tuple[str, str, str, str]],
    *,
    from_key: str,
    to_key: str,
    edge_type: str,
    source: str,
    confidence: str,
    reason: str = "",
) -> None:
    ek = (from_key, to_key, edge_type, source)
    if ek in edge_keys:
        return
    edge_keys.add(ek)
    edges.append(
        {
            "from": from_key,
            "to": to_key,
            "type": edge_type,
            "source": source,
            "confidence": confidence,
            "reason": reason,
        }
    )


def build_graph(
    snapshot: dict[str, Any],
    *,
    tf_edges: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    state_links: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    """Build a ``cloudspartanx-graph-1`` dependency map without mutating ``snapshot``."""
    acct_hash = str(snapshot.get("account_hash") or "")
    region = str(snapshot.get("region") or "us-east-1")

    nodes: dict[str, dict[str, Any]] = {}
    id_to_key: dict[tuple[str, str, str], str] = {}
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[str, str, str, str]] = set()
    conflicts: list[dict[str, Any]] = []

    for rec in snapshot.get("resources") or []:
        if not isinstance(rec, dict):
            continue
        key = rec.get("key")
        if not key:
            continue
        svc = str(rec.get("service") or "unknown")
        rtype = str(rec.get("resource_type") or "unknown")
        aws_id = str(rec.get("aws_id") or "")
        _ensure_node(
            nodes,
            str(key),
            kind="aws",
            service=svc,
            resource_type=rtype,
            aws_id=aws_id,
            name=str(rec.get("name") or ""),
        )
        if aws_id:
            id_to_key[(svc, rtype, aws_id)] = str(key)

    def _ref_key(svc: str, rtype: str, aws_id: str) -> str:
        found = id_to_key.get((svc, rtype, aws_id))
        if found:
            return found
        reg = "global" if svc in ("s3", "iam") else region
        missing_key = f"{cloud_of(snapshot)}:{acct_hash}:{reg}:{svc}:{rtype}:{aws_id}"
        _ensure_node(
            nodes,
            missing_key,
            kind="unknown",
            service=svc,
            resource_type=rtype,
            aws_id=aws_id,
            name=aws_id,
        )
        return missing_key

    other = _OTHER_CLOUDS.get(cloud_of(snapshot))
    if other:  # its own links, with the reason of each
        read = [r for r in snapshot.get("resources") or [] if isinstance(r, dict)]
        for from_key, to_key, edge_type, why in other.links(read):
            _add_edge(
                edges,
                edge_keys,
                from_key=from_key,
                to_key=to_key,
                edge_type=edge_type,
                source=cloud_of(snapshot),
                confidence="confirmed",
                reason=why,
            )

    # Build AWS-confirmed edges from snapshot attributes.
    for rec in [] if other else snapshot.get("resources") or []:
        if not isinstance(rec, dict):
            continue
        src_key = rec.get("key")
        if not src_key:
            continue
        svc = str(rec.get("service") or "")
        rtype = str(rec.get("resource_type") or "")
        attrs = rec.get("attributes") if isinstance(rec.get("attributes"), dict) else {}

        if svc == "ec2" and rtype in ("subnet", "route_table"):
            if attrs.get("vpc_id"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "vpc", str(attrs["vpc_id"])),
                    edge_type="in_vpc",
                    source="aws",
                    confidence="confirmed",
                )
            if rtype == "route_table":
                for sid in attrs.get("subnet_ids") or []:
                    _add_edge(
                        edges,
                        edge_keys,
                        from_key=_ref_key("ec2", "subnet", str(sid)),
                        to_key=str(src_key),
                        edge_type="uses_route_table",
                        source="aws",
                        confidence="confirmed",
                    )
                for gid in attrs.get("gateway_ids") or []:
                    _add_edge(
                        edges,
                        edge_keys,
                        from_key=str(src_key),
                        to_key=_ref_key("ec2", "internet_gateway", str(gid)),
                        edge_type="routes_to_gateway",
                        source="aws",
                        confidence="confirmed",
                    )
        elif svc == "ec2" and rtype == "volume":
            for iid in attrs.get("attached_instance_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=_ref_key("ec2", "instance", str(iid)),
                    to_key=str(src_key),
                    edge_type="uses_volume",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "rds" and rtype == "db_subnet_group":
            if attrs.get("vpc_id"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "vpc", str(attrs["vpc_id"])),
                    edge_type="in_vpc",
                    source="aws",
                    confidence="confirmed",
                )
            for sid in attrs.get("subnet_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "subnet", str(sid)),
                    edge_type="in_subnet",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "ec2" and rtype == "internet_gateway":
            for vid in attrs.get("vpc_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "vpc", str(vid)),
                    edge_type="attached_to_vpc",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "ec2" and rtype == "instance":
            if attrs.get("vpc_id"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "vpc", str(attrs["vpc_id"])),
                    edge_type="in_vpc",
                    source="aws",
                    confidence="confirmed",
                )
            if attrs.get("subnet_id"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "subnet", str(attrs["subnet_id"])),
                    edge_type="in_subnet",
                    source="aws",
                    confidence="confirmed",
                )
            for gid in attrs.get("security_group_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "security_group", str(gid)),
                    edge_type="uses_security_group",
                    source="aws",
                    confidence="confirmed",
                )
            if attrs.get("instance_profile"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("iam", "instance_profile", str(attrs["instance_profile"])),
                    edge_type="uses_instance_profile",
                    source="aws",
                    confidence="confirmed",
                )
            if attrs.get("iam_role"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("iam", "role", str(attrs["iam_role"])),
                    edge_type="uses_role",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "ec2" and rtype == "security_group" and attrs.get("vpc_id"):
            _add_edge(
                edges,
                edge_keys,
                from_key=str(src_key),
                to_key=_ref_key("ec2", "vpc", str(attrs["vpc_id"])),
                edge_type="in_vpc",
                source="aws",
                confidence="confirmed",
            )
        elif svc == "ec2" and rtype == "security_group_rule":
            if attrs.get("group_id"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "security_group", str(attrs["group_id"])),
                    edge_type="belongs_to_group",
                    source="aws",
                    confidence="confirmed",
                )
            if attrs.get("referenced_group_id"):
                # The owning SG's rule allows traffic from referenced_group_id,
                # so the referenced group reaches/depends on the owning SG rule.
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=_ref_key("ec2", "security_group", str(attrs["referenced_group_id"])),
                    to_key=str(src_key),
                    edge_type="allows_group",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "rds" and rtype == "db_instance":
            for gid in attrs.get("security_group_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "security_group", str(gid)),
                    edge_type="uses_security_group",
                    source="aws",
                    confidence="confirmed",
                )
            if attrs.get("db_subnet_group"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("rds", "db_subnet_group", str(attrs["db_subnet_group"])),
                    edge_type="in_subnet_group",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "lambda" and rtype == "function":
            if attrs.get("iam_role"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("iam", "role", str(attrs["iam_role"])),
                    edge_type="uses_role",
                    source="aws",
                    confidence="confirmed",
                )
            for sid in attrs.get("subnet_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "subnet", str(sid)),
                    edge_type="in_subnet",
                    source="aws",
                    confidence="confirmed",
                )
            for gid in attrs.get("security_group_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "security_group", str(gid)),
                    edge_type="uses_security_group",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "iam" and rtype == "role":
            for pol in attrs.get("policy_arns") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("iam", "policy", str(pol)),
                    edge_type="attached_policy",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "s3" and rtype == "bucket" and attrs.get("policy_id"):
            _add_edge(
                edges,
                edge_keys,
                from_key=str(src_key),
                to_key=_ref_key("s3", "bucket_policy", str(attrs["policy_id"])),
                edge_type="has_policy",
                source="aws",
                confidence="confirmed",
            )
        elif svc == "iam" and rtype == "instance_profile":
            for rname in attrs.get("role_names") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("iam", "role", str(rname)),
                    edge_type="contains_role",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "elbv2" and rtype == "load_balancer":
            for sid in attrs.get("subnet_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "subnet", str(sid)),
                    edge_type="in_subnet",
                    source="aws",
                    confidence="confirmed",
                )
            for gid in attrs.get("security_group_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "security_group", str(gid)),
                    edge_type="uses_security_group",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "elbv2" and rtype == "listener":
            if attrs.get("load_balancer_arn"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("elbv2", "load_balancer", str(attrs["load_balancer_arn"])),
                    edge_type="attached_to_lb",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "elb" and rtype == "classic_load_balancer":
            for sid in attrs.get("subnet_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "subnet", str(sid)),
                    edge_type="in_subnet",
                    source="aws",
                    confidence="confirmed",
                )
            for gid in attrs.get("security_group_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "security_group", str(gid)),
                    edge_type="uses_security_group",
                    source="aws",
                    confidence="confirmed",
                )
            for iid in attrs.get("instance_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "instance", str(iid)),
                    edge_type="targets_instance",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "ecs" and rtype == "service":
            for sid in attrs.get("subnet_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "subnet", str(sid)),
                    edge_type="in_subnet",
                    source="aws",
                    confidence="confirmed",
                )
            for gid in attrs.get("security_group_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "security_group", str(gid)),
                    edge_type="uses_security_group",
                    source="aws",
                    confidence="confirmed",
                )
            for tg_arn in attrs.get("target_group_arns") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("elbv2", "target_group", str(tg_arn)),
                    edge_type="registers_with_target_group",
                    source="aws",
                    confidence="confirmed",
                )
            if attrs.get("task_definition"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ecs", "task_definition", str(attrs["task_definition"])),
                    edge_type="uses_task_definition",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "ecs" and rtype == "task_definition":
            for field in ("task_role", "execution_role"):
                if attrs.get(field):
                    _add_edge(
                        edges,
                        edge_keys,
                        from_key=str(src_key),
                        to_key=_ref_key("iam", "role", str(attrs[field])),
                        edge_type="uses_role",
                        source="aws",
                        confidence="confirmed",
                    )
        elif svc == "elbv2" and rtype == "target_group":
            for iid in attrs.get("targets") or []:
                if str(iid).startswith("i-"):
                    _add_edge(
                        edges,
                        edge_keys,
                        from_key=str(src_key),
                        to_key=_ref_key("ec2", "instance", str(iid)),
                        edge_type="targets_instance",
                        source="aws",
                        confidence="confirmed",
                    )
            for arn in attrs.get("load_balancer_arns") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=_ref_key("elbv2", "load_balancer", str(arn)),
                    to_key=str(src_key),
                    edge_type="sends_to_target_group",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "autoscaling" and rtype == "group":
            for sid in attrs.get("subnet_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "subnet", str(sid)),
                    edge_type="in_subnet",
                    source="aws",
                    confidence="confirmed",
                )
            for iid in attrs.get("instance_ids") or []:
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "instance", str(iid)),
                    edge_type="manages_instance",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "ec2" and rtype == "nat_gateway":
            if attrs.get("subnet_id"):
                _add_edge(
                    edges,
                    edge_keys,
                    from_key=str(src_key),
                    to_key=_ref_key("ec2", "subnet", str(attrs["subnet_id"])),
                    edge_type="in_subnet",
                    source="aws",
                    confidence="confirmed",
                )
        elif svc == "ec2" and rtype == "eip" and attrs.get("instance_id"):
            _add_edge(
                edges,
                edge_keys,
                from_key=str(src_key),
                to_key=_ref_key("ec2", "instance", str(attrs["instance_id"])),
                edge_type="attached_to_instance",
                source="aws",
                confidence="confirmed",
            )

    # Track AWS edges by (from, type) to detect conflicts with Terraform/state.
    aws_targets: dict[tuple[str, str], set[str]] = {}
    for e in edges:
        aws_targets.setdefault((e["from"], e["type"]), set()).add(e["to"])

    for raw_edge in list(tf_edges) + list(state_links):
        if not isinstance(raw_edge, dict):
            continue
        fk = str(raw_edge.get("from") or "")
        tk = str(raw_edge.get("to") or "")
        et = str(raw_edge.get("type") or "depends_on")
        src = str(raw_edge.get("source") or "terraform")
        conf = str(raw_edge.get("confidence") or ("declared" if src == "terraform" else "inferred"))
        if not fk or not tk:
            continue
        _ensure_node(nodes, fk, kind="code_only")
        _ensure_node(nodes, tk, kind="code_only")
        _add_edge(
            edges,
            edge_keys,
            from_key=fk,
            to_key=tk,
            edge_type=et,
            source=src,
            confidence=conf,
            reason=str(raw_edge.get("reason") or ""),
        )
        prev = aws_targets.get((fk, et))
        if prev is not None and tk not in prev:
            conflicts.append(
                {
                    "from": fk,
                    "type": et,
                    "aws_targets": sorted(prev),
                    "other_source": src,
                    "other_target": tk,
                }
            )

    sorted_nodes = sorted(nodes.values(), key=lambda n: n["key"])
    sorted_edges = sorted(edges, key=lambda e: (e["from"], e["to"], e["type"], e["source"]))
    return {
        "schema": GRAPH_SCHEMA,
        "account_hash": acct_hash,
        "region": region,
        "nodes": sorted_nodes,
        "edges": sorted_edges,
        "conflicts": conflicts,
    }


def compute_impact(
    graph: dict[str, Any],
    resource_key: str,
    *,
    snapshot: dict[str, Any] | None = None,
    now: datetime | None = None,
    max_depth: int = MAX_IMPACT_DEPTH,
    max_nodes: int = MAX_IMPACT_NODES,
) -> dict[str, Any]:
    """Compute who depends on ``resource_key`` (reverse BFS)."""
    nodes_by_key = {n["key"]: n for n in (graph.get("nodes") or [])}
    rev_adj: dict[str, list[dict[str, Any]]] = {}
    for edge in graph.get("edges") or []:
        rev_adj.setdefault(edge["to"], []).append(edge)

    incomplete_reasons: list[str] = []
    target = nodes_by_key.get(resource_key)
    not_covered = ""
    newer_unread: list[str] = []
    if target is None:
        incomplete_reasons.append(f"resource not found in graph: {resource_key}")
    elif target.get("kind") != "code_only":
        shape = (str(target.get("service")), str(target.get("resource_type")))
        # Two clouds name some things alike, so only the words of this cloud are looked up.
        other = _OTHER_CLOUDS.get(cloud_of(snapshot or {}))
        never, wanted = (other.NEVER_READ, other.READS_NEEDED) if other else ({}, {})
        not_covered = (_NEVER_READ | never).get(shape, _NEVER_READ_DEFAULT)
        given = (snapshot or {}).get("coverage")
        read_states = given if isinstance(given, dict) else {}
        newer = _NEWER_READS.get(shape, ())
        newer_unread = [r for r in newer if read_states.get(r) != "complete"]
        if newer and not newer_unread:
            not_covered = _STILL_NOT_READ[shape]
        needed = (_READS_NEEDED | wanted).get(shape, ())
        missing = [r for r in needed if r not in read_states]
        if missing:
            incomplete_reasons.append(f"not read: {', '.join(missing)}")
    if snapshot is not None:
        cov = snapshot.get("coverage") if isinstance(snapshot.get("coverage"), dict) else {}
        # A region outside the home region does not ask for S3 and IAM. That is not a gap.
        regional = any(k.split(":")[0] not in GLOBAL_SERVICES for k in cov)
        bad_reads = sorted(
            k
            for k, v in cov.items()
            if v in ("partial", "failed", "off")
            or (v == "not_asked" and not (regional and k.split(":")[0] in GLOBAL_SERVICES))
        )
        if bad_reads:
            incomplete_reasons.append(f"incomplete reads: {', '.join(bad_reads)}")
        if now is not None:
            fresh = snapshot_freshness(snapshot, now=now)
            if fresh in ("stale", "partial", "unknown"):
                incomplete_reasons.append(f"snapshot is {fresh}")

    visited: set[str] = {resource_key}
    queue: deque[tuple[str, list[str]]] = deque([(resource_key, [resource_key])])
    direct: list[dict[str, Any]] = []
    indirect: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    truncated = False
    truncated_reason = ""

    while queue:
        current, path = queue.popleft()
        depth = len(path) - 1
        if depth >= max_depth:
            if rev_adj.get(current):
                truncated = True
                truncated_reason = f"max depth ({max_depth}) reached"
            continue
        for edge in rev_adj.get(current, ()):
            dep = edge["from"]
            if dep in visited:
                continue
            if len(visited) >= max_nodes:
                truncated = True
                truncated_reason = f"max nodes ({max_nodes}) reached"
                break
            visited.add(dep)
            next_path = [*path, dep]
            node = nodes_by_key.get(dep, {"key": dep, "kind": "unknown"})
            item = {
                "key": dep,
                "kind": node.get("kind", "unknown"),
                "service": node.get("service", ""),
                "resource_type": node.get("resource_type", ""),
                "name": node.get("name") or node.get("aws_id", ""),
                "edge_type": edge.get("type", ""),
                "confidence": edge.get("confidence", "unknown"),
                "path": next_path,
            }
            if edge.get("reason") and edge.get("source") in _OTHER_CLOUDS:
                item["reason"] = edge["reason"]
            if node.get("kind") == "unknown":
                unknown.append(item)
            elif len(next_path) == 2:
                direct.append(item)
            else:
                indirect.append(item)
            queue.append((dep, next_path))
        if len(visited) >= max_nodes and queue:
            truncated = True
            truncated_reason = f"max nodes ({max_nodes}) reached"
            break

    total_found = len(direct) + len(indirect)
    has_uncertainty = bool(incomplete_reasons or unknown or truncated)

    other_cloud = snapshot is not None and cloud_of(snapshot) in _OTHER_CLOUDS
    if (
        other_cloud and incomplete_reasons
    ):  # old, or read only in part: what was found is still listed
        level = "unknown"
    elif total_found == 0:
        level = "unknown" if has_uncertainty or newer_unread else "none found"
        if level == "none found" and not_covered:
            level = "none found in what was read"
    elif total_found >= 5:
        level = "at least wide" if has_uncertainty or not_covered else "wide"
    else:
        level = "at least limited" if has_uncertainty or not_covered else "limited"

    return {
        "resource_key": resource_key,
        "impact_level": level,
        "complete": not has_uncertainty and not not_covered,
        "not_covered": not_covered,
        "truncated_reason": truncated_reason,
        "incomplete_reasons": incomplete_reasons,
        "direct": direct,
        "indirect": indirect,
        "unknown": unknown,
    }


def subgraph_around(graph: dict[str, Any], resource_key: str, *, depth: int = 2) -> dict[str, Any]:
    """Return a bounded neighborhood around ``resource_key`` (both directions)."""
    depth = max(1, min(depth, MAX_IMPACT_DEPTH))
    adj: dict[str, set[str]] = {}
    for e in graph.get("edges") or []:
        adj.setdefault(e["from"], set()).add(e["to"])
        adj.setdefault(e["to"], set()).add(e["from"])
    seen: set[str] = {resource_key}
    queue: deque[tuple[str, int]] = deque([(resource_key, 0)])
    while queue:
        cur, d = queue.popleft()
        if d >= depth:
            continue
        for nxt in adj.get(cur, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, d + 1))
    nodes = [n for n in (graph.get("nodes") or []) if n["key"] in seen]
    edges = [e for e in (graph.get("edges") or []) if e["from"] in seen and e["to"] in seen]
    return {
        "schema": GRAPH_SCHEMA,
        "center": resource_key,
        "depth": depth,
        "nodes": nodes,
        "edges": edges,
    }


def format_what_this_touches(impact: dict[str, Any]) -> str:
    """Format an informational 'What this touches' PR section."""
    lines = [
        "## What this touches (informational only)",
        "",
        f"- Impact: **{impact['impact_level']}**",
        f"- Directly affected: {len(impact.get('direct') or [])}",
        f"- Indirectly affected: {len(impact.get('indirect') or [])}",
    ]
    for item in [*(impact.get("direct") or []), *(impact.get("indirect") or [])]:
        if item.get("service"):
            kind = str(item.get("resource_type", "")).replace("_", " ")
            why = f": {item['reason']}" if item.get("reason") else ""
            lines.append(f"  - {item['service']} {kind} {item.get('name')}{why}")
    if impact.get("unknown"):
        lines.append(f"- Unknown references: {len(impact['unknown'])}")
    if impact.get("incomplete_reasons"):
        lines.append(f"- Note: {'; '.join(impact['incomplete_reasons'])}")
    if impact.get("not_covered"):
        lines.append(f"- Not read by any scan: {impact['not_covered']}")
    if impact.get("truncated_reason"):
        lines.append(f"- Truncated: {impact['truncated_reason']}")
    lines.append("")
    lines.append(
        "> This section is information only. It never turns Block or Not checked into Pass."
    )
    return "\n".join(lines)
