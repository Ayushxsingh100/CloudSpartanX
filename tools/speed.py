"""Measure the speed with made-up resources (Phase 14).

    python tools/speed.py                 # snapshot, compare, map, impact, one guard rule
    python tools/speed.py --api           # also a running API (CSX_API_URL and CSX_API_TOKEN)

``--api`` makes one new project in that API. Use it only with your local containers.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any, Final

from cloudspartanx.dep_graph import build_graph, compute_impact
from cloudspartanx.guard_rules import prepare_rule, run_rule
from cloudspartanx.identity import make_account_ref
from cloudspartanx.scan import Inventory
from cloudspartanx.snapshot import build_snapshot, diff_snapshots

READS: Final = ("ec2:vpcs", "ec2:security_groups", "ec2:instances", "rds:db_instances")
USERS: Final = 20


def made_up(total: int, now: datetime) -> dict[str, Any]:
    """A snapshot with 1 network and 1 security group for 8 servers and databases."""
    groups = total // 10
    inventory = Inventory(
        vpcs=tuple({"VpcId": f"vpc-{i}", "CidrBlock": "10.0.0.0/16"} for i in range(groups)),
        security_groups=tuple(
            {"GroupId": f"sg-{i}", "GroupName": f"g{i}", "VpcId": f"vpc-{i}"} for i in range(groups)
        ),
        instances=tuple(
            {
                "InstanceId": f"i-{i}",
                "InstanceType": "t3.micro",
                "VpcId": f"vpc-{i % groups}",
                "SecurityGroups": [{"GroupId": f"sg-{i % groups}"}],
            }
            for i in range(groups * 7)
        ),
        db_instances=tuple(
            {
                "DBInstanceIdentifier": f"db-{i}",
                "Engine": "postgres",
                "PubliclyAccessible": False,
                "StorageEncrypted": i % 2 == 0,
                "VpcSecurityGroups": [{"VpcSecurityGroupId": f"sg-{i}"}],
            }
            for i in range(groups)
        ),
    )
    return build_snapshot(
        inventory,
        account_ref=make_account_ref("000000000000", key=b"speed"),
        region="us-east-1",
        coverage=dict.fromkeys(READS, "complete"),
        captured_at=now,
    )


def timed(call: Callable[[], Any]) -> tuple[float, Any]:
    start = time.perf_counter()
    result = call()
    return time.perf_counter() - start, result


def local(total: int) -> dict[str, float]:
    """Seconds for each step that runs on the computer of the user."""
    now = datetime.now(UTC)
    out = {}
    out["make a snapshot"], snap = timed(lambda: made_up(total, now))
    out["compare two snapshots"], _ = timed(lambda: diff_snapshots(snap, snap, now=now))
    out["build the map"], graph = timed(lambda: build_graph(snap))
    key = next(r["key"] for r in snap["resources"] if ":security_group:" in r["key"])
    out["impact of one resource"], _ = timed(
        lambda: compute_impact(graph, key, snapshot=snap, now=now)
    )
    policy = prepare_rule("rds_encrypted", {})["policy"]
    out["run one guard rule"], _ = timed(lambda: run_rule(policy, snap, now=now))
    return out


def _call(path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    request = urllib.request.Request(
        os.environ["CSX_API_URL"].rstrip("/") + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"Bearer {os.environ['CSX_API_TOKEN']}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as answer:
            return dict(json.load(answer))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"{path}: {exc.code} {exc.read()[:200]!r}") from exc


def with_api(total: int) -> dict[str, float]:
    """Seconds for an upload, and the slowest of 20 readers at the same time for each list."""
    project = _call("/v1/projects", {"name": f"speed {total}"})["id"]
    base = f"/v1/projects/{project}"
    snap = made_up(total, datetime.now(UTC))
    snap["findings"] = [
        {
            "resource_key": r["key"],
            "rule": "RDS_NOT_ENCRYPTED",
            "cause": "speed",
            "severity": "High",
            "required_reads": ["rds:db_instances"],
        }
        for r in snap["resources"]
        if r["resource_type"] == "db_instance"
    ]
    out = {}
    out["upload a snapshot"], saved = timed(lambda: _call(f"{base}/snapshots", snap))
    where = f"snapshot_id={saved['id']}"
    key = next(r["key"] for r in snap["resources"] if ":security_group:" in r["key"])
    for name, path in (
        ("resources", f"/resources?{where}&limit=100"),
        ("findings", "/findings?limit=100"),
        ("impact", f"/impact?{where}&resource={key}"),
    ):
        with ThreadPoolExecutor(USERS) as pool:
            calls = [pool.submit(timed, lambda p=path: _call(base + p)) for _ in range(USERS)]
            out[f"{name}, slowest of {USERS} at once"] = max(c.result()[0] for c in calls)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=str(__doc__).splitlines()[0])
    parser.add_argument("--api", action="store_true", help="also measure a running API")
    args = parser.parse_args()
    print(
        f"{platform.system()} {platform.machine()}, {os.cpu_count()} cores, "
        f"Python {platform.python_version()}"
    )
    for total in (1000, 5000):
        if args.api and total > 1000:
            time.sleep(61)  # the API allows 120 requests a minute
        print(f"\n{total} resources")
        for name, seconds in (local(total) | (with_api(total) if args.api else {})).items():
            print(f"  {name:<34}{seconds:8.3f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
