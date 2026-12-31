"""Phase 20, guardian and architect."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import world
from moto import mock_aws

from cloudspartanx.guardian_checks import CHECKS
from cloudspartanx.watcher import WatchStore

_REGION = "us-east-1"
_WORLD = "0.0.0.0/0"


def _rec(service: str, kind: str, attrs: dict[str, Any], ident: str = "x", tags: Any = None):
    return {
        "key": f"aws:h:{_REGION}:{service}:{kind}:{ident}",
        "service": service,
        "resource_type": kind,
        "aws_id": ident,
        "name": ident,
        "region": _REGION,
        "read": "",
        "attributes": attrs,
        "tags": {"Owner": "team"} if tags is None else tags,
    }


def _finding(rule: str) -> dict[str, Any]:
    key = f"aws:h:{_REGION}:cloudtrail:trail:{rule.lower()}"
    return {"rule": rule, "resource_key": key, "severity": "High", "cause": "found by the scan"}


def _reads() -> set[str]:
    return {read for check in CHECKS for read in check.reads}


def _snap(resources: Iterable[Any] = (), findings: Iterable[Any] = (), at: datetime | None = None):
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": (at or datetime.now(UTC)).isoformat(),
        "account_hash": "h",
        "account_last4": "9012",
        "region": _REGION,
        "coverage": dict.fromkeys(sorted(_reads()), "complete"),
        "resources": list(resources),
        "findings": list(findings),
    }


def _sg(port: int, cidr: str = _WORLD, protocol: str = "tcp") -> dict[str, Any]:
    attrs = {"is_egress": False, "ip_protocol": protocol, "from_port": port, "to_port": port}
    return _rec("ec2", "security_group_rule", {**attrs, "cidr_ipv4": cidr}, f"sgr-{port}")


def _db(**attrs: Any) -> dict[str, Any]:
    good = {
        "publicly_accessible": False,
        "storage_encrypted": True,
        "backup_retention_period": 7,
        "deletion_protection": True,
        "db_instance_class": "db.t3.micro",
        "multi_az": True,
    }
    return _rec("rds", "db_instance", {**good, **attrs}, "orders", {"Environment": "production"})


def _disk(**attrs: Any) -> dict[str, Any]:
    good = {"encrypted": True, "volume_type": "gp3", "size": 8, "attached_instance_ids": ["i-1"]}
    return _rec("ec2", "volume", {**good, **attrs}, "vol-1")


def _server(tags: Any = None, **attrs: Any) -> dict[str, Any]:
    good = {"state": "running", "instance_type": "t3.micro", "vpc_id": "vpc-1"}
    return _rec("ec2", "instance", {**good, **attrs}, "i-1", tags)


def _one(service: str, kind: str, **attrs: Any) -> dict[str, Any]:
    return _rec(service, kind, attrs, f"{kind}-1")


def _bucket(**attrs: Any) -> dict[str, Any]:
    good = {"public_access_blocked": True, "default_encryption": True, "access_logging": True}
    return _one("s3", "bucket", **{**good, **attrs})


def _function(**attrs: Any) -> dict[str, Any]:
    good = {"url_auth_type": None, "public_policy": False, "runtime": "python3.12"}
    return _one("lambda", "function", **{**good, **attrs})


def _key(rotation: bool) -> dict[str, Any]:
    return _one(
        "kms",
        "key",
        key_manager="CUSTOMER",
        key_state="Enabled",
        key_spec="SYMMETRIC_DEFAULT",
        rotation_enabled=rotation,
    )


def _nat(vpc: str) -> dict[str, Any]:
    return _one("ec2", "nat_gateway", vpc_id=vpc)


def _cases() -> dict[str, tuple[list[Any], list[Any]]]:
    """check -> (resources with the problem, resources without it)"""
    big = _disk(size=500)
    listener = {"protocol": "HTTP"}
    return {
        "SSH_OPEN_TO_INTERNET": ([_sg(22)], [_sg(22, "10.0.0.0/8")]),
        "RDP_OPEN_TO_INTERNET": ([_sg(3389)], [_sg(443)]),
        "DATABASE_PORT_OPEN_TO_INTERNET": ([_sg(5432)], [_sg(5432, "10.0.0.0/8")]),
        "ALL_PORTS_OPEN_TO_INTERNET": ([_sg(0, protocol="-1")], [_sg(443)]),
        "RDS_PUBLICLY_ACCESSIBLE": ([_db(publicly_accessible=True)], [_db()]),
        "RDS_STORAGE_UNENCRYPTED": ([_db(storage_encrypted=False)], [_db()]),
        "RDS_NO_BACKUPS": ([_db(backup_retention_period=0)], [_db()]),
        "RDS_NO_DELETION_PROTECTION": ([_db(deletion_protection=False)], [_db()]),
        "EBS_VOLUME_UNENCRYPTED": ([_disk(encrypted=False)], [_disk()]),
        "EBS_SNAPSHOT_PUBLIC": (
            [_one("ec2", "ebs_snapshot", public=True)],
            [_one("ec2", "ebs_snapshot", public=False)],
        ),
        "S3_PUBLIC_ACCESS_NOT_BLOCKED": ([_bucket(public_access_blocked=False)], [_bucket()]),
        "S3_DEFAULT_ENCRYPTION_MISSING": ([_bucket(default_encryption=False)], [_bucket()]),
        "S3_ACCESS_LOGS_MISSING": ([_bucket(access_logging=False)], [_bucket()]),
        "LAMBDA_PUBLIC_URL_NO_AUTH": ([_function(url_auth_type="NONE")], [_function()]),
        "LAMBDA_PUBLIC_POLICY": ([_function(public_policy=True)], [_function()]),
        "LAMBDA_OUTDATED_RUNTIME": ([_function(runtime="python3.8")], [_function()]),
        "KMS_ROTATION_DISABLED": ([_key(False)], [_key(True)]),
        "ECS_TASK_PRIVILEGED": (
            [_one("ecs", "task_definition", privileged=True)],
            [_one("ecs", "task_definition", privileged=False)],
        ),
        "ECS_SERVICE_PUBLIC_IP": (
            [_one("ecs", "service", assign_public_ip="ENABLED")],
            [_one("ecs", "service", assign_public_ip="DISABLED")],
        ),
        "ELB_HTTP_NO_HTTPS_REDIRECT": (
            [_one("elbv2", "listener", redirects_https=False, **listener)],
            [_one("elbv2", "listener", redirects_https=True, **listener)],
        ),
        "CLOUDTRAIL_NOT_LOGGING": (
            [_one("cloudtrail", "trail", is_logging=False, is_multi_region_trail=True)],
            [_one("cloudtrail", "trail", is_logging=True, is_multi_region_trail=True)],
        ),
        "CLOUDTRAIL_NOT_MULTI_REGION": (
            [_one("cloudtrail", "trail", is_logging=True, is_multi_region_trail=False)],
            [_one("cloudtrail", "trail", is_logging=True, is_multi_region_trail=True)],
        ),
        "WASTE_UNATTACHED_VOLUME": ([_disk(attached_instance_ids=[])], [_disk()]),
        "WASTE_UNUSED_EIP": (
            [_one("ec2", "eip", association_id=None, instance_id=None)],
            [_one("ec2", "eip", association_id="eipassoc-1", instance_id="i-1")],
        ),
        "WASTE_LB_NO_HEALTHY_TARGETS": (
            [_one("elbv2", "target_group", healthy_targets=0)],
            [_one("elbv2", "target_group", healthy_targets=2)],
        ),
        "WASTE_CLASSIC_LB_EMPTY": (
            [_one("elb", "classic_load_balancer", instance_ids=[])],
            [_one("elb", "classic_load_balancer", instance_ids=["i-1"])],
        ),
        "WASTE_STOPPED_SERVER_LARGE_DISK": (
            [_server(state="stopped"), big],
            [_server(), big],
        ),
        "WASTE_NAT_EMPTY_SUBNET": ([_server(), _nat("vpc-2")], [_server(), _nat("vpc-1")]),
        "SETTINGS_OLD_INSTANCE_TYPE": ([_server(instance_type="t2.micro")], [_server()]),
        "SETTINGS_OLD_DATABASE_CLASS": ([_db(db_instance_class="db.t2.micro")], [_db()]),
        "SETTINGS_OLD_DISK_TYPE": ([_disk(volume_type="gp2")], [_disk()]),
        "SETTINGS_PRODUCTION_DATABASE_ONE_ZONE": ([_db(multi_az=False)], [_db()]),
        "SETTINGS_SUBNET_GIVES_PUBLIC_IP": (
            [_one("ec2", "subnet", map_public_ip_on_launch=True)],
            [_one("ec2", "subnet", map_public_ip_on_launch=False)],
        ),
        "SETTINGS_MISSING_OWNER_TAG": ([_server(tags={})], [_server()]),
    }


_FROM_SCAN = (
    "CLOUDTRAIL_MISSING",
    "VPC_FLOW_LOGS_MISSING",
    "IAM_FULL_ADMIN",
    "IAM_ROLE_PUBLIC_TRUST",
)


def _scan_set(folder: Path, snap: dict[str, Any]) -> Path:
    folder.mkdir(exist_ok=True)
    data = json.dumps(snap).encode()
    (folder / "one.json").write_bytes(data)
    entry = {
        "account_hash": "h",
        "account_last4": "9012",
        "region": _REGION,
        "state": "complete",
        "snapshot_file": "one.json",
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    index = {"schema": "cloudspartanx-scan-set-1", "entries": [entry]}
    (folder / "scan-set.json").write_text(json.dumps(index), encoding="utf-8")
    return folder


def _json(answer: tuple[int, str]) -> dict[str, Any]:
    code, text = answer
    assert code == 0, text
    return json.loads(text)


def _ids(results: list[dict[str, Any]]) -> list[str]:
    return [r["check_id"] for r in results]


def test_20_01_every_check_has_a_problem_and_a_clean_case(csx, tmp_path) -> None:
    cases = _cases()
    assert len(CHECKS) >= 25 and set(cases) | set(_FROM_SCAN) == {c.check_id for c in CHECKS}
    for number, (check_id, (problem, clean)) in enumerate(cases.items()):
        bad = _json(
            csx("guardian", "--scan-set", _scan_set(tmp_path / f"b{number}", _snap(problem)))
        )
        good = _json(
            csx("guardian", "--scan-set", _scan_set(tmp_path / f"g{number}", _snap(clean)))
        )
        assert check_id in _ids(bad["findings"]), check_id
        assert check_id not in _ids(good["findings"]), check_id
        assert good["not_checked"] == [], (check_id, good["not_checked"])

    for number, check_id in enumerate(_FROM_SCAN):
        folder = _scan_set(tmp_path / f"f{number}", _snap(findings=[_finding(check_id)]))
        assert _ids(_json(csx("guardian", "--scan-set", folder))["findings"]) == [check_id]

    # what the scan already found is not listed twice
    disk = _disk(encrypted=False)
    again = {"rule": "EBS_VOLUME_UNENCRYPTED", "resource_key": disk["key"], "severity": "Medium"}
    folder = _scan_set(tmp_path / "twice", _snap([disk], [again]))
    assert _ids(_json(csx("guardian", "--scan-set", folder))["findings"]) == [again["rule"]]

    with mock_aws():
        net = world.network(_REGION)
        world.server(_REGION, net["a"], net["sg"])
        csx("scan", "--fake", "--region", _REGION, "--out", tmp_path / "real")
    real = _json(csx("guardian", "--scan-set", tmp_path / "real"))
    found = [(f["check_id"], f["resource_key"]) for f in real["findings"]]
    assert len(found) == len(set(found)) and "SETTINGS_MISSING_OWNER_TAG" in dict(found)


def test_20_02_a_read_or_field_that_is_missing(csx, tmp_path) -> None:
    cases = _cases()

    def run(snap: dict[str, Any]) -> dict[str, Any]:
        path = tmp_path / "s.json"
        path.write_text(json.dumps(snap), encoding="utf-8")
        return _json(csx("guardian", "--snapshot", path))

    for check in CHECKS:
        problem = cases.get(check.check_id, ([], []))[0]
        for read in check.reads:
            snap = _snap(problem)
            snap["coverage"][read] = "failed"
            out = run(snap)
            assert check.check_id in _ids(out["not_checked"]), (check.check_id, read)
        for name in (*check.fields, *check.present):
            things = json.loads(json.dumps(problem))
            for rec in things:
                if (rec["service"], rec["resource_type"]) == check.target:
                    del rec["attributes"][name]
            out = run(_snap(things))
            assert check.check_id in _ids(out["not_checked"]), (check.check_id, name)
            assert check.check_id not in _ids(out["findings"]), (check.check_id, name)

    unread = _server()
    unread["tags"] = None
    out = run(_snap([unread]))
    assert "SETTINGS_MISSING_OWNER_TAG" in _ids(out["not_checked"])
    assert "SETTINGS_MISSING_OWNER_TAG" not in _ids(out["findings"])


def test_20_03_every_result_says_what_why_and_what_to_do(csx, tmp_path) -> None:
    things = [rec for problem, _ in _cases().values() for rec in problem]
    for number, rec in enumerate(things):
        rec = things[number] = {**rec, "key": f"{rec['key']}-{number}"}
    findings = [_finding(check_id) for check_id in _FROM_SCAN]
    folder = _scan_set(tmp_path / "all", _snap(things, findings))
    out = _json(csx("guardian", "--scan-set", folder))

    assert set(_ids(out["findings"])) >= {c.check_id for c in CHECKS} - {"WASTE_NAT_EMPTY_SUBNET"}
    for result in out["findings"]:
        for field in ("what", "why", "what_to_do"):
            assert len(result[field]) > 10 and "_" not in result[field].split(":")[0], result


_ZONE = "Asia/Kolkata"
_HOURS = (2, 10, 14, 23)  # local times of the snapshots of each day


def _history(folder: Path, days: int, running: Any, *, leave_out: Any = None, disks: bool = False):
    """``running(local time)`` gives name -> (is running, tags) at that time."""
    zone = ZoneInfo(_ZONE)
    first = (datetime.now(zone) - timedelta(days=days)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    store = WatchStore(folder)
    for number in range(days):
        for hour in _HOURS:
            at = first + timedelta(days=number, hours=hour)
            if leave_out and leave_out(at):
                continue
            things = [
                _rec(
                    "ec2",
                    "instance",
                    {"state": "running" if on else "stopped", "instance_type": "t3.micro"},
                    name,
                    tags,
                )
                for name, (on, tags) in running(at).items()
            ]
            if disks:
                for name, since in (("vol-old", 0), ("vol-2", 5), ("vol-3", 10)):
                    if number >= since:
                        attrs = {"state": "available", "size": 8, "volume_type": "gp3"}
                        things.append(_rec("ec2", "volume", attrs, name))
            snap = _snap(things, at=at.astimezone(UTC))
            store.save_snapshot(snap, now=at)
    store.close()
    return folder


def _office(at: datetime) -> bool:
    return at.weekday() < 5 and at.hour in (10, 14)


def _busy(at: datetime) -> dict[str, tuple[bool, dict[str, str]]]:
    owned = {"Owner": "team"}
    return {
        "box-weekend": (at.weekday() >= 5 and at.hour in (10, 14), owned),
        "box-night": (at.hour in (23, 2), owned),
        "box-office": (_office(at), owned),
        "orphan": (True, {}),
    }


def _habits(csx, data: Path, settings: Path, *more: Any) -> dict[str, Any]:
    return _json(
        csx("guardian", "habits", "--data", data, "--settings", settings, *more),
    )


def _zone_file(folder: Path) -> Path:
    path = folder / "settings.json"
    path.write_text(json.dumps({"timezone": _ZONE}), encoding="utf-8")
    return path


def test_20_04_habits_in_the_saved_snapshots(csx, tmp_path) -> None:
    data = _history(tmp_path / "d", 28, _busy, disks=True)
    out = _habits(csx, data, _zone_file(tmp_path))
    found = {h["habit"]: h["resources"] for h in out["habits"]}

    assert found == {
        "made and forgotten: server without an owner": ["orphan"],
        "made and forgotten: unused disk": ["vol-2", "vol-3", "vol-old"],
        "on at night": ["box-night", "orphan"],
        "on at weekends": ["box-night", "box-weekend", "orphan"],
        "only growing: unused disks": ["vol-2", "vol-3", "vol-old"],
    }
    # without the setting the times are UTC, where 23:00 and 02:00 in India are daytime
    in_utc = _json(csx("guardian", "habits", "--data", data))
    nights = [h for h in in_utc["habits"] if h["habit"] == "on at night"]
    assert in_utc["timezone"] == "UTC" and "box-night" not in str(nights)


def test_20_05_quiet_missing_and_too_little(csx, tmp_path) -> None:
    settings = _zone_file(tmp_path)
    owned = {"Owner": "team"}

    def quiet(at: datetime):
        return {"box-office": (_office(at), owned)}

    def weekends(at: datetime):
        return {"box": (at.weekday() >= 5 and at.hour == 10, owned)}

    today = datetime.now(ZoneInfo(_ZONE)).date()
    last_saturday = today - timedelta(days=(today.weekday() - 5) % 7 or 7)

    def without(number: int):
        gone = {last_saturday - timedelta(weeks=n) for n in range(number)}
        gone |= {day + timedelta(days=1) for day in gone}
        return lambda at: at.date() in gone

    calm = _habits(csx, _history(tmp_path / "q", 28, quiet), settings)
    two = _habits(csx, _history(tmp_path / "w2", 35, weekends, leave_out=without(3)), settings)
    three = _habits(csx, _history(tmp_path / "w3", 35, weekends, leave_out=without(1)), settings)
    short = _history(tmp_path / "l", 2, quiet)
    little = _json(csx("guardian", "habits", "--data", short, "--settings", settings))

    assert (calm["status"], calm["habits"]) == ("no habit found", [])
    assert [h["habit"] for h in two["habits"]] == []
    assert any(line.startswith("weekends:") for line in two["not_judged"])
    assert [h["habit"] for h in three["habits"]] == ["on at weekends"]
    assert (little["status"], little["habits"]) == ("not enough data", [])


def test_20_06_every_habit_gives_a_rule_that_finds_it(csx, tmp_path) -> None:
    data = _history(tmp_path / "d", 28, _busy, disks=True)
    rules = tmp_path / "rules.json"
    out = _habits(csx, data, _zone_file(tmp_path), "--out", rules)

    assert len(out["habits"]) == 5 and all(h["found_in_history"] > 0 for h in out["habits"])
    now = tmp_path / "now.json"
    now.write_text(json.dumps(_snap([_server(tags={}), _disk(state="available")])), "utf-8")
    code, said = csx("guard", "check", "--rules", rules, "--snapshot", now)
    assert code != 3, said
    score = _json(csx("guard", "score", "--data", data, "--rules", rules))
    assert len(score) == 4 and all(rule["fired"] >= 1 for rule in score), score


def test_20_07_weekly_three_points_go_down_after_three_times(csx, tmp_path) -> None:
    disks = [
        _rec("ec2", "volume", {**_disk()["attributes"], "attached_instance_ids": []}, f"vol-{n}")
        for n in range(5)
    ]
    data = tmp_path / "d"
    store = WatchStore(data)
    store.save_snapshot(_snap(disks), now=datetime.now(UTC))
    store.close()

    runs = [_json(csx("guardian", "weekly", "--data", data)) for _ in range(4)]

    named = [[r["name"] for r in run["top_three"]] for run in runs]
    assert named[:3] == [["vol-0", "vol-1", "vol-2"]] * 3
    assert named[3] == ["vol-3", "vol-4", "vol-0"]
    assert [run["remaining_count"] for run in runs] == [2, 2, 2, 2]


def test_20_08_public_data_is_sent_in_the_same_round(csx, tmp_path) -> None:
    rules = tmp_path / "rules.json"
    csx("guard", "explain", "--rule", "no server may run longer than 6 hours", "--out", rules)
    watch = ["watch", "--once", "--fake", "--rules", rules, "--data", tmp_path / "d"]

    with mock_aws():
        rds, s3, ec2 = world.client("rds"), world.client("s3"), world.client("ec2")
        rds.create_db_instance(
            DBInstanceIdentifier="orders",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            AllocatedStorage=20,
            PubliclyAccessible=False,
            MasterUsername="keeper",
            MasterUserPassword="not-a-real-one",
        )
        s3.create_bucket(Bucket="shared-files")
        block = dict.fromkeys(
            (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            ),
            True,
        )
        s3.put_public_access_block(Bucket="shared-files", PublicAccessBlockConfiguration=block)
        disk = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
        copy = ec2.create_snapshot(VolumeId=disk)["SnapshotId"]
        first = csx(*watch)

        rds.modify_db_instance(DBInstanceIdentifier="orders", PubliclyAccessible=True)
        s3.delete_public_access_block(Bucket="shared-files")
        ec2.modify_snapshot_attribute(
            SnapshotId=copy,
            Attribute="createVolumePermission",
            GroupNames=["all"],
            OperationType="add",
        )
        second = csx(*watch)
        third = csx(*watch)
        fresh = csx("watch", "--once", "--fake", "--data", tmp_path / "plain")

    def sent(answer: tuple[int, str]) -> list[str]:
        return [line for line in answer[1].splitlines() if line.startswith("Message: ")]

    assert sent(first) == [] and len(sent(second)) == 3 and sent(third) == [], second[1]
    for rule in ("RDS_PUBLICLY_ACCESSIBLE", "S3_PUBLIC_ACCESS", "EBS_SNAPSHOT_PUBLIC"):
        assert any(rule in line for line in sent(second)), rule
        assert any(rule in line for line in sent(fresh)), rule
    weekly = _json(csx("guardian", "weekly", "--data", tmp_path / "d"))
    urgent = set(_ids(weekly["immediate"]))
    assert {"RDS_PUBLICLY_ACCESSIBLE", "EBS_SNAPSHOT_PUBLIC"} <= urgent
    assert not urgent & set(_ids(weekly["top_three"]))


_REQUESTS = {  # setup: (a request that gets it, a close one that does not)
    "static-site": (
        "a static blog in ireland for $10",
        "a static blog with a mysql database in ireland for $10",
    ),
    "single-server-db": (
        "a web app with a postgres database in us-east-1 for $100",
        "a web app with a postgres database in us-east-1 for $100 that must not go down",
    ),
    "ha-web-app": (
        "a web shop with a database that must not go down, us-east-1, $200",
        "a web shop with a database, us-east-1, $200",
    ),
    "small-container-app": (
        "a docker container service in us-east-1 for $100",
        "a docker container service in us-east-1 for $100, it must not go down",
    ),
    "serverless-api": (
        "a serverless webhook in oregon with $20",
        "a queue worker for the webhook in oregon with $20",
    ),
    "planned-job": (
        "a nightly batch job in mumbai, $20",
        "a nightly batch job in mumbai, $20, high availability",
    ),
    "gpu-training": (
        "gpu training in frankfurt with $2000",
        "gpu training with a database in frankfurt with $2000",
    ),
    "internal-tool": (
        "an internal admin tool in us-east-1 for $60",
        "an internal admin tool with a database in us-east-1 for $60",
    ),
    "queue-worker": (
        "a queue worker in us-east-1, $30",
        "a queue worker with a database in us-east-1, $30",
    ),
    "data-lake": (
        "analytics on a data lake in ireland, $50",
        "analytics on a data lake in ireland with a mysql database, $50",
    ),
    "k8s-platform": (
        "kubernetes in us-east-1 with $2000",
        "containers but no kubernetes in us-east-1 with $2000",
    ),
    "file-drop": (
        "a backup archive in us-east-1, $20",
        "a static website in us-east-1, $20",
    ),
}


def test_20_09_architect_reads_a_sentence(csx) -> None:
    assert len(_REQUESTS) == 12
    for setup, (gets, close) in _REQUESTS.items():
        yes, no = _json(csx("architect", "--request", gets)), _json(
            csx("architect", "--request", close)
        )
        assert yes.get("setup_id") == setup, (gets, yes)
        assert no.get("setup_id") != setup, (close, no)

    vague = _json(csx("architect", "--request", "I need something on AWS"))
    unmet = _json(
        csx("architect", "--request", "a nightly job that must not go down, us-east-1, $20")
    )
    assert vague["status"] == "needs_info" and 1 <= len(vague["questions"]) <= 3
    assert unmet["status"] == "cannot_meet" and "setup_id" not in unmet
    assert "must not go down" in unmet["message"]
    said = "I don't need a database for my internal admin tool, us-east-1, $1,500"
    large = _json(csx("architect", "--request", said))
    assert (large["setup_id"], large["over_budget"]) == ("internal-tool", False)
    code, said = csx("architect", "--kind", "web", "--db", "--budget", "-5")
    assert code == 3 and "below 0" in said


def test_20_10_prices_of_the_region(csx) -> None:
    web = "a web app with a postgres database for $100 in "
    east = _json(csx("architect", "--request", web + "us-east-1"))
    south = _json(csx("architect", "--request", web + "ap-south-1"))
    # server 7.592 + disk 0.64 + database 13.14 + its storage 2.30
    assert east["estimate_usd_month"] == "$23.67/month"
    # 8.176 + 0.7296 + 18.98 + 2.62
    assert south["estimate_usd_month"] == "$30.51/month"

    site = _json(csx("architect", "--request", "a static blog in us-east-1 for $10"))
    assert site["estimate_usd_month"] == "at least $0.00/month"
    assert "CloudFront" in site["parts_without_price"] and "not known" in site["budget_note"]

    code, said = csx(
        "architect", "--request", "a web shop with a database that must not go down, us-east-1, $30"
    )
    big = json.loads(said)
    assert code == 0 and big["over_budget"] is True and "Over budget" in big["budget_note"]
    assert big["estimate_usd_month"] == "$71.07/month"
    assert 'resource "' not in said and "aws_" not in said
