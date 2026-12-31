"""Phase 15: the whole AWS account. One test for each of the 16 points."""

from __future__ import annotations

import io
import json
import shutil
import zipfile
from datetime import UTC, datetime
from typing import Any

import boto3
import world
from moto import mock_aws

_A, _B = "eu-west-1", "ap-south-1"


def _everything(region: str) -> dict[str, Any]:
    net = world.network(region)
    box = world.server(region, net["a"], net["sg"])
    made = world.load_balancer(region, net, target=box)
    made |= world.containers(region, net, target_group=None)
    world.classic_balancer(region, net, box)
    world.server_group(region, net)
    world.alarm(region)
    made |= world.nat_and_address(region, net)
    return {**net, **made, "server": box}


def test_15_01_reads_new_services(csx, tmp_path) -> None:
    out = tmp_path / "set"
    with mock_aws():
        made = {region: _everything(region) for region in (_A, _B)}
        world.role("app-role")
        iam = world.client("iam")
        iam.create_instance_profile(InstanceProfileName="app-profile")
        iam.add_role_to_instance_profile(InstanceProfileName="app-profile", RoleName="app-role")
        iam.put_role_policy(
            RoleName="app-role",
            PolicyName="read-queue",
            PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
            '"Action":"sqs:ReceiveMessage","Resource":"*"}]}',
        )
        policy = iam.create_policy(
            PolicyName="logs",
            PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
            '"Action":"logs:PutLogEvents","Resource":"*"}]}',
        )["Policy"]["Arn"]
        iam.attach_role_policy(RoleName="app-role", PolicyArn=policy)
        code, said = csx("scan", "--fake", "--region", _A, "--region", _B, "--out", out)

    assert code == 0, said  # every read worked
    _, snaps = world.read_set(out)
    assert sorted(snaps) == [_B, _A]
    for region, snap in snaps.items():
        here = made[region]
        assert world.one(snap, "ecs", "cluster", "apps")["attributes"]["status"] == "ACTIVE"
        service = world.one(snap, "ecs", "service", "api")["attributes"]
        assert service["desired_count"] == 2
        assert service["assign_public_ip"] is True
        assert service["subnet_ids"] == [here["a"]]
        assert service["security_group_ids"] == [here["sg"]]
        definition = world.one(snap, "ecs", "task_definition", "api")["attributes"]
        assert definition == {
            "launch_type": "FARGATE",
            "network_mode": "awsvpc",
            "task_role": "app-role",
            "execution_role": None,
            "privileged": True,
        }
        balancer = world.one(snap, "elbv2", "load_balancer", "front")["attributes"]
        assert balancer["scheme"] == "internet-facing"
        assert balancer["subnet_ids"] == sorted([here["a"], here["b"]])
        listener = world.one(snap, "elbv2", "listener")["attributes"]
        assert (listener["port"], listener["protocol"]) == (80, "HTTP")
        assert listener["forwards_http"] is True
        group = world.one(snap, "elbv2", "target_group", "front-targets")["attributes"]
        assert group["targets"] == [here["server"]]
        assert len(group["load_balancer_arns"]) == 1
        classic = world.one(snap, "elb", "classic_load_balancer", "old-front")["attributes"]
        assert classic["instance_ids"] == [here["server"]]
        workers = world.one(snap, "autoscaling", "group", "workers")["attributes"]
        assert (workers["min_size"], workers["max_size"], workers["desired_capacity"]) == (1, 3, 2)
        assert len(workers["instance_ids"]) == 2
        assert world.one(snap, "cloudwatch", "alarm", "cpu-high")["attributes"]["has_action"]
        nat = world.one(snap, "ec2", "nat_gateway")
        assert (nat["aws_id"], nat["attributes"]["subnet_id"]) == (here["nat"], here["a"])
        addresses = {r["aws_id"] for r in world.records(snap, "ec2", "eip")}
        assert addresses == {here["nat_address"], here["loose_address"]}
    home = snaps[_B]  # the first region by name, when us-east-1 is not scanned
    profile = world.one(home, "iam", "instance_profile", "app-profile")
    assert profile["attributes"]["role_names"] == ["app-role"]
    app_role = world.one(home, "iam", "role", "app-role")["attributes"]
    assert app_role["inline_policies"] == ["read-queue"]
    assert app_role["policy_arns"] == ["arn:aws:iam::********9012:policy/logs"]
    assert app_role["public_trust"] is False


def test_15_02_each_read_has_its_own_coverage(csx, tmp_path, monkeypatch) -> None:
    out = tmp_path / "set"

    def handler(service: str, operation: str, params: Any, onward: Any) -> Any:
        if (service, operation) == ("ecs", "ListServices"):
            raise world.refused(operation)
        if (service, operation) == ("elbv2", "DescribeLoadBalancers"):
            if params.get("Marker"):
                raise world.refused(operation)
            return {**onward(), "NextMarker": "more"}  # the second page is then refused
        return onward()

    with mock_aws():
        _everything(_A)
        world.answer_with(monkeypatch, handler)
        code, said = csx("scan", "--fake", "--region", _A, "--out", out)

    assert code == 2, said
    index, snaps = world.read_set(out)
    coverage = snaps[_A]["coverage"]
    assert coverage["ecs:services"] == "failed"
    assert coverage["elbv2:load_balancers"] == "partial"
    # Listeners can be no better than the list of load balancers they belong to.
    assert coverage["elbv2:listeners"] == "partial"
    others = {
        read: state
        for read, state in coverage.items()
        if read not in ("ecs:services", "elbv2:load_balancers", "elbv2:listeners", "elbv2:rules")
    }
    assert set(others.values()) == {"complete"}, others
    assert index["entries"][0]["state"] == "partial"
    assert "ecs:list_services could not be read (AccessDenied)" in said
    assert "elbv2:describe_load_balancers could not be read (AccessDenied)" in said


def test_15_03_no_secret_leaves_the_account(csx, tmp_path, monkeypatch) -> None:
    out = tmp_path / "set"
    planted = ("hunter2-in-env", "hunter2-in-command", "hunter2-in-tag", "hunter2-in-error")
    database_reads: list[int] = []

    def handler(service: str, operation: str, _params: Any, onward: Any) -> Any:
        if (service, operation) == ("ecs", "ListServices"):
            raise world.refused(operation, f"denied for {planted[3]}")
        answer = onward()
        if operation == "DescribeDBInstances":
            database_reads.append(1)
            if len(database_reads) == 1:
                # An odd answer in one region breaks that whole region with a telling message.
                odd = {"DBInstanceIdentifier": "x", "BackupRetentionPeriod": planted[3]}
                return {**answer, "DBInstances": [odd]}
        return answer

    with mock_aws():
        net = world.network(_A)
        world.containers(
            _A,
            net,
            environment=[{"name": "PASSWORD", "value": planted[0]}],
            command=["login", planted[1]],
            tags=[{"key": "Owner", "value": "team-a"}, {"key": "Notes", "value": planted[2]}],
        )
        world.containers(_B, world.network(_B), tags=[{"key": "Owner", "value": "team-a"}])
        world.answer_with(monkeypatch, handler)
        code, said = csx("scan", "--fake", "--region", _A, "--region", _B, "--out", out)

    assert code == 2, said
    index, _ = world.read_set(out)
    assert [e["state"] for e in index["entries"]].count("failed") == 1, index
    everything = said + world.all_text(tmp_path)
    for secret in planted:
        assert secret not in everything
    assert "ValueError" in everything  # the kind of error is told, not its text
    assert '"name": "apps"' in everything  # the cluster itself was read


def test_15_04_no_full_account_number_anywhere(csx, tmp_path, monkeypatch) -> None:
    out = tmp_path / "set"
    other = "999988887777"
    near = "111188887777"  # same last 4 digits as the other one
    failing: list[int] = []

    def handler(_service: str, operation: str, _params: Any, onward: Any) -> Any:
        answer = onward()
        if operation == "ListAttachedRolePolicies":
            answer["AttachedPolicies"] = [
                {"PolicyName": "p", "PolicyArn": f"arn:aws:iam::{number}:policy/p"}
                for number in (other, near)
            ]
        if operation == "DescribeDBInstances":
            failing.append(1)
            if len(failing) == 1:
                odd = f"arn:aws:rds:eu-west-1:{other}:db:broken"
                bad = {"DBInstanceIdentifier": "x", "BackupRetentionPeriod": odd}
                return {**answer, "DBInstances": [bad]}
        return answer

    with mock_aws():
        for region in (_A, _B):
            _everything(region)
        world.role("app-role")
        world.client("s3").create_bucket(Bucket=f"logs-{world.OWN_ACCOUNT}")
        world.answer_with(monkeypatch, handler)
        code, said = csx("scan", "--fake", "--region", _A, "--region", _B, "--out", out)

    assert code == 2, said
    assert ": failed (ValueError)" in said
    everything = said + world.all_text(tmp_path)
    for number in (world.OWN_ACCOUNT, other, near):
        assert number not in everything
    failing.append(1)  # no broken answer for the second scan, which has no failed region
    with mock_aws():
        for region in (_A, _B):
            _everything(region)
        world.role("app-role")
        world.client("s3").create_bucket(Bucket=f"logs-{world.OWN_ACCOUNT}")
        csx("scan", "--fake", "--region", _A, "--region", _B, "--out", out)
    everything = world.all_text(tmp_path)
    assert world.OWN_ACCOUNT not in everything and other not in everything
    _, snaps = world.read_set(out)
    keys = [r["key"] for snap in snaps.values() for r in snap["resources"]]
    assert keys and None not in keys
    assert "arn:aws:ecs:" in everything and ":********9012:" in everything
    for snap in snaps.values():
        found = [r["key"] for r in snap["resources"]]
        assert len(found) == len(set(found))
    roles = [r for s in snaps.values() for r in world.records(s, "iam", "role")]
    attached = next(r for r in roles if r["name"] == "app-role")["attributes"]["policy_arns"]
    assert len(attached) == 2  # still two policies, although the visible digits are the same


def test_15_05_snapshots_hold_the_listed_tags(csx, tmp_path, monkeypatch) -> None:
    pairs = [("Owner", "maria"), ("Environment", "prod"), ("Project", "shop")]
    tags = [{"Key": k, "Value": v} for k, v in [*pairs, ("ExpiresOn", "2027-01-31")]]
    tags += [{"Key": "Team", "Value": "blue"}, {"Key": "Notes", "Value": "private"}]
    with mock_aws():
        net = world.network(_A)
        world.server(
            _A,
            net["a"],
            net["sg"],
            TagSpecifications=[{"ResourceType": "instance", "Tags": tags}],
        )
        made = world.load_balancer(_A, net, tags=tags)
        assert made
        world.refuse(monkeypatch, "elbv2:DescribeTags")
        first, said = csx("scan", "--fake", "--region", _A, "--out", tmp_path / "one")
        monkeypatch.undo()
        csx("scan", "--fake", "--region", _A, "--out", tmp_path / "two", "--tags", "Team")

    assert first == 2, said
    snap = world.read_set(tmp_path / "one")[1][_A]
    assert world.one(snap, "ec2", "instance")["tags"] == {
        "Environment": "prod",
        "ExpiresOn": "2027-01-31",
        "Owner": "maria",
        "Project": "shop",
    }
    group = world.one(snap, "ec2", "security_group", "web")
    assert group["tags"] == {}  # read, and there are none
    assert world.one(snap, "elbv2", "load_balancer", "front")["tags"] is None  # not read
    assert snap["coverage"]["elbv2:tags"] == "failed"
    other = world.read_set(tmp_path / "two")[1][_A]
    assert world.one(other, "ec2", "instance")["tags"] == {"Team": "blue"}
    assert world.one(other, "elbv2", "load_balancer", "front")["tags"] == {"Team": "blue"}

    # A snapshot from before tonight has no tags at all, and still loads.
    for record in snap["resources"]:
        del record["tags"]
    old = tmp_path / "old.json"
    old.write_text(json.dumps(snap), encoding="utf-8")
    code, said = csx("snapshot", "diff", "--old", old, "--new", old)
    assert (code, "changed=0" in said) == (0, True), said


def test_15_06_four_checks_show_problem_clean_and_not_checked(csx, tmp_path, monkeypatch) -> None:
    out = tmp_path / "set"
    by_condition = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}},
            }
        ],
    }
    all_but = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    hidden: dict[str, str] = {}

    def handler(_service: str, operation: str, params: Any, onward: Any) -> Any:
        if operation == "DescribeRules" and "/unread/" in params["ListenerArn"]:
            raise world.refused(operation)
        if operation == "DescribeTaskDefinition" and params["taskDefinition"] == hidden.get("td"):
            raise world.refused(operation)
        if operation == "ListServices" and params["cluster"].endswith("/closed"):
            raise world.refused(operation)
        return onward()

    with mock_aws():
        net = world.network(_A)
        world.load_balancer(_A, net, name="plain")
        world.load_balancer(_A, net, name="moved", redirect=True)
        world.load_balancer(_A, net, name="unread", redirect=True)
        side = world.load_balancer(_A, net, name="side-door", redirect=True)
        world.client("elbv2", _A).create_rule(
            ListenerArn=side["listener"],
            Priority=5,
            Conditions=[{"Field": "path-pattern", "Values": ["/api/*"]}],
            Actions=[{"Type": "forward", "TargetGroupArn": side["group"]}],
        )
        world.containers(_A, net)  # privileged, with a public address
        ecs = world.client("ecs", _A)
        for family, full in (("calm", False), ("secretive", True)):
            made = ecs.register_task_definition(
                family=family,
                containerDefinitions=[
                    {"name": "c", "image": "nginx", "memory": 64, "privileged": full}
                ],
            )
            hidden["td"] = made["taskDefinition"]["taskDefinitionArn"]
        ecs.create_service(cluster="apps", serviceName="inside", taskDefinition="calm")
        ecs.create_cluster(clusterName="closed")
        world.role("anyone", world.EVERYONE)
        world.role("servers", world.SERVERS_ONLY)
        world.role("by-condition", by_condition)
        world.role("all-but-one", all_but)
        world.answer_with(monkeypatch, handler)
        code, said = csx("scan", "--fake", "--region", _A, "--out", out)

    assert code == 2, said
    index, snaps = world.read_set(out)
    found = {(f["finding_type"], f["name"]) for f in index["findings"]}
    checks = {
        "ELB_HTTP_NO_HTTPS_REDIRECT",
        "ECS_TASK_PRIVILEGED",
        "ECS_SERVICE_PUBLIC_IP",
        "IAM_ROLE_PUBLIC_TRUST",
    }
    assert {pair for pair in found if pair[0] in checks} == {
        ("ELB_HTTP_NO_HTTPS_REDIRECT", "plain"),
        ("ELB_HTTP_NO_HTTPS_REDIRECT", "side-door"),
        ("ECS_TASK_PRIVILEGED", "api"),
        ("ECS_SERVICE_PUBLIC_IP", "api"),
        ("IAM_ROLE_PUBLIC_TRUST", "anyone"),
    }
    assert {f["rule"] for f in snaps[_A]["findings"]} >= checks
    unjudged = "\n".join(index["not_checked"])
    for name in ("unread", "by-condition", "all-but-one"):
        assert name in unjudged and name in said
    assert "ECS task with full rights" in unjudged  # the task definition that was refused
    assert "ECS service with public address" in unjudged  # the services of one cluster
    for clean in ("moved", "servers", "calm", "inside"):
        assert f"{clean} " not in unjudged
    for kind in checks:
        assert kind in said


def _open_ssh(region: str, group: str) -> None:
    world.client("ec2", region).authorize_security_group_ingress(
        GroupId=group, IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
    )


def test_15_07_the_set_keeps_the_findings_of_all_regions(csx, tmp_path, monkeypatch) -> None:
    out = tmp_path / "set"
    asked: list[str] = []

    def handler(service: str, operation: str, _params: Any, onward: Any) -> Any:
        if service in ("s3", "iam") and operation.startswith("List"):
            asked.append(f"{service}:{operation}")
        return onward()

    with mock_aws():
        for region in (_A, _B):
            _open_ssh(region, world.network(region)["sg"])
        world.client("s3").create_bucket(Bucket="open-bucket")
        world.answer_with(monkeypatch, handler)
        scanned, _ = csx("scan", "--fake", "--region", _A, "--region", _B, "--out", out)
    asked_while_scanning = list(asked)
    code, said = csx("findings", "--scan-set", out)

    assert (scanned, code) == (0, 0), said
    ssh = [line for line in said.splitlines() if "SSH_OPEN_TO_INTERNET" in line]
    assert len(ssh) == 2 and _A in "".join(ssh) and _B in "".join(ssh)
    public = [line for line in said.splitlines() if "S3_PUBLIC_ACCESS_NOT_BLOCKED" in line]
    assert len(public) == 1 and "open-bucket" in public[0] and "global" in public[0]
    assert asked_while_scanning.count("s3:ListBuckets") == 1
    assert asked_while_scanning.count("iam:ListRoles") == 2  # one pass: inline rules and checks
    assert asked_while_scanning.count("iam:ListPolicies") == 1


_FOUR = ("us-east-1", "eu-west-1", "ap-south-1", "eu-central-1")


def _trail_findings(out) -> list[str]:
    index, _ = world.read_set(out)
    return [f["finding_type"] for f in index["findings"] if "CLOUDTRAIL" in f["finding_type"]]


def test_15_08_cloudtrail_is_judged_once_for_the_account(csx, tmp_path, monkeypatch) -> None:
    regions = [part for region in _FOUR for part in ("--region", region)]
    with mock_aws():
        world.client("s3").create_bucket(Bucket="trail-logs")
        trail = world.client("cloudtrail", _A)
        trail.create_trail(Name="all", S3BucketName="trail-logs", IsMultiRegionTrail=True)
        trail.start_logging(Name="all")
        csx("scan", "--fake", *regions, "--out", tmp_path / "one")
    with mock_aws():
        csx("scan", "--fake", *regions, "--out", tmp_path / "none")
    reads: list[int] = []

    def handler(_service: str, operation: str, _params: Any, onward: Any) -> Any:
        if operation == "DescribeTrails":
            reads.append(1)
            if len(reads) == 2:  # one of the four regions says no
                raise world.refused(operation)
        return onward()

    with mock_aws():
        world.answer_with(monkeypatch, handler)
        code, said = csx("scan", "--fake", *regions, "--out", tmp_path / "gap")

    assert _trail_findings(tmp_path / "one") == []
    assert _trail_findings(tmp_path / "none") == ["CLOUDTRAIL_MISSING"]
    assert _trail_findings(tmp_path / "gap") == [] and code == 2
    assert "missing multi-region trail is not checked" in said
    saved = [
        f
        for snap in world.read_set(tmp_path / "none")[1].values()
        for f in snap["findings"]
        if f["rule"] == "CLOUDTRAIL_MISSING"
    ]
    assert len(saved) == 1


def test_15_09_all_regions_without_a_gap(csx, tmp_path, monkeypatch) -> None:
    with mock_aws():
        listed = world.client("ec2").describe_regions(AllRegions=True)["Regions"]
        code, said = csx("scan", "--fake", "--all-regions", "--out", tmp_path / "all")
    off = sorted(r["RegionName"] for r in listed if r["OptInStatus"] == "not-opted-in")
    index, _ = world.read_set(tmp_path / "all")
    states = {e["region"]: e["state"] for e in index["entries"]}
    assert off and sorted(states) == sorted(r["RegionName"] for r in listed)
    assert sorted(r for r, state in states.items() if state == "off") == off
    assert f"{off[0]}: off" in said and code in (0, 2)

    with mock_aws():
        world.refuse(monkeypatch, "ec2:DescribeRegions")
        refused_code, refused_said = csx(
            "scan", "--fake", "--all-regions", "--out", tmp_path / "refused"
        )
    assert refused_code != 0 and "AccessDenied" in refused_said
    assert not (tmp_path / "refused").exists()


_ACCOUNTS = ("111111111111", "222222222222", "333333333333")


def _connections(tmp_path, monkeypatch, *accounts: str, regions: tuple[str, ...] = _FOUR) -> Any:
    """A connections file with one role for each account, and its external ID."""
    monkeypatch.setenv("CSX_EXTERNAL_ID", "secret-external-id-0001")
    listed = ", ".join(f'"{r}"' for r in regions)
    text = "".join(
        f'[[connections]]\nname = "acct-{number[0]}"\n'
        f'role_arn = "arn:aws:iam::{number}:role/reader"\n'
        f'external_id_env = "CSX_EXTERNAL_ID"\nregions = [{listed}]\n'
        for number in accounts
    )
    path = tmp_path / "connections.toml"
    path.write_text(text, encoding="utf-8")
    return path


def _in_account(number: str, region: str) -> Any:
    keys = world.client("sts").assume_role(
        RoleArn=f"arn:aws:iam::{number}:role/reader", RoleSessionName="setup"
    )["Credentials"]
    return boto3.client(
        "ec2",
        region_name=region,
        aws_access_key_id=keys["AccessKeyId"],
        aws_secret_access_key=keys["SecretAccessKey"],
        aws_session_token=keys["SessionToken"],
    )


def test_15_10_scan_all_connections(csx, tmp_path, monkeypatch) -> None:
    path = _connections(tmp_path, monkeypatch, *_ACCOUNTS)
    with mock_aws():
        for count, number in enumerate(_ACCOUNTS, start=1):
            for _ in range(count):  # the account number tells how many networks it has
                _in_account(number, _A).create_vpc(CidrBlock="10.9.0.0/16")
        code, said = csx("scan", "--fake", "--connections", path, "--out", tmp_path / "three")
        # A fourth connection whose external ID is not set.
        broken = '[[connections]]\nname = "gone"\nrole_arn = "arn:aws:iam::444444444444:role/r"\n'
        broken += 'external_id_env = "CSX_NOT_SET"\nregions = ["us-east-1", "eu-west-1"]\n'
        path.write_text(path.read_text(encoding="utf-8") + broken, encoding="utf-8")
        second, told = csx("scan", "--fake", "--connections", path, "--out", tmp_path / "four")

    index, snaps = world.read_set(tmp_path / "three")
    assert code == 0, said
    assert len(index["entries"]) == 12
    assert {e["state"] for e in index["entries"]} == {"complete"}
    networks = {
        e["account_last4"]: len(
            [r for r in _snapshot(tmp_path / "three", e)["resources"] if _custom_vpc(r)]
        )
        for e in index["entries"]
        if e["region"] == _A
    }
    assert networks == {"1111": 1, "2222": 2, "3333": 3}

    index, _ = world.read_set(tmp_path / "four")
    assert second == 2, told
    failed = [e for e in index["entries"] if e["connection"] == "gone"]
    assert [(e["region"], e["state"]) for e in sorted(failed, key=lambda e: e["region"])] == [
        ("eu-west-1", "failed"),
        ("us-east-1", "failed"),
    ]
    assert "CSX_NOT_SET is not set" in told
    others = [e for e in index["entries"] if e["connection"] != "gone"]
    assert len(others) == 12 and {e["state"] for e in others} == {"complete"}


def _snapshot(folder, entry) -> dict[str, Any]:
    return json.loads((folder / entry["snapshot_file"]).read_text(encoding="utf-8"))


def _custom_vpc(record: dict[str, Any]) -> bool:
    return record["resource_type"] == "vpc" and record["attributes"]["cidr_block"] == "10.9.0.0/16"


def test_15_11_wrong_account_and_double_account_are_refused(csx, tmp_path, monkeypatch) -> None:
    calls: list[str] = []
    divert: list[bool] = [True]

    def handler(_service: str, operation: str, params: Any, onward: Any) -> Any:
        calls.append(operation)
        if operation == "AssumeRole" and divert:
            params["RoleArn"] = "arn:aws:iam::999999999999:role/reader"
        return onward()

    keys = tmp_path / "credentials"
    keys.write_text("[direct]\naws_access_key_id = testing\naws_secret_access_key = testing\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(keys))
    path = _connections(tmp_path, monkeypatch, "111111111111", regions=(_A,))
    logins = {"AssumeRole", "GetCallerIdentity"}
    with mock_aws():
        world.answer_with(monkeypatch, handler)
        code, said = csx("scan", "--fake", "--connections", path, "--out", tmp_path / "wrong")
        wrong_calls = set(calls)

        # One account, once through a profile and once through a role.
        divert.clear()
        calls.clear()
        path = _connections(tmp_path, monkeypatch, world.OWN_ACCOUNT, regions=(_A,))
        direct = '[[connections]]\nname = "by-profile"\nprofile = "direct"\n'
        path.write_text(path.read_text(encoding="utf-8") + direct, encoding="utf-8")
        both_code, both_said = csx(
            "scan", "--fake", "--connections", path, "--out", tmp_path / "both"
        )

    assert code == 2 and wrong_calls <= logins, (wrong_calls, said)
    assert "wrong account" in said
    assert both_code == 3 and "same AWS account" in both_said
    assert set(calls) <= logins and not (tmp_path / "both").exists()
    everything = said + both_said + world.all_text(tmp_path)
    assert "secret-external-id-0001" not in everything
    assert "999999999999" not in everything and world.OWN_ACCOUNT not in everything


# Every read of the scan, written by hand.
_SCAN_READS = [
    "autoscaling:DescribeAutoScalingGroups",
    "cloudtrail:DescribeTrails",
    "cloudtrail:GetTrailStatus",
    "cloudtrail:ListTags",
    "cloudwatch:DescribeAlarms",
    "cloudwatch:ListTagsForResource",
    "ec2:DescribeAddresses",
    "ec2:DescribeFlowLogs",
    "ec2:DescribeInstances",
    "ec2:DescribeInternetGateways",
    "ec2:DescribeNatGateways",
    "ec2:DescribeRegions",
    "ec2:DescribeRouteTables",
    "ec2:DescribeSecurityGroupRules",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeSubnets",
    "ec2:DescribeVolumes",
    "ec2:DescribeVpcs",
    "ecs:DescribeClusters",
    "ecs:DescribeServices",
    "ecs:DescribeTaskDefinition",
    "ecs:ListClusters",
    "ecs:ListServices",
    "ecs:ListTaskDefinitions",
    "elb:DescribeLoadBalancers",
    "elb:DescribeTags",
    "elbv2:DescribeListeners",
    "elbv2:DescribeLoadBalancers",
    "elbv2:DescribeRules",
    "elbv2:DescribeTags",
    "elbv2:DescribeTargetGroups",
    "elbv2:DescribeTargetHealth",
    "iam:GetGroupPolicy",
    "iam:GetInstanceProfile",
    "iam:GetPolicyVersion",
    "iam:GetRolePolicy",
    "iam:GetUserPolicy",
    "iam:ListAttachedRolePolicies",
    "iam:ListGroupPolicies",
    "iam:ListGroups",
    "iam:ListInstanceProfiles",
    "iam:ListPolicies",
    "iam:ListRolePolicies",
    "iam:ListRoleTags",
    "iam:ListRoles",
    "iam:ListUserPolicies",
    "iam:ListUsers",
    "kms:DescribeKey",
    "kms:GetKeyRotationStatus",
    "kms:ListKeys",
    "kms:ListResourceTags",
    "lambda:GetFunctionUrlConfig",
    "lambda:GetPolicy",
    "lambda:ListFunctions",
    "lambda:ListTags",
    "rds:DescribeDBInstances",
    "rds:DescribeDBSubnetGroups",
    "s3:GetBucketEncryption",
    "s3:GetBucketLogging",
    "s3:GetBucketPolicy",
    "s3:GetBucketTagging",
    "s3:GetPublicAccessBlock",
    "s3:ListBuckets",
    "sts:GetCallerIdentity",
]


def _something_of_every_kind(region: str) -> None:
    """At least one resource for every read that needs one."""
    made = _everything(region)
    world.containers(region, made, target_group=None)
    world.load_balancer(region, made, name="second")
    reader = world.role("reader", world.SERVERS_ONLY)
    iam = world.client("iam")
    text = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
        '"Action":"logs:PutLogEvents","Resource":"*"}]}'
    )
    iam.put_role_policy(RoleName="reader", PolicyName="p", PolicyDocument=text)
    iam.create_policy(PolicyName="logs", PolicyDocument=text)
    iam.create_user(UserName="u")
    iam.put_user_policy(UserName="u", PolicyName="p", PolicyDocument=text)
    iam.create_group(GroupName="g")
    iam.put_group_policy(GroupName="g", PolicyName="p", PolicyDocument=text)
    iam.create_instance_profile(InstanceProfileName="prof")
    world.client("s3").create_bucket(Bucket="one-bucket")
    world.client("kms", region).create_key()
    trail = world.client("cloudtrail", region)
    trail.create_trail(Name="all", S3BucketName="one-bucket", IsMultiRegionTrail=True)
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as packed:
        packed.writestr("f.py", "def handler(e, c):\n    return 1\n")
    world.client("lambda", region).create_function(
        FunctionName="f",
        Runtime="python3.12",
        Role=reader,
        Handler="f.handler",
        Code={"ZipFile": code.getvalue()},
    )


def test_15_12_connect_check_tries_every_read(csx, tmp_path, monkeypatch) -> None:
    path = _connections(tmp_path, monkeypatch, world.OWN_ACCOUNT, regions=("us-east-1",))
    tried: set[str] = set()
    closed: set[str] = set()

    def handler(service: str, operation: str, _params: Any, onward: Any) -> Any:
        action = f"{service}:{operation}"
        tried.add(action)
        if action in closed:
            raise world.refused(operation)
        return onward()

    with mock_aws():
        world.answer_with(monkeypatch, handler)
        empty_code, empty = csx("connect", "check", "--file", path, "--fake")
        _something_of_every_kind("us-east-1")
        tried.clear()
        code, said = csx("connect", "check", "--file", path, "--fake")
        read = set(tried)
        closed.update({"elbv2:DescribeListeners", "ecs:ListClusters"})
        limited_code, limited = csx("connect", "check", "--file", path, "--fake")

    assert empty_code == 0 and "ready, but " in empty and "were not tested" in empty
    assert "elbv2:DescribeListeners (no load balancer exists)" in empty
    missing = sorted(set(_SCAN_READS) - read)
    assert missing == [], missing
    assert code == 0 and "acct-1: ready" in said, said
    assert limited_code == 2 and "acct-1: limited" in limited
    refused_line = next(line for line in limited.splitlines() if "refused:" in line)
    assert "ecs:ListClusters" in refused_line and "elbv2:DescribeListeners" in refused_line


def test_15_13_other_commands_take_a_scan_set(csx, tmp_path, monkeypatch) -> None:
    rule = tmp_path / "policy.yaml"
    rule.write_text("name: micro\nresource: aws.ec2\nfilters:\n  - InstanceType: t3.micro\n")
    regions = ("--region", _A, "--region", _B)
    reads: list[int] = []

    def handler(_service: str, operation: str, _params: Any, onward: Any) -> Any:
        if operation == "DescribeInstances" and reads is not None:
            reads.append(1)
            if len(reads) == 1:  # one of the two regions cannot list its servers
                raise world.refused(operation)
        return onward()

    with mock_aws():
        groups = {}
        for region in (_A, _B):
            net = world.network(region)
            world.server(region, net["a"], net["sg"])
            groups[region] = net["sg"]
        csx("scan", "--fake", *regions, "--out", tmp_path / "full")
        csx("scan", "--fake", "--region", _A, "--out", tmp_path / "only-a")
        world.answer_with(monkeypatch, handler)
        csx("scan", "--fake", *regions, "--out", tmp_path / "gap")
    full, gap = tmp_path / "full", tmp_path / "gap"

    code, said = csx("guard", "check", "--scan-set", full, "--policy", rule)
    assert code == 1 and "2 breaking" in said and "at least" not in said, said
    code, said = csx("guard", "check", "--scan-set", gap, "--policy", rule)
    assert code == 1 and "at least 1 breaking" in said, said

    code, said = csx("ask", "how many findings are there", "--scan-set", gap)
    assert code == 0 and "at least " in said, said
    code, said = csx("ask", f"what depends on {groups[_B]}", "--scan-set", full)
    assert code == 0 and ":instance:" in said and _A not in said, said

    code, said = csx("impact", "--scan-set", full, "--resource", groups[_A])
    assert code == 0 and "ec2 instance" in said and "at least" in said, said

    code, said = csx("snapshot", "diff", "--old", full, "--new", gap)
    assert code == 0 and "removed=0" in said and "at least" in said, said
    assert "unknown=" in said and "unknown=0" not in said
    code, said = csx("snapshot", "diff", "--old", full, "--new", tmp_path / "only-a")
    assert code == 0 and "removed=0" in said and f"{_B}: not compared" in said, said

    code, said = csx("guardian", "--scan-set", gap)
    assert code == 0 and json.loads(said)["total"].startswith("at least "), said
    code, said = csx("guardian", "--scan-set", full)
    assert not json.loads(said)["total"].startswith("at least "), said


def test_15_14_impact_names_the_new_users(csx, tmp_path) -> None:
    out = tmp_path / "set"
    with mock_aws():
        net = world.network(_A)
        iam = world.client("iam")
        role_arn = world.role("app-role")
        iam.create_instance_profile(InstanceProfileName="web-profile")
        iam.add_role_to_instance_profile(InstanceProfileName="web-profile", RoleName="app-role")
        box = world.server(_A, net["a"], net["sg"], IamInstanceProfile={"Name": "web-profile"})
        made = world.load_balancer(_A, net, target=box)
        world.containers(_A, net, task_role=role_arn)
        world.server_group(_A, net)
        member = world.client("autoscaling", _A).describe_auto_scaling_groups()[
            "AutoScalingGroups"
        ][0]["Instances"][0]["InstanceId"]
        assert made["balancer"]
        csx("scan", "--fake", "--region", _A, "--out", out)

        def ask(resource: str) -> str:
            code, said = csx("impact", "--scan-set", out, "--resource", resource)
            assert code == 0, said
            return said

        group = ask(net["sg"])
        second_subnet = ask(net["b"])
        of_box = ask(box)
        of_member = ask(member)
        of_role = ask("app-role")

    assert "elbv2 load balancer front" in group
    assert "ecs service api" in group
    assert "autoscaling group workers" in second_subnet
    assert "elbv2 load balancer front" in second_subnet
    assert "elbv2 load balancer front" in of_box
    assert "autoscaling group workers" in of_member
    assert "iam instance profile web-profile" in of_role
    assert "ecs service api" in of_role
    assert "load balancers" not in group

    # A snapshot from before tonight never read these services.
    old = tmp_path / "old.json"
    account = "0" * 64
    key = f"aws:{account}:{_A}:ec2:security_group:sg-0aaaaaaaaaaaaaaaa"
    reads = ["ec2:security_groups", "ec2:security_group_rules", "ec2:instances"]
    reads += ["rds:db_instances", "lambda:functions"]
    old.write_text(
        json.dumps(
            {
                "schema": "cloudspartanx-snapshot-1",
                "captured_at": datetime.now(UTC).isoformat(),
                "account_hash": account,
                "account_last4": "9012",
                "region": _A,
                "coverage": dict.fromkeys(reads, "complete"),
                "resources": [
                    {
                        "key": key,
                        "service": "ec2",
                        "resource_type": "security_group",
                        "aws_id": "sg-0aaaaaaaaaaaaaaaa",
                        "region": _A,
                        "name": "",
                        "read": "ec2:security_groups",
                        "attributes": {"vpc_id": None},
                    }
                ],
                "not_checked": [],
            }
        ),
        encoding="utf-8",
    )
    code, said = csx("impact", "--snapshot", old, "--resource", key)
    assert code == 0, said
    assert "Impact: **unknown**" in said
    assert "none found" not in said
    assert "load balancers" in said


def test_15_15_a_region_outside_home_is_fresh(csx, tmp_path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    servers = tmp_path / "servers.yaml"
    servers.write_text(
        "name: micro\nresource: aws.ec2\nfilters:\n  - InstanceType: t3.large\n", encoding="utf-8"
    )
    buckets = tmp_path / "buckets.yaml"
    buckets.write_text(
        "name: open-buckets\nresource: aws.s3\nfilters:\n  - public_access_blocked: false\n",
        encoding="utf-8",
    )
    regions = ["--region", "us-east-1", "--region", _A]
    with mock_aws():
        net = world.network(_A)
        world.server(_A, net["a"], net["sg"])
        csx("scan", "--fake", *regions, "--out", first)
        world.client("ec2", _A).create_vpc(CidrBlock="10.9.0.0/16")
        csx("scan", "--fake", *regions, "--out", second)

    def away(folder) -> Any:
        index, _ = world.read_set(folder)
        entry = next(e for e in index["entries"] if e["region"] == _A)
        return folder / entry["snapshot_file"]

    snapshot = away(second)
    state_code, state = csx("ask", "how old is the last scan", "--snapshot", snapshot)
    diff_code, diff = csx("snapshot", "diff", "--old", away(first), "--new", snapshot)
    servers_code, of_servers = csx("guard", "check", "--snapshot", snapshot, "--policy", servers)
    buckets_code, of_buckets = csx("guard", "check", "--snapshot", snapshot, "--policy", buckets)

    assert state_code == 0, state
    assert " is fresh." in state
    assert diff_code == 0, diff
    assert "fresh" in diff
    assert servers_code == 0, of_servers
    assert "clean" in of_servers
    assert "not_checked" not in of_servers.replace('"not_checked": []', "")
    assert buckets_code == 2, of_buckets
    assert "not_checked" in of_buckets


_PERMISSIONS = """
autoscaling:DescribeAutoScalingGroups cloudtrail:DescribeTrails cloudtrail:GetTrailStatus
cloudtrail:ListTags cloudwatch:DescribeAlarms cloudwatch:ListTagsForResource
ec2:DescribeAddresses ec2:DescribeFlowLogs ec2:DescribeInstances ec2:DescribeInternetGateways
ec2:DescribeNatGateways ec2:DescribeRegions ec2:DescribeRouteTables
ec2:DescribeSecurityGroupRules ec2:DescribeSecurityGroups ec2:DescribeSubnets
ec2:DescribeVolumes ec2:DescribeVpcs ecs:DescribeClusters ecs:DescribeServices
ecs:DescribeTaskDefinition ecs:ListClusters ecs:ListServices ecs:ListTaskDefinitions
elasticloadbalancing:DescribeListeners elasticloadbalancing:DescribeLoadBalancers
elasticloadbalancing:DescribeRules elasticloadbalancing:DescribeTags
elasticloadbalancing:DescribeTargetGroups elasticloadbalancing:DescribeTargetHealth
iam:GetGroupPolicy iam:GetInstanceProfile iam:GetPolicyVersion iam:GetRolePolicy
iam:GetUserPolicy iam:ListAttachedRolePolicies iam:ListGroupPolicies iam:ListGroups
iam:ListInstanceProfiles iam:ListPolicies iam:ListRolePolicies iam:ListRoleTags iam:ListRoles
iam:ListUserPolicies iam:ListUsers kms:DescribeKey kms:GetKeyRotationStatus kms:ListKeys
kms:ListResourceTags lambda:GetFunctionUrlConfig lambda:GetPolicy lambda:ListFunctions
lambda:ListTags rds:DescribeDBInstances rds:DescribeDBSubnetGroups s3:GetBucketLogging
s3:GetBucketPolicy s3:GetBucketPublicAccessBlock s3:GetBucketTagging
s3:GetEncryptionConfiguration s3:ListAllMyBuckets sts:GetCallerIdentity
"""


def test_15_16_exact_permissions_and_changed_scan_sets(csx, tmp_path) -> None:
    template = tmp_path / "role.json"
    code, said = csx("connect", "template", "--trusted-account", "111122223333", "--out", template)
    assert code == 0, said
    role = next(
        r
        for r in json.loads(template.read_text(encoding="utf-8"))["Resources"].values()
        if r["Type"] == "AWS::IAM::Role"
    )["Properties"]
    given: list[str] = []
    for policy in role["Policies"]:
        for statement in policy["PolicyDocument"]["Statement"]:
            assert statement["Effect"] == "Allow"
            given += statement["Action"]
    assert sorted(given) == sorted(_PERMISSIONS.split())
    assert "ManagedPolicyArns" not in role

    good = tmp_path / "good"
    with mock_aws():
        csx("scan", "--fake", "--region", _A, "--out", good)
    code, said = csx("findings", "--scan-set", good)
    assert code == 0, said

    def refusal(change) -> str:
        folder = tmp_path / "bad"
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(good, folder)
        index = json.loads((folder / "scan-set.json").read_text(encoding="utf-8"))
        entry = index["entries"][0]
        change(folder, entry)
        (folder / "scan-set.json").write_text(json.dumps(index), encoding="utf-8")
        code, said = csx("findings", "--scan-set", folder)
        assert code != 0, said
        return said

    def changed_file(folder, entry) -> None:
        with (folder / entry["snapshot_file"]).open("a", encoding="utf-8") as handle:
            handle.write(" ")

    def outside(folder, entry) -> None:
        shutil.copy(folder / entry["snapshot_file"], tmp_path / "outside.json")
        entry["snapshot_file"] = "../outside.json"

    def no_digest(folder, entry) -> None:
        changed_file(folder, entry)
        del entry["sha256"]

    def odd_region(_folder, entry) -> None:
        entry["region"] = "eu-west-1; rm"

    def other_region(_folder, entry) -> None:
        entry["region"] = _B

    assert "hash mismatch" in refusal(changed_file)
    assert "escapes folder" in refusal(outside)
    assert "no SHA-256" in refusal(no_digest)
    assert "not a region name" in refusal(odd_region)
    assert "another region" in refusal(other_region)
