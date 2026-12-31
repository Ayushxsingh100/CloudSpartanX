"""Tests for Phase 15: multi-region scan sets, multi-account connections, checks, and map."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudspartanx.aws_session import READ_ONLY_IAM_ACTIONS, create_read_only_session
from cloudspartanx.cli import main
from cloudspartanx.connections import (
    Connection,
    ConnectionError,
    check_connection,
    load_connections,
    open_connection_session,
    render_role_cloudformation,
)
from cloudspartanx.dep_graph import build_graph, compute_impact
from cloudspartanx.identity import make_account_ref
from cloudspartanx.phase15_checks import (
    check_ecs_service_public_ip,
    check_ecs_task_privileged,
    check_elb_http_no_https_redirect,
    check_iam_role_public_trust,
    filter_allowed_tags,
    sanitize_task_definition,
)
from cloudspartanx.scan_set import (
    discover_regions,
    load_scan_set,
    merge_scan_sets,
    missing_parts,
    scan_account_regions,
    summarize_scan_set,
    write_scan_set,
)
from cloudspartanx.snapshot import check_resource_record

_KEY = b"phase15-test-key-0123456789abcdef"
_NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)
_SECRET = "AKIAIOSFODNN7EXAMPLE"


def _set_dummy_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


def test_cloudformation_permissions_equal_code() -> None:
    tpl = json.loads(render_role_cloudformation("111122223333"))
    props = tpl["Resources"]["CloudSpartanXReadOnlyRole"]["Properties"]
    actions = props["Policies"][0]["PolicyDocument"]["Statement"][0]["Action"]
    assert set(actions) == set(READ_ONLY_IAM_ACTIONS)
    assert "Default" not in tpl["Parameters"]["ExternalId"]
    trust_stmt = props["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust_stmt["Principal"]["AWS"] == "arn:aws:iam::111122223333:root"
    assert trust_stmt["Condition"]["StringEquals"]["sts:ExternalId"] == {"Ref": "ExternalId"}


def test_connections_toml_refuses_inline_secrets_and_duplicates(tmp_path: Path) -> None:
    bad_key = tmp_path / "bad_key.toml"
    bad_key.write_text(
        '[[connections]]\nname = "a"\nprofile = "p"\naws_access_key_id = "nope"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConnectionError):
        load_connections(bad_key)

    bad_ext = tmp_path / "bad_ext.toml"
    bad_ext.write_text(
        '[[connections]]\nname = "a"\nrole_arn = "arn:aws:iam::111122223333:role/R"\n'
        'external_id = "hardcoded"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConnectionError):
        load_connections(bad_ext)

    dup_acct = tmp_path / "dup.toml"
    dup_acct.write_text(
        '[[connections]]\nname = "a"\nrole_arn = "arn:aws:iam::111122223333:role/R1"\n'
        'external_id_env = "EXT_A"\n'
        '[[connections]]\nname = "b"\nrole_arn = "arn:aws:iam::111122223333:role/R2"\n'
        'external_id_env = "EXT_B"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConnectionError):
        load_connections(dup_acct)

    value_key = tmp_path / "val.toml"
    value_key.write_text(
        f'[[connections]]\nname = "{_SECRET}"\nprofile = "p"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConnectionError):
        load_connections(value_key)


def test_wrong_account_behind_role_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_dummy_aws(monkeypatch)
    monkeypatch.setenv("CSX_EXT_ID_TEST", "valid-external-id-1234567890")
    conn = Connection(
        name="prod",
        role_arn="arn:aws:iam::999988887777:role/CloudSpartanXReadOnly",
        external_id_env="CSX_EXT_ID_TEST",
    )

    class _WrongSts:
        def assume_role(self, **_kwargs: Any) -> dict[str, Any]:
            return {
                "Credentials": {
                    "AccessKeyId": "ASIAEXAMPLEKEY123456",
                    "SecretAccessKey": "secret",
                    "SessionToken": "token",
                }
            }

        def get_caller_identity(self) -> dict[str, Any]:
            return {"Account": "111122223333"}

    class _FakeBase:
        def client(self, service: str, **_kwargs: Any) -> Any:
            assert service == "sts"
            return _WrongSts()

        events = type(
            "E", (), {"register": lambda *_a, **_k: None, "unregister": lambda *_a, **_k: None}
        )()

    real_session = boto3.Session

    def _fake_session(*args: Any, **kwargs: Any) -> Any:
        if "aws_session_token" in kwargs:
            return _FakeBase()
        return real_session(*args, **kwargs)

    monkeypatch.setattr("cloudspartanx.connections.boto3.Session", _fake_session)
    with mock_aws(), pytest.raises(ConnectionError, match="wrong account"):
        open_connection_session(
            conn,
            region="us-east-1",
            allow_real_aws=False,
            base_session=_FakeBase(),  # type: ignore[arg-type]
        )


def test_check_connection_states(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_dummy_aws(monkeypatch)
    # A profile of its own with made-up keys, so the test needs no login on this computer.
    keys = tmp_path / "credentials"
    keys.write_text(
        "[csx-test]\naws_access_key_id = testing\naws_secret_access_key = testing\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(keys))
    off = check_connection(Connection(name="off-acct", profile="x", enabled=False))
    assert off["state"] == "off"

    with mock_aws():
        base = create_read_only_session(region="us-east-1")
        ready = check_connection(
            Connection(name="ok", profile="csx-test"),
            base_session=base,
            allow_real_aws=False,
        )
        assert ready["state"] == "ready"
        assert ready["account_last4"] == "9012"


def test_discover_regions_refused_returns_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_dummy_aws(monkeypatch)
    with mock_aws():
        sess = create_read_only_session(region="us-east-1")

        def deny(model: Any, **_kwargs: Any) -> None:
            if model.name == "DescribeRegions":
                raise ClientError(
                    {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
                    "DescribeRegions",
                )

        sess.events.register("before-call.ec2.*", deny)
        enabled, off, err = discover_regions(sess)
        assert enabled == [] and off == []
        assert err is not None and "DescribeRegions" in err


def test_three_accounts_four_regions_counted_by_hand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_dummy_aws(monkeypatch)
    accounts = ("111111111111", "222222222222", "333333333333")
    regions = ["us-east-1", "us-west-2", "eu-west-1", "ap-south-1"]
    indices: list[dict[str, Any]] = []
    all_snaps: list[dict[str, Any]] = []

    with mock_aws():
        for acct in accounts:
            # Put exactly 1 bucket per account; global S3 must appear only once (home region).
            s3 = boto3.client("s3", region_name="us-east-1")
            bname = f"csx-p15-{acct}"
            s3.create_bucket(Bucket=bname)
            for reg in regions:
                ec2 = boto3.client("ec2", region_name=reg)
                ec2.create_vpc(CidrBlock="10.0.0.0/16")

            acct_ref = make_account_ref(acct, key=_KEY)
            idx, _ = scan_account_regions(
                session_factory=lambda r: create_read_only_session(region=r),
                account_id=acct,
                regions=regions,
                out_dir=tmp_path / acct,
                home_region="us-east-1",
                now=_NOW,
                account_ref=acct_ref,
                include_extended=False,
            )
            write_scan_set(idx, tmp_path / acct)
            loaded_idx, snaps = load_scan_set(tmp_path / acct)
            indices.append(loaded_idx)
            all_snaps.extend(snaps)

    merged = merge_scan_sets(indices, now=_NOW)
    assert len(merged["entries"]) == 12  # 3 accounts * 4 regions
    # Every account sees the bucket only in its home region (us-east-1).
    bucket_records = [
        r
        for s in all_snaps
        for r in s["resources"]
        if r["service"] == "s3" and r["resource_type"] == "bucket"
    ]
    # Shared moto backend accumulates buckets: 1 + 2 + 3 = 6 in home region, NOT 6 * 4 = 24.
    assert len(bucket_records) == 6
    non_home = [s for s in all_snaps if s["region"] != "us-east-1"]
    assert all(s["coverage"].get("s3:buckets") == "not_asked" for s in non_home)


def test_failed_region_marks_scan_set_at_least(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_dummy_aws(monkeypatch)
    acct_ref = make_account_ref("123456789012", key=_KEY)

    def factory(reg: str) -> Any:
        if reg == "eu-west-1":
            raise RuntimeError("region timeout")
        return create_read_only_session(region=reg)

    with mock_aws():
        idx, _ = scan_account_regions(
            session_factory=factory,
            account_id="123456789012",
            regions=["us-east-1", "eu-west-1"],
            out_dir=tmp_path,
            now=_NOW,
            account_ref=acct_ref,
            include_extended=False,
        )
    write_scan_set(idx, tmp_path)
    loaded_idx, snaps = load_scan_set(tmp_path)
    summary = summarize_scan_set(loaded_idx, snaps)
    assert summary["failed_regions"] == ["eu-west-1"]
    assert summary["at_least"] is True
    assert summary["total_label"].startswith("at least ")


def test_scan_set_rejects_path_escape_and_hash_tamper(tmp_path: Path) -> None:
    evil = tmp_path / "scan-set.json"
    evil.write_text(
        json.dumps(
            {
                "schema": "cloudspartanx-scan-set-1",
                "entries": [{"snapshot_file": "../outside.json", "sha256": "abc"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="escapes folder"):
        load_scan_set(tmp_path)

    snap_dir = tmp_path / "tamper" / "snapshots"
    snap_dir.mkdir(parents=True)
    snap_file = snap_dir / "s.json"
    snap_file.write_text('{"schema": "cloudspartanx-snapshot-1"}\n', encoding="utf-8")
    (tmp_path / "tamper" / "scan-set.json").write_text(
        json.dumps(
            {
                "schema": "cloudspartanx-scan-set-1",
                "entries": [{"snapshot_file": "snapshots/s.json", "sha256": "0" * 64}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="hash mismatch"):
        load_scan_set(tmp_path / "tamper")


def test_planted_secret_dropped_from_ecs_task_and_tags() -> None:
    task_def = {
        "networkMode": "awsvpc",
        "requiresCompatibilities": ["FARGATE"],
        "taskRoleArn": "arn:aws:iam::123456789012:role/app-role",
        "containerDefinitions": [
            {
                "name": "web",
                "privileged": False,
                "environment": [{"name": "API_KEY", "value": _SECRET}],
                "secrets": [{"name": "DB_PASS", "valueFrom": _SECRET}],
                "command": ["sh", "-c", f"echo {_SECRET}"],
                "dockerLabels": {"leak": _SECRET},
            }
        ],
    }
    sanitized = sanitize_task_definition(task_def)
    assert _SECRET not in json.dumps(sanitized)
    assert sanitized["task_role"] == "app-role"
    assert sanitized["privileged"] is False

    tags = [
        {"Key": "Owner", "Value": f"team-{_SECRET}"},
        {"Key": "SecretTag", "Value": _SECRET},
        {"Key": "Project", "Value": "x" * 250},
    ]
    kept = filter_allowed_tags(tags)
    assert "SecretTag" not in kept
    assert _SECRET not in json.dumps(kept)
    assert len(kept["Project"]) == 128


def test_phase15_checks_problem_clean_unknown() -> None:
    # ELB HTTP without HTTPS redirect
    lb = {"LoadBalancerArn": "arn:lb", "LoadBalancerName": "web", "Scheme": "internet-facing"}
    assert (
        check_elb_http_no_https_redirect(
            lb, [{"Protocol": "HTTP", "Port": 80, "DefaultActions": [{"Type": "forward"}]}]
        ).state
        == "problem"
    )
    assert (
        check_elb_http_no_https_redirect(
            lb,
            [
                {
                    "Protocol": "HTTP",
                    "Port": 80,
                    "DefaultActions": [
                        {"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}
                    ],
                }
            ],
        ).state
        == "clean"
    )
    assert check_elb_http_no_https_redirect(lb, None).state == "not_checked"

    # ECS task privileged
    assert check_ecs_task_privileged("td:1", {"privileged": True}).state == "problem"
    assert check_ecs_task_privileged("td:1", {"privileged": False}).state == "clean"
    assert check_ecs_task_privileged("td:1", {}).state == "not_checked"

    # ECS service public IP
    assert check_ecs_service_public_ip("svc", {"assign_public_ip": True}).state == "problem"
    assert check_ecs_service_public_ip("svc", {"assign_public_ip": False}).state == "clean"
    assert check_ecs_service_public_ip("svc", {}).state == "not_checked"

    # IAM role public trust
    assert (
        check_iam_role_public_trust(
            "open",
            {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]},
        ).state
        == "problem"
    )
    assert (
        check_iam_role_public_trust(
            "scoped",
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ]
            },
        ).state
        == "clean"
    )
    assert (
        check_iam_role_public_trust(
            "cond",
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "*"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123"}},
                    }
                ]
            },
        ).state
        == "not_checked"
    )


def test_snapshot_shape_and_dep_graph_phase15() -> None:
    acct_ref = make_account_ref("123456789012", key=_KEY)
    ecs_rec = {
        "key": f"aws:{acct_ref.account_hash}:us-east-1:ecs:task_definition:td:1",
        "service": "ecs",
        "resource_type": "task_definition",
        "aws_id": "td:1",
        "region": "us-east-1",
        "name": "app",
        "read": "ecs:task_definitions",
        "attributes": {"privileged": False, "task_role": "app-role"},
    }
    assert (
        check_resource_record(ecs_rec, account_hash=acct_ref.account_hash, region="us-east-1")
        is None
    )
    bad_rec = {**ecs_rec, "attributes": {"environment": _SECRET}}
    assert (
        check_resource_record(bad_rec, account_hash=acct_ref.account_hash, region="us-east-1")
        is not None
    )

    old_snap = {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": _NOW.isoformat(),
        "account_hash": acct_ref.account_hash,
        "region": "us-east-1",
        "coverage": {"ec2:instances": "complete", "ec2:security_groups": "complete"},
        "resources": [
            {
                "key": f"aws:{acct_ref.account_hash}:us-east-1:ec2:instance:i-1",
                "service": "ec2",
                "resource_type": "instance",
                "aws_id": "i-1",
                "region": "us-east-1",
                "name": "web",
                "read": "ec2:instances",
                "attributes": {"instance_profile": "web-prof"},
            }
        ],
    }
    graph = build_graph(old_snap)
    assert any(e["type"] == "uses_instance_profile" for e in graph["edges"])
    impact = compute_impact(
        graph,
        f"aws:{acct_ref.account_hash}:us-east-1:ec2:instance:i-1",
        snapshot=old_snap,
        now=_NOW,
    )
    # Because load balancers/IPs are not read by scan_aws yet, impact is still not complete.
    assert impact["complete"] is False
    assert "load balancers" in impact["not_covered"]


def test_cli_connect_and_scan_all_regions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _set_dummy_aws(monkeypatch)
    assert main(["connect", "new-id"]) == 0
    ext_id = capsys.readouterr().out.strip()
    assert ext_id.startswith("csx-") and len(ext_id) >= 32

    tpl_path = tmp_path / "role.json"
    assert (
        main(["connect", "template", "--trusted-account", "123456789012", "--out", str(tpl_path)])
        == 0
    )
    assert tpl_path.is_file()

    out_dir = tmp_path / "scanset"
    with mock_aws():
        rc = main(
            [
                "scan",
                "--fake",
                "--region",
                "us-east-1",
                "--region",
                "us-west-2",
                "--out",
                str(out_dir),
            ]
        )
    assert rc in (0, 2)
    index_data = json.loads((out_dir / "scan-set.json").read_text(encoding="utf-8"))
    assert index_data["schema"] == "cloudspartanx-scan-set-1"
    assert len(index_data["entries"]) == 2


def test_a_set_with_nothing_read_is_never_zero() -> None:
    empty = {"schema": "cloudspartanx-scan-set-1", "entries": []}
    off = {**empty, "entries": [{"account_last4": "9012", "region": "sa-east-1", "state": "off"}]}
    for index in (empty, off):
        assert missing_parts(index) == ["no account or region of this set was read"]


def test_a_region_that_is_not_one_is_refused_in_the_connections_file(tmp_path: Path) -> None:
    path = tmp_path / "connections.toml"
    path.write_text(
        '[[connections]]\nname = "a"\nprofile = "p"\nregions = ["../x"]\n', encoding="utf-8"
    )
    with pytest.raises(ConnectionError, match="not a region name"):
        load_connections(path)


def test_a_tag_named_like_a_secret_is_not_copied() -> None:
    tags = [{"Key": "DbPassword", "Value": "hunter2"}, {"Key": "Project", "Value": "p1"}]
    kept = filter_allowed_tags(tags, allowed=("DbPassword", "Project"))
    assert kept == {"DbPassword": "[REDACTED]", "Project": "p1"}
