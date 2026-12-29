"""Phase 12 without a server: drift between a state file and a snapshot, and hashes of code."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cloudspartanx.api_client import ApiClient, ApiClientError
from cloudspartanx.cli import main
from cloudspartanx.code_bundle import CodeRefusedError, read_code
from cloudspartanx.drift_state import STATE_READ, add_drift_to_snapshot, find_drift

A = "a" * 64


def _res(service: str, rtype: str, aws_id: str, read: str, **attributes: Any) -> dict[str, Any]:
    return {
        "key": f"aws:{A}:us-east-1:{service}:{rtype}:{aws_id}",
        "service": service,
        "resource_type": rtype,
        "aws_id": aws_id,
        "region": "us-east-1",
        "name": aws_id,
        "read": read,
        "attributes": attributes,
    }


def _rule(rid: str, port: int, cidr: str) -> dict[str, Any]:
    return _res(
        "ec2",
        "security_group_rule",
        rid,
        "ec2:security_group_rules",
        group_id="sg-1",
        is_egress=False,
        ip_protocol="tcp",
        from_port=port,
        to_port=port,
        cidr_ipv4=cidr,
        cidr_ipv6=None,
        referenced_group_id=None,
        prefix_list_id=None,
    )


def _snapshot(*resources: dict[str, Any], **coverage: str) -> dict[str, Any]:
    reads = {
        "ec2:instances": "complete",
        "ec2:security_groups": "complete",
        "ec2:security_group_rules": "complete",
        "rds:db_instances": "complete",
    }
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": "2026-12-28T00:00:00+00:00",
        "account_hash": A,
        "account_last4": "9012",
        "region": "us-east-1",
        "coverage": {**reads, **{k.replace("__", ":"): v for k, v in coverage.items()}},
        "resources": list(resources),
        "not_checked": [],
        "findings": [],
    }


GROUP = _res("ec2", "security_group", "sg-1", "ec2:security_groups", vpc_id="vpc-1")
SERVER = _res("ec2", "instance", "i-1", "ec2:instances", instance_type="t3.large", subnet_id="s-1")
HTTPS = {
    "from_port": 443,
    "to_port": 443,
    "protocol": "tcp",
    "cidr_blocks": ["0.0.0.0/0"],
    "ipv6_cidr_blocks": [],
    "security_groups": [],
    "prefix_list_ids": [],
    "self": False,
}


def _state(path: Path, **attributes: Any) -> Path:
    group = {"id": "sg-1", "vpc_id": "vpc-1", "ingress": [HTTPS], "egress": []}
    server = {"id": "i-1", "instance_type": "t3.micro", "subnet_id": "s-1"}
    database = {
        "id": "db-RESOURCEID",
        "identifier": "orders",
        "engine": "postgres",
        "password": "planted-secret",
    }
    resources = [
        ("aws_security_group", "web", {**group, **attributes}),
        ("aws_instance", "web", {**server, **attributes}),
        ("aws_db_instance", "orders", {**database, **attributes}),
        ("aws_iam_role", "r", {"id": "r"}),
    ]
    doc = {
        "version": 4,
        "resources": [
            {"mode": "managed", "type": t, "name": n, "instances": [{"attributes": a}]}
            for t, n, a in resources
        ],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_drift_is_found_and_saved_without_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = _state(tmp_path / "terraform.tfstate")
    before = state.read_bytes()
    snap = _snapshot(
        GROUP,
        SERVER,
        _rule("sgr-1", 443, "0.0.0.0/0"),
        _rule("sgr-2", 22, "0.0.0.0/0"),
        _res("ec2", "instance", "i-9", "ec2:instances", instance_type="t3.micro"),
    )
    report = find_drift(snap, state)
    status = {i.address: i.status for i in report.items}
    assert status["aws_security_group.web"] == "changed_outside_tf"
    assert status["aws_instance.web"] == "changed_outside_tf"
    assert status["aws_db_instance.orders"] == "missing_in_aws"
    assert status[f"aws:{A}:us-east-1:ec2:instance:i-9"] == "unmanaged"
    assert report.not_compared == {"aws_iam_role": 1}

    (tmp_path / "snap.json").write_text(json.dumps(snap), encoding="utf-8")
    saved = tmp_path / "out.json"
    command = ["drift", "--snapshot", str(tmp_path / "snap.json"), "--state", str(state)]
    assert main([*command, "--save", str(saved)]) == 1
    out = capsys.readouterr().out
    assert "rule added in AWS:   tcp 22 from 0.0.0.0/0" in out
    text = saved.read_text(encoding="utf-8")
    assert "planted-secret" not in out + text and state.read_bytes() == before
    findings = {f["resource_key"].rsplit(":", 1)[-1]: f for f in json.loads(text)["findings"]}
    assert set(findings) == {"sg-1", "i-1", "orders"}
    assert findings["sg-1"]["severity"] == "High"
    assert "0.0.0.0" not in findings["sg-1"]["cause"]
    assert all(STATE_READ in f["required_reads"] for f in findings.values())


def test_drift_does_not_guess(tmp_path: Path) -> None:
    state = _state(tmp_path / "s")
    # A read that failed: neither gone nor changed.
    part = _snapshot(
        GROUP, SERVER, rds__db_instances="partial", ec2__security_group_rules="partial"
    )
    status = {i.address: i.status for i in find_drift(part, state).items}
    assert status["aws_db_instance.orders"] == "unknown"
    assert status["aws_security_group.web"] == "in_sync"
    # The state of another project, and of another region.
    other = find_drift(_snapshot(_res("ec2", "instance", "i-5", "ec2:instances")), state)
    assert {i.status for i in other.items} == {"unknown"} and not other.drifted
    assert add_drift_to_snapshot(part, other)["coverage"][STATE_READ] == "failed"
    far = _state(tmp_path / "far", arn="arn:aws:ec2:eu-west-1:123456789012:x/y")
    assert {i.status for i in find_drift(_snapshot(GROUP, SERVER), far).items} <= {
        "unknown",
        "unmanaged",
    }


def test_code_hash_and_what_a_server_cannot_see(tmp_path: Path) -> None:
    def folder(name: str, files: dict[str, bytes]) -> Path:
        for rel, raw in files.items():
            path = tmp_path / name / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        return tmp_path / name

    unix = read_code(folder("a", {"main.tf": b"a = 1\nb = 2\n", "README.md": b"x"}))
    windows = read_code(folder("b", {"main.tf": b"a = 1\r\nb = 2\r\n"}))
    assert unix == windows
    assert read_code(folder("c", {"main.tf": b"a = 1\nb = 3\n"})).code_hash != unix.code_hash
    script = b'x = file("run.sh")\n'
    one = read_code(folder("d", {"main.tf": script, "run.sh": b"1"}))
    two = read_code(folder("e", {"main.tf": script, "run.sh": b"2"}))
    assert one.code_hash == two.code_hash and one.other_hash != two.other_hash
    for number, extra in enumerate(
        (
            {"prod.auto.tfvars": b"x = 1"},
            {"more.tf.json": b"{}"},
            {".terraform/modules/m/main.tf": b""},
            {"m.tf": b'module "m" {\n  source = "../../other"\n}\n'},
            {"m.tf": b'module "m" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'},
        )
    ):
        with pytest.raises(CodeRefusedError):
            read_code(folder(f"x{number}", {"main.tf": b"a = 1\n", **extra}))


def test_client_sends_the_token_only_to_a_safe_address() -> None:
    project = "00000000-0000-0000-0000-000000000000"
    for url in ("http://example.com", "ftp://127.0.0.1", ""):
        with pytest.raises(ApiClientError):
            ApiClient(project, url=url, token="t")
    with pytest.raises(ApiClientError):
        ApiClient("../../v1/me", url="https://example.com", token="t")
