"""Phase 18: a guard that is always awake. Every test runs the real commands."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import world
from moto import mock_aws

from cloudspartanx import clock

_HOURS = "no server may run longer than 6 hours"


class _Clock:
    """The time of the test. Only ``clock.utc_now`` and ``clock.pause`` are replaced."""

    def __init__(self, monkeypatch: Any) -> None:
        self.now = datetime.now(UTC).replace(microsecond=0) + timedelta(days=1)
        monkeypatch.setattr(clock, "utc_now", lambda: self.now)

    def forward(self, **amount: float) -> None:
        self.now += timedelta(**amount)


def _rules(csx, folder: Path, *sentences: str) -> Path:
    path = folder / "rules.json"
    for words in sentences:
        code, said = csx("guard", "explain", "--rule", words, "--out", path)
        assert code == 0, said
    return path


def _messages(said: str) -> list[str]:
    return [line for line in said.splitlines() if line.startswith("Message: ")]


def _server(region: str = "us-east-1") -> str:
    net = world.network(region)
    return world.server(region, net["a"], net["sg"])


def _database(name: str, public: bool) -> None:
    world.client("rds").create_db_instance(
        DBInstanceIdentifier=name,
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin1",
        MasterUserPassword="not-a-real-password",
        PubliclyAccessible=public,
    )


def test_18_01_watch_runs_exactly_the_rules_in_the_file(csx, tmp_path) -> None:
    rules = _rules(csx, tmp_path, "no database may be public")
    quiet = tmp_path / "quiet"
    quiet.mkdir()
    unbroken = _rules(csx, quiet, "flag unattached disks")
    with mock_aws():
        net = world.network("us-east-1")
        ec2 = world.client("ec2")
        ec2.authorize_security_group_ingress(
            GroupId=net["sg"], IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
        )
        _database("orders", public=True)
        code, said = csx("watch", "--once", "--fake", "--rules", rules, "--data", tmp_path / "d")
        silent_code, silent = csx(
            "watch", "--once", "--fake", "--rules", unbroken, "--data", quiet / "d"
        )

    assert code == 0, said
    assert len(_messages(said)) == 1
    assert "alert: no-public-rds" in said
    assert "db instance (...ders)" in said
    assert "SSH" not in said and "port 22" not in said
    assert silent_code == 0, silent
    assert _messages(silent) == []
