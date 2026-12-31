"""Phase 18: a guard that is always awake. Every test runs the real commands."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import fake_servers
import pytest
import world
from moto import mock_aws

from cloudspartanx import clock

_HOURS = "no server may run longer than 6 hours"


class _Clock:
    """The time of the test. Only ``clock.utc_now`` and ``clock.pause`` are replaced."""

    def __init__(self, monkeypatch: Any) -> None:
        self.now = datetime.now(UTC).replace(microsecond=0)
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


def test_18_02_connections_are_watched_apart(csx, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("CSX_EXTERNAL_ID", "secret-external-id-0001")
    regions = '["us-east-1", "eu-west-1"]'
    connections = tmp_path / "connections.toml"
    connections.write_text(
        "".join(
            f'[[connections]]\nname = "acct-{n}"\n'
            f'role_arn = "arn:aws:iam::{n * 12}:role/reader"\n'
            f'external_id_env = "CSX_EXTERNAL_ID"\nregions = {regions}\n'
            for n in ("1", "2")
        ),
        encoding="utf-8",
    )
    time = _Clock(monkeypatch)
    rules = _rules(csx, tmp_path, _HOURS)
    watch = ["watch", "--once", "--fake", "--connections", connections]
    watch += ["--rules", rules, "--data", tmp_path / "d"]

    def ec2(number: str, region: str) -> Any:
        keys = world.client("sts").assume_role(
            RoleArn=f"arn:aws:iam::{number}:role/reader", RoleSessionName="setup"
        )["Credentials"]
        import boto3

        return boto3.client(
            "ec2",
            region_name=region,
            aws_access_key_id=keys["AccessKeyId"],
            aws_secret_access_key=keys["SecretAccessKey"],
            aws_session_token=keys["SessionToken"],
        )

    with mock_aws():
        boxes = {}
        for number in ("1" * 12, "2" * 12):
            for region in ("us-east-1", "eu-west-1"):
                client = ec2(number, region)
                image = client.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
                made = client.run_instances(ImageId=image, MinCount=1, MaxCount=1)
                boxes[number, region] = made["Instances"][0]["InstanceId"]
        time.forward(hours=10)
        code, first = csx(*watch)
        ec2("2" * 12, "eu-west-1").stop_instances(InstanceIds=[boxes["2" * 12, "eu-west-1"]])
        time.forward(minutes=15)
        _, second = csx(*watch)

    assert code == 0, first
    assert len(_messages(first)) == 4
    for last4 in ("1111", "2222"):
        for region in ("us-east-1", "eu-west-1"):
            assert f"account ...{last4}, {region}" in first
    assert len(_messages(second)) == 1
    assert "solved" in second and "account ...2222, eu-west-1" in second


def test_18_03_every_repeats_until_ctrl_c(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    rules = _rules(csx, tmp_path, _HOURS)
    waits: list[float] = []
    rounds: list[int] = []

    def pause(seconds: float) -> None:
        waits.append(round(seconds))
        if len(waits) == 3:
            raise KeyboardInterrupt
        time.forward(seconds=seconds)

    def slow(_service: str, operation: str, _params: Any, onward: Any) -> Any:
        if operation == "DescribeInstances":
            rounds.append(1)
            if len(rounds) == 2:  # the second round takes 40 minutes
                time.forward(minutes=40)
        return onward()

    monkeypatch.setattr(clock, "pause", pause)
    with mock_aws():
        _server()
        world.answer_with(monkeypatch, slow)
        code, said = csx(
            "watch", "--every", "15m", "--fake", "--rules", rules, "--data", tmp_path / "d"
        )

    assert code == 0, said
    assert said.count("Watch round complete") == 4
    # Round 2 was late, so round 3 started at once, one time. No round was made up later.
    assert waits == [900, 900, 900]
    assert "stopped" in said


def test_18_04_a_whole_day_gives_the_hand_written_messages(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    start = time.now
    rules = _rules(csx, tmp_path, _HOURS)
    launched: dict[str, datetime] = {}

    def times(_service: str, operation: str, _params: Any, onward: Any) -> Any:
        answer = onward()
        if operation == "DescribeInstances":
            for group in answer.get("Reservations", []):
                for box in group["Instances"]:
                    box["LaunchTime"] = launched.get(box["InstanceId"], box["LaunchTime"])
        return answer

    got: list[tuple[int, str, str]] = []
    with mock_aws():
        ec2 = world.client("ec2")
        net = world.network("us-east-1")
        a, b, c = (world.server("us-east-1", net["a"], net["sg"]) for _ in range(3))
        ec2.stop_instances(InstanceIds=[b, c])
        launched[a] = start - timedelta(minutes=1)
        world.answer_with(monkeypatch, times)
        names = {a[-4:]: "A", b[-4:]: "B", c[-4:]: "C"}
        for number in range(96):
            time.now = start + timedelta(minutes=15 * number)
            if number == 40:
                ec2.start_instances(InstanceIds=[b])
                launched[b] = time.now - timedelta(minutes=1)
            if number == 60:
                ec2.stop_instances(InstanceIds=[a])
            code, said = csx(
                "watch", "--once", "--fake", "--rules", rules, "--data", tmp_path / "d"
            )
            assert code == 0, said
            for line in _messages(said):
                word = next(w for w in ("warning", "alert", "solved") if f" {w}: " in line)
                server = next(name for last4, name in names.items() if f"(...{last4})" in line)
                got.append((number, server, word))

    # Written by hand: the limit is 6 hours, the warning is at 4 hours 30 minutes.
    # A has run 1 minute at round 0, so 4:31 at round 18 and 6:01 at round 24.
    assert got == [
        (18, "A", "warning"),
        (24, "A", "alert"),
        (58, "B", "warning"),
        (60, "A", "solved"),
        (64, "B", "alert"),
    ]


def test_18_05_a_problem_that_is_gone_is_solved_once(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    rules = _rules(csx, tmp_path, _HOURS)
    watch = ["watch", "--once", "--fake", "--rules", rules, "--data", tmp_path / "d"]
    with mock_aws():
        ec2 = world.client("ec2")
        net = world.network("us-east-1")
        stopped, deleted, unseen = (
            world.server("us-east-1", net["a"], net["sg"]) for _ in range(3)
        )
        time.forward(hours=10)
        _, first = csx(*watch)
        ec2.stop_instances(InstanceIds=[stopped])
        ec2.terminate_instances(InstanceIds=[deleted])
        time.forward(minutes=15)
        _, second = csx(*watch)
        time.forward(minutes=15)
        _, third = csx(*watch)
        ec2.stop_instances(InstanceIds=[unseen])
        with pytest.MonkeyPatch.context() as refused:
            world.refuse(refused, "ec2:DescribeInstances")
            time.forward(minutes=15)
            code, blind = csx(*watch)
        time.forward(minutes=15)
        _, back = csx(*watch)

    assert len(_messages(first)) == 3
    assert len(_messages(second)) == 2
    assert all(" solved: " in line for line in _messages(second))
    assert f"(...{stopped[-4:]})" in second and f"(...{deleted[-4:]})" in second
    assert _messages(third) == []
    assert code == 2, blind
    assert _messages(blind) == []
    assert len(_messages(back)) == 1
    assert " solved: " in back and f"(...{unseen[-4:]})" in back


def test_18_06_three_blind_rounds_give_one_message(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    rules = _rules(csx, tmp_path, _HOURS)
    watch = ["watch", "--once", "--fake", "--region", "us-east-1", "--region", "eu-west-1"]
    watch += ["--rules", rules, "--data", tmp_path / "d"]
    said: list[list[str]] = []
    with mock_aws():
        with pytest.MonkeyPatch.context() as refused:
            world.in_region(refused, "eu-west-1", "ec2:DescribeInstances")
            for _ in range(5):
                time.forward(minutes=15)
                said.append(_messages(csx(*watch)[1]))
        for _ in range(2):
            time.forward(minutes=15)
            said.append(_messages(csx(*watch)[1]))

    assert [len(lines) for lines in said] == [0, 0, 1, 0, 0, 1, 0]
    assert "cannot see" in said[2][0] and "eu-west-1" in said[2][0]
    assert "sees again" in said[5][0] and "eu-west-1" in said[5][0]
    assert not any("us-east-1" in line for lines in said for line in lines)

    # AWS refusing the sign-in itself counts the same way.
    with mock_aws():
        with pytest.MonkeyPatch.context() as refused:
            world.refuse(refused, "sts:GetCallerIdentity")
            signed_out = []
            for _ in range(3):
                time.forward(minutes=15)
                signed_out.append(csx(*watch))
        time.forward(minutes=15)
        back = _messages(csx(*watch)[1])

    assert [code for code, _ in signed_out] == [2, 2, 2]
    assert [len(_messages(text)) for _, text in signed_out] == [0, 0, 1]
    assert len(back) == 1 and "sees again" in back[0]


def test_18_07_an_hour_limit_warns_once(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    start = time.now
    rules = _rules(csx, tmp_path, "no server may run longer than 10 hours")
    other = tmp_path / "other"
    other.mkdir()
    no_hours = _rules(csx, other, "no database may be public")

    def run(data: str, hours: float, *extra: str, file: Path = rules) -> list[str]:
        time.now = start + timedelta(hours=hours)
        code, said = csx(
            "watch", "--once", "--fake", "--rules", file, "--data", tmp_path / data, *extra
        )
        assert code == 0, said
        return _messages(said)

    with mock_aws():
        _server()
        by_default = [run("a", hours) for hours in (7, 8, 9, 10.5, 11)]
        at_half = [run("b", hours, "--warn-at", "50") for hours in (4, 6, 9)]
        _database("orders", public=False)
        nothing = run("c", 9, file=no_hours)

    # 75% of 10 hours is 7 hours 30 minutes.
    assert [len(m) for m in by_default] == [0, 1, 0, 1, 0]
    assert " warning: " in by_default[1][0] and " alert: " in by_default[3][0]
    assert [len(m) for m in at_half] == [0, 1, 0]
    assert " warning: " in at_half[1][0]
    assert nothing == []


def test_18_08_snooze(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    start = time.now
    rules = _rules(csx, tmp_path, _HOURS, "no server may run longer than 8 hours")
    data = tmp_path / "d"
    watch = ["watch", "--once", "--fake", "--rules", rules, "--data", data, "--warn-at", "100"]
    with mock_aws():
        box = _server()
        time.now = start + timedelta(hours=7)
        _, first = csx(*watch)
        snooze = ["watch", "snooze", "--data", data, "--rule", "server-max-6h", "--resource", box]
        no_zone = csx(*snooze, "--until", "2030-01-01T10:00:00", "--reason", "x")
        past = csx(*snooze, "--until", (time.now - timedelta(hours=1)).isoformat(), "--reason", "x")
        long = csx(*snooze, "--until", (time.now + timedelta(days=31)).isoformat(), "--reason", "x")
        until = time.now + timedelta(hours=3)
        local = until.astimezone(timezone(timedelta(hours=5, minutes=30)))
        fine = csx(*snooze, "--until", local.isoformat(), "--reason", "release night")
        time.now = start + timedelta(hours=8, minutes=30)
        _, during = csx(*watch)
        time.now = start + timedelta(hours=10, minutes=30)
        _, after = csx(*watch)
        time.forward(hours=1)
        _, later = csx(*watch)

    assert len(_messages(first)) == 1 and "server-max-6h" in first
    assert no_zone[0] == 3 and "time zone" in no_zone[1]
    assert past[0] == 3 and "future" in past[1]
    assert long[0] == 3 and "30 days" in long[1]
    assert fine[0] == 0, fine[1]
    # The other rule on the same server is not silenced.
    assert len(_messages(during)) == 1 and "server-max-8h" in during
    assert len(_messages(after)) == 1 and "alert: server-max-6h" in after
    assert _messages(later) == []


def test_18_09_one_watcher_for_each_folder(csx, tmp_path) -> None:
    rules = _rules(csx, tmp_path, _HOURS)
    data = tmp_path / "d"
    program = "import sys; from cloudspartanx.cli import main; raise SystemExit(main(sys.argv[1:]))"
    words = ["watch", "--every", "1h", "--fake", "--rules", str(rules), "--data", str(data)]
    first = subprocess.Popen(
        [sys.executable, "-u", "-c", program, *words], stdout=subprocess.PIPE, text=True
    )
    once = ["watch", "--once", "--fake", "--rules", rules, "--data", data]
    try:
        assert first.stdout is not None
        line = first.stdout.readline()
        with mock_aws():
            code, second = csx(*once)
    finally:
        first.kill()  # ended hard: no time to tidy up
        first.wait(timeout=30)
        if first.stdout is not None:
            first.stdout.close()
    with mock_aws():
        next_code, after = csx(*once)

    assert "Watch round complete" in line
    assert code == 3 and "already running" in second
    assert next_code == 0, after
    assert "Watch round complete" in after


def _channels(monkeypatch: Any, web: fake_servers.Web, mail: fake_servers.Mail) -> list[str]:
    """Set up all four channels. Returns the values that must never be seen."""
    secrets = {
        "CSX_TELEGRAM_BOT_TOKEN": "777001:planted-telegram-token",
        "CSX_TELEGRAM_CHAT_ID": "991234567",
        "CSX_TELEGRAM_API_URL": web.url + "/planted-telegram-address",
        "CSX_SLACK_WEBHOOK_URL": web.url + "/slack/planted-slack-key",
        "CSX_WEBHOOK_URL": web.url + "/hook/planted-hook-address",
        "CSX_WEBHOOK_SECRET": "planted-signing-secret",
        "CSX_SMTP_HOST": "127.0.0.1",
        "CSX_SMTP_PORT": str(mail.port),
        "CSX_SMTP_USER": "",
        "CSX_SMTP_PASS": "",
        "CSX_SMTP_TO": "person@planted-mail.example",
    }
    for name, value in secrets.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("CSX_NOTIFY_ALLOW_LOCAL", "1")
    kept_out = ["CSX_TELEGRAM_BOT_TOKEN", "CSX_TELEGRAM_API_URL", "CSX_SLACK_WEBHOOK_URL"]
    kept_out += ["CSX_WEBHOOK_URL", "CSX_WEBHOOK_SECRET", "CSX_SMTP_TO"]
    return [secrets[name] for name in kept_out] + ["planted-"]


def test_18_11_four_channels(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    rules = _rules(csx, tmp_path, _HOURS)
    web, mail = fake_servers.Web(), fake_servers.Mail()
    hidden = _channels(monkeypatch, web, mail)
    said: list[str] = []
    try:
        with mock_aws():
            net = world.network("us-east-1")
            tags = [{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "payroll"}]}]
            box = world.server("us-east-1", net["a"], net["sg"], TagSpecifications=tags)
            time.forward(hours=10)
            watch = ["watch", "--once", "--fake", "--rules", rules]
            said.append(csx(*watch, "--data", tmp_path / "d")[1])
            quiet = list(web.got), list(mail.got)
            web.status = 500
            said.append(csx(*watch, "--data", tmp_path / "e", "--include-names")[1])
    finally:
        web.close()
        mail.close()

    posts, letters = quiet
    by_path = {path.split("/")[1]: (path, head, body) for path, head, body in posts}
    assert set(by_path) == {"planted-telegram-address", "slack", "hook"}
    telegram = by_path["planted-telegram-address"]
    assert telegram[0].endswith("/bot777001:planted-telegram-token/sendMessage")
    assert telegram[2]["chat_id"] == "991234567" and "server-max-6h" in telegram[2]["text"]
    assert "server-max-6h" in by_path["slack"][2]["text"]
    assert by_path["hook"][2]["payload"]["rule_id"] == "server-max-6h"
    assert by_path["hook"][1]["X-Csx-Signature"]
    assert len(letters) == 1 and "server-max-6h" in letters[0]
    assert box not in str(posts) + str(letters)
    assert "payroll" not in str(posts) + str(letters)
    assert "payroll" in str(web.got[len(posts) :])  # names only with the setting
    everything = "".join(said)
    everything += "".join(
        p.read_bytes().decode("latin-1")
        for p in tmp_path.rglob("*")
        if p.is_file() and p.name != "rules.json"
    )
    for value in hidden:
        assert value not in everything, value

    # A setting that is wrong is not quoted back.
    monkeypatch.setenv("CSX_WEBHOOK_URL", "https://planted-host.invalid:planted-port/x")
    monkeypatch.setenv("CSX_SMTP_PORT", "planted-mail-port")
    code, answer = csx("watch", "test-message", "--text", "hello")
    assert code == 2 and "send failed" in answer
    assert "planted" not in answer


def test_18_10_tries_are_few_and_far_apart(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    rules = _rules(csx, tmp_path, _HOURS)
    web, mail = fake_servers.Web(), fake_servers.Mail()
    _channels(monkeypatch, web, mail)
    for name in ("CSX_TELEGRAM_BOT_TOKEN", "CSX_SLACK_WEBHOOK_URL", "CSX_SMTP_HOST"):
        monkeypatch.delenv(name)
    watch = ["watch", "--once", "--fake", "--rules", rules, "--data", tmp_path / "d"]
    start = time.now + timedelta(hours=10)
    tried: list[int] = []
    try:
        with mock_aws():
            _server()
            web.status = 500
            for number in range(40):
                time.now = start + timedelta(minutes=15 * number)
                before = len(web.got)
                csx(*watch)
                if len(web.got) > before:
                    tried.append(number)

            # A crash between sending and marking: the row is still "not sent".
            web.status = 200
            other = tmp_path / "e"
            csx(*watch[:-1], other)
            with sqlite3.connect(other / "watcher.db") as db:
                db.execute("UPDATE outbox SET sent = 0, attempts = 0")
            db.close()
            time.forward(minutes=15)
            csx(*watch[:-1], other)
    finally:
        web.close()
        mail.close()

    assert tried == [0, 1, 3, 7, 15]  # five tries, the pause doubles each time
    ids = [head["X-Csx-Event-Id"] for _, head, _ in web.got]
    assert len(ids) == 7
    assert ids[-1] == ids[-2] and len(set(ids[:5])) == 1


def _check(csx, snapshot: Path, rules: Path) -> str:
    code, said = csx("guard", "check", "--snapshot", snapshot, "--rules", rules)
    assert code in (0, 1, 2), said
    return said


def _scan(csx, folder: Path, *extra: str) -> Path:
    code, said = csx("scan", "--fake", "--region", "us-east-1", "--out", folder, *extra)
    assert code == 0, said
    return next(folder.rglob("*us-east-1*.json"))


def _tagged(net: dict[str, str], name: str, region: str = "us-east-1", **tags: str) -> str:
    pairs = [{"Key": "Name", "Value": name}]
    pairs += [{"Key": k, "Value": v} for k, v in tags.items()]
    spec = [{"ResourceType": "instance", "Tags": pairs}]
    return world.server(region, net["a"], net["sg"], TagSpecifications=spec)


def test_18_12_new_rule_types(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    ask_code, asked = csx("guard", "explain", "--rule", "flag servers running at night")

    night = _rules(csx, tmp_path, "flag servers running at night in Europe/Berlin")
    weekend = tmp_path / "weekend"
    tags = tmp_path / "tags"
    expiry = tmp_path / "expiry"
    region = tmp_path / "region"
    for folder in (weekend, tags, expiry, region):
        folder.mkdir()
    weekend = _rules(csx, weekend, "flag servers running on weekends in Europe/Berlin")
    tags = _rules(csx, tags, "flag servers without an Owner tag")
    expiry = _rules(csx, expiry, "flag servers whose ExpiresOn date has passed")
    region = _rules(csx, region, "flag servers outside eu-west-1")

    with mock_aws():
        net = world.network("us-east-1")
        nobody = _tagged(net, "a", ExpiresOn="2020-01-01")
        owned = _tagged(net, "b", Owner="team", ExpiresOn="someday")
        lasting = _tagged(net, "c", Owner="team")

        def at(rules: Path, moment: datetime) -> str:
            """A scan at this moment, checked at once."""
            time.now = moment
            return _check(csx, _scan(csx, tmp_path / moment.strftime("%d%H")), rules)

        # Berlin leaves summer time on 25 October 2026: the same UTC time changes its meaning.
        summer = at(night, datetime(2026, 10, 24, 4, 30, tzinfo=UTC))
        winter = at(night, datetime(2026, 10, 25, 4, 30, tzinfo=UTC))
        saturday = at(weekend, datetime(2026, 10, 16, 22, 30, tzinfo=UTC))
        friday = at(weekend, datetime(2026, 10, 9, 21, 30, tzinfo=UTC))
        time.now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
        day = _scan(csx, tmp_path / "day")
        unread = _scan(csx, tmp_path / "unread", "--tags", "Owner")

        missing = _check(csx, day, tags)
        expired = _check(csx, day, expiry)
        not_read = _check(csx, unread, expiry)
        away = _check(csx, day, region)
        time.now = datetime(2026, 12, 2, 23, 0, tzinfo=UTC)
        watched = csx("watch", "--once", "--fake", "--rules", night, "--data", tmp_path / "d")[1]

    assert ask_code == 2 and "time zone" in asked
    assert ": clean: 0 breaking" in summer
    assert ": breach: 3 breaking" in winter
    assert ": breach: 3 breaking" in saturday
    assert ": clean: 0 breaking" in friday
    assert ": breach: 1 breaking" in missing and nobody in missing and owned not in missing
    assert ": breach: 1 breaking" in expired
    assert f"Breaking: {nobody}" in expired
    assert f"Not judged: {owned}: the date in the tag cannot be read" in expired
    assert f"Note: {lasting}: no ExpiresOn tag" in expired
    assert ": not_checked: 0 breaking" in not_read
    assert f"Not judged: {nobody}: tags were not read" in not_read
    assert ": breach: 3 breaking" in away
    assert len(_messages(watched)) == 3


def test_18_13_six_starter_rules(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    code, shown = csx("guard", "starter")
    path = tmp_path / "starter.json"
    no_zone_code, no_zone = csx("guard", "starter", "--out", path)
    saved_code, saved = csx("guard", "starter", "--out", path, "--timezone", "Europe/Berlin")
    with mock_aws():
        net = world.network("us-east-1")
        world.client("ec2").authorize_security_group_ingress(
            GroupId=net["sg"], IpProtocol="tcp", FromPort=22, ToPort=22, CidrIp="0.0.0.0/0"
        )
        _tagged(net, "live", Environment="Production", Owner="team")
        _database("orders", public=True)
        world.client("s3").create_bucket(Bucket="open-bucket")
        time.now = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)  # a Saturday, days after the start
        checked = _check(csx, _scan(csx, tmp_path / "set"), path)
        watched = csx("watch", "--once", "--fake", "--rules", path, "--data", tmp_path / "d")[1]
        without = csx("watch", "--once", "--fake", "--data", tmp_path / "e")[1]

    assert code == 0 and shown.count("Rule ") == 6 and "None of them is on" in shown
    assert no_zone_code == 3 and "--timezone" in no_zone
    assert saved_code == 0, saved
    assert len(json.loads(path.read_text(encoding="utf-8"))["rules"]) == 6
    # The production server is left out of the two rules for other servers.
    assert checked.count(": breach: 1 breaking") == 3
    assert checked.count(": clean: 0 breaking") == 3
    assert len(_messages(watched)) == 3
    assert "no-open-port-22" not in without


def test_18_14_score_uses_the_saved_snapshots(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch)
    start = time.now
    rules = _rules(csx, tmp_path, "no database may be public", _HOURS)
    data = tmp_path / "d"

    def run(day: float) -> None:
        time.now = start + timedelta(days=day)
        code, said = csx("watch", "--once", "--fake", "--rules", rules, "--data", data)
        assert code == 0, said

    def score() -> dict[str, dict[str, Any]]:
        code, said = csx("guard", "score", "--data", data)
        assert code == 0, said
        return {row["rule_id"]: row for row in json.loads(said)}

    def saved() -> int:
        with sqlite3.connect(data / "watcher.db") as db:
            count = db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
        db.close()
        return int(count)

    with mock_aws():
        run(0)
        net = world.network("us-east-1")
        for _ in range(25):
            world.server("us-east-1", net["a"], net["sg"])
        run(10)
        early = score()
        run(20)
        later = score()
        before = saved()
        run(105)

    assert early["server-max-6h"]["hint"] == "too early"
    assert early["server-max-6h"]["fired"] == 25
    # The history starts with the first snapshot, not with the first alert.
    assert early["no-public-rds"]["history_days"] == 10.0
    assert later["server-max-6h"] == {
        "rule_id": "server-max-6h",
        "history_days": 20.0,
        "fired": 25,
        "resolved_within_24h": 0,
        "avg_alerts_per_day": 1.25,
        "hint": "likely too noisy",
    }
    assert later["no-public-rds"]["hint"] == "ok" and later["no-public-rds"]["fired"] == 0
    assert before == 3 and saved() == 2
