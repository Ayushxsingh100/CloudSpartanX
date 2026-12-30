"""Phase 19, the money guard. Every expected amount is worked out by hand from the price files.

us-east-1, per hour: t3.micro 0.0104, t3.large 0.0832, NAT gateway 0.045, application load
balancer 0.0225, public address 0.005, db.t3.micro PostgreSQL 0.018. Per GB and month: gp2 disk
0.10, gp3 disk 0.08, database gp2 storage 0.115. A month is 730 hours.
"""

from __future__ import annotations

import io
import json
import random
import shutil
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import boto3
import fake_servers
import pytest
import world
from moto import mock_aws

from cloudspartanx import clock
from cloudspartanx.aws_session import (
    ReadOnlyViolationError,
    create_cost_explorer_session,
    create_read_only_session,
)
from cloudspartanx.money import COST_READS, DATA_DIR
from cloudspartanx.watcher import WatchStore

_REGION = "us-east-1"


class _Clock:
    def __init__(self, monkeypatch: Any, start: datetime) -> None:
        self.now = start
        monkeypatch.setattr(clock, "utc_now", lambda: self.now)


def _res(
    service: str,
    kind: str,
    ident: str,
    attrs: dict[str, Any],
    *,
    name: str = "",
    tags: dict[str, str] | None = None,
    region: str = _REGION,
) -> dict[str, Any]:
    reads = {
        "instance": "ec2:instances",
        "volume": "ec2:volumes",
        "db_instance": "rds:db_instances",
        "nat_gateway": "ec2:nat_gateways",
        "eip": "ec2:addresses",
        "load_balancer": "elbv2:load_balancers",
    }
    return {
        "key": f"aws:h:{region}:{service}:{kind}:{ident}",
        "service": service,
        "resource_type": kind,
        "aws_id": ident,
        "region": region,
        "name": name or ident,
        "read": reads[kind],
        "attributes": attrs,
        "tags": {} if tags is None else tags,
    }


def _server(ident: str, kind: str = "t3.micro", state: str = "running", **more: Any):
    attrs = {"instance_type": kind, "state": state, **more.pop("attrs", {})}
    return _res("ec2", "instance", ident, attrs, **more)


def _disk(ident: str, size: int, kind: str = "gp2"):
    return _res("ec2", "volume", ident, {"size": size, "volume_type": kind, "state": "in-use"})


def _database(ident: str, **more: Any):
    attrs = {
        "engine": "postgres",
        "db_instance_class": "db.t3.micro",
        "allocated_storage": 20,
        "storage_type": "gp2",
        "multi_az": False,
        "status": "available",
    }
    return _res("rds", "db_instance", ident, attrs, **more)


def _network(region: str = _REGION) -> list[dict[str, Any]]:
    return [
        _res("ec2", "nat_gateway", "nat-1", {"state": "available"}, region=region),
        _res("elbv2", "load_balancer", "lb-1", {"type": "application"}, region=region),
        _res("ec2", "eip", "eipalloc-1", {}, region=region),
    ]


def _snap(at: datetime, resources: Iterable[dict[str, Any]], region: str = _REGION):
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": at.isoformat(),
        "account_hash": "h",
        "region": region,
        "coverage": dict.fromkeys(COST_READS, "complete"),
        "resources": list(resources),
        "findings": [],
    }


def _keep(folder: Path, *snapshots: dict[str, Any]) -> Path:
    """Put snapshots into a data folder the way a watch round does."""
    store = WatchStore(folder)
    for snap in snapshots:
        store.save_snapshot(snap, now=datetime.fromisoformat(snap["captured_at"]))
    store.close()
    return folder


def _file(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _json(answer: tuple[int, str]) -> dict[str, Any]:
    code, text = answer
    assert code == 0, text
    return json.loads(text)


def test_19_01_five_regions_have_prices(csx, tmp_path) -> None:
    looked_up = {  # load balancer, public address, db.t3.micro PostgreSQL, per hour
        "us-west-2": ("0.0225", "0.0050", "0.0180"),
        "eu-west-1": ("0.0252", "0.0050", "0.0200"),
        "eu-central-1": ("0.0270", "0.0050", "0.0210"),
        "ap-south-1": ("0.0239", "0.0050", "0.0260"),
    }
    for region, (balancer, address, database) in looked_up.items():
        things = [*_network(region), _database("orders", region=region)]
        snap = _snap(datetime.now(UTC), things, region)
        out = _json(csx("money", "today", "--snapshot", _file(tmp_path / "s.json", snap)))
        by_kind = {kind: value["hourly_usd"] for kind, value in out["by_kind"].items()}
        assert by_kind["load_balancers"] == balancer, region
        assert by_kind["addresses"] == address, region
        assert by_kind["databases"] == database, region
        assert by_kind["nat_gateways"] != "0.0000" and not out["unknown"], region

        prices = json.loads((DATA_DIR / f"prices_{region.replace('-', '_')}.json").read_text())
        assert prices["price_date"].startswith("2026-") and region in prices["source"]
        for table in ("ec2_hourly_usd", "ebs_gb_month_usd", "rds_gb_month_usd"):
            assert prices[table], (region, table)

    before = json.loads((DATA_DIR / "prices_us_east_1.json").read_text())
    assert before["ec2_hourly_usd"]["t3.micro"] == "0.0104"
    assert before["rds_hourly_usd"]["postgres|single|db.t3.micro"] == "0.018"
    assert before["ebs_gb_month_usd"]["gp3"] == "0.08" and before["price_date"] == "2026-12-28"


def test_19_02_a_region_without_prices_is_unknown(csx, tmp_path) -> None:
    region = "ap-southeast-2"
    snap = _snap(datetime.now(UTC), [_server("i-1", region=region)], region)
    out = _json(csx("money", "today", "--snapshot", _file(tmp_path / "s.json", snap)))

    assert out["monthly_label"] == "at least $0.00/month" and out["price_date"] == "unknown"
    assert out["unknown"][0]["why"] == "no price file for the region" and out["items"] == []
    empty = csx("money", "today", "--snapshot", _file(tmp_path / "e.json", {"region": _REGION}))
    assert empty[0] == 3 and "no list of resources" in empty[1]


def test_19_03_today_counts_every_kind(csx, tmp_path) -> None:
    out_dir = tmp_path / "set"
    with mock_aws():
        net = world.network(_REGION)
        world.server(_REGION, net["a"], net["sg"])  # with its own gp2 disk of 8 GB
        ec2 = world.client("ec2")
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=100, VolumeType="gp3")
        world.client("rds").create_db_instance(
            DBInstanceIdentifier="orders",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            AllocatedStorage=20,
            StorageType="gp2",
            PubliclyAccessible=False,
            MasterUsername="keeper",
            MasterUserPassword="not-a-real-one",
        )
        address = ec2.allocate_address(Domain="vpc")["AllocationId"]
        ec2.create_nat_gateway(SubnetId=net["a"], AllocationId=address)
        world.client("elbv2").create_load_balancer(
            Name="front", Subnets=[net["a"], net["b"]], Type="application"
        )
        csx("scan", "--fake", "--region", _REGION, "--out", out_dir)
        csx("watch", "--once", "--fake", "--data", tmp_path / "d")

    from_set = _json(csx("money", "today", "--scan-set", out_dir))
    from_watch = _json(csx("money", "today", "--data", tmp_path / "d"))

    monthly = {kind: value["monthly_usd"] for kind, value in from_set["by_kind"].items()}
    assert monthly == {
        "addresses": "3.65",
        "database_storage": "2.30",
        "databases": "13.14",
        "disks": "8.80",
        "load_balancers": "16.43",
        "nat_gateways": "32.85",
        "servers": "7.59",
    }
    for out in (from_set, from_watch):
        assert (out["hourly_usd"], out["daily_usd"], out["monthly_usd"]) == (
            "0.1161",
            "2.79",
            "84.76",
        )
        assert not out["at_least"], out["not_read"]
    found = world.read_set(out_dir)[1][_REGION]["resources"]
    database = next(r for r in found if r["resource_type"] == "db_instance")["attributes"]
    assert (database["allocated_storage"], database["multi_az"]) == (20, False)


def test_19_04_stopped_ended_and_unknown(csx, tmp_path) -> None:
    things = [
        _server("i-run"),
        _server("i-stopped", "t3.large", "stopped", name="resting"),
        _disk("vol-1", 8),
        _server("i-ended", "t3.large", "terminated", name="ended"),
        _server("i-odd", "t3.large", "hibernating?", name="odd-state"),
        _server("i-new", "z9.huge", name="odd-type"),
    ]
    snap = _file(tmp_path / "s.json", _snap(datetime.now(UTC), things))
    out = _json(csx("money", "today", "--snapshot", snap))

    # 7.592 for the server and 0.80 for the disk
    assert out["monthly_label"] == "at least $8.39/month"
    assert [u["name"] for u in out["unknown"]] == ["odd-state", "odd-type"]
    costs = {item["name"]: item["monthly_usd"] for item in out["items"]}
    assert costs == {"i-run": "7.59", "vol-1": "0.80", "resting": "0.00", "ended": "0.00"}


def test_19_05_history_shows_the_gap(csx, tmp_path, monkeypatch) -> None:
    day = datetime(2026, 3, 10, tzinfo=UTC)
    time = _Clock(monkeypatch, day)
    with mock_aws():
        net = world.network(_REGION)
        world.server(_REGION, net["a"], net["sg"])
        for hour in (0, 1, 2, 3, 10, 11):
            time.now = day + timedelta(hours=hour)
            csx("watch", "--once", "--fake", "--data", tmp_path / "d")

    out = _json(csx("money", "history", "--data", tmp_path / "d"))

    # 4 hours with data at 0.0104 + 0.8/730 per hour
    assert out["total_usd"] == "0.05" and out["at_least"] is True
    assert [
        (g["from"][11:16], g["to"][11:16], g["unknown_hours"]) for g in out["unknown_time"]
    ] == [("03:00", "10:00", "7.00")]


def test_19_06_forecast_from_history(csx, tmp_path, monkeypatch) -> None:
    march = datetime(2026, 3, 1, tzinfo=UTC)
    nat = _network()[0]
    days = [[nat], [nat, _server("i-a", "t3.large")], [nat, _server("i-b")]]

    def at(number: int, things: list[dict[str, Any]]):
        return _snap(march + timedelta(days=number), things)

    first = _keep(tmp_path / "d", *[at(n, t) for n, t in enumerate(days)], at(3, [nat]))
    short = _keep(tmp_path / "e", at(0, [nat]), at(1, [nat]), at(2, [nat]))
    time = _Clock(monkeypatch, march + timedelta(days=2))
    few = _json(csx("money", "forecast", "--data", short))
    time.now = march + timedelta(days=3)
    out = _json(csx("money", "forecast", "--data", first))

    assert few["status"] == "not enough data" and few["complete_days"] == 2
    # days of 1.08, 3.0768 and 1.3296; 28 days of March are still to come
    assert (out["measured_usd"], out["low_usd"], out["middle_usd"], out["high_usd"]) == (
        "5.49",
        "35.73",
        "56.69",
        "91.64",
    )

    _keep(first, *[at(n, [nat]) for n in range(4, 32)])
    time.now = march + timedelta(days=32)
    later = _json(csx("money", "forecast", "--data", first))["last_month"]
    assert (later["month"], later["forecast_middle_usd"]) == ("2026-03", "56.69")
    assert (later["measured_usd"], later["difference_usd"]) == ("35.73", "-20.96")
    assert later["measured_at_least"] is False


def test_19_07_budget_messages(csx, tmp_path, monkeypatch) -> None:
    day = datetime(2026, 3, 10, tzinfo=UTC)
    time = _Clock(monkeypatch, day)
    zero = _file(tmp_path / "zero.json", {"budget_month_usd": "0"})
    large = _file(tmp_path / "large.json", {"budget_month_usd": "1000"})

    def watch(settings: Path, data: str, hours: float) -> list[str]:
        time.now = day + timedelta(hours=hours)
        _, text = csx(
            "watch", "--once", "--fake", "--data", tmp_path / data, "--settings", settings
        )
        return [line for line in text.splitlines() if "budget" in line]

    with mock_aws():
        net = world.network(_REGION)
        world.server(_REGION, net["a"], net["sg"])
        said = [watch(zero, "d", hours) for hours in (0, 1, 2, 24, 25, 26)]
        quiet = [watch(large, "e", hours) for hours in (0, 1, 2)]

    assert [len(lines) for lines in said] == [0, 2, 0, 0, 1, 0]
    assert "forecast over budget" in "".join(said[1]) and "20%" in "".join(said[1])
    assert "20%" in said[4][0] and quiet == [[], [], []]


def _two_days(start: datetime, before: list[Any], after: list[Any], later: list[Any]):
    """Snapshots every 12 hours: ``before`` on day 1, ``after`` then ``later`` on day 3."""
    half = timedelta(hours=12)
    plan = [before, before, before, before, after, later, later]
    return [_snap(start + half * n, things) for n, things in enumerate(plan)]


def _why(csx, folder: Path, start: datetime, *more: Any) -> dict[str, Any]:
    first, third = start.date().isoformat(), (start + timedelta(days=2)).date().isoformat()
    return _json(
        csx(
            "money",
            "why",
            "--data",
            folder,
            "--from",
            third,
            "--to",
            third,
            "--against",
            first,
            "--until",
            first,
            *more,
        )
    )


def _changed_history(folder: Path, start: datetime) -> Path:
    before = [_server("i-same"), _server("i-gone"), _server("i-short"), _server("i-grown")]
    after = [_server("i-same"), _server("i-short"), _server("i-grown", "t3.large")]
    after.append(_server("i-new"))
    later = [_server("i-same"), _server("i-short", state="stopped"), after[2], after[3]]
    return _keep(folder, *_two_days(start, before, after, later))


def test_19_08_why_the_parts_add_up(csx, tmp_path, monkeypatch) -> None:
    start = datetime(2026, 3, 1, tzinfo=UTC)
    out = _why(csx, _changed_history(tmp_path / "d", start), start)

    assert (out["against_usd"], out["period_usd"], out["difference_usd"]) == (
        "1.00",
        "2.62",
        "1.62",
    )
    assert out["parts_usd"] == {
        "new": "0.25",
        "gone": "-0.25",
        "ran_longer_or_shorter": "-0.12",
        "other_type_or_size": "1.75",
        "other_price_list": "0.00",
        "unknown": "0.00",
    }
    assert out["not_explained_usd"] == "-0.01"  # rounding of the parts
    days = ["--from", "2025-01-01", "--to", "2025-01-02", "--against", "2025-02-01"]
    code, said = csx("money", "why", "--data", tmp_path / "d", *days, "--until", "2025-02-02")
    assert code == 3 and "not enough data" in said

    # 200 random histories, with another price list on day 3 in every second one
    newer = tmp_path / "newer"
    shutil.copytree(DATA_DIR, newer)
    price_file = newer / "prices_us_east_1.json"
    prices = json.loads(price_file.read_text())
    prices["price_date"] = "2027-01-01"
    prices["ec2_hourly_usd"]["t3.micro"] = "0.0137"
    price_file.write_text(json.dumps(prices))

    def things(rng: random.Random) -> list[dict[str, Any]]:
        out = []
        for number in range(6):
            if rng.random() < 0.7:
                kind = rng.choice(["t3.micro", "t3.large", "z9.unknown"])
                state = rng.choice(["running", "running", "stopped"])
                out.append(_server(f"i-{number}", kind, state))
        if rng.random() < 0.5:
            out.append(_disk("vol-1", rng.choice([8, 100, 333])))
        return out

    rng = random.Random(19)
    seen: set[str] = set()
    for number in range(200):
        folder = tmp_path / f"h{number}"
        snaps = _two_days(start, things(rng), things(rng), things(rng))
        _keep(folder, *snaps[:4])
        if number % 2:
            monkeypatch.setenv("CSX_PRICE_DIR", str(newer))
        else:
            monkeypatch.delenv("CSX_PRICE_DIR", raising=False)
        _keep(folder, *snaps[4:])
        one = _why(csx, folder, start)
        parts = {name: Decimal(value) for name, value in one["parts_usd"].items()}
        difference = Decimal(one["difference_usd"])
        assert sum(parts.values()) + Decimal(one["not_explained_usd"]) == difference, number
        assert Decimal(one["period_usd"]) - Decimal(one["against_usd"]) == difference, number
        assert abs(Decimal(one["not_explained_usd"])) <= Decimal("0.03"), number
        seen |= {name for name, value in parts.items() if value}
    assert seen == set(one["parts_usd"])


def test_19_09_the_largest_cause_gives_a_rule(csx, tmp_path) -> None:
    start = datetime(2026, 3, 1, tzinfo=UTC)
    rules = tmp_path / "offered.json"
    out = _why(csx, _changed_history(tmp_path / "d", start), start, "--out", rules)

    assert out["largest_cause"]["cause"] == "other_type_or_size"
    assert (
        out["largest_cause"]["name"] == "i-grown" and out["largest_cause"]["amount_usd"] == "1.75"
    )
    assert out["offered_rule"]["template"] == "max_instance_type"
    now = _snap(datetime.now(UTC), [_server("i-grown", "t3.large"), _server("i-same")])
    code, said = csx(
        "guard", "check", "--rules", rules, "--snapshot", _file(tmp_path / "s.json", now)
    )
    assert "1 breaking resource(s)" in said and "i-grown" in said, (code, said)


def test_19_10_what_if_another_limit(csx, tmp_path) -> None:
    start = datetime(2026, 3, 1, tzinfo=UTC)
    snaps = []
    for hour in range(31):
        state = "running" if hour < 30 else "stopped"
        box = _server("i-1", state=state, attrs={"launch_time": start.isoformat()})
        snaps.append(_snap(start + timedelta(hours=hour), [box]))
    data = _keep(tmp_path / "d", *snaps)
    one, two = tmp_path / "one.json", tmp_path / "two.json"
    csx("guard", "explain", "--rule", "no server may run longer than 6 hours", "--out", one)
    words = "flag non-production servers running longer than 8 hours"
    csx("guard", "explain", "--rule", words, "--out", two)

    out = _json(csx("money", "whatif", "--data", data, "--rule", one))
    both = _json(csx("money", "whatif", "--data", data, "--rule", one, "--rule", two))

    # alert at the first round past the limit, then 25, 23, 17 and 5 hours at 0.0104
    values = [(v["hours"], v["alerts"], v["saved_usd"]) for v in out["values"]]
    assert values == [(4, 1, "0.26"), (6, 1, "0.24"), (12, 1, "0.18"), (24, 1, "0.05")]
    assert all("stopped when" in v["assumption"] for v in out["values"])
    assert [v["alerts"] for v in both["values"]] == [2, 2, 2, 2]
    assert [v["saved_usd"] for v in both["values"]] == ["0.26", "0.24", "0.18", "0.05"]


def test_19_11_emergency_never_stops_the_wrong_thing(csx, tmp_path) -> None:
    good, prod = "i-0123456789abcdef0", "i-0123456789abcdef1"
    hidden, evil = "i-0123456789abcdef2", "i-1; shutdown -h now"
    things = [
        _server(good, "t3.micro"),
        _server(prod, "t3.large", tags={"ENVIRONMENT": " Production "}),
        _server(hidden, "t3.large"),
        _server(evil, "t3.large"),
        _database("orders"),
    ]
    things[2]["tags"] = None
    data = _keep(tmp_path / "d", _snap(datetime.now(UTC), things))
    out = _json(csx("money", "emergency", "--data", data))

    by_id = {r["aws_id"]: r for r in out["resources"]}
    hourly = [Decimal(r["hourly_usd"]) for r in out["resources"]]
    assert hourly == sorted(hourly, reverse=True)
    for ident in (prod, hidden, "orders"):
        assert by_id[ident]["safety_note"] == "check first" and not by_id[ident]["stop_command"]
    assert by_id[evil]["stop_command"] is None
    assert by_id[good]["stop_command"] == (
        f"aws ec2 stop-instances --region us-east-1 --instance-ids {good}"
    )

    # a tag written as "environment" survives a real scan
    with mock_aws():
        net = world.network(_REGION)
        tags = [{"ResourceType": "instance", "Tags": [{"Key": "environment", "Value": "PROD"}]}]
        box = world.server(_REGION, net["a"], net["sg"], TagSpecifications=tags)
        csx("watch", "--once", "--fake", "--data", tmp_path / "e")
    real = _json(csx("money", "emergency", "--data", tmp_path / "e"))
    found = next(r for r in real["resources"] if r["aws_id"] == box)
    assert found["safety_note"] == "check first" and found["stop_command"] is None


def test_19_12_the_real_bill_is_opt_in(csx, tmp_path, monkeypatch) -> None:
    time = _Clock(monkeypatch, datetime(2026, 3, 10, 9, tzinfo=UTC))
    aws = fake_servers.Bill("12.3456")
    monkeypatch.setenv("AWS_ENDPOINT_URL_COST_EXPLORER", aws.url)

    def bill(*more: str, typed: str = "") -> tuple[int, str]:
        monkeypatch.setattr("sys.stdin", io.StringIO(typed))
        return csx("money", "bill", "--data", tmp_path / "d", *more)

    try:
        off = bill()
        declined = bill("--use-cost-explorer", typed="no\n")
        assert (off[0], declined[0], len(aws.got)) == (3, 3, 0)
        assert "Type yes" in declined[1]
        out = _json_after_question(bill("--use-cost-explorer", typed="yes\n"))
        again = bill("--use-cost-explorer", "--yes")
        assert out["amount"] == "12.35" and len(aws.got) == 1
        assert again[0] == 3 and "already asked today" in again[1]
        wrong = bill("--use-cost-explorer", "--yes", "--start", "2026-03-05", "--end", "2026-03-01")
        assert wrong[0] == 3 and "later day" in wrong[1] and len(aws.got) == 1
        assert aws.got[0]["TimePeriod"] == {"Start": "2026-03-01", "End": "2026-03-10"}
        time.now += timedelta(days=1)
        assert bill("--use-cost-explorer", "--yes")[0] == 0 and len(aws.got) == 2

        # without the option the guard refuses the call, and the opened way allows only this one
        window = {"Start": "2026-03-01", "End": "2026-03-10"}
        ask = {"TimePeriod": window, "Granularity": "MONTHLY", "Metrics": ["UnblendedCost"]}
        with pytest.raises(ReadOnlyViolationError):
            create_read_only_session(region=_REGION).client("ce").get_cost_and_usage(**ask)
        only = create_cost_explorer_session(region=_REGION)
        with pytest.raises(ReadOnlyViolationError):
            only.client("ec2").describe_instances()
        assert isinstance(only, boto3.Session) and len(aws.got) == 2
    finally:
        aws.close()


def _json_after_question(answer: tuple[int, str]) -> dict[str, Any]:
    code, text = answer
    assert code == 0, text
    start = text.index("{")
    return json.JSONDecoder().raw_decode(text[start:])[0]


def test_19_13_another_currency_and_the_note(csx, tmp_path, monkeypatch) -> None:
    start = datetime(2026, 3, 1, tzinfo=UTC)
    _Clock(monkeypatch, start + timedelta(days=3))
    data = _changed_history(tmp_path / "d", start)
    money = {"code": "inr", "per_usd": "80", "date": "2026-03-01"}
    settings = _file(tmp_path / "s.json", {"currency": money})
    no_date = _file(tmp_path / "t.json", {"currency": {"code": "INR", "per_usd": "80"}})
    rules = tmp_path / "r.json"
    csx("guard", "explain", "--rule", "no server may run longer than 6 hours", "--out", rules)

    today = _json(csx("money", "today", "--data", data, "--settings", settings))
    refused = csx("money", "today", "--data", data, "--settings", no_date)

    # the last snapshot: two micro servers and one large one, 0.104 per hour
    assert (today["monthly_usd"], today["monthly_inr"]) == ("75.92", "6073.60")
    assert today["currency"] == {"code": "INR", "per_usd": "80", "rate_date": "2026-03-01"}
    assert refused[0] == 3 and "date" in refused[1]
    day = ("2026-03-01", "2026-03-03")
    why = ["--from", day[1], "--to", day[1], "--against", day[0], "--until", day[0]]
    for command in (
        ["today"],
        ["emergency"],
        ["history"],
        ["forecast"],
        ["why", *why],
        ["whatif", "--rule", rules],
    ):
        code, said = csx("money", *command, "--data", data)
        assert code == 0, (command, said)
        assert "without traffic, taxes, and discounts" in said and "Estimate" in said, command
        assert "_inr" not in said, command
