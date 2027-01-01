"""Second day, phase E: all clouds in one place. No real cloud was used: answers are made up."""

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_day2_C import SUB, _aws_snapshot, _Azure
from test_day2_C import _estate as _azure_estate
from test_day2_D import FAR, PROJECT, _vm, _zoned
from test_day2_D import _estate as _google_estate
from test_day_25 import _enter, _open, _settled, _text

AWS_ACCOUNT = "1234" * 3  # made up


@pytest.fixture
def server():
    made = []

    def make():
        made.append(_Azure())  # a local server that remembers every request
        return made[-1]

    yield make
    for one in made:
        one.server.shutdown()


def _ok(answer, status=(200, 201)):
    code, body = answer
    assert code in status, (code, body)
    return body


def _three(tmp_path, server, monkeypatch):
    """A connections file with one account of each cloud, and the servers that stand for two."""
    azure, google = server(), server()
    _azure_estate(azure)
    _google_estate(google)
    monkeypatch.setenv("CSX_AZURE_SIMULATE", azure.url)
    monkeypatch.setenv("CSX_GCP_SIMULATE", google.url)
    monkeypatch.setenv("CSX_TEST_EXTERNAL", "made-up-external-id")
    path = tmp_path / "connections.toml"
    path.write_text(
        f"""
[[connections]]
name = "shop-aws"
role_arn = "arn:aws:iam::{AWS_ACCOUNT}:role/csx"
external_id_env = "CSX_TEST_EXTERNAL"
regions = ["us-east-1"]

[[connections]]
name = "shop-azure"
cloud = "azure"
subscription = "{SUB}"

[[connections]]
name = "shop-google"
cloud = "gcp"
project = "{PROJECT}"
""",
        encoding="utf-8",
    )
    return path, azure, google


def _entries(folder):
    index = json.loads((folder / "scan-set.json").read_text(encoding="utf-8"))
    return index, {e["connection"]: e for e in index["entries"]}


def test_E_01_one_file_holds_three_clouds_and_a_broken_one_does_not_stop_the_others(
    api, csx, server, monkeypatch, tmp_path
):
    path, _azure, _google = _three(tmp_path, server, monkeypatch)
    out = tmp_path / "set"
    status, told = csx("scan", "--fake", "--connections", path, "--out", out)
    assert status == 2, told  # something of the made-up estates cannot be judged
    index, parts = _entries(out)
    assert sorted(parts) == ["shop-aws", "shop-azure", "shop-google"], index["entries"]
    assert [parts[n].get("cloud", "aws") for n in sorted(parts)] == ["aws", "azure", "gcp"]
    assert {e["state"] for e in parts.values()} == {"complete"}, parts
    assert [parts[n]["region"] for n in sorted(parts)] == ["us-east-1", "all", "all"]
    found = {(f.get("cloud", "aws"), f["finding_type"]) for f in index["findings"]}
    assert ("azure", "SSH_OPEN_TO_INTERNET") in found and (
        "gcp",
        "BUCKET_OPEN_TO_EVERYBODY",
    ) in found
    assert SUB not in told and AWS_ACCOUNT not in told, told
    # Every part of the set is a file the server takes.
    _, token = api.user("Tia Three")
    pid = api.project(token, "three")
    for entry in parts.values():
        body = json.loads((out / entry["snapshot_file"]).read_text(encoding="utf-8"))
        _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", body))
    accounts = _ok(api(token, "GET", f"/v1/projects/{pid}/accounts"))["items"]
    assert sorted(a["cloud"] for a in accounts) == ["aws", "azure", "gcp"]
    status, told = csx("findings", "--data", tmp_path / "data", "--scan-set", out)
    assert status == 0, told
    # Azure does not answer, and one AWS login is missing: the others are read all the same.
    monkeypatch.setenv("CSX_AZURE_SIMULATE", "http://127.0.0.1:9")
    again = tmp_path / "again"
    status, told = csx("scan", "--fake", "--connections", path, "--out", again)
    _, parts = _entries(again)
    states = {name: e["state"] for name, e in parts.items()}
    assert states == {"shop-aws": "complete", "shop-azure": "failed", "shop-google": "complete"}
    assert status == 2 and "shop-azure" in told, told
    body = json.loads((again / parts["shop-azure"]["snapshot_file"]).read_text(encoding="utf-8"))
    assert set(body["coverage"].values()) == {"failed"} and body["resources"] == [], body
    monkeypatch.delenv("CSX_TEST_EXTERNAL")
    status, told = csx("scan", "--fake", "--connections", path, "--out", tmp_path / "third")
    _, parts = _entries(tmp_path / "third")
    assert parts["shop-aws"]["state"] == "failed" and parts["shop-google"]["state"] == "complete"
    # Without a server that stands for a cloud, --fake never signs in at the real one.
    monkeypatch.delenv("CSX_GCP_SIMULATE")
    status, told = csx("scan", "--fake", "--connections", path, "--out", tmp_path / "fourth")
    _, parts = _entries(tmp_path / "fourth")
    assert parts["shop-google"]["state"] == "failed" and "--fake" in parts["shop-google"]["error"]
    status, told = csx("connect", "check", "--fake", "--file", path)
    assert status == 2 and "shop-azure: broken" in told and "shop-google: broken" in told, told
    # A file with a secret, a key file, a wrong cloud or twice the same account is refused.
    good = path.read_text(encoding="utf-8")
    wrong = {
        "key file": good + 'key_file = "k.json"\n',
        "client secret": good + 'client_secret = "x"\n',
        "unknown cloud": good.replace('cloud = "gcp"', 'cloud = "moon"'),
        "twice": good + f'\n[[connections]]\nname = "z"\ncloud = "gcp"\nproject = "{PROJECT}"\n',
        "profile": good + 'profile = "default"\n',
        "no project": good.replace(f'project = "{PROJECT}"', ""),
    }
    for name, text in wrong.items():
        path.write_text(text, encoding="utf-8")
        status, told = csx("scan", "--fake", "--connections", path, "--out", tmp_path / "bad")
        assert status == 3 and "Error:" in told, (name, told)


def _findings(api, token, pid, query=""):
    return _ok(api(token, "GET", f"/v1/projects/{pid}/findings?limit=100{query}"))["items"]


def test_E_02_one_list_with_the_cloud_the_same_words_and_the_same_score(
    api, csx, server, monkeypatch, tmp_path
):
    path, _azure, _google = _three(tmp_path, server, monkeypatch)
    out = tmp_path / "set"
    status, told = csx("scan", "--fake", "--connections", path, "--out", out)
    assert "SSH open to the internet" in told, told
    _, parts = _entries(out)
    _, token = api.user("Lou List")
    pid = api.project(token, "list")
    aws = _aws_snapshot()
    aws["findings"][0]["internet_reachable"] = True
    _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", aws))
    for name in ("shop-azure", "shop-google"):
        body = json.loads((out / parts[name]["snapshot_file"]).read_text(encoding="utf-8"))
        _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", body))
    items = _findings(api, token, pid)
    assert {f["cloud"] for f in items} == {"aws", "azure", "gcp"}, items
    assert all(f["resource_key"].startswith(f["cloud"] + ":") and f["title"] for f in items)
    score = {(f["cloud"], f["rule"], f["severity"]): (f["title"], f["risk_score"]) for f in items}
    # By hand from risk-table-1: High 50, reachable from the internet +20, reaches a database +15.
    # The AWS number is the one the product gave before.
    ssh = ("SSH open to the internet", 70)
    for cloud in ("aws", "azure", "gcp"):
        assert score[(cloud, "SSH_OPEN_TO_INTERNET", "High")] == ssh, (cloud, score)
    database = ("Database open to the internet", 85)
    assert score[("azure", "DATABASE_OPEN_TO_INTERNET", "High")] == database, score
    assert score[("gcp", "DATABASE_OPEN_TO_INTERNET", "High")] == database, score
    storage = "Storage is not closed to the public"
    assert score[("azure", "STORAGE_PUBLIC_ACCESS_ALLOWED", "High")] == (storage, 50), score
    # Google says that everybody can read it, so it is proven to be reachable.
    assert score[("gcp", "BUCKET_OPEN_TO_EVERYBODY", "High")] == (storage, 70), score
    only = _findings(api, token, pid, "&cloud=gcp")
    assert only and {f["cloud"] for f in only} == {"gcp"} and len(only) < len(items)
    assert api(token, "GET", f"/v1/projects/{pid}/findings?cloud=moon")[0] == 422
    one = _ok(api(token, "GET", f"/v1/projects/{pid}/findings/{only[0]['id']}"))
    assert (one["cloud"], one["title"]) == (only[0]["cloud"], only[0]["title"]), one
    # The pages of the list still follow one another when one cloud is asked for.
    first = _ok(api(token, "GET", f"/v1/projects/{pid}/findings?limit=2&cloud=azure"))
    query = f"limit=100&cloud=azure&cursor={first['next_cursor']}"
    rest = _ok(api(token, "GET", f"/v1/projects/{pid}/findings?{query}"))["items"]
    assert len(first["items"]) + len(rest) == len(_findings(api, token, pid, "&cloud=azure"))


def _rows(page):
    """The rows of the table of the page, without its head."""
    return page.locator("main table tbody tr").all_inner_texts()


def _cloud(page, name):
    page.get_by_role("combobox", name="Cloud", exact=True).select_option(label=name)
    _settled(page)


def test_E_03_the_website_has_the_cloud_as_a_filter_a_label_and_the_right_names(
    api, csx, site, server, monkeypatch, tmp_path
):
    path, _azure, _google = _three(tmp_path, server, monkeypatch)
    out = tmp_path / "set"
    csx("scan", "--fake", "--connections", path, "--out", out)
    _, parts = _entries(out)
    _, token = api.user("Wen Web")
    pid = api.project(token, "web")
    _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", _aws_snapshot()))
    for name in ("shop-azure", "shop-google"):
        body = json.loads((out / parts[name]["snapshot_file"]).read_text(encoding="utf-8"))
        _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", body))

    page = site()
    _enter(page, token)
    _open(page, "Resources")
    page.get_by_role("link", name="web-1", exact=True).first.wait_for()
    every = "\n".join(_rows(page))
    assert all(word in every for word in ("AWS", "Azure", "Google Cloud")), every
    _cloud(page, "Azure")
    azure = _rows(page)
    assert azure and all("Azure" in row and "Google" not in row for row in azure), azure
    assert any("vm1" in row and "Virtual machine" in row for row in azure), azure
    assert any("Network security group" in row for row in azure), azure
    _cloud(page, "Google Cloud")
    google = _rows(page)
    assert google and all("Google Cloud" in row for row in google), google
    assert any("VM instance" in row and "web-1" in row for row in google), google
    assert any("Cloud Storage bucket" in row for row in google), google
    _cloud(page, "AWS")
    assert [r for r in _rows(page) if "EC2 security group rule" in r and "AWS" in r], _rows(page)

    _open(page, "Findings")
    _cloud(page, "All")
    every = _rows(page)
    tags = set(page.locator("main table .cloud-tag").all_inner_texts())
    assert tags == {"AWS", "Azure", "Google Cloud"}, (tags, every)
    _cloud(page, "Google Cloud")
    rows = _rows(page)
    assert rows and len(rows) < len(every) and all("Google Cloud" in r for r in rows), rows
    # A key of another cloud is said with its kind and name, not as a long row of parts.
    assert not any("gcp:" in r for r in rows), rows
    assert any("Cloud Storage bucket shop-files" in r for r in rows), rows

    _open(page, "Map")
    _cloud(page, "Azure")
    page.get_by_label("Start with").select_option(label="Virtual machine: vm1")
    page.get_by_text("The same as a list").wait_for()
    drawn = _text(page)
    assert "Azure" in drawn and "Network interface" in drawn and "azure:" not in drawn, drawn

    _open(page, "Spending")
    _cloud(page, "Google Cloud")
    page.get_by_role("heading", name="Today").wait_for()
    spent = page.locator("main li").all_inner_texts()
    assert spent and all("Google Cloud" in line for line in spent), spent
    assert any("Persistent disk" in line for line in spent), spent

    shown = site(example=True)
    shown.get_by_role("link", name="Dashboard").first.click()
    _open(shown, "Resources")
    shown.locator("main table tbody tr").first.wait_for()
    example = "\n".join(_rows(shown))
    assert all(word in example for word in ("AWS", "Azure", "Google Cloud")), example
    assert "Virtual machine" in example and "VM instance" in example, example


def _switch_on(api, token, pid, template, params):
    body = {"words": f"{template} {params}"[:100], "template": template, "params": params}
    rule = _ok(api(token, "POST", f"/v1/projects/{pid}/guard/rules", {**body, "severity": "High"}))
    on = {"policy_hash": rule["policy_hash"]}
    _ok(api(token, "POST", f"/v1/projects/{pid}/guard/rules/{rule['id']}/on", on))
    return rule


def test_E_04_guard_rules_count_for_all_clouds_and_say_not_checked_where_they_cannot_judge(
    api, csx, server, monkeypatch, tmp_path
):
    path, _azure, google = _three(tmp_path, server, monkeypatch)
    # One Google server says when it started: two days ago. The other one does not.
    started = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    labels = {"labels": {"owner": "ana"}}  # a label of Google is in small letters
    zones = {
        "zones__europe_west1_b": [_vm("web-1", lastStartTimestamp=started, **labels)],
        "zones__us_central1_a": [_vm("job-1", FAR, public=None, **labels)],
    }
    _zoned(google, "compute:instances", "instances", **zones)
    out = tmp_path / "set"
    csx("scan", "--fake", "--connections", path, "--out", out)
    _, parts = _entries(out)
    _, token = api.user("Gia Guard")
    pid = api.project(token, "guard")
    base = f"/v1/projects/{pid}"
    rules = {
        "ssh": _switch_on(api, token, pid, "no_open_port", {"port": 22}),
        "store": _switch_on(api, token, pid, "s3_block_public", {}),
        "owner": _switch_on(
            api, token, pid, "missing_tag", {"resource": "aws.ec2", "tag": "Owner"}
        ),
        "hours": _switch_on(api, token, pid, "max_hours", {"hours": 12}),
        "where": _switch_on(
            api, token, pid, "outside_regions", {"resource": "aws.ec2", "regions": ["westeurope"]}
        ),
        "google": _switch_on(api, token, pid, "no_open_port", {"port": 3389, "clouds": ["gcp"]}),
    }
    assert rules["ssh"]["clouds"] == ["aws", "azure", "gcp"], rules["ssh"]
    assert rules["google"]["clouds"] == ["gcp"] and "Google Cloud" in rules["google"]["plain"]
    ids = {}
    for name in ("shop-azure", "shop-google"):
        body = json.loads((out / parts[name]["snapshot_file"]).read_text(encoding="utf-8"))
        ids[body["cloud"]] = _ok(api(token, "POST", f"{base}/snapshots", body))["id"]

    def tried(rule, cloud):
        url = f"{base}/guard/rules/{rules[rule]['id']}/try?snapshot_id={ids[cloud]}"
        got = _ok(api(token, "GET", url))
        names = sorted(k.split("/")[-1] for k in got["resource_keys"])
        return got["status"], names, sorted(k.split("/")[-1] for k in got["not_judged_keys"])

    # By hand from the two estates.
    assert tried("ssh", "azure")[:2] == ("breach", ["card1"])
    assert tried("ssh", "gcp")[:2] == ("breach", ["job-1", "web-1"])
    assert tried("store", "azure")[:2] == ("breach", ["files1"])
    assert tried("store", "gcp")[:2] == ("breach", ["shop-files"])
    assert tried("owner", "azure")[:2] == ("breach", ["vm1"])  # the server has no tag
    assert tried("owner", "gcp") == ("clean", [], [])  # "owner" is the label Owner
    # Azure does not tell when a server started, and one Google server did not say it either.
    assert tried("hours", "azure") == ("not_checked", [], ["vm1"])
    assert tried("hours", "gcp") == ("breach", ["web-1"], ["job-1"])
    assert tried("where", "azure") == ("clean", [], [])
    # The rule names no region of Google, so it cannot say that a server there is wrong.
    assert tried("where", "gcp")[:2] == ("not_checked", [])
    assert tried("google", "gcp")[:2] == ("breach", ["job-1", "web-1"])
    assert tried("google", "azure") == ("not_counted", [], [])
    items = _findings(api, token, pid)
    guard = {
        (f["rule"].split(":")[1], f["cloud"]) for f in items if f["title"] == "Guard rule broken"
    }
    assert (rules["ssh"]["id"], "azure") in guard and (rules["ssh"]["id"], "gcp") in guard, [
        (f["rule"], f["title"]) for f in items
    ]
    assert (rules["google"]["id"], "azure") not in guard
    listed = {r["id"]: r for r in _ok(api(token, "GET", f"{base}/guard/rules"))["items"]}
    # The last answer of a rule holds every cloud: a clean cloud does not hide a broken one.
    last = listed[rules["ssh"]["id"]]["last_result"]
    assert last["status"] == "breach" and sorted(last["clouds"]) == ["azure", "gcp"], last
    last = listed[rules["where"]["id"]]["last_result"]
    assert last["status"] == "not_checked" and last["clouds"]["azure"]["status"] == "clean", last
    # An AWS scan is judged as before, and is said beside the others.
    _ok(api(token, "POST", f"{base}/snapshots", _aws_snapshot()))
    listed = {r["id"]: r for r in _ok(api(token, "GET", f"{base}/guard/rules"))["items"]}
    last = listed[rules["ssh"]["id"]]["last_result"]
    assert last["status"] == "breach" and sorted(last["clouds"]) == ["aws", "azure", "gcp"], last
    assert sorted(listed[rules["google"]["id"]]["last_result"]["clouds"]) == ["gcp"]


def test_E_05_sentences_name_their_clouds_and_old_sentences_give_the_same_rules(api, csx):
    _, token = api.user("Sam Sentence")
    base = f"/v1/projects/{api.project(token, 'words')}"

    def read(words):
        got = _ok(api(token, "POST", f"{base}/guard/read", {"words": words}))
        rule = got["rule"] or {}
        return got["status"], rule.get("template"), rule.get("params"), got["message"]

    def rule(words):
        status, template, params, message = read(words)
        assert status == "rule", (words, status, message)
        return template, params

    def asked(words):
        status, _, _, message = read(words)
        assert status == "question", (words, status)
        return message

    # Written by hand from the point.
    night = ("runs_at_night", {"timezone": "UTC", "clouds": ["azure"]})
    assert rule("flag servers in Azure running at night in UTC") == night
    assert rule("servers in Azure at night in UTC") == night
    assert "time zone" in asked("servers in Azure at night")
    assert rule("no Azure servers may run at night in Europe/Berlin")[1]["clouds"] == ["azure"]
    assert rule("no database in Google Cloud may be public") == (
        "no_public_rds",
        {"clouds": ["gcp"]},
    )
    both = ("no_open_port", {"port": 22, "clouds": ["aws", "azure"]})
    assert rule("port 22 must not be open to the internet on AWS and Azure") == both
    assert rule("no storage account in Azure may be public") == (
        "s3_block_public",
        {"clouds": ["azure"]},
    )
    # A sentence that names no cloud gives the rule it gave before.
    assert rule("port 22 must not be open to the internet") == ("no_open_port", {"port": 22})
    assert rule("no server may run longer than 6 hours") == ("max_hours", {"hours": 6.0})
    assert rule("no bucket may be public in any cloud") == ("s3_block_public", {})
    away = {"resource": "aws.ec2", "regions": ["eu-west-1"]}
    assert rule("flag servers outside eu-west-1") == ("outside_regions", away)
    # A cloud that is not named, and that matters: the names of regions differ by little.
    assert "Google Cloud" in asked("flag servers outside europe-west1")
    assert "Azure" in asked("flag servers outside westeurope")
    google = {"resource": "aws.ec2", "regions": ["europe-west1"], "clouds": ["gcp"]}
    assert rule("flag servers in Google Cloud outside europe-west1") == ("outside_regions", google)
    assert rule("flag servers in Azure outside westeurope")[1]["regions"] == ["westeurope"]
    # What cannot be judged for the named cloud, or leaves a cloud out, is not made a rule.
    assert "Azure" in asked("flag servers in Azure outside us-east-1")
    assert "Azure" in asked("all databases in Azure must be encrypted")
    assert "Google Cloud" in asked("only t3.micro servers are allowed in Google Cloud")
    asked("no bucket may be public except in Azure")
    asked("port 22 must not be open to the internet, but not in Azure")
    # The command line reads the same.
    status, told = csx("guard", "explain", "--rule", "no database in Azure may be public")
    assert status == 0 and "It counts for:  Azure\n" in told, told
    # The scorer of the 306 sentences: not worse than the 102 points it gave before.
    scorer = [sys.executable, str(Path(__file__).resolve().parents[2] / "tools/dataset/score.py")]
    done = subprocess.run(scorer, capture_output=True, text=True, check=True, timeout=300)
    program = json.loads(done.stdout)["program"]
    assert program["points"] >= 102 and program["wrong_rule"] == 0 and program["sentences"] == 306


def _priced(cloud, at, **gap):
    """One resource of one cloud with a price that is shipped. With a gap, its read failed."""
    account = {"aws": "a", "azure": "b", "gcp": "c"}[cloud] * 64
    service, kind, read, region, aws_id, attributes = {
        "aws": (
            "ec2",
            "volume",
            "ec2:volumes",
            "us-east-1",
            "vol-1",
            {"size": 100, "volume_type": "gp3", "state": "in-use"},
        ),
        "azure": (
            "network",
            "public_address",
            "network:public_addresses",
            "westeurope",
            "ip1",
            {"sku": "Standard", "allocation": "Static"},
        ),
        "gcp": (
            "compute",
            "disk",
            "compute:disks",
            "us-central1",
            "d1",
            {"size_gb": 100, "type": "pd-ssd"},
        ),
    }[cloud]
    reads = {
        "aws": [
            "ec2:instances",
            "ec2:volumes",
            "rds:db_instances",
            "ec2:nat_gateways",
            "ec2:addresses",
            "elbv2:load_balancers",
            "elb:load_balancers",
        ],
        "azure": ["compute:virtual_machines", "compute:disks", "network:public_addresses"],
        "gcp": ["compute:instances", "compute:disks", "compute:addresses"],
    }[cloud]
    where = region if cloud == "aws" else "all"
    key = f"{cloud}:{account}:{region if cloud == 'aws' else 'all'}:{service}:{kind}:{aws_id}"
    record = {
        "key": key,
        "service": service,
        "resource_type": kind,
        "aws_id": aws_id,
        "region": region,
        "name": aws_id,
        "read": read,
        "attributes": attributes,
    }
    body = {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": at.isoformat(),
        "account_hash": account,
        "account_last4": "0000",
        "region": where,
        "coverage": {r: "failed" if gap and r == read else "complete" for r in reads},
        "resources": [] if gap else [record],
        "not_checked": [],
        "findings": [],
    }
    return body if cloud == "aws" else {**body, "cloud": cloud}


def test_E_06_money_has_one_total_with_the_part_of_each_cloud_and_says_at_least(api, site):
    _, token = api.user("Mo Money")
    pid = api.project(token, "money")
    base = f"/v1/projects/{pid}"
    now = datetime.now(UTC).replace(microsecond=0)
    first = now.replace(hour=0, minute=0, second=0) - timedelta(days=1)
    at = [first + timedelta(hours=4 * n) for n in range(13) if first + timedelta(hours=4 * n) < now]
    at.append(now - timedelta(seconds=30))
    for cloud in ("aws", "azure", "gcp"):
        for moment in at:
            _ok(api(token, "POST", f"{base}/snapshots", _priced(cloud, moment)))
    money = _ok(api(token, "GET", f"{base}/money"))
    today = money["today"]
    # By hand: 100 GiB gp3 at 0.08; one address at 0.005 an hour; 100 GiB pd-ssd at 0.17.
    assert (today["monthly_usd"], today["at_least"]) == ("28.65", False), today
    parts = {c: (p["monthly_usd"], p["at_least"]) for c, p in today["clouds"].items()}
    assert parts == {"aws": ("8.00", False), "azure": ("3.65", False), "gcp": ("17.00", False)}
    day = money["days"]["days"][0]
    assert (day["day"], day["cost_usd"], day["at_least"]) == (
        first.date().isoformat(),
        "0.94",
        False,
    )
    parts = {c: (p["cost_usd"], p["at_least"]) for c, p in day["clouds"].items()}
    assert parts == {"aws": ("0.26", False), "azure": ("0.12", False), "gcp": ("0.56", False)}
    month = money["forecast"]
    start = now.replace(day=1, hour=0, minute=0, second=0)
    hours = (at[-1] - max(start, first)).total_seconds() / 3600
    by_hand = {"aws": 8 / 730, "azure": 0.005, "gcp": 17 / 730}
    for cloud, hourly in by_hand.items():
        assert abs(float(month["clouds"][cloud]["measured_usd"]) - hourly * hours) <= 0.01, month
    assert abs(float(month["measured_usd"]) - sum(by_hand.values()) * hours) <= 0.02, month

    # Azure cannot be read any more: its part and the total say "at least", the others do not.
    _ok(api(token, "POST", f"{base}/snapshots", _priced("azure", now, failed=True)))
    money = _ok(api(token, "GET", f"{base}/money"))
    today = money["today"]
    assert today["monthly_label"] == "at least $25.00/month" and today["at_least"], today
    flags = {c: p["at_least"] for c, p in today["clouds"].items()}
    assert flags == {"aws": False, "azure": True, "gcp": False}, today["clouds"]
    assert today["clouds"]["azure"]["monthly_usd"] == "0.00" and month["clouds"], today
    page = site()
    _enter(page, token)
    _open(page, "Spending")
    page.get_by_role("heading", name="Today").wait_for()
    told = _text(page)
    assert "AWS: $8.00 a month" in told and "Azure: at least $0.00 a month" in told, told
    assert "Google Cloud: $17.00 a month" in told and "at least $25.00/month" in told, told


def test_E_07_one_table_says_which_checks_exist_for_which_cloud(
    api, csx, site, server, monkeypatch, tmp_path
):
    status, told = csx("guardian", "--checks")
    assert status == 0, told
    rows = {}
    for line in told.splitlines()[2:]:
        cells = [c.strip() for c in line.split("|")]
        if len(cells) == 4:
            rows[cells[0]] = tuple(cells[1:])
    # Written by hand from what each cloud's checks look at.
    assert rows["SSH open to the internet"] == ("yes", "yes", "yes"), told
    assert rows["Storage is not closed to the public"] == ("yes", "yes", "yes"), told
    assert rows["A disk that no server uses"] == ("yes", "missing", "missing"), told
    assert rows["Database takes connections without TLS"] == ("missing", "missing", "yes"), told
    assert rows["Database open to every Azure customer"] == ("missing", "yes", "missing"), told
    assert rows["Outside people hold full control"] == ("missing", "yes", "yes"), told

    path, azure, _google = _three(tmp_path, server, monkeypatch)
    storage = [p for p in azure.answers if p.endswith("/storageAccounts")]
    azure.answers[storage[0]] = (403, {}, {"error": {"code": "AuthorizationFailed"}})
    out = tmp_path / "set"
    csx("scan", "--fake", "--connections", path, "--out", out)
    _, parts = _entries(out)
    _, token = api.user("Gus Guardian")
    base = f"/v1/projects/{api.project(token, 'guardian')}"
    for name in ("shop-azure", "shop-google"):
        body = json.loads((out / parts[name]["snapshot_file"]).read_text(encoding="utf-8"))
        _ok(api(token, "POST", f"{base}/snapshots", body))
    got = _ok(api(token, "GET", f"{base}/guardian"))
    table = {r["title"]: (r["aws"], r["azure"], r["gcp"]) for r in got["checks"]}
    assert table == {k: tuple(v == "yes" for v in cells) for k, cells in rows.items()}
    said = got["not_checked"]
    # A check that does not exist is said, and so is one whose read failed: neither is clean.
    assert "WASTE_UNATTACHED_VOLUME: there is no check for Azure" in said, said
    assert "WASTE_UNATTACHED_VOLUME: there is no check for Google Cloud" in said, said
    failed = "STORAGE_PUBLIC_ACCESS_ALLOWED: incomplete reads: storage:accounts"
    assert failed in said, said
    assert not [s for s in said if s.startswith("SSH_OPEN_TO_INTERNET: there is no")], said
    # What the scans found is in the table too: no check is hidden from it.
    for item in got["findings"]:
        assert item["check_id"] and item["title"], item
    page = site()
    _enter(page, token)
    _open(page, "Guardian")
    page.get_by_role("heading", name="Which checks exist").wait_for()
    cells = page.locator("main table tbody tr", has_text="A disk that no server uses")
    assert cells.inner_text().split("\t") == [
        "A disk that no server uses",
        "yes",
        "missing",
        "missing",
    ]


_AZURE_CODE = """
resource "azurerm_network_security_group" "web" {
  name                = "web"
  location            = "westeurope"
  resource_group_name = "shop"

  security_rule {
    name                       = "ssh"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_storage_account" "files" {
  name                            = "shopfiles"
  resource_group_name             = "shop"
  location                        = "westeurope"
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = true
}

resource "azurerm_mssql_server" "data" {
  name                = "shopdata"
  resource_group_name = "shop"
  location            = "westeurope"
  version             = "12.0"
}
"""

_GOOGLE_CODE = """
resource "google_compute_network" "net" {
  name = "shop"
}

resource "google_compute_firewall" "ssh" {
  name          = "ssh"
  network       = google_compute_network.net.name
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_storage_bucket" "files" {
  name     = "shop-files"
  location = "EU"
}
"""


def test_E_08_open_ports_and_public_storage_get_a_checked_repair_the_rest_a_person(
    csx, monkeypatch, tmp_path
):
    monkeypatch.setenv("CSX_REPO_PRIVATE", "true")
    clouds = {
        "azure": (
            _AZURE_CODE,
            [
                ("SSH_OPEN_TO_INTERNET", "azurerm_network_security_group.web"),
                ("STORAGE_PUBLIC_ACCESS_ALLOWED", "azurerm_storage_account.files"),
                ("DATABASE_OPEN_TO_INTERNET", "azurerm_mssql_server.data"),
            ],
        ),
        "google": (
            _GOOGLE_CODE,
            [
                ("SSH_OPEN_TO_INTERNET", "google_compute_firewall.ssh"),
                ("BUCKET_OPEN_TO_EVERYBODY", "google_storage_bucket.files"),
                ("DATABASE_WITHOUT_TLS", "google_sql_database_instance.data"),
            ],
        ),
    }
    # Written by hand: the only lines that a repair may change, and what they become.
    expected = {
        "azure": {
            'source_address_prefix      = "*"': 'source_address_prefix      = "10.0.0.0/8"',
            "allow_nested_items_to_be_public = true": "allow_nested_items_to_be_public = false",
        },
        "google": {
            'source_ranges = ["0.0.0.0/0"]': 'source_ranges = ["10.0.0.0/8"]',
            'location = "EU"': 'public_access_prevention = "enforced"',
        },
    }
    for cloud, (code, findings) in clouds.items():
        folder = tmp_path / cloud / "code"
        folder.mkdir(parents=True)
        (folder / "main.tf").write_text(code, encoding="utf-8", newline="\n")
        entries = [
            {"address": a, "type": t, "severity": "High", "file": "main.tf", "line": 1}
            for t, a in findings
        ]
        doc = {
            "schema": "cloudspartanx-findings-1",
            "is_private": True,
            "not_checked_count": 0,
            "findings": entries,
        }
        listed = tmp_path / cloud / "findings.json"
        listed.write_text(json.dumps(doc), encoding="utf-8")
        out = tmp_path / cloud / "out"
        status, told = csx(
            "fix-findings",
            "--findings",
            listed,
            "--code",
            folder,
            "--dry-run",
            "--allowed-range",
            "10.0.0.0/8",
            "--out",
            out,
            "--repo-root",
            tmp_path / cloud,
        )
        assert status == 0, told
        assert "Pull requests opened: 2" in told and "Failed" not in told, told
        third = findings[2]
        assert f"Plan for a person (no pull request): {third[0]} on {third[1]}" in told, told
        added, removed, bodies = [], [], []
        for change in sorted(out.iterdir()):
            lines = (change / "patch.diff").read_text(encoding="utf-8").splitlines()
            added += [x[1:].strip() for x in lines if x.startswith("+") and x[:3] != "+++"]
            removed += [x[1:].strip() for x in lines if x.startswith("-") and x[:3] != "---"]
            bodies.append((change / "pr_body.md").read_text(encoding="utf-8"))
        assert sorted(added) == sorted(expected[cloud].values()), added
        gone = [old for old in expected[cloud] if old != 'location = "EU"']
        assert sorted(removed) == sorted(gone), removed
        assert all("Check result: **PASS**" in b for b in bodies), bodies
        assert (folder / "main.tf").read_text(encoding="utf-8") == code

    # The checker itself: the safe way passes, and the way back or a narrowed deny does not.
    nsg = clouds["azure"][0]
    safe = nsg.replace(
        'source_address_prefix      = "*"', 'source_address_prefix      = "10.0.0.0/8"'
    )
    deny = nsg.replace('"Allow"', '"Deny"')
    # A comment that says Allow does not make a deny rule one that lets in.
    noted = deny.replace('"Deny"\n', '"Deny"\n    # was: access = "Allow"\n')
    assert noted != deny
    cases = {
        "noted-deny": (noted, noted.replace('prefix      = "*"', 'prefix      = "10.0.0.0/8"'), 2),
        "narrowed": (nsg, safe, 0),
        "widened": (safe, nsg, 1),
        "narrowed-deny": (deny, deny.replace('prefix      = "*"', 'prefix      = "10.0.0.0/8"'), 2),
    }
    for name, (old, new, wanted) in cases.items():
        for side, text in (("old", old), ("new", new)):
            (tmp_path / name / side).mkdir(parents=True)
            (tmp_path / name / side / "main.tf").write_text(text, encoding="utf-8")
        status, told = csx(
            "check", "--old", tmp_path / name / "old", "--new", tmp_path / name / "new"
        )
        assert status == wanted, (name, told)


def _state(path, entries):
    resources = [
        {
            "mode": "managed",
            "type": kind,
            "name": name,
            "instances": [{"attributes": {"id": found, "admin_password": "kept-nowhere-1"}}],
        }
        for kind, name, found in entries
    ]
    path.write_text(json.dumps({"version": 4, "resources": resources}), encoding="utf-8")


def test_E_09_azure_and_google_are_matched_with_the_code_through_the_state_file(
    csx, server, monkeypatch, tmp_path
):
    path, _azure, _google = _three(tmp_path, server, monkeypatch)
    out = tmp_path / "set"
    csx("scan", "--fake", "--connections", path, "--out", out)
    _, parts = _entries(out)
    top = f"/subscriptions/{SUB}/resourceGroups/Web/providers"
    nsg = f"{top}/Microsoft.Network/networkSecurityGroups/front"
    elsewhere = f"{top}/Microsoft.Compute/virtualMachines/vm1".replace(SUB, "0" * 36)
    zone = f"projects/{PROJECT}/zones/europe-west1-b"
    cases = {
        "shop-azure": (
            [
                ("azurerm_network_security_group", "front", nsg),
                # The same names in another subscription are another resource.
                ("azurerm_linux_virtual_machine", "other", elsewhere),
            ],
            # Written by hand: (name of the resource, state of the match, address, file and line)
            [
                ("front", "in_code", "azurerm_network_security_group.front", "main.tf:1"),
                ("vm1", "not in the code", "", ""),
            ],
        ),
        "shop-google": (
            [
                ("google_compute_instance", "web", f"{zone}/instances/web-1"),
                ("google_storage_bucket", "files", "shop-files"),
                (
                    "google_compute_instance",
                    "other",
                    "projects/another-project/zones/us-central1-a/instances/job-1",
                ),
            ],
            [
                ("web-1", "in_code", "google_compute_instance.web", "main.tf:1"),
                ("shop-files", "in_code", "google_storage_bucket.files", "main.tf:4"),
                ("job-1", "not in the code", "", ""),
            ],
        ),
    }
    for name, (entries, expected) in cases.items():
        code = tmp_path / name
        code.mkdir()
        text = "".join(f'resource "{k}" "{n}" {{\n  name = "x"\n}}\n' for k, n, _ in entries)
        (code / "main.tf").write_text(text, encoding="utf-8", newline="\n")
        _state(tmp_path / f"{name}.tfstate", entries)
        snapshot = out / parts[name]["snapshot_file"]
        records = json.loads(snapshot.read_text(encoding="utf-8"))["resources"]
        for called, status, address, place in expected:
            # A disk can have the name of its server: the kind tells them apart.
            key = next(
                r["key"] for r in records if r["name"] == called and r["resource_type"] != "disk"
            )
            code_status, told = csx(
                "impact",
                "--snapshot",
                snapshot,
                "--resource",
                key,
                "--state",
                tmp_path / f"{name}.tfstate",
                "--code",
                code,
                "--json",
            )
            assert code_status == 0, told
            row = next(r for r in json.loads(told)["code"] if r["key"] == key)
            assert (row["status"], row["address"], row["detail"]) == (status, address, place), row
            assert "kept-nowhere-1" not in told and SUB not in told, told


def test_E_10_watch_over_three_clouds_gives_the_hand_written_messages_for_a_day(
    csx, server, monkeypatch, tmp_path
):
    from urllib.parse import urlsplit

    import boto3
    from moto import mock_aws

    from cloudspartanx import azure_client, clock, gcp_client

    azure, google = server(), server()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", azure.url)
    monkeypatch.setenv("CSX_GCP_SIMULATE", google.url)
    monkeypatch.setenv("CSX_TEST_EXTERNAL", "made-up-external-id")
    path = tmp_path / "connections.toml"
    path.write_text(
        f'[[connections]]\nname = "shop-aws"\nrole_arn = "arn:aws:iam::{AWS_ACCOUNT}:role/csx"\n'
        'external_id_env = "CSX_TEST_EXTERNAL"\nregions = ["us-east-1"]\n\n'
        f'[[connections]]\nname = "shop-azure"\ncloud = "azure"\nsubscription = "{SUB}"\n\n'
        f'[[connections]]\nname = "shop-google"\ncloud = "gcp"\nproject = "{PROJECT}"\n',
        encoding="utf-8",
    )
    top = f"/subscriptions/{SUB}/resourceGroups/web/providers"
    nsg = f"{top}/Microsoft.Network/networkSecurityGroups/front"
    files = f"{top}/Microsoft.Storage/storageAccounts/shopfiles"
    base = f"https://www.googleapis.com/compute/v1/projects/{PROJECT}"

    def azure_says(read, *items):
        spot = f"/subscriptions/{SUB}{azure_client.READS[read].path}"
        azure.answers[spot] = (200, {}, {"value": list(items)})

    def group(opened):
        rule = {
            "id": f"{nsg}/securityRules/ssh",
            "name": "ssh",
            "properties": {
                "direction": "Inbound",
                "access": "Allow",
                "priority": 100,
                "protocol": "Tcp",
                "sourceAddressPrefix": "*",
                "sourcePortRange": "*",
                "destinationAddressPrefix": "*",
                "destinationPortRange": "22",
            },
        }
        inner = {"securityRules": [rule] if opened else [], "defaultSecurityRules": []}
        azure_says("network:security_groups", {"id": nsg, "name": "front", "properties": inner})

    def storage(public):
        of = {
            "supportsHttpsTrafficOnly": True,
            "allowBlobPublicAccess": public,
            "publicNetworkAccess": "Enabled",
            "networkAcls": {"defaultAction": "Allow"},
        }
        item = {"id": files, "name": "shopfiles", "properties": of, "location": "westeurope"}
        azure_says("storage:accounts", item)

    def google_says(read, body, **names):
        google.answers[urlsplit(gcp_client.url_of(read, PROJECT, **names)).path] = (200, {}, body)

    def firewall(opened):
        wall = {
            "name": "ssh",
            "network": f"{base}/global/networks/main",
            "direction": "INGRESS",
            "priority": 1000,
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
        }
        google_says("compute:firewalls", {"items": [wall] if opened else []})

    def bucket(public):
        rights = [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]
        one = {"name": "shop-files", "location": "EU", "iamConfiguration": {}, "acl": []}
        google_says("storage:buckets", {"items": [one]})
        google_says(
            "storage:bucket_rights", {"bindings": rights if public else []}, bucket="shop-files"
        )

    time = [datetime.now(UTC).replace(microsecond=0)]
    start = time[0]
    monkeypatch.setattr(clock, "utc_now", lambda: time[0])
    group(False)
    storage(False)
    firewall(False)
    bucket(False)
    messages = []
    with mock_aws():
        sts = boto3.client("sts", region_name="us-east-1")
        role = sts.assume_role(
            RoleArn=f"arn:aws:iam::{AWS_ACCOUNT}:role/csx", RoleSessionName="test"
        )["Credentials"]
        ec2 = boto3.client(
            "ec2",
            region_name="us-east-1",
            aws_access_key_id=role["AccessKeyId"],
            aws_secret_access_key=role["SecretAccessKey"],
            aws_session_token=role["SessionToken"],
        )
        sg = ec2.create_security_group(GroupName="front", Description="front")["GroupId"]
        ssh = {
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }
        rules = tmp_path / "rules.json"
        status, told = csx(
            "guard", "explain", "--rule", "port 22 must not be open to the internet", "--out", rules
        )
        assert status == 0, told
        changes = {
            8: lambda: ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ssh]),
            16: lambda: firewall(True),
            24: lambda: group(True),
            32: lambda: storage(True),
            40: lambda: bucket(True),
            # Azure refuses one read for eight rounds: nothing is solved by that.
            48: lambda: azure.answers.update(
                {
                    f"/subscriptions/{SUB}{azure_client.READS['network:security_groups'].path}": (
                        403,
                        {},
                        {"error": {"code": "AuthorizationFailed"}},
                    )
                }
            ),
            56: lambda: group(True),
            64: lambda: ec2.revoke_security_group_ingress(GroupId=sg, IpPermissions=[ssh]),
            72: lambda: (group(False), storage(False)),
            80: lambda: (firewall(False), bucket(False)),
        }
        for number in range(96):
            time[0] = start + timedelta(minutes=15 * number)
            if number in changes:
                changes[number]()
            status, told = csx(
                "watch",
                "--once",
                "--fake",
                "--connections",
                path,
                "--rules",
                rules,
                "--data",
                tmp_path / "d",
            )
            assert status in (0, 2), told
            for line in told.splitlines():
                if not line.startswith("Message: "):
                    continue
                subject, body = line.removeprefix("Message: ").split(" | ", 1)
                if "guard cannot see" in subject or "guard sees again" in subject:
                    messages.append((number, subject.removeprefix("CloudSpartanX: ")))
                    continue
                word, rule = subject.removeprefix("CloudSpartanX ").split(": ", 1)
                rule = rule if rule.isupper() else "the port rule"
                kind = body.split(" (...")[0]
                messages.append((number, word, rule, kind, body.rsplit(" (", 1)[1].rstrip(")")))

    aws = f"account ...{AWS_ACCOUNT[-4:]}, us-east-1"
    az, gc = "Azure, account ...5555", "Google Cloud, connection shop-google"
    port = "the port rule"
    public, everybody = "STORAGE_PUBLIC_ACCESS_ALLOWED", "BUCKET_OPEN_TO_EVERYBODY"
    # Written by hand from the day above.
    assert sorted(messages) == sorted(
        [
            (8, "alert", port, "security group", aws),
            (16, "alert", port, "firewall rule", gc),
            (24, "alert", port, "security group", az),
            (32, "alert", public, "storage account", az),
            (40, "alert", everybody, "bucket", gc),
            (50, f"guard cannot see: {az}"),
            (56, f"guard sees again: {az}"),
            (64, "solved", port, "security group", aws),
            (72, "solved", port, "security group", az),
            (72, "solved", public, "storage account", az),
            (80, "solved", port, "firewall rule", gc),
            (80, "solved", everybody, "bucket", gc),
        ]
    ), sorted(messages)
