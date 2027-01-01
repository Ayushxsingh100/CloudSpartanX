"""Second day, phase E: all clouds in one place. No real cloud was used: answers are made up."""

import json

import pytest
from test_day2_C import SUB, _aws_snapshot, _Azure
from test_day2_C import _estate as _azure_estate
from test_day2_D import PROJECT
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
