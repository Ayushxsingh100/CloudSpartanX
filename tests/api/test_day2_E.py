"""Second day, phase E: all clouds in one place. No real cloud was used: answers are made up."""

import json

import pytest
from test_day2_C import SUB, _Azure
from test_day2_C import _estate as _azure_estate
from test_day2_D import PROJECT
from test_day2_D import _estate as _google_estate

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
