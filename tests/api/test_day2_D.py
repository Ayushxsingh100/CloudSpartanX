"""Second day, phase D: read Google Cloud. No real Google Cloud was used: answers are made up."""

import json
import re
from urllib.parse import urlsplit

import pytest
from test_day2_C import _Azure

from cloudspartanx import azure_client, cloud_guard, gcp_client

PROJECT = "shop-web-1"
SUB = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def server():
    made = []

    def make():
        made.append(_Azure())  # a local server that remembers every request
        return made[-1]

    yield make
    for one in made:
        one.server.shutdown()


def _attacks(good, own, other):
    """The same attacks for both clouds. ``own`` is the id in ``good``, ``other`` another one."""
    host = good.split("/")[2]
    plain = good.split("?")[0]
    query = "&" if "?" in good else "?"
    return [
        ("POST", good),
        ("PUT", good),
        ("DELETE", good),
        ("PATCH", good),
        ("GET", good.replace("https://", "http://")),
        ("GET", good.replace(host, host + ".evil.test")),
        ("GET", good.replace(host, "user@evil.test")),
        ("GET", good.replace(host, host + "@evil.test")),
        ("GET", good.replace(host, host + ":444")),
        ("GET", good.replace(own, other)),  # an account nobody asked for
        ("GET", plain + "/../secrets"),
        ("GET", plain + "/%2e%2e/secrets"),
        ("GET", plain + "%2F..%2Fsecrets"),
        ("GET", plain + ";x=1"),
        ("GET", good + query + "%24httpMethod=DELETE"),
        ("GET", good + query + "$httpMethod=POST"),
        ("GET", good + query + "_method=DELETE"),
        ("GET", good + query + "access_token=x"),
    ]


def test_D_01_google_gets_only_listed_reads_and_shares_the_guard_of_azure(csx, server):
    status, told = csx("gcp", "reads")
    assert status == 0 and "Only GET, only to" in told, told
    for host in ("compute", "storage", "sqladmin", "iam", "cloudasset"):
        assert f"https://{host}.googleapis.com" in told, host
    assert not re.search(r"secretmanager|cloudkms|/keys|\bsecrets\b|signBlob|serialPort", told)

    fake, other = server(), server()
    google = gcp_client.GcpClient(PROJECT, token=lambda: "g0", simulate=fake.url)
    azure = azure_client.AzureClient(SUB, token=lambda: "a0", simulate=fake.url)
    compute = f"https://compute.googleapis.com/compute/v1/projects/{PROJECT}"
    pairs = [
        (google, gcp_client.url_of("compute:firewalls", PROJECT), PROJECT, "shop-web-2"),
        (azure, azure_client.url_of("network:security_groups", SUB), SUB, SUB.replace("1", "9")),
    ]
    for client, good, own, wrong in pairs:
        for method, url in _attacks(good, own, wrong):
            with pytest.raises(cloud_guard.RefusedError):
                client.send(method, url)
    # What reads a secret, a key, the inside of a bucket or a console is not in the list.
    for url in (
        f"https://secretmanager.googleapis.com/v1/projects/{PROJECT}/secrets",
        f"https://iam.googleapis.com/v1/projects/{PROJECT}/serviceAccounts/a/keys",
        f"https://cloudkms.googleapis.com/v1/projects/{PROJECT}/locations",
        "https://storage.googleapis.com/storage/v1/b/my-bucket/o",
        f"https://storage.googleapis.com/storage/v1/b?project={PROJECT}&project=shop-web-2",
        "https://storage.googleapis.com/storage/v1/b",
        f"https://sqladmin.googleapis.com/v1/projects/{PROJECT}/instances/db/users",
        f"{compute}/zones/us-east1-b/instances/s/serialPort",
        f"https://cloudasset.googleapis.com/v1/projects/{PROJECT}:exportAssets",
        f"https://cloudresourcemanager.googleapis.com/v1/projects/{PROJECT}:getIamPolicy",
    ):
        with pytest.raises(gcp_client.GcpRefusedError):
            google.send("GET", url)
    assert fake.seen == [], "a refused request was sent"

    # The good reads go out, with the token, and a redirect is never followed.
    path = f"/compute/v1/projects/{PROJECT}/global/firewalls"
    fake.answers[path] = [
        (200, {}, {"items": [{"name": "a"}], "nextPageToken": "t/2+"}),
        (200, {}, {}),
    ]
    pages = list(google.pages("compute:firewalls"))
    assert [p.get("items") for p in pages] == [[{"name": "a"}], None], pages
    assert [(m, a) for m, _, a in fake.seen] == [("GET", "Bearer g0")] * 2
    assert fake.seen[1][1] == path + "?pageToken=t%2F2%2B", fake.seen
    for code in (301, 302, 307):
        fake.answers[path] = (code, {"Location": other.url + "/x"}, {})
        with pytest.raises(gcp_client.GcpError):
            list(google.pages("compute:firewalls"))
    # Pages that never end are given up, and a wrong project or address is refused at once.
    fake.answers[path] = (200, {}, {"nextPageToken": "again"})
    with pytest.raises(gcp_client.GcpError):
        list(google.pages("compute:firewalls"))
    assert other.seen == [], "something was sent to another address"
    for name in ("Shop", "a/b", "..", "shop-web-1?x", "ab"):
        with pytest.raises(gcp_client.GcpRefusedError):
            gcp_client.GcpClient(name, token=lambda: "t")
    for address in ("https://evil.test", "http://10.0.0.5:80", "http://127.0.0.1.evil.test"):
        with pytest.raises(gcp_client.GcpRefusedError):
            gcp_client.GcpClient(PROJECT, token=lambda: "t", simulate=address)


RIGHTS = [  # written by hand: one right for each read of the list
    "cloudasset.assets.searchAllIamPolicies",
    "cloudsql.instances.list",
    "compute.addresses.list",
    "compute.disks.list",
    "compute.firewalls.list",
    "compute.instances.getEffectiveFirewalls",
    "compute.instances.list",
    "compute.networks.list",
    "compute.subnetworks.list",
    "iam.serviceAccounts.list",
    "storage.buckets.getIamPolicy",
    "storage.buckets.list",
]


def _path(read, **names):
    return urlsplit(gcp_client.url_of(read, PROJECT, **names)).path


def _said(told):
    return dict(re.findall(r"^  (\w+:\w+) +(.+)$", told, re.M))


def test_D_02_the_role_the_check_of_each_read_and_no_key_files(csx, server, monkeypatch, tmp_path):
    status, told = csx("gcp", "connect", "template")
    assert status == 0, told
    role = json.loads(told[told.index("{") : told.rindex("}") + 1])
    assert sorted(role["includedPermissions"]) == RIGHTS, role
    for step in ("gcloud services enable", "gcloud iam roles create", "add-iam-policy-binding"):
        assert step in told, step

    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    denied = {"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "x@y.test"}}
    off = {"error": {"code": 403, "details": [{"reason": "SERVICE_DISABLED"}]}}
    fake.answers[_path("compute:instances")] = (
        200,
        {},
        {"items": {"zones/europe-west1-b": {"instances": [{"name": "web-1"}]}}},
    )
    one = _path("compute:effective_firewalls", zone="europe-west1-b", instance="web-1")
    fake.answers[one] = (200, {}, {})
    fake.answers[_path("compute:disks")] = (403, {}, denied)
    fake.answers[_path("sql:instances")] = (403, {}, off)
    status, told = csx("gcp", "connect", "check", "--project", PROJECT)
    said = _said(told)
    assert status == 2 and len(said) == 12, told
    assert said["compute:disks"] == "refused" and said["sql:instances"] == "off", said
    assert said["compute:instances"] == said["compute:effective_firewalls"] == "ok", said
    # No bucket was listed, so the rights of a bucket could not be tried: that is not "ok".
    assert said["storage:bucket_rights"].startswith("not tried"), said
    assert "Simulated Google Cloud" in told and "x@y.test" not in told, told
    assert all(method == "GET" and who == "Bearer simulated" for method, _, who in fake.seen)
    status, told = csx("gcp", "connect", "check", "--project", "Not A Project")
    assert status != 0 and "Next:" in told and "Traceback" not in told, told
    fake.answers.clear()

    # A key file is refused before anything is sent: named by the variable, or left where the
    # Google command line keeps its sign-in.
    monkeypatch.delenv("CSX_GCP_SIMULATE")
    key = {"type": "service_account", "private_" + "key": "made up", "client_email": "a@b.test"}
    path = tmp_path / "key.json"
    path.write_text(json.dumps(key), encoding="utf-8")
    config = tmp_path / "gcloud"
    config.mkdir()
    (config / "application_default_credentials.json").write_text(json.dumps(key), "utf-8")
    monkeypatch.setenv("CLOUDSDK_CONFIG", str(config))
    for named in (str(path), ""):
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", named)
        status, told = csx("gcp", "connect", "check", "--project", PROJECT)
        assert status == 3 and "key file" in told and "Next:" in told, told
        assert "made up" not in told and "a@b.test" not in told, told
    # A short sign-in is taken. Nothing is asked of Google until the first read.
    short = {"type": "authorized_user", "client_id": "i", "client_secret": "s"}
    path.write_text(json.dumps({**short, "refresh_" + "token": "r"}), encoding="utf-8")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))
    assert gcp_client.client_for(PROJECT).project == PROJECT
