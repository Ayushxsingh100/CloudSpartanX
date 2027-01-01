"""Second day, phase D: read Google Cloud. No real Google Cloud was used: answers are made up."""

import re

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
