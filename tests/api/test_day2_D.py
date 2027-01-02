"""Second day, phase D: read Google Cloud. No real Google Cloud was used: answers are made up."""

import json
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from test_day2_C import _Azure

from cloudspartanx import azure_client, cloud_guard, gcp_check, gcp_client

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


NUMBER = "4" * 12  # a made-up project number
PERSON = "pat.person@" + "gmail.com"
ROBOT = f"{NUMBER}-compute@developer.gserviceaccount.com"
BASE = f"https://www.googleapis.com/compute/v1/projects/{PROJECT}"
ZONE, FAR = "europe-west1-b", "us-central1-a"


def _ok(answer, status=(200, 201)):
    code, body = answer
    assert code in status, (code, body)
    return body


def _say(fake, read, body, **names):
    fake.answers[_path(read, **names)] = (200, {}, body)


def _zoned(fake, read, inside, **scopes):
    items = {k.replace("__", "/").replace("_", "-"): {inside: v} for k, v in scopes.items()}
    _say(fake, read, {"items": items})


def _fw(name, ports, ranges=("0.0.0.0/0",), **more):
    return {
        "name": name,
        "network": f"{BASE}/global/networks/main",
        "direction": "INGRESS",
        "priority": 1000,
        "sourceRanges": list(ranges),
        "allowed": [{"IPProtocol": "tcp", "ports": ports}],
        **more,
    }


def _vm(name, zone=ZONE, public="203.0.113.9", tags=("web",), **more):
    card = {
        "name": "nic0",
        "network": f"{BASE}/global/networks/main",
        "subnetwork": f"{BASE}/regions/europe-west1/subnetworks/a",
        "networkIP": "10.0.1.4",
        "accessConfigs": [{"natIP": public}] if public else [],
    }
    return {
        "name": name,
        "machineType": f"{BASE}/zones/{zone}/machineTypes/e2-medium",
        "status": "RUNNING",
        "tags": {"items": list(tags)},
        "labels": {"Owner": "ana", "note": "x"},
        "serviceAccounts": [{"email": ROBOT, "scopes": ["https://www.googleapis.com/auth/x"]}],
        "networkInterfaces": [card],
        "disks": [{"source": f"{BASE}/zones/{zone}/disks/{name}"}],
        **more,
    }


def _binding(role, *members):
    return {"role": role, "members": list(members)}


def _rights(fake, *bindings, **more):
    resource = f"//cloudresourcemanager.googleapis.com/projects/{PROJECT}"
    result = {"resource": resource, "project": f"projects/{NUMBER}", **more}
    _say(fake, "project:rights", {"results": [{**result, "policy": {"bindings": list(bindings)}}]})


def _estate(fake):
    """A small made-up estate, in the form Google answers."""
    _say(fake, "compute:networks", {"items": [{"name": "main", "autoCreateSubnetworks": False}]})
    subnet = {"name": "a", "network": f"{BASE}/global/networks/main", "ipCidrRange": "10.0.1.0/24"}
    _zoned(fake, "compute:subnetworks", "subnetworks", regions__europe_west1=[subnet])
    # Firewall rules come on two pages.
    path = _path("compute:firewalls")
    fake.answers[path] = [
        (200, {}, {"items": [_fw("admin", ["22", "3389"])], "nextPageToken": "two"}),
        (200, {}, {"items": [_fw("inside", ["5432"], ("10.0.0.0/8",))]}),
    ]
    _zoned(
        fake,
        "compute:instances",
        "instances",
        zones__europe_west1_b=[_vm("web-1")],
        zones__us_central1_a=[_vm("job-1", FAR, public=None)],
    )
    for zone, name in ((ZONE, "web-1"), (FAR, "job-1")):
        _say(fake, "compute:effective_firewalls", {}, zone=zone, instance=name)
    _zoned(
        fake,
        "compute:disks",
        "disks",
        zones__europe_west1_b=[
            {"name": "web-1", "sizeGb": "30", "type": f"{BASE}/zones/{ZONE}/diskTypes/pd-ssd"}
        ],
        zones__us_central1_a=[{"name": "spare", "sizeGb": "512"}],
    )
    address = {"name": "front", "address": "203.0.113.9", "status": "IN_USE"}
    _zoned(fake, "compute:addresses", "addresses", regions__europe_west1=[address])
    bucket = {"name": "shop-files", "location": "EU", "iamConfiguration": {}, "acl": []}
    _say(fake, "storage:buckets", {"items": [bucket]})
    public = {"bindings": [_binding("roles/storage.objectViewer", "allUsers")]}
    _say(fake, "storage:bucket_rights", public, bucket="shop-files")
    wide = {"authorizedNetworks": [{"value": "0.0.0.0/0"}], "ipv4Enabled": True}
    wide["sslMode"] = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    database = {"name": "orders", "databaseVersion": "POSTGRES_16", "region": "europe-west1"}
    _say(fake, "sql:instances", {"items": [{**database, "settings": {"ipConfiguration": wide}}]})
    _say(fake, "iam:service_accounts", {"accounts": [{"email": ROBOT}]})
    _rights(
        fake,
        _binding("roles/editor", f"serviceAccount:{ROBOT}"),
        _binding("roles/owner", f"user:{PERSON}"),
    )


def _scan(csx, tmp_path, *more):
    out = tmp_path / "gcp.json"
    status, told = csx("scan", "--gcp", "--project", PROJECT, "--snapshot-out", out, *more)
    assert out.is_file(), told
    return status, told, json.loads(out.read_text(encoding="utf-8"))


def test_D_03_a_scan_reads_every_kind_all_pages_and_all_zones(
    api, csx, server, monkeypatch, tmp_path
):
    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    _estate(fake)
    status, told, snap = _scan(csx, tmp_path)
    assert "Simulated Google Cloud, project shop-web-1" in told, told
    assert snap["cloud"] == "gcp" and snap["account_last4"] == "eb-1" and snap["region"] == "all"
    got = sorted((f"{r['service']}:{r['resource_type']}", r["name"]) for r in snap["resources"])
    # Counted by hand from the estate.
    assert got == [
        ("compute:address", "front"),
        ("compute:disk", "spare"),
        ("compute:disk", "web-1"),
        ("compute:firewall", "admin"),
        ("compute:firewall", "inside"),
        ("compute:instance", "job-1"),
        ("compute:instance", "web-1"),
        ("compute:network", "main"),
        ("compute:subnetwork", "a"),
        ("iam:service_account", "default compute account"),
        ("project:binding", "roles/editor"),
        ("project:binding", "roles/owner"),
        ("sql:instance", "orders"),
        ("storage:bucket", "shop-files"),
    ], got
    by = {r["aws_id"]: r["attributes"] for r in snap["resources"]}
    web = by[f"zones/{ZONE}/instances/web-1"]
    assert web["network_ids"] == ["global/networks/main"] and web["tags"] == ["web"], web
    assert web["public_addresses"] == ["203.0.113.9"] and web["machine_type"] == "e2-medium"
    assert by[f"zones/{FAR}/disks/spare"]["size_gb"] == 512
    assert by[f"zones/{FAR}/disks/spare"]["type"] is None, "not told, not guessed"
    assert by["buckets/shop-files"]["public_roles"] == ["roles/storage.objectViewer"]
    regions = {r["name"]: r["region"] for r in snap["resources"]}
    assert regions["job-1"] == "us-central1" and regions["spare"] == "us-central1", regions
    assert regions["web-1"] == "europe-west1" and regions["a"] == "europe-west1", regions
    text = json.dumps(snap)
    for hidden in (ROBOT, PERSON, NUMBER):
        assert hidden not in text and hidden not in told, "a number or an address was written"
    assert all(method == "GET" for method, _, _ in fake.seen)
    # The server takes the file as it is.
    _, token = api.user("Gus Google")
    pid = api.project(token, "gcp")
    answer = _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", snap))
    assert answer["cloud"] == "gcp" and answer["resource_count"] == 14, answer
    status, told = csx("scan", "--gcp")
    assert status == 3 and "--project" in told, told
    status, told = csx("scan", "--gcp", "--project", PROJECT, "--out", "x", "--region", "y")
    assert status == 3 and "--region" in told, told
    status, told = csx("scan", "--fake", "--code", ".", "--project", PROJECT)
    assert status == 3 and "--gcp" in told, told


def test_D_04_each_read_and_each_zone_has_its_own_state_and_off_is_not_clean(
    api, csx, server, monkeypatch, tmp_path
):
    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    _estate(fake)
    off = {"error": {"code": 403, "errors": [{"reason": "accessNotConfigured"}]}}
    denied = {"error": {"code": 403, "status": "PERMISSION_DENIED"}}
    fake.answers[_path("sql:instances")] = (403, {}, off)
    fake.answers[_path("storage:buckets")] = (403, {}, denied)
    broken = {"code": "UNREACHABLE", "message": "not now"}
    empty = {"code": "NO_RESULTS_ON_PAGE"}
    _say(
        fake,
        "compute:instances",
        {
            "items": {
                f"zones/{ZONE}": {"instances": [_vm("web-1")]},
                f"zones/{FAR}": {"warning": broken},
                "zones/asia-south1-a": {"warning": empty},
            },
            "unreachables": ["zones/asia-east1-a"],
        },
    )
    status, told, snap = _scan(csx, tmp_path)
    assert status == 2, told
    states = snap["coverage"]
    zones = {k: v for k, v in states.items() if k.startswith("compute:instances")}
    # Written by hand: the zone that answered, the two that did not, and the whole read.
    assert zones == {
        "compute:instances": "partial",
        f"compute:instances/{ZONE}": "complete",
        f"compute:instances/{FAR}": "failed",
        "compute:instances/asia-east1-a": "failed",
    }, zones
    assert states["sql:instances"] == "off" and states["storage:buckets"] == "failed", states
    # Rights of buckets that were never listed are not "read".
    assert states["storage:bucket_rights"] == "failed", states
    assert states["compute:disks"] == states[f"compute:disks/{FAR}"] == "complete", states
    assert "sql:instances: the service is switched off" in snap["not_checked"], snap
    assert "off" in told and "sql:instances" in told.split("Missing")[1], told
    # The server keeps the word "off", and such a snapshot is not a whole one.
    _, token = api.user("Otto Off")
    pid = api.project(token, "off")
    _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", snap))
    (kept,) = _ok(api(token, "GET", f"/v1/projects/{pid}/snapshots"))["items"]
    assert kept["coverage"]["sql:instances"] == "off" and kept["is_complete"] is False, kept
    assert all(q.count("returnPartialSuccess=true") == 1 for q in _asked(fake, "aggregated"))


def _asked(fake, word):
    return [path for _, path, _ in fake.seen if word in path]


def test_D_05_many_projects_each_with_its_own_state_and_nobody_is_named(
    csx, server, monkeypatch, tmp_path
):
    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    _estate(fake)
    other = "shop-data-2"
    mate = "sam.mate@" + "example.org"
    # Two machines whose names differ only in a project number, and names that hold an address.
    one, two = f"job-{NUMBER}", "job-" + "5" * 12
    vms = [_vm(one, labels={"Owner": mate, "Project": NUMBER}), _vm(two)]
    _zoned(fake, "compute:instances", "instances", zones__europe_west1_b=vms)
    _say(fake, "iam:service_accounts", {"accounts": [{"email": f"ci@{PROJECT}.iam.test"}]})
    for path, answer in list(fake.answers.items()):  # the second project answers the same
        fake.answers[path.replace(PROJECT, other)] = answer
    refused = (403, {}, {"error": {"status": "PERMISSION_DENIED"}})
    fake.answers[_path("compute:disks").replace(PROJECT, other)] = refused
    folder = tmp_path / "out"
    asked = ("--project", PROJECT, "--project", other, "--project", PROJECT)
    status, told = csx("scan", "--gcp", *asked, "--out", folder)
    assert status == 2, told
    files = {p.name[:8]: p.read_text(encoding="utf-8") for p in folder.glob("gcp-*.json")}
    assert sorted(files) == ["gcp-eb-1", "gcp-ta-2"], files.keys()  # the last four of each id
    first, second = json.loads(files["gcp-eb-1"]), json.loads(files["gcp-ta-2"])
    assert first["account_hash"] != second["account_hash"]
    assert first["coverage"]["compute:disks"] == "complete", first["coverage"]
    assert second["coverage"]["compute:disks"] == "failed", second["coverage"]
    for text in (*files.values(), told):
        for hidden in (NUMBER, "5" * 12, mate, PERSON, ROBOT, "sam.mate", "pat.person"):
            assert hidden not in text, hidden
    names = [r["name"] for r in first["resources"] if r["read"] == "compute:instances"]
    assert len(names) == len(set(names)) == 2, "two machines became one"
    keys = [r["key"] for r in first["resources"]]
    assert len(keys) == len(set(keys)), keys


def _found(snap):
    names = {r["key"]: r["name"] for r in snap["resources"]}
    return sorted(
        (names[f["resource_key"]], f["rule"].split("_")[0], f["cause"], f["severity"])
        for f in snap["findings"]
    )


def _card(network):
    return [
        {
            "name": "nic0",
            "network": f"{BASE}/global/networks/{network}",
            "networkIP": "10.0.1.4",
            "accessConfigs": [{"natIP": "203.0.113.9"}],
        }
    ]


def test_D_06_open_ports_with_priority_denies_targets_outer_rules_and_private_servers(
    csx, server, monkeypatch, tmp_path
):
    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    _estate(fake)
    api_account = f"api@{PROJECT}.iam.test"
    deny = {"allowed": None, "denied": [{"IPProtocol": "tcp", "ports": ["22"]}]}
    rules = [
        _fw("ssh", ["22"]),
        _fw("lock", [], priority=900, targetTags=["locked"], **deny),
        _fw("mysql", ["3306"], targetTags=["db"]),
        _fw("postgres", ["5432"], targetServiceAccounts=[api_account]),
        _fw("rdp", ["3389"], priority=1500),
        _fw("no-rdp", [], priority=1500, allowed=None, denied=[{"IPProtocol": "all"}]),
        _fw("switched-off", ["6379"], disabled=True),
        _fw("office", ["1433"], ("10.0.0.0/8",)),
        _fw("nobody", ["27017"], targetTags=["gone"]),
    ]
    fake.answers[_path("compute:firewalls")] = (200, {}, {"items": rules})
    vms = [
        _vm("a-web"),
        _vm("b-locked", tags=("locked",)),
        _vm("c-db", tags=("db",)),
        _vm("d-api", serviceAccounts=[{"email": api_account}]),
        _vm("e-outer"),
        _vm("f-hidden"),
        _vm("g-private", public=None),
        _vm("h-lab", networkInterfaces=_card("lab")),
    ]
    _zoned(fake, "compute:instances", "instances", zones__europe_west1_b=vms)
    outer = {
        "firewallPolicys": [
            {
                "type": "HIERARCHY",
                "rules": [
                    {
                        "direction": "INGRESS",
                        "action": "deny",
                        "match": {
                            "srcIpRanges": ["0.0.0.0/0"],
                            "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}],
                        },
                    }
                ],
            }
        ]
    }
    for vm in vms:
        answer = {"e-outer": (200, {}, outer), "f-hidden": (403, {}, {})}.get(vm["name"])
        path = _path("compute:effective_firewalls", zone=ZONE, instance=vm["name"])
        fake.answers[path] = answer or (200, {}, {})
    out = tmp_path / "gcp.json"
    status, told = csx("scan", "--gcp", "--project", PROJECT, "--snapshot-out", out)
    snap = json.loads(out.read_text(encoding="utf-8"))
    ssh, db = "SSH", "DATABASE"
    ports = [
        (name, rule, cause, severity)
        for name, rule, cause, severity in _found(snap)
        if name not in ("orders", "shop-files", "roles/editor", "roles/owner")
    ]
    # Worked out by hand from the rules above.
    assert ports == [
        ("a-web", ssh, "port=22", "High"),
        ("c-db", db, "port=3306", "High"),
        ("c-db", ssh, "port=22", "High"),
        ("d-api", db, "port=5432", "High"),
        ("d-api", ssh, "port=22", "High"),
        ("g-private", ssh, "port=22", "Medium"),
        ("nobody", db, "port=27017", "Medium"),
    ], ports
    lines = [line for line in snap["not_checked"] if line.startswith("server ")]
    assert lines == [
        "server e-outer: port 22 could not be judged",
        "server f-hidden: ports 22, 1433, 1521, 3306, 3389, 5432, 6379, 27017 could not be judged",
    ], lines
    assert status == 2 and "SSH_OPEN_TO_INTERNET" in told, told
    # Without every firewall rule nothing is called closed.
    fake.answers[_path("compute:firewalls")] = (500, {}, {})
    _, _, snap = _scan(csx, tmp_path)
    assert not [f for f in snap["findings"] if "port=" in f["cause"]], snap["findings"]
    assert sum(line.startswith("server ") for line in snap["not_checked"]) == 8, snap["not_checked"]


def _bucket(name, **more):
    return {"name": name, "location": "EU", "iamConfiguration": {}, "acl": [], **more}


def _db(name, **ip):
    return {"name": name, "settings": {"ipConfiguration": {"ipv4Enabled": True, **ip}}}


def test_D_07_public_buckets_databases_default_accounts_and_outside_owners(
    csx, server, monkeypatch, tmp_path
):
    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    _estate(fake)
    enforced = {"iamConfiguration": {"publicAccessPrevention": "enforced"}}
    uniform = {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}}
    buckets = [
        _bucket("by-rights"),
        _bucket("by-list", acl=[{"entity": "allUsers", "role": "READER"}]),
        _bucket("locked", **enforced),
        _bucket("private", **uniform),
        _bucket("hidden"),
        {k: v for k, v in _bucket("no-list").items() if k != "acl"},
    ]
    _say(fake, "storage:buckets", {"items": buckets})
    everybody = {"bindings": [_binding("roles/storage.objectViewer", "allUsers")]}
    for bucket in buckets:
        name = bucket["name"]
        answer = {"by-rights": everybody, "locked": everybody}.get(name, {})
        _say(fake, "storage:bucket_rights", answer, bucket=name)
    fake.answers[_path("storage:bucket_rights", bucket="hidden")] = (403, {}, {})
    tls = {"sslMode": "ENCRYPTED_ONLY"}
    world = {"authorizedNetworks": [{"value": "0.0.0.0/0"}]}
    databases = [
        _db("wide", **world, **tls),
        _db("narrow", authorizedNetworks=[{"value": "203.0.113.0/28"}], requireSsl=True),
        _db("plain", sslMode="ALLOW_UNENCRYPTED_AND_ENCRYPTED"),
        _db("untold"),
        {"name": "unseen", "settings": {}},
    ]
    _say(fake, "sql:instances", {"items": databases})
    _rights(
        fake,
        _binding("roles/editor", f"serviceAccount:{ROBOT}"),
        _binding("roles/viewer", f"serviceAccount:{PROJECT}@appspot.gserviceaccount.com"),
        _binding("roles/owner", f"user:{PERSON}", "user:boss@corp.example", "group:g@corp.ex"),
        organization="organizations/" + NUMBER,
    )
    out = tmp_path / "gcp.json"
    status, told = csx("scan", "--gcp", "--project", PROJECT, "--snapshot-out", out)
    snap = json.loads(out.read_text(encoding="utf-8"))
    assert status == 2 and "Problems: " in told, told
    got = [
        (name, rule, severity)
        for name, rule, _, severity in _found_full(snap)
        if not rule.endswith("_TO_INTERNET") or rule == "DATABASE_OPEN_TO_INTERNET"
    ]
    assert got == [
        ("by-list", "BUCKET_OPEN_TO_EVERYBODY", "High"),
        ("by-rights", "BUCKET_OPEN_TO_EVERYBODY", "High"),
        ("plain", "DATABASE_WITHOUT_TLS", "Medium"),
        ("roles/editor", "DEFAULT_ACCOUNT_WIDE_RIGHTS", "High"),
        ("roles/owner", "OWNER_FOR_OUTSIDERS", "High"),
        ("wide", "DATABASE_OPEN_TO_INTERNET", "High"),
    ], got
    text = "\n".join(snap["not_checked"])
    # Unknown, and said: not clean and not a problem.
    for words in ("bucket hidden", "bucket no-list", "database untold", "database unseen"):
        assert words in text, (words, text)
    for words in ("bucket locked", "bucket private", "database wide", "database narrow"):
        assert words not in text, (words, text)
    assert "Owner role: 2" in text and "folder" in text, text
    # Without the rights of the project nothing about owners or default accounts is clean.
    fake.answers[_path("project:rights")] = (200, {}, {"results": []})
    _, _, snap = _scan(csx, tmp_path)
    assert snap["coverage"]["project:rights"] == "partial", snap["coverage"]
    assert "rights of the project" in "\n".join(snap["not_checked"])


def _found_full(snap):
    names = {r["key"]: r["name"] for r in snap["resources"]}
    return sorted(
        (names[f["resource_key"]], f["rule"], f["cause"], f["severity"]) for f in snap["findings"]
    )


def test_D_08_the_map_says_what_depends_on_it_and_why_or_unknown(
    api, csx, server, monkeypatch, tmp_path
):
    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    _estate(fake)
    address = {
        "name": "front",
        "address": "203.0.113.9",
        "users": [f"{BASE}/zones/{ZONE}/instances/web-1"],
    }
    _zoned(fake, "compute:addresses", "addresses", regions__europe_west1=[address])
    fake.answers[_path("compute:firewalls")] = (
        200,
        {},
        {"items": [_fw("admin", ["22"]), _fw("tagged", ["80"], targetTags=["web"])]},
    )
    _zoned(
        fake,
        "compute:instances",
        "instances",
        zones__europe_west1_b=[_vm("web-1")],
        zones__us_central1_a=[_vm("job-1", FAR, public=None, tags=("batch",))],
    )
    _status, told, snap = _scan(csx, tmp_path)
    out = tmp_path / "gcp.json"
    key = {r["aws_id"]: r["key"] for r in snap["resources"]}
    account = next(r["key"] for r in snap["resources"] if r["resource_type"] == "service_account")

    def touched(resource, path=out):
        status, text = csx("impact", "--snapshot", path, "--resource", resource, "--json")
        assert status == 0, text
        answer = json.loads(text)
        rows = answer["direct"] + answer["indirect"]
        return answer, sorted((r["resource_type"], r["name"]) for r in rows)

    # Worked out by hand from the estate.
    answer, rows = touched(key["global/networks/main"])
    assert rows == [
        ("firewall", "admin"),
        ("firewall", "tagged"),
        ("instance", "job-1"),
        ("instance", "web-1"),
        ("subnetwork", "a"),
    ], rows
    assert all(r["reason"] for r in answer["direct"] + answer["indirect"]), answer
    assert answer["impact_level"] == "at least wide" and "peering" in answer["not_covered"]
    assert touched(key["global/firewalls/tagged"])[1] == [("instance", "web-1")]
    assert touched(key["global/firewalls/admin"])[1] == [
        ("instance", "job-1"),
        ("instance", "web-1"),
    ]
    assert touched(key[f"zones/{ZONE}/disks/web-1"])[1] == [("instance", "web-1")]
    assert touched(key["regions/europe-west1/addresses/front"])[1] == [("instance", "web-1")]
    assert touched(account)[1] == [("instance", "job-1"), ("instance", "web-1")]
    answer, rows = touched(key[f"zones/{ZONE}/instances/web-1"])
    assert rows == [] and answer["impact_level"] == "none found in what was read", answer
    assert "load balancers" in answer["not_covered"], answer
    status, text = csx("impact", "--snapshot", out, "--resource", key["global/firewalls/tagged"])
    assert status == 0 and "this rule filters what reaches the server" in text, text
    _, token = api.user("Mia Map")
    pid = api.project(token, "gmap")
    sid = _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", snap))["id"]
    query = f"snapshot_id={sid}&resource={key['global/networks/main']}"
    served = _ok(api(token, "GET", f"/v1/projects/{pid}/impact?{query}"))
    assert len(served["direct"]) + len(served["indirect"]) == 5, served
    graph = _ok(api(token, "GET", f"/v1/projects/{pid}/graph?{query}"))
    assert all(n["key"].startswith("gcp:") for n in graph["nodes"]) and graph["edges"]
    # Old, or read only in part: unknown, whatever was found.
    old = tmp_path / "old.json"
    when = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    old.write_text(json.dumps({**snap, "captured_at": when}), encoding="utf-8")
    assert touched(key[f"zones/{ZONE}/instances/web-1"], old)[0]["impact_level"] == "unknown"
    fake.answers[_path("compute:instances")] = (403, {}, {})
    part = tmp_path / "part.json"
    csx("scan", "--gcp", "--project", PROJECT, "--snapshot-out", part)
    answer, _rows = touched(key["global/networks/main"], part)
    assert answer["impact_level"] == "unknown", answer
    assert "compute:instances" in " ".join(answer["incomplete_reasons"]), answer


def test_D_09_google_findings_live_the_whole_life_everywhere(
    api, csx, server, monkeypatch, tmp_path
):
    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    _estate(fake)
    _rights(fake, _binding("roles/viewer", "user:a@b.test"))
    _say(fake, "sql:instances", {})
    _say(fake, "storage:bucket_rights", {}, bucket="shop-files")
    out, data = tmp_path / "gcp.json", tmp_path / "data"
    _, token = api.user("Gil Life")
    pid = api.project(token, "glife")
    shut = [_fw("admin", ["22"], ("10.0.0.0/8",))]
    open_rules = [_fw("admin", ["22"])]

    def rules_are(rules):
        fake.answers[_path("compute:firewalls")] = (200, {}, {"items": rules})
        _zoned(fake, "compute:instances", "instances", zones__europe_west1_b=[_vm("web-1")])

    def scan(rules, refused=False):
        rules_are(rules)
        if refused:
            fake.answers[_path("compute:firewalls")] = (403, {}, {})
        time.sleep(0.05)  # every scan is newer than the one before
        csx("scan", "--gcp", "--project", PROJECT, "--snapshot-out", out)
        _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", json.loads(out.read_text())))
        status, told = csx("findings", "--data", data, "--snapshot", out)
        assert status == 0, told
        items = _ok(api(token, "GET", f"/v1/projects/{pid}/findings"))["items"]
        kept = json.loads((data / "finding-states.json").read_text())["findings"].values()
        server_side = sorted((f["rule"], f["state"]) for f in items)
        assert server_side == sorted((f["rule"], f["state"]) for f in kept), (server_side, told)
        return server_side

    ssh = "SSH_OPEN_TO_INTERNET"
    assert scan(open_rules) == [(ssh, "open")]
    # Read only in part: nothing is solved. Read, but not to be judged: nothing is solved either.
    assert scan(open_rules, refused=True) == [(ssh, "open")]
    assert scan([_fw("admin", ["22"], ("nonsense",))]) == [(ssh, "open")]
    assert scan(shut) == [(ssh, "fixed")]
    assert scan(open_rules) == [(ssh, "reopened")]
    finding = _ok(api(token, "GET", f"/v1/projects/{pid}/findings"))["items"][0]["id"]
    until = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    body = {"reason": "a test machine", "expires_at": until}
    _ok(api(token, "POST", f"/v1/projects/{pid}/findings/{finding}/suppress", body))
    rules_are(open_rules)
    csx("scan", "--gcp", "--project", PROJECT, "--snapshot-out", out)
    _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", json.loads(out.read_text())))
    states = _ok(api(token, "GET", f"/v1/projects/{pid}/findings"))["items"]
    assert [(f["rule"], f["state"]) for f in states] == [(ssh, "suppressed")], states
    # A file that cannot be judged is refused, not taken as nothing to say.
    bad = json.loads(out.read_text())
    for record in bad["resources"]:
        if record["resource_type"] == "firewall":
            record["attributes"]["network_id"] = ["a", "b"]
    assert api(token, "POST", f"/v1/projects/{pid}/snapshots", bad)[0] == 400
    status, told = csx("ask", "how many high findings are there?", "--snapshot", out)
    assert status == 0 and "1 High findings" in told and "Sources:" in told, told
    # The watch: says it once, keeps it while it cannot judge, and says when it is solved.
    watch = ("watch", "--gcp", "--gcp-project", PROJECT, "--data", tmp_path / "watch", "--once")
    said = []
    for rules in (open_rules, open_rules, [_fw("admin", ["22"], ("nonsense",))], shut):
        rules_are(rules)
        status, told = csx(*watch)
        said.append(
            [line for line in told.splitlines() if line.startswith("Message:") and ssh in line]
        )
        _, now_open = csx("watch", "status", "--data", tmp_path / "watch")
        said[-1].append(now_open.strip().splitlines()[-1])
    assert len(said[0]) == 2 and said[0][-1] == "1 open problem(s).", said
    assert said[1] == said[2] == ["1 open problem(s)."], said
    assert len(said[3]) == 2 and said[3][-1] == "0 open problem(s).", said
    status, told = csx(*watch, "--rules", out)
    assert status == 3 and "AWS" in told, told
    status, told = csx(*watch, "--subscription", SUB)
    assert status == 3 and "--azure" in told, told


DATA = Path(__file__).resolve().parents[2] / "src" / "cloudspartanx" / "data"


def test_D_10_costs_come_from_a_dated_file_and_unknown_prices_and_discounts_are_said(
    csx, server, monkeypatch, tmp_path
):
    fake = server()
    monkeypatch.setenv("CSX_GCP_SIMULATE", fake.url)
    _estate(fake)
    disk = f"{BASE}/zones/{ZONE}/diskTypes/"
    spot = {"provisioningModel": "SPOT"}
    _zoned(
        fake,
        "compute:instances",
        "instances",
        zones__europe_west1_b=[
            _vm("run"),
            _vm("off", status="TERMINATED", public=None),
            _vm("paused", status="SUSPENDED", public=None),
            _vm("spot", public=None, scheduling=spot),
            _vm("rare", public=None, machineType=f"{BASE}/zones/{ZONE}/machineTypes/z9-huge"),
        ],
    )
    _zoned(
        fake,
        "compute:disks",
        "disks",
        zones__europe_west1_b=[
            {"name": "small", "sizeGb": "100", "type": disk + "pd-balanced"},
            {"name": "odd", "sizeGb": "10", "type": disk + "hyperdisk-x"},
            {"name": "blank", "sizeGb": "10"},
        ],
    )
    idle = {"name": "idle", "address": "198.51.100.7", "status": "RESERVED"}
    _zoned(fake, "compute:addresses", "addresses", regions__europe_west1=[idle])
    _say(fake, "sql:instances", {})
    prices = tmp_path / "prices"
    prices.mkdir()
    made_up = {
        "region": "europe-west1",
        "price_date": "2026-12-01",
        "vm_hourly_usd": {"e2-medium": "0.04"},
        "disk_gb_month_usd": {"pd-balanced": "0.10"},
        "external_ip_hourly_usd": {"in_use": "0.005", "unused": "0.01"},
    }
    file = prices / "gcp_prices_europe-west1.json"
    file.write_text(json.dumps(made_up), encoding="utf-8")
    monkeypatch.setenv("CSX_PRICE_DIR", str(prices))
    out = tmp_path / "gcp.json"
    csx("scan", "--gcp", "--project", PROJECT, "--snapshot-out", out)
    status, told = csx("money", "today", "--snapshot", out)
    assert status == 0, told
    cost = json.loads(told[told.index("{") :])
    # By hand, by the hour: run 0.04 + its address 0.005 + off 0 + small disk 100*0.10/730
    # + idle address 0.01 = 0.0687
    assert cost["hourly_usd"] == "0.0687" and cost["price_date"] == "2026-12-01", cost
    assert cost["at_least"] is True and cost["monthly_label"] == "at least $50.15/month", cost
    unknown = sorted(u["name"] for u in cost["unknown"])
    assert unknown == ["blank", "odd", "paused", "rare", "shop-files", "spot"], unknown
    for words in ("Google", "sustained use", "committed use", "not known"):
        assert words in cost["note"], cost["note"]
    assert "AWS" not in cost["note"] and "Azure" not in cost["note"], cost["note"]
    file.unlink()  # no price file for the region: unknown, not nothing
    status, told = csx("money", "today", "--snapshot", out)
    cost = json.loads(told[told.index("{") :])
    assert cost["price_date"] == "unknown" and cost["hourly_usd"] == "0.0000", cost
    assert cost["at_least"] is True and len(cost["unknown"]) >= 9, cost
    # The one shipped file says where it is from, when, and holds no server price.
    monkeypatch.delenv("CSX_PRICE_DIR")
    shipped = json.loads((DATA / "gcp_prices_us-central1.json").read_text(encoding="utf-8"))
    assert shipped["source"][0].startswith("https://cloud.google.com/") and shipped["price_date"]
    assert shipped["vm_hourly_usd"] == {} and "region" in shipped["basis"], shipped


def _tf(kind, attributes, label="x", blocks=""):
    lines = "".join(f"  {name} = {value}\n" for name, value in attributes.items())
    return f'resource "{kind}" "{label}" {{\n{lines}{blocks}}}\n'


def _wall(label, ports='["22"]', word="allow", **more):
    of = {
        "name": f'"{label}"',
        "network": "google_compute_network.x.name",
        "source_ranges": '["0.0.0.0/0"]',
        **more,
    }
    inner = f'  {word} {{\n    protocol = "tcp"\n    ports    = {ports}\n  }}\n'
    return _tf("google_compute_firewall", of, label, inner)


def _database(value='"0.0.0.0/0"', public="true"):
    inner = f"""  settings {{
    tier = "db-f1-micro"
    ip_configuration {{
      ipv4_enabled = {public}
      authorized_networks {{
        value = {value}
      }}
    }}
  }}
"""
    return _tf("google_sql_database_instance", {"name": '"d"'}, "d", inner)


def _checked(csx, tmp_path, name, old, new):
    for side, text in (("old", old), ("new", new)):
        folder = tmp_path / name / side
        folder.mkdir(parents=True)
        (folder / "main.tf").write_text(text, encoding="utf-8")
    return csx("check", "--old", tmp_path / name / "old", "--new", tmp_path / name / "new")


def test_D_11_opening_a_dangerous_port_is_block_and_unproven_is_not_checked(csx, tmp_path):
    net = _tf("google_compute_network", {"name": '"n"'})
    stop = _wall("stop", '["22"]', "deny", priority="900")
    blocked = {
        "rule": (net, net + _wall("a")),
        "range": (net, net + _wall("a", '["3000-4000"]')),
        "stopgone": (net + _wall("a") + stop, net + _wall("a")),
        "opened": (net + _wall("a", source_ranges='["10.0.0.0/8"]'), net + _wall("a")),
        "onetag": (
            net + _wall("stop", '["22"]', "deny", priority="900", target_tags='["a"]'),
            net
            + _wall("stop", '["22"]', "deny", priority="900", target_tags='["a"]')
            + _wall("a", target_tags='["a", "b"]'),
        ),
        "database": ("", _database()),
    }
    for name, (old, new) in blocked.items():
        status, told = _checked(csx, tmp_path, name, old, new)
        assert status == 1 and "Result: BLOCK" in told and "internet" in told, (name, told)
        assert "INV-SEC" not in told and "AZURE" not in told, told
    unproven = {
        "shadowed": (net + stop, net + stop + _wall("a")),
        "variable": (net, net + _wall("a", source_ranges="var.who")),
        "web": (net, net + _wall("a", '["443"]')),
        "office": (net, net + _wall("a", source_ranges='["203.0.113.0/24"]')),
        "off": (net, net + _wall("a", disabled="true")),
        "egress": (net, net + _wall("a", direction='"EGRESS"')),
        "unknownstop": (
            net + stop.replace("900", "var.p"),
            net + stop.replace("900", "var.p") + _wall("a"),
        ),
        "already": (net + _wall("a"), net + _wall("a", name='"renamed"')),
        "gone": (net + _wall("a"), net),
        "tags": (
            net + _tf("google_compute_instance", {"tags": '["a"]'}),
            net + _tf("google_compute_instance", {"tags": '["b"]'}),
        ),
        "private": ("", _database(public="false")),
        "other": ("", 'resource "google_kms_key_ring" "k" {\n  name = "k"\n}\n'),
        "local": ("locals {\n  a = 1\n}\n" + net, "locals {\n  a = 2\n}\n" + net),
    }
    for name, (old, new) in unproven.items():
        status, told = _checked(csx, tmp_path, name, old, new)
        assert status == 2 and "Result: NOT_CHECKED" in told, (name, status, told)
    assert "already open" in _checked(csx, tmp_path, "again", *unproven["already"])[1]
    same = tmp_path / "shadowed" / "old"
    status, told = csx("check", "--old", same, "--new", same)
    assert status == 0 and "Result: PASS" in told, told


# One example of each kind the Pass table names: attribute -> (as it is, as it is changed to).
EXAMPLES = {
    "google_compute_network": {
        "name": ('"a"', '"b"'),
        "auto_create_subnetworks": ("false", "true"),
    },
    "google_compute_subnetwork": {
        "name": ('"a"', '"b"'),
        "ip_cidr_range": ('"10.0.0.0/24"', '"10.0.0.0/8"'),
    },
    "google_compute_firewall": {
        "name": ('"r"', '"s"'),
        "priority": ("1000", "10"),
        "source_ranges": ('["10.0.0.0/8"]', '["203.0.113.0/24"]'),
        "target_tags": ('["a"]', "[]"),
        "disabled": ("true", "false"),
        "description": ('"one"', '"two"'),
    },
    "google_compute_address": {
        "name": ('"a"', '"b"'),
        "address_type": ('"INTERNAL"', '"EXTERNAL"'),
    },
    "google_compute_instance": {
        "name": ('"vm"', '"vn"'),
        "machine_type": ('"e2-small"', '"e2-medium"'),
        "can_ip_forward": ("false", "true"),
        "metadata_startup_script": ('"a"', '"b"'),
    },
    "google_compute_disk": {"name": ('"d"', '"e"'), "size": ("10", "20")},
    "google_storage_bucket": {
        "name": ('"b"', '"c"'),
        "public_access_prevention": ('"enforced"', '"inherited"'),
        "uniform_bucket_level_access": ("true", "false"),
        "force_destroy": ("false", "true"),
    },
    "google_sql_database_instance": {
        "name": ('"s"', '"t"'),
        "deletion_protection": ("true", "false"),
        "database_version": ('"POSTGRES_16"', '"POSTGRES_15"'),
    },
}


def test_D_11_only_the_changes_of_the_short_table_may_pass(csx, tmp_path):
    assert set(EXAMPLES) == set(gcp_check.PASS_CHANGES), sorted(gcp_check.PASS_CHANGES)
    assert all(reason for table in gcp_check.PASS_CHANGES.values() for reason in table.values())
    passed = []
    for kind, attributes in EXAMPLES.items():
        start = {name: old for name, (old, _new) in attributes.items()}
        changes = {name: new for name, (_old, new) in attributes.items()}
        changes["labels"] = '{ owner = "x" }'
        changes["count"] = "2"
        changes["something_unknown"] = '"x"'
        for name, new in changes.items():
            status, told = _checked(
                csx, tmp_path, f"{kind}-{name}", _tf(kind, start), _tf(kind, {**start, name: new})
            )
            assert status in (0, 1, 2), told
            if status == 0:
                passed.append((kind, name))
    # Written by hand: labels where a resource has them, and the note of a firewall rule.
    labelled = ("address", "instance", "disk")
    assert sorted(passed) == sorted(
        [(f"google_compute_{k}", "labels") for k in labelled]
        + [("google_storage_bucket", "labels"), ("google_compute_firewall", "description")]
    ), passed
    # The one-way setting passes the safe way; it was tried the unsafe way above.
    kind = "google_storage_bucket"
    old, new = ({"public_access_prevention": v} for v in ('"inherited"', '"enforced"'))
    for side, attributes in (("old", old), ("new", new)):
        (tmp_path / "safe" / side).mkdir(parents=True)
        (tmp_path / "safe" / side / "main.tf").write_text(_tf(kind, attributes), encoding="utf-8")
    sides = (tmp_path / "safe" / "old", tmp_path / "safe" / "new")
    status, told = csx("check", "--old", sides[0], "--new", sides[1])
    assert status == 0 and "Google table" in told, told
