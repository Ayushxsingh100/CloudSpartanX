"""Second day, phase C: read Azure. No real Azure was used: every answer here is made up."""

import http.server
import importlib.util
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cloudspartanx import azure_client
from cloudspartanx.azure_check import PASS_CHANGES

DATA = Path(__file__).resolve().parents[2] / "src" / "cloudspartanx" / "data"
HASH = "a" * 64
OTHER_HASH = "b" * 64


def _ok(answer, status=(200, 201)):
    code, body = answer
    assert code in status, (code, body)
    return body


def _aws_snapshot(**more):
    """A snapshot as the product of the first day wrote it: it names no cloud."""
    group = f"aws:{HASH}:us-east-1:ec2:security_group_rule:sgr-1"
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": (datetime.now(UTC) - timedelta(minutes=5)).isoformat(),
        "account_hash": HASH,
        "account_last4": "9012",
        "region": "us-east-1",
        "coverage": {"ec2:security_group_rules": "complete"},
        "resources": [
            {
                "key": group,
                "service": "ec2",
                "resource_type": "security_group_rule",
                "aws_id": "sgr-1",
                "region": "us-east-1",
                "name": "sgr-1",
                "read": "ec2:security_group_rules",
                "attributes": {
                    "group_id": "sg-1",
                    "is_egress": False,
                    "ip_protocol": "tcp",
                    "from_port": 22,
                    "to_port": 22,
                    "cidr_ipv4": "0.0.0.0/0",
                },
            }
        ],
        "not_checked": [],
        "findings": [
            {
                "resource_key": group,
                "rule": "SSH_OPEN_TO_INTERNET",
                "cause": "source=0.0.0.0/0",
                "severity": "High",
                "required_reads": ["ec2:security_group_rules"],
            }
        ],
        **more,
    }


def _azure_snapshot(**more):
    rule = (
        "resourcegroups/web/providers/microsoft.network/networksecuritygroups/n/securityrules/ssh"
    )
    key = f"azure:{OTHER_HASH}:all:network:security_rule:{rule}"
    return {
        "schema": "cloudspartanx-snapshot-1",
        "cloud": "azure",
        "captured_at": (datetime.now(UTC) - timedelta(minutes=5)).isoformat(),
        "account_hash": OTHER_HASH,
        "account_last4": "4321",
        "region": "all",
        "coverage": {"network:security_groups": "complete"},
        "resources": [
            {
                "key": key,
                "service": "network",
                "resource_type": "security_rule",
                "aws_id": rule,
                "region": "westeurope",
                "name": "ssh",
                "read": "network:security_groups",
                "attributes": {"direction": "Inbound", "access": "Allow", "priority": 100},
            }
        ],
        "not_checked": [],
        "findings": [
            {
                "resource_key": key,
                "rule": "SSH_OPEN_TO_INTERNET",
                "cause": "source=*",
                "severity": "High",
                "required_reads": ["network:security_groups"],
            }
        ],
        **more,
    }


def test_C_01_a_snapshot_says_its_cloud_and_an_old_one_counts_as_aws(api, csx, tmp_path):
    _, token = api.user("Ana Azure")
    old, new = api.project(token, "old"), api.project(token, "new")
    for pid, body in ((old, _aws_snapshot()), (new, _aws_snapshot(cloud="aws"))):
        answer = _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", body))
        assert answer["cloud"] == "aws", answer
    # The same results, whether the word "aws" stands in it or not.
    seen = []
    for pid in (old, new):
        items = _ok(api(token, "GET", f"/v1/projects/{pid}/findings"))["items"]
        seen.append(
            sorted((f["rule"], f["severity"], f["state"], f["resource_key"]) for f in items)
        )
    assert seen[0] == seen[1] and seen[0][0][0] == "SSH_OPEN_TO_INTERNET", seen
    said = []
    for name, body in (("old", _aws_snapshot()), ("new", _aws_snapshot(cloud="aws"))):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(body), encoding="utf-8")
        status, text = csx("guardian", "--snapshot", path)
        assert status == 0, text
        said.append(text)
    assert said[0] == said[1] and "SSH_OPEN_TO_INTERNET" in said[0]
    # An Azure snapshot beside it, in the same project.
    answer = _ok(api(token, "POST", f"/v1/projects/{old}/snapshots", _azure_snapshot()))
    assert answer["cloud"] == "azure" and answer["resource_count"] == 1, answer
    listed = _ok(api(token, "GET", f"/v1/projects/{old}/snapshots"))["items"]
    assert sorted((s["cloud"], s["account_last4"]) for s in listed) == [
        ("aws", "9012"),
        ("azure", "4321"),
    ]
    accounts = _ok(api(token, "GET", f"/v1/projects/{old}/accounts"))["items"]
    assert sorted(a["cloud"] for a in accounts) == ["aws", "azure"]
    # A snapshot cannot carry keys of another cloud, and a cloud the product cannot read is refused.
    mixed = _azure_snapshot(findings=_aws_snapshot()["findings"])
    assert api(token, "POST", f"/v1/projects/{new}/snapshots", mixed)[0] == 400
    wrong = _azure_snapshot(cloud="aws")
    assert api(token, "POST", f"/v1/projects/{new}/snapshots", wrong)[0] == 400
    assert api(token, "POST", f"/v1/projects/{new}/snapshots", _azure_snapshot(cloud="moon"))[
        0
    ] in (
        400,
        422,
    )
    # The guardian's checks are for AWS. For Azure it says so, and calls nothing clean.
    path = tmp_path / "azure.json"
    path.write_text(json.dumps(_azure_snapshot()), encoding="utf-8")
    status, text = csx("guardian", "--snapshot", path)
    assert status == 0 and "for AWS only" in text and "SSH_OPEN_TO_INTERNET" in text, text
    assert "CLOUDTRAIL" not in text, text
    status, text = csx("drift", "--snapshot", path, "--state", path)
    assert status == 3 and "AWS only" in text, text


SUB = "11111111-2222-3333-4444-" + "5" * 12


class _Azure:
    """A local server that stands for one address. It remembers every request."""

    def __init__(self):
        self.seen, self.answers = [], {}
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self):
                fake.seen.append((self.command, self.path, self.headers.get("Authorization")))
                plain = fake.answers.get(self.path.split("?")[0], (200, {}, {"value": []}))
                answer = fake.answers.get(self.path, plain)
                if isinstance(answer, list):  # one after the other, the last one stays
                    answer = answer.pop(0) if len(answer) > 1 else answer[0]
                status, headers, body = answer
                raw = json.dumps(body).encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = do_DELETE = _serve

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


@pytest.fixture
def azure():
    made = []

    def make():
        made.append(_Azure())
        return made[-1]

    yield make
    for one in made:
        one.server.shutdown()


def test_C_02_the_client_only_sends_get_to_azure_and_only_listed_paths(csx, azure):
    status, told = csx("azure", "reads")
    assert status == 0 and "Only GET, only to https://management.azure.com" in told, told
    for path in ("/providers/Microsoft.Network/networkSecurityGroups", "/roleAssignments"):
        assert path in told, path
    assert not re.search(r"listkeys|listsecret|vaults|/secrets|listcredential", told, re.I)

    fake, other = azure(), azure()
    client = azure_client.AzureClient(SUB, token=lambda: "t0ken", simulate=fake.url)
    good = azure_client.url_of("network:security_groups", SUB)
    base = f"https://management.azure.com/subscriptions/{SUB}"
    refused = [
        ("POST", good),
        ("DELETE", good),
        ("GET", good.replace("https://", "http://")),
        ("GET", good.replace("management.azure.com", "management.azure.com.evil.test")),
        ("GET", good.replace("management.azure.com", "user@evil.test")),
        ("GET", good.replace("management.azure.com", "management.azure.com:444")),
        ("GET", f"{base}/providers/Microsoft.Storage/storageAccounts/a/listKeys?api-version=x"),
        ("GET", f"{base}/providers/Microsoft.KeyVault/vaults?api-version=x"),
        ("GET", f"{base}/resourceGroups/a/providers/Microsoft.Sql/servers/..%2f/firewallRules"),
        ("GET", f"{base}/resourceGroups/../providers/Microsoft.Sql/servers/s/firewallRules"),
        ("GET", good.replace(SUB, SUB.replace("1", "9"))),  # a subscription nobody asked for
    ]
    for method, url in refused:
        with pytest.raises(azure_client.AzureRefusedError):
            client.send(method, url)
    assert fake.seen == [], "a refused request was sent"
    assert list(client.items("network:security_groups")) == []
    assert fake.seen[-1][0] == "GET" and fake.seen[-1][2] == "Bearer t0ken"
    # A next page that points somewhere else is not followed, and neither is a redirect.
    path = f"/subscriptions/{SUB}/providers/Microsoft.Network/networkSecurityGroups"
    for link in (other.url + "/next", "https://evil.test/next", base + "/providers/x/listKeys"):
        fake.answers[path] = (200, {}, {"value": [{"id": "a"}], "nextLink": link})
        with pytest.raises(azure_client.AzureRefusedError):
            list(client.items("network:security_groups"))
    for code in (301, 302, 307):
        fake.answers[path] = (code, {"Location": other.url + "/x"}, {})
        with pytest.raises(azure_client.AzureError):
            list(client.items("network:security_groups"))
    assert other.seen == [], "something was sent to another address"
    # Only a local server can stand in for Azure, so a token cannot be led away.
    for address in ("https://evil.test", "http://10.0.0.5:80", "http://127.0.0.1.evil.test"):
        with pytest.raises(azure_client.AzureRefusedError):
            azure_client.AzureClient(SUB, token=lambda: "t", simulate=address)


def _provider_path(read):
    return f"/subscriptions/{SUB}" + azure_client.READS[read].path


def test_C_03_the_role_has_exactly_the_read_rights_and_check_says_what_is_refused(
    csx, azure, monkeypatch
):
    status, told = csx("azure", "connect", "template")
    assert status == 0, told
    role = json.loads(told[told.index("{") : told.rindex("}") + 1])
    # Written by hand from the point: one right for each read of the list, all of them reads.
    assert sorted(role["Actions"]) == [
        "Microsoft.Authorization/roleAssignments/read",
        "Microsoft.Compute/disks/read",
        "Microsoft.Compute/virtualMachines/read",
        "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read",
        "Microsoft.DBforPostgreSQL/flexibleServers/read",
        "Microsoft.Network/networkInterfaces/read",
        "Microsoft.Network/networkSecurityGroups/read",
        "Microsoft.Network/publicIPAddresses/read",
        "Microsoft.Network/virtualNetworks/read",
        "Microsoft.Sql/servers/firewallRules/read",
        "Microsoft.Sql/servers/read",
        "Microsoft.Storage/storageAccounts/read",
    ]
    assert role["NotActions"] == role["DataActions"] == [] and "*" not in json.dumps(
        role["Actions"]
    )
    for step in ("az role definition create", "az role assignment create", "<subscription-id>"):
        assert step in told, step

    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    denied = {"error": {"code": "AuthorizationFailed", "message": f"client x of {SUB}"}}
    server = f"/subscriptions/{SUB}/resourceGroups/db/providers/Microsoft.Sql/servers/one"
    fake.answers[_provider_path("sql:servers")] = (200, {}, {"value": [{"id": server}]})
    fake.answers[server + "/firewallRules"] = (200, {}, {"value": []})
    fake.answers[_provider_path("compute:disks")] = (403, {}, denied)
    status, told = csx("azure", "connect", "check", "--subscription", SUB)
    assert status == 2, told
    said = dict(line.split()[:2] for line in told.splitlines() if re.match(r"  \w+:\w+ ", line))
    assert said["compute:disks"] == "refused", said
    assert said["sql:servers"] == said["sql:firewall_rules"] == "ok", said
    # No server of PostgreSQL was there, so its rules could not be tried: that is not "ok".
    assert said["postgresql:firewall_rules"] == "not" and "not tried" in told, said
    assert sorted(set(said.values())) == ["not", "ok", "refused"] and len(said) == 12, said
    assert "Simulated Azure" in told and SUB not in told and "5555" in told, told
    assert all(method == "GET" and who == "Bearer simulated" for method, _, who in fake.seen)
    fake.answers.clear()
    status, told = csx("azure", "connect", "check", "--subscription", "not-an-id")
    assert status != 0 and "Next:" in told and "Traceback" not in told, told


PEOPLE = ("99999999-aaaa-bbbb-cccc-" + "1" * 12, "88888888-aaaa-bbbb-cccc-" + "2" * 12)
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"


def _id(group, provider, *parts):
    return f"/subscriptions/{SUB}/resourceGroups/{group}/providers/{provider}/" + "/".join(parts)


def _item(resource_id, properties, **more):
    return {"id": resource_id, "name": resource_id.split("/")[-1], "properties": properties, **more}


def _listed(fake, read, *items):
    fake.answers[_provider_path(read)] = (200, {}, {"value": list(items)})


def _estate(fake):
    """A small made-up estate, in the form Azure answers. Returns the ids it uses."""
    net = "Microsoft.Network"
    nsg = _id("Web", net, "networkSecurityGroups", "front")
    subnet = _id("Web", net, "virtualNetworks", "main", "subnets", "a")
    card = _id("Web", net, "networkInterfaces", "card1")
    address = _id("Web", net, "publicIPAddresses", "pip1")
    machine = _id("Web", "Microsoft.Compute", "virtualMachines", "vm1")
    disk = _id("Web", "Microsoft.Compute", "disks", "disk1")
    spare = _id("Web", "Microsoft.Compute", "disks", "spare")
    here = {"location": "westeurope"}
    _listed(
        fake,
        "network:virtual_networks",
        _item(
            _id("Web", net, "virtualNetworks", "main"),
            {
                "addressSpace": {"addressPrefixes": ["10.0.0.0/16"]},
                "subnets": [
                    _item(
                        subnet,
                        {"addressPrefix": "10.0.1.0/24", "networkSecurityGroup": {"id": nsg}},
                    )
                ],
            },
            tags={"Owner": "ana", "Secret": "x", "Project": f"p-{SUB}"},
            **here,
        ),
    )
    rule = {
        "direction": "Inbound",
        "access": "Allow",
        "priority": 100,
        "protocol": "Tcp",
        "sourceAddressPrefix": "*",
        "sourceAddressPrefixes": [],
        "sourcePortRange": "*",
        "destinationAddressPrefix": "*",
        "destinationPortRanges": ["22", "3389"],
    }
    deny = {**rule, "access": "Deny", "priority": 65500, "destinationPortRanges": []}
    deny["destinationPortRange"] = "*"
    _listed(
        fake,
        "network:security_groups",
        _item(
            nsg,
            {
                "securityRules": [_item(nsg + "/securityRules/admin", rule)],
                "defaultSecurityRules": [_item(nsg + "/defaultSecurityRules/DenyAll", deny)],
                "subnets": [{"id": subnet}],
            },
            **here,
        ),
    )
    _listed(
        fake,
        "network:interfaces",
        _item(
            card,
            {
                "ipConfigurations": [
                    {
                        "properties": {
                            "privateIPAddress": "10.0.1.4",
                            "subnet": {"id": subnet},
                            "publicIPAddress": {"id": address},
                        }
                    }
                ],
                "virtualMachine": {"id": machine},
            },
            **here,
        ),
    )
    _listed(
        fake,
        "network:public_addresses",
        _item(
            address,
            {"ipAddress": "203.0.113.9", "publicIPAllocationMethod": "Static"},
            sku={"name": "Standard"},
            **here,
        ),
    )
    _listed(
        fake,
        "compute:virtual_machines",
        _item(
            machine,
            {
                "hardwareProfile": {"vmSize": "Standard_B2s"},
                "networkProfile": {"networkInterfaces": [{"id": card}]},
                "storageProfile": {"osDisk": {"osType": "Linux", "managedDisk": {"id": disk}}},
            },
            **here,
        ),
    )
    # Disks come on two pages.
    path = _provider_path("compute:disks")
    first = _item(
        disk,
        {"diskSizeGB": 30, "encryption": {"type": "EncryptionAtRestWithPlatformKey"}},
        sku={"name": "Premium_LRS"},
        managedBy=machine,
        **here,
    )
    more = f"https://management.azure.com{path}?api-version=2026-03-02&page=2"
    fake.answers[path] = (200, {}, {"value": [first], "nextLink": more})
    second = _item(spare, {"diskSizeGB": 512}, sku={"name": "Standard_LRS"}, **here)
    fake.answers[f"{path}?api-version=2026-03-02&page=2"] = (200, {}, {"value": [second]})
    _listed(
        fake,
        "storage:accounts",
        _item(
            _id("data", "Microsoft.Storage", "storageAccounts", "files1"),
            {
                "supportsHttpsTrafficOnly": False,
                "allowBlobPublicAccess": True,
                "publicNetworkAccess": "Enabled",
                "networkAcls": {"defaultAction": "Allow"},
            },
            sku={"name": "Standard_LRS"},
            **here,
        ),
    )
    open_rule = {"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}
    sql = _id("data", "Microsoft.Sql", "servers", "sql1")
    _listed(fake, "sql:servers", _item(sql, {"publicNetworkAccess": "Enabled"}, **here))
    fake.answers[sql + "/firewallRules"] = (
        200,
        {},
        {"value": [_item(sql + "/firewallRules/all", open_rule)]},
    )
    pg = _id("data", "Microsoft.DBforPostgreSQL", "flexibleServers", "pg1")
    _listed(
        fake,
        "postgresql:servers",
        _item(pg, {"network": {"publicNetworkAccess": "Disabled"}}, **here),
    )
    given = "/providers/Microsoft.Authorization/roleAssignments/"
    root = "/providers/Microsoft.Management/managementGroups/" + PEOPLE[1]
    _listed(
        fake,
        "authorization:role_assignments",
        *[
            _item(
                scope + given + name,
                {
                    "roleDefinitionId": f"/subscriptions/{SUB}{given[:-16]}roleDefinitions/{OWNER}",
                    "principalId": who,
                    "principalType": kind,
                    "scope": scope,
                },
            )
            for name, who, kind, scope in (
                ("a1", PEOPLE[0], "User", f"/subscriptions/{SUB}"),
                ("a2", PEOPLE[1], "Group", root),
            )
        ],
    )
    return {"nsg": nsg, "subnet": subnet, "machine": machine, "disk": disk}


def _short(resource_id):
    return resource_id.split(SUB + "/")[1].lower()


def test_C_04_a_scan_reads_every_kind_and_all_pages(api, csx, azure, monkeypatch, tmp_path):
    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    ids = _estate(fake)
    out = tmp_path / "azure.json"
    status, told = csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    assert status == 2 and "Simulated Azure, subscription ...5555" in told, told
    assert "Owner role: 2 assignment(s)" in told, told  # not judged, and said (C-08)
    text = out.read_text(encoding="utf-8")
    snap = json.loads(text)
    assert snap["cloud"] == "azure" and snap["account_last4"] == "5555" and snap["region"] == "all"
    assert len(snap["coverage"]) == 12 and set(snap["coverage"].values()) == {"complete"}
    kinds = sorted(f"{r['service']}:{r['resource_type']}" for r in snap["resources"])
    # Counted by hand from the estate.
    assert kinds == sorted(
        [
            "network:virtual_network",
            "network:subnet",
            "network:security_group",
            "network:security_rule",
            "network:security_rule",
            "network:interface",
            "network:public_address",
            "compute:virtual_machine",
            "compute:disk",
            "compute:disk",
            "storage:account",
            "sql:server",
            "sql:firewall_rule",
            "postgresql:server",
            "authorization:role_assignment",
            "authorization:role_assignment",
        ]
    )
    got = {r["aws_id"]: r["attributes"] for r in snap["resources"]}
    admin = got[_short(ids["nsg"] + "/securityRules/admin")]
    assert admin["source_prefixes"] == ["*"] and admin["destination_ports"] == ["22", "3389"]
    assert (admin["priority"], admin["access"], admin["is_default"]) == (100, "Allow", False)
    assert got[_short(ids["nsg"] + "/defaultSecurityRules/DenyAll")]["is_default"] is True
    assert got[_short(ids["subnet"])]["security_group_id"] == _short(ids["nsg"])
    card = next(r["attributes"] for r in snap["resources"] if r["resource_type"] == "interface")
    assert card["security_group_id"] == "" and card["subnet_ids"] == [_short(ids["subnet"])]
    assert card["machine_id"] == _short(ids["machine"])
    assert got[_short(ids["disk"])]["size_gb"] == 30
    spare = next(r["attributes"] for r in snap["resources"] if r["name"] == "spare")
    assert spare["size_gb"] == 512 and spare["encryption_type"] is None  # not told, not guessed
    assert spare["machine_id"] == ""
    net = next(r for r in snap["resources"] if r["resource_type"] == "virtual_network")
    assert net["tags"] == {"Owner": "ana", "Project": "p-********5555"}
    roles = [r["attributes"] for r in snap["resources"] if r["resource_type"] == "role_assignment"]
    assert sorted(a["scope_level"] for a in roles) == ["management_group", "subscription"]
    assert {a["role_id"] for a in roles} == {OWNER} and len({a["principal"] for a in roles}) == 2
    for secret in (SUB, *PEOPLE):
        assert secret not in text and secret not in told, "a full id was written"
    # The server takes the file as it is.
    _, token = api.user("Sam Scan")
    pid = api.project(token, "azure")
    answer = _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", snap))
    assert answer["cloud"] == "azure" and answer["resource_count"] == 16, answer
    status, told = csx("scan", "--azure")
    assert status == 3 and "--subscription" in told, told
    base = ("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    for option, value in (("--code", "."), ("--region", "x"), ("--json", "j"), ("--tags", "a")):
        status, told = csx(*base, option, value)
        assert status == 3 and option in told, (option, told)
    status, told = csx("scan", "--fake", "--code", ".", "--subscription", SUB)
    assert status == 3 and "--azure" in told, told
    address = _id("g", "Microsoft.Network", "publicIPAddresses", "twice")
    net = _id("g", "Microsoft.Network", "virtualNetworks", "odd")
    _listed(fake, "network:public_addresses", _item(address, {}), _item(address, {}))
    odd = {"addressSpace": {"addressPrefixes": ["10.0.0.0/8", {"a": 1}]}}
    _listed(fake, "network:virtual_networks", _item(net, odd))
    status, told = csx(*base, "--data", tmp_path / "data")
    again = json.loads(out.read_text(encoding="utf-8"))
    assert status == 2 and again["coverage"]["network:public_addresses"] == "partial", told
    keys = [r["key"] for r in again["resources"]]
    assert len(keys) == len(set(keys)), "one resource twice"
    net = next(r for r in again["resources"] if r["resource_type"] == "virtual_network")
    assert net["attributes"]["address_prefixes"] == ["10.0.0.0/8"], net
    _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", again))
    assert (tmp_path / "data" / "finding-states.json").is_file(), "--data was ignored"
    # A name is data: it cannot steer the terminal.
    store = _item(_id("d", "Microsoft.Storage", "storageAccounts", "odd\x1b[2Jé漢"), {})
    _listed(fake, "storage:accounts", store)
    status, told = csx(*base)
    assert "\x1b" not in told and "odd?[2J" in told, told
    assert "\\u001b" not in out.read_text(encoding="utf-8"), "kept in the file"
    # Into a pipe that knows only western letters, as on Windows.
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    code = "import sys; from cloudspartanx.cli import main; sys.exit(main(sys.argv[1:]))"
    done = subprocess.run(
        [sys.executable, "-c", code, *map(str, base)], env=env, capture_output=True
    )
    assert done.returncode == 2 and b"UnicodeEncodeError" not in done.stderr, done.stderr


def test_C_05_each_read_has_its_own_state_and_a_slow_down_loses_no_page(
    csx, azure, monkeypatch, tmp_path
):
    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    _estate(fake)
    denied = {"error": {"code": "AuthorizationFailed", "message": f"client of {SUB}"}}
    fake.answers[_provider_path("compute:virtual_machines")] = (403, {}, denied)
    # The second page of the disks is asked for too fast: twice "later", then the page.
    path = _provider_path("compute:disks")
    second = f"{path}?api-version=2026-03-02&page=2"
    slow = (429, {"Retry-After": "1"}, {})
    fake.answers[second] = [slow, slow, fake.answers[second]]
    # Storage: one page is there, the next one breaks.
    stores = _provider_path("storage:accounts")
    one = fake.answers[stores][2]["value"]
    more = f"https://management.azure.com{stores}?page=2"
    fake.answers[stores] = (200, {}, {"value": one, "nextLink": more})
    fake.answers[f"{stores}?page=2"] = (500, {}, {})
    # The rules of the SQL server cannot be read.
    sql = _id("data", "Microsoft.Sql", "servers", "sql1")
    fake.answers[sql + "/firewallRules"] = (403, {}, denied)
    out = tmp_path / "azure.json"
    started = time.monotonic()
    status, told = csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    assert status == 2 and time.monotonic() - started >= 2, (status, told)
    snap = json.loads(out.read_text(encoding="utf-8"))
    not_complete = {k: v for k, v in snap["coverage"].items() if v != "complete"}
    assert not_complete == {
        "compute:virtual_machines": "failed",
        "sql:firewall_rules": "failed",
        "storage:accounts": "partial",
    }
    names = sorted(r["name"] for r in snap["resources"] if r["read"] == "compute:disks")
    assert names == ["disk1", "spare"], "a page was lost"
    kinds = [r["resource_type"] for r in snap["resources"]]
    assert kinds.count("account") == 1 and kinds.count("virtual_machine") == 0
    assert kinds.count("role_assignment") == 2, "a refused read stopped the others"
    assert "compute:virtual_machines: refused (HTTP 403)" in snap["not_checked"], snap
    assert "storage:accounts: HTTP 500" in snap["not_checked"], snap
    assert "Missing" in told and "compute:virtual_machines: refused" in told, told
    assert SUB not in told and SUB not in out.read_text(encoding="utf-8")
    # Nothing answers at all: every read is failed, and the rules of unread servers too.
    monkeypatch.setenv("CSX_AZURE_SIMULATE", "http://127.0.0.1:9")
    status, told = csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    snap = json.loads(out.read_text(encoding="utf-8"))
    assert status == 2 and set(snap["coverage"].values()) == {"failed"}, snap["coverage"]
    assert snap["resources"] == [] and "Missing" in told, told


def test_C_06_many_subscriptions_each_with_its_own_state_and_no_full_number(
    api, csx, azure, monkeypatch, tmp_path
):
    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    _estate(fake)
    other = "77777777-2222-3333-4444-" + "6" * 12
    tenant = "66666666-aaaa-bbbb-cccc-" + "7" * 12
    second = f"/subscriptions/{other}"
    # In the second one: a resource named like a tenant, a disk used from the first, a refusal.
    disk = f"{second}/resourceGroups/g-{tenant}/providers/Microsoft.Compute/disks/{tenant}"
    twin = disk[:-12] + "8" * 12  # differs only in what is hidden
    fake.answers[second + "/providers/Microsoft.Compute/disks"] = (
        200,
        {},
        {
            "value": [
                _item(disk, {}, managedBy=_id("a", "Microsoft.Compute", "virtualMachines", "m")),
                _item(twin, {}, tags={"Owner": tenant}),
            ]
        },
    )
    fake.answers[second + "/providers/Microsoft.Sql/servers"] = (403, {}, {})
    out = tmp_path / "many"
    status, told = csx(
        "scan", "--azure", "--subscription", SUB, "--subscription", other, "--out", out
    )
    assert status == 2, told
    files = {json.loads(p.read_text(encoding="utf-8"))["account_last4"]: p for p in out.iterdir()}
    assert sorted(files) == ["5555", "6666"], sorted(out.iterdir())
    first, snap = (json.loads(files[k].read_text(encoding="utf-8")) for k in ("5555", "6666"))
    assert set(first["coverage"].values()) == {"complete"}, first["coverage"]
    assert sorted(k for k, v in snap["coverage"].items() if v != "complete") == [
        "sql:firewall_rules",
        "sql:servers",
    ]
    assert first["account_hash"] != snap["account_hash"]
    disks = [r for r in snap["resources"] if r["resource_type"] == "disk"]
    assert len({r["key"] for r in disks}) == 2, "two names became one"
    assert "subscription ...5555" in told and "subscription ...6666" in told, told
    everything = told + "".join(p.read_text(encoding="utf-8") for p in out.iterdir())
    everything += "".join(p.name for p in out.iterdir())
    for number in (SUB, other, tenant, *PEOPLE):
        assert number not in everything and number.upper() not in everything, "a full number"
    assert tenant[-12:] not in everything
    _, token = api.user("Mia Many")
    pid = api.project(token, "many")
    for part in (first, snap):
        _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", part))
    accounts = _ok(api(token, "GET", f"/v1/projects/{pid}/accounts"))["items"]
    assert sorted((a["cloud"], a["account_last4"]) for a in accounts) == [
        ("azure", "5555"),
        ("azure", "6666"),
    ]
    status, told = csx(
        "scan", "--azure", "--subscription", SUB, "--subscription", other, "--snapshot-out", out
    )
    assert status == 3 and "--out" in told, told


def _allow(priority, ports, source="*", access="Allow", **more):
    rule = {
        "direction": "Inbound",
        "access": access,
        "priority": priority,
        "protocol": "Tcp",
        "sourcePortRange": "*",
        "destinationAddressPrefix": "*",
        **more,
    }
    rule["sourceAddressPrefixes" if isinstance(source, list) else "sourceAddressPrefix"] = source
    rule["destinationPortRanges" if isinstance(ports, list) else "destinationPortRange"] = ports
    return rule


def _deny(priority, ports, source="*"):
    return _allow(priority, ports, source, access="Deny")


def _cards(fake, cases, unused=()):
    """Each case: name -> (rules of the subnet group, rules of the card group, public IP or None).

    None for rules means that there is no group at that place. "missing" names a group that the
    list of groups does not hold.
    """
    net = "Microsoft.Network"
    groups, subnets, cards, addresses = [], [], [], []

    def group(name, rules):
        if rules is None:
            return {}
        gid = _id("g", net, "networkSecurityGroups", name)
        if rules != "missing":
            listed = [
                _item(f"{gid}/securityRules/r{n}", rule) for n, rule in enumerate(rules, start=1)
            ]
            default = _item(gid + "/defaultSecurityRules/DenyAll", _deny(65500, "*"))
            groups.append(_item(gid, {"securityRules": listed, "defaultSecurityRules": [default]}))
        return {"networkSecurityGroup": {"id": gid}}

    for number, (name, (outer, inner, public)) in enumerate(cases.items(), start=1):
        subnet = _id("g", net, "virtualNetworks", "v", "subnets", name)
        subnets.append(_item(subnet, {"addressPrefix": "10.0.0.0/16", **group("s-" + name, outer)}))
        setting = {"subnet": {"id": subnet}, "privateIPAddress": f"10.0.{number}.4"}
        if public:
            address = _id("g", net, "publicIPAddresses", name)
            addresses.append(_item(address, {}, sku={"name": public}))
            setting["publicIPAddress"] = {"id": address}
        card = _id("g", net, "networkInterfaces", name)
        cards.append(
            _item(
                card, {"ipConfigurations": [{"properties": setting}], **group("c-" + name, inner)}
            )
        )
    for name, rules in unused:
        group(name, rules)
    network = _id("g", net, "virtualNetworks", "v")
    _listed(fake, "network:virtual_networks", _item(network, {"subnets": subnets}))
    _listed(fake, "network:security_groups", *groups)
    _listed(fake, "network:interfaces", *cards)
    _listed(fake, "network:public_addresses", *addresses)


def _found(snap):
    names = {r["key"]: (r["resource_type"], r["name"]) for r in snap["resources"]}
    return sorted((*names[f["resource_key"]], f["rule"], f["cause"]) for f in snap["findings"])


def test_C_07_open_ports_follow_the_order_of_the_rules_and_both_groups(
    api, csx, azure, monkeypatch, tmp_path
):
    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    web = [_allow(100, "22")]
    cases = {
        "open": (None, web, "Standard"),
        "denyfirst": (None, [_deny(100, "22", "Internet"), _allow(200, "22")], None),
        "allowfirst": (None, [_allow(100, "22", "Internet"), _deny(200, "22")], None),
        "narrowdeny": (None, [_deny(100, "22", "203.0.113.0/24"), _allow(200, "22")], None),
        "range": (None, [_allow(100, "3000-4000", "Internet")], None),
        "lists": (None, [_allow(100, ["5432", "8080"], ["10.0.0.0/8", "0.0.0.0/0"])], None),
        "inside": (None, [_allow(100, "22", "VirtualNetwork")], None),
        "tag": (None, [_allow(100, "22", "Storage")], None),
        "fewpeople": (None, [_allow(100, "22", "203.0.113.0/24")], None),
        "carddenies": (web, [], None),
        "subnetdenies": ([], web, None),
        "bothallow": (web, web, None),
        "otherhost": (None, [_allow(100, "22", destinationAddressPrefix="10.9.9.9")], None),
        "udp": (None, [_allow(100, "22", protocol="Udp")], None),
        "nogroup": (None, None, "Standard"),
        "oldaddress": (None, None, "Basic"),
        "unread": ("missing", web, None),
    }
    _cards(fake, cases, unused=[("spare", [_allow(100, "3389")])])
    out = tmp_path / "azure.json"
    status, told = csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    snap = json.loads(out.read_text(encoding="utf-8"))
    ssh, db = "SSH_OPEN_TO_INTERNET", "DATABASE_PORT_OPEN_TO_INTERNET"
    rdp = "RDP_OPEN_TO_INTERNET"
    every = [(ssh, 22), (rdp, 3389)] + [(db, n) for n in (1433, 1521, 3306, 5432, 6379, 27017)]
    # Worked out by hand, rule by rule.
    expected = [
        ("interface", "open", ssh, "port=22"),
        ("interface", "allowfirst", ssh, "port=22"),
        ("interface", "narrowdeny", ssh, "port=22"),
        ("interface", "range", rdp, "port=3389"),
        ("interface", "range", db, "port=3306"),
        ("interface", "lists", db, "port=5432"),
        ("interface", "bothallow", ssh, "port=22"),
        ("security_group", "spare", rdp, "port=3389"),
        *[("interface", "oldaddress", rule, f"port={port}") for rule, port in every],
    ]
    assert _found(snap) == sorted(expected), told
    said = " | ".join(snap["not_checked"])
    assert "network card tag: port 22 " in said and "network card unread: port 22 " in said, said
    for name in ("denyfirst", "inside", "fewpeople", "carddenies", "subnetdenies", "nogroup"):
        assert f"card {name}:" not in said, said
    severity = {(f["severity"], f["internet_reachable"]) for f in snap["findings"]}
    assert severity == {("High", True), ("Medium", None), ("Medium", False)}, severity
    assert status == 2 and "SSH_OPEN_TO_INTERNET" in told and "Not checked" in told, told
    _, token = api.user("Nia Net")
    pid = api.project(token, "ports")
    _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", snap))
    listed = _ok(api(token, "GET", f"/v1/projects/{pid}/findings"))["items"]
    assert len(listed) == len(expected), len(listed)
    # Without the groups nothing is judged, and nothing is called clean.
    fake.answers[_provider_path("network:security_groups")] = (403, {}, {})
    status, told = csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    snap = json.loads(out.read_text(encoding="utf-8"))
    # The card with no group at all needs none to be read: it stays open. No other does.
    assert status == 2 and {row[1] for row in _found(snap)} == {"oldaddress"}, _found(snap)
    assert "network card open: ports 22, " in " | ".join(snap["not_checked"]), snap["not_checked"]


def _named(snap):
    names = {r["key"]: r["name"] or r["aws_id"].split("/")[-1] for r in snap["resources"]}
    return sorted((names[f["resource_key"]], f["rule"]) for f in snap["findings"])


def _data_estate(fake):
    """Storage accounts, database servers, disks and Owners: each good, bad and unknown."""
    storage = "Microsoft.Storage"
    account = {"supportsHttpsTrafficOnly": True, "allowBlobPublicAccess": False}
    open_net = {"publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "Allow"}}
    accounts = {
        "shut": {**account, **open_net},
        "public": {**account, **open_net, "allowBlobPublicAccess": True},
        "walled": {
            **account,
            "allowBlobPublicAccess": True,
            "networkAcls": {"defaultAction": "Deny"},
        },
        "plain": {**account, **open_net, "supportsHttpsTrafficOnly": False},
        "silent": {**open_net},
    }
    _listed(
        fake,
        "storage:accounts",
        *[_item(_id("d", storage, "storageAccounts", n), v) for n, v in accounts.items()],
    )
    servers = {
        "closed": ("Disabled", [("0.0.0.0", "255.255.255.255")]),
        "world": ("Enabled", [("0.0.0.0", "255.255.255.255")]),
        "halves": ("Enabled", [("1.0.0.0", "1.255.255.255")]),
        "office": ("Enabled", [("203.0.113.1", "203.0.113.20"), ("10.0.0.1", "10.0.0.9")]),
        "azure": ("Enabled", [("0.0.0.0", "0.0.0.0")]),
        "silent": (None, [("0.0.0.0", "255.255.255.255")]),
        "broken": ("Enabled", None),
    }
    items = []
    for name, (public, rules) in servers.items():
        server = _id("d", "Microsoft.Sql", "servers", name)
        items.append(_item(server, {"publicNetworkAccess": public} if public else {}))
        listed = [
            _item(f"{server}/firewallRules/r{n}", {"startIpAddress": a, "endIpAddress": b})
            for n, (a, b) in enumerate(rules or [])
        ]
        answer = (200, {}, {"value": listed}) if rules is not None else (500, {}, {})
        fake.answers[server + "/firewallRules"] = answer
    _listed(fake, "sql:servers", *items)
    disks = {
        "ownkey": "EncryptionAtRestWithCustomerKey",
        "platform": "EncryptionAtRestWithPlatformKey",
        "untold": None,
    }
    _listed(
        fake,
        "compute:disks",
        *[
            _item(
                _id("d", "Microsoft.Compute", "disks", n),
                {"encryption": {"type": t}} if t else {},
            )
            for n, t in disks.items()
        ],
    )
    given = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/"
    roles = {
        "outsiders": (OWNER, "ForeignGroup"),
        "someone": (OWNER, "User"),
        "reader": ("acdd72a7-3385-48ef-bd42-f606fba81ae7", "ForeignGroup"),
    }
    _listed(
        fake,
        "authorization:role_assignments",
        *[
            _item(
                given + name,
                {
                    "roleDefinitionId": "/providers/x/roleDefinitions/" + role,
                    "principalId": PEOPLE[0],
                    "principalType": kind,
                    "scope": f"/subscriptions/{SUB}",
                },
            )
            for name, (role, kind) in roles.items()
        ],
    )


def test_C_08_storage_databases_disks_and_owners_are_bad_good_or_unknown(
    csx, azure, monkeypatch, tmp_path
):
    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    _data_estate(fake)
    out = tmp_path / "azure.json"
    base = ("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    status, told = csx(*base, "--disks-need-own-key")
    snap = json.loads(out.read_text(encoding="utf-8"))
    # Worked out by hand.
    assert _named(snap) == [
        ("azure", "DATABASE_OPEN_TO_ALL_OF_AZURE"),
        ("halves", "DATABASE_OPEN_TO_INTERNET"),
        ("outsiders", "OWNER_FOR_OUTSIDERS"),
        ("plain", "STORAGE_WITHOUT_HTTPS"),
        ("platform", "DISK_WITHOUT_OWN_KEY"),
        ("public", "STORAGE_PUBLIC_ACCESS_ALLOWED"),
        ("world", "DATABASE_OPEN_TO_INTERNET"),
    ], told
    said = " | ".join(snap["not_checked"])
    for unknown in (
        "storage account silent",
        "database server silent",
        "database server broken",
        "disk untold",
        "Owner role",
    ):
        assert unknown in said, (unknown, said)
    for clean in ("shut", "walled", "closed", "office", "ownkey", "reader"):
        assert f" {clean}:" not in said, (clean, said)
    assert status == 2 and snap["coverage"]["asked:disk_customer_key"] == "complete"
    # Without the wish for an own key the disks are not judged, and nobody calls them solved.
    status, told = csx(*base)
    snap = json.loads(out.read_text(encoding="utf-8"))
    assert "DISK_WITHOUT_OWN_KEY" not in {f["rule"] for f in snap["findings"]}, told
    assert "asked:disk_customer_key" not in snap["coverage"], snap["coverage"]


def test_C_09_the_map_says_what_depends_on_it_and_why_or_unknown(
    api, csx, azure, monkeypatch, tmp_path
):
    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    ids = _estate(fake)
    out = tmp_path / "azure.json"
    csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    snap = json.loads(out.read_text(encoding="utf-8"))
    key = {r["aws_id"]: r["key"] for r in snap["resources"]}
    net = next(r["key"] for r in snap["resources"] if r["resource_type"] == "virtual_network")

    def touched(resource, path=out):
        status, text = csx("impact", "--snapshot", path, "--resource", resource, "--json")
        assert status == 0, text
        told = json.loads(text)
        rows = told["direct"] + told["indirect"]
        return told, sorted((r["resource_type"], r["name"]) for r in rows)

    # Worked out by hand from the estate.
    told, rows = touched(net)
    assert rows == [("interface", "card1"), ("subnet", "a"), ("virtual_machine", "vm1")], rows
    assert all(r["reason"] for r in told["direct"] + told["indirect"]), told
    assert told["impact_level"] == "at least limited" and "peering" in told["not_covered"]
    told, rows = touched(key[_short(ids["nsg"])])
    assert rows == [
        ("interface", "card1"),
        ("security_rule", "DenyAll"),
        ("security_rule", "admin"),
        ("subnet", "a"),
        ("virtual_machine", "vm1"),
    ], rows
    disk = key[_short(ids["disk"])]
    assert touched(disk)[1] == [("virtual_machine", "vm1")]
    told, rows = touched(key[_short(ids["machine"])])
    assert rows == [] and told["impact_level"] == "none found in what was read", told
    assert "load balancers" in told["not_covered"], told
    database = next(
        r["key"]
        for r in snap["resources"]
        if (r["service"], r["resource_type"]) == ("sql", "server")
    )
    told, rows = touched(database)
    assert rows == [("firewall_rule", "all")] and "programs that connect" in told["not_covered"]
    status, text = csx("impact", "--snapshot", out, "--resource", net)
    assert status == 0 and "the subnet is a part of this network" in text, text
    # The server gives the same answer.
    _, token = api.user("Max Map")
    pid = api.project(token, "map")
    sid = _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", snap))["id"]
    query = f"snapshot_id={sid}&resource={net}"
    served = _ok(api(token, "GET", f"/v1/projects/{pid}/impact?{query}"))
    assert len(served["direct"]) == 1 and len(served["indirect"]) == 2, served
    graph = _ok(api(token, "GET", f"/v1/projects/{pid}/graph?{query}"))
    assert all(n["key"].startswith("azure:") for n in graph["nodes"]) and graph["edges"]
    # Old, or read only in part: unknown, whatever was found.
    old = tmp_path / "old.json"
    when = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    old.write_text(json.dumps({**snap, "captured_at": when}), encoding="utf-8")
    assert touched(net, old)[0]["impact_level"] == "unknown"
    assert touched(key[_short(ids["machine"])], old)[0]["impact_level"] == "unknown"
    fake.answers[_provider_path("compute:virtual_machines")] = (403, {}, {})
    part = tmp_path / "part.json"
    csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", part)
    told, rows = touched(net, part)
    assert told["impact_level"] == "unknown" and ("interface", "card1") in rows, told
    assert "compute:virtual_machines" in " ".join(told["incomplete_reasons"]), told


def test_C_10_azure_findings_live_the_whole_life_everywhere(api, csx, azure, monkeypatch, tmp_path):
    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    out, data = tmp_path / "azure.json", tmp_path / "data"
    _, token = api.user("Lia Life")
    pid = api.project(token, "life")

    def scan(rules, groups_refused=False):
        _cards(fake, {"web": (None, rules, "Standard")})
        if groups_refused:
            fake.answers[_provider_path("network:security_groups")] = (403, {}, {})
        time.sleep(0.05)  # every scan is newer than the one before
        csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
        _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", json.loads(out.read_text())))
        status, told = csx("findings", "--data", data, "--snapshot", out)
        assert status == 0, told
        items = _ok(api(token, "GET", f"/v1/projects/{pid}/findings"))["items"]
        kept = json.loads((data / "finding-states.json").read_text())["findings"].values()
        server = sorted((f["rule"], f["state"]) for f in items)
        assert server == sorted((f["rule"], f["state"]) for f in kept), (server, told)
        return server

    ssh = "SSH_OPEN_TO_INTERNET"
    open_rules, shut = [_allow(100, "22")], [_deny(100, "22")]
    assert scan(open_rules) == [(ssh, "open")]
    # Read only in part: nothing is solved. Read, but not to be judged: nothing is solved either.
    assert scan(open_rules, groups_refused=True) == [(ssh, "open")]
    assert scan([_allow(100, "22", "Storage")]) == [(ssh, "open")]
    assert scan(shut) == [(ssh, "fixed")]
    assert scan(open_rules) == [(ssh, "reopened")]
    finding = _ok(api(token, "GET", f"/v1/projects/{pid}/findings"))["items"][0]["id"]
    until = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    body = {"reason": "a test machine", "expires_at": until}
    _ok(api(token, "POST", f"/v1/projects/{pid}/findings/{finding}/suppress", body))
    _cards(fake, {"web": (None, open_rules, "Standard")})
    csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", json.loads(out.read_text())))
    states = _ok(api(token, "GET", f"/v1/projects/{pid}/findings"))["items"]
    assert [(f["rule"], f["state"]) for f in states] == [(ssh, "suppressed")], states
    # A file that cannot be judged is refused, not taken as nothing to say.
    bad = json.loads(out.read_text())
    for record in bad["resources"]:
        if record["resource_type"] == "security_rule":
            record["attributes"]["group_id"] = ["a", "b"]
    assert api(token, "POST", f"/v1/projects/{pid}/snapshots", bad)[0] == 400
    status, told = csx("ask", "how many high findings are there?", "--snapshot", out)
    assert status == 0 and "1 High findings" in told and "Sources:" in told, told
    # The watch: says it once, keeps it while it cannot judge, and says when it is solved.
    watch = ("watch", "--azure", "--subscription", SUB, "--data", tmp_path / "watch", "--once")
    said = []
    for rules in (open_rules, open_rules, [_allow(100, "22", "Storage")], shut):
        _cards(fake, {"web": (None, rules, "Standard")})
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


def test_C_11_costs_come_from_a_dated_price_file_and_unknown_stays_unknown(
    csx, azure, monkeypatch, tmp_path
):
    fake = azure()
    monkeypatch.setenv("CSX_AZURE_SIMULATE", fake.url)
    here = {"location": "westeurope"}
    compute, net = "Microsoft.Compute", "Microsoft.Network"

    def server(name, os_type="Linux", size="Standard_B2s"):
        profile = {"osDisk": {"osType": os_type}}
        properties = {"hardwareProfile": {"vmSize": size}, "storageProfile": profile}
        return _item(_id("g", compute, "virtualMachines", name), properties, **here)

    servers = [
        server("run"),
        server("off"),
        server("halted"),
        server("win", "Windows"),
        server("mute"),
        server("rare", size="Standard_Z9"),
    ]
    states = {"run": "running", "off": "deallocated", "halted": "stopped", "win": "running"}
    states["rare"] = "running"
    _listed(fake, "compute:virtual_machines", *servers)
    path = _provider_path("compute:virtual_machines")
    told_states = []
    for one in servers:
        state = states.get(one["name"])
        view = {"statuses": [{"code": f"PowerState/{state}"}]} if state else {}
        told_states.append({"id": one["id"], "properties": {"instanceView": view}})
    query = f"{path}?api-version=2026-04-01&statusOnly=true"
    fake.answers[query] = (200, {}, {"value": told_states})
    disks = {
        "small": ("Premium_LRS", 30),
        "big": ("Standard_LRS", 512),
        "ultra": ("UltraSSD_LRS", 8),
    }
    _listed(
        fake,
        "compute:disks",
        *[
            _item(_id("g", compute, "disks", n), {"diskSizeGB": g}, sku={"name": k}, **here)
            for n, (k, g) in disks.items()
        ],
    )
    address = _item(
        _id("g", net, "publicIPAddresses", "ip"),
        {"publicIPAllocationMethod": "Static"},
        sku={"name": "Standard"},
        **here,
    )
    _listed(fake, "network:public_addresses", address)
    prices = tmp_path / "prices"
    prices.mkdir()
    (prices / "azure_prices_westeurope.json").write_text(
        json.dumps(
            {
                "schema": "cloudspartanx-azure-prices-1",
                "region": "westeurope",
                "price_date": "2026-12-01",
                "vm_linux_hourly_usd": {"Standard_B2s": "0.05"},
                "disk_monthly_usd": {"Premium_LRS|P4": "7.30", "Standard_LRS|S20": "21.90"},
                "public_ip_hourly_usd": {"Standard|Static": "0.005"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSX_PRICE_DIR", str(prices))
    out = tmp_path / "azure.json"
    csx("scan", "--azure", "--subscription", SUB, "--snapshot-out", out)
    status, told = csx("money", "today", "--snapshot", out)
    assert status == 0, told
    cost = json.loads(told[told.index("{") :])
    # By hand, by the hour: run 0.05 + halted 0.05 (stopped, still held) + off 0
    # + small disk 7.30/730 + big disk 21.90/730 + address 0.005 = 0.145
    assert cost["hourly_usd"] == "0.1450" and cost["price_date"] == "2026-12-01", cost
    assert cost["at_least"] is True and cost["monthly_label"] == "at least $105.85/month", cost
    assert "Azure" in cost["note"] and "AWS" not in cost["note"], cost["note"]
    assert sorted(u["name"] for u in cost["unknown"]) == ["mute", "rare", "ultra", "win"]
    # No price file for the region: unknown, not nothing.
    (prices / "azure_prices_westeurope.json").unlink()
    status, told = csx("money", "today", "--snapshot", out)
    cost = json.loads(told[told.index("{") :])
    assert cost["price_date"] == "unknown" and cost["at_least"] is True, cost
    assert len(cost["unknown"]) >= 8 and cost["hourly_usd"] == "0.0000", cost
    # The file that is shipped says where it is from and when; the tool made it.
    monkeypatch.delenv("CSX_PRICE_DIR")
    shipped = json.loads((DATA / "azure_prices_westeurope.json").read_text(encoding="utf-8"))
    assert shipped["source"].startswith("https://prices.azure.com/") and shipped["price_date"]
    assert float(shipped["vm_linux_hourly_usd"]["Standard_B2s"]) > 0
    status, told = csx("money", "today", "--snapshot", out)
    assert json.loads(told[told.index("{") :])["price_date"] == shipped["price_date"], told


def test_C_11_the_tool_takes_only_the_plain_price_of_each_thing(csx, monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("csx_prices", DATA.parents[2] / "tools/prices.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)

    def row(product, sku, meter, price, unit="1 Hour", size="Standard_B2s", kind="Consumption"):
        return {
            "productName": product,
            "skuName": sku,
            "meterName": meter,
            "retailPrice": price,
            "unitOfMeasure": unit,
            "armSkuName": size,
            "type": kind,
            "currencyCode": "USD",
        }

    bs = "Virtual Machines BS Series"
    vm = tool.azure_vm_tables(
        [
            row(bs, "B2s", "B2s", 0.048),
            row(bs + " Windows", "B2s", "B2s", 0.056),
            row(bs, "B2s Spot", "B2s Spot", 0.01),
            row(bs, "B2s", "B2s", 0.9, kind="DevTestConsumption"),
            row(bs, "B4ms", "B4ms", 0.1, size="Standard_B4ms"),
            row(bs, "B4ms", "B4ms", 0.2, size="Standard_B4ms"),  # two prices: none is taken
        ]
    )
    assert vm == {"vm_linux_hourly_usd": {"Standard_B2s": "0.048"}}, vm
    premium = "Premium SSD Managed Disks"
    disks = tool.azure_disk_tables(
        [
            row(premium, "P10 LRS", "P10 LRS Disk", 21.68, "1/Month"),
            row(premium, "P10 LRS", "P10 LRS Disk Mount", 1.18, "1/Month"),
            row(premium, "Snapshots LRS", "LRS Snapshots", 0.14, "1 GB/Month"),
        ]
    )
    assert disks == {"disk_monthly_usd": {"Premium_LRS|P10": "21.68"}}, disks
    # What the tool makes is what the product reads: one server and one disk of 100 GB.
    priced = {"price_date": "2026-12-02", **vm, **disks}
    (tmp_path / "azure_prices_westeurope.json").write_text(json.dumps(priced), encoding="utf-8")
    monkeypatch.setenv("CSX_PRICE_DIR", str(tmp_path))
    resources = [
        {
            "key": f"azure:{HASH}:all:compute:{kind}:{kind}",
            "service": "compute",
            "resource_type": kind,
            "region": "westeurope",
            "name": kind,
            "attributes": attributes,
        }
        for kind, attributes in (
            (
                "virtual_machine",
                {"power_state": "running", "os_type": "Linux", "vm_size": "Standard_B2s"},
            ),
            ("disk", {"size_gb": 100, "sku": "Premium_LRS"}),
        )
    ]
    path = tmp_path / "azure.json"
    path.write_text(json.dumps({"cloud": "azure", "region": "all", "resources": resources}))
    status, told = csx("money", "today", "--snapshot", path)
    assert status == 0, told
    # By hand: 0.048 + 21.68 / 730 = 0.0777 by the hour.
    assert json.loads(told)["hourly_usd"] == "0.0777", told


# One example of each kind the Pass table names: attribute -> (as it is, as it is changed to).
EXAMPLES = {
    "azurerm_resource_group": {"name": ('"a"', '"b"'), "location": ('"westeurope"', '"eastus"')},
    "azurerm_virtual_network": {
        "name": ('"v"', '"w"'),
        "location": ('"westeurope"', '"eastus"'),
        "address_space": ('["10.0.0.0/16"]', '["10.0.0.0/8"]'),
        "dns_servers": ('["10.0.0.4"]', '["203.0.113.5"]'),
    },
    "azurerm_network_security_group": {
        "name": ('"n"', '"m"'),
        "location": ('"westeurope"', '"eastus"'),
        "security_rule": ("[]", "var.rules"),
    },
    "azurerm_network_security_rule": {
        "name": ('"r"', '"s"'),
        "priority": ("200", "100"),
        "direction": ('"Inbound"', '"Outbound"'),
        "access": ('"Deny"', '"Allow"'),
        "protocol": ('"Tcp"', '"*"'),
        "source_port_range": ('"*"', '"1024"'),
        "destination_port_range": ('"8080"', '"8081"'),
        "source_address_prefix": ('"10.0.0.0/8"', '"VirtualNetwork"'),
        "destination_address_prefix": ('"*"', '"10.0.0.4"'),
        "network_security_group_name": ('"n"', '"m"'),
        "description": ('"one"', '"two"'),
    },
    "azurerm_public_ip": {
        "name": ('"p"', '"q"'),
        "sku": ('"Standard"', '"Basic"'),
        "allocation_method": ('"Static"', '"Dynamic"'),
    },
    "azurerm_linux_virtual_machine": {
        "name": ('"vm"', '"vn"'),
        "size": ('"Standard_B2s"', '"Standard_B4ms"'),
        "disable_password_authentication": ("true", "false"),
        "network_interface_ids": ('["a"]', '["a", "b"]'),
        "custom_data": ('"eA=="', '"eQ=="'),
    },
    "azurerm_managed_disk": {
        "name": ('"d"', '"e"'),
        "disk_size_gb": ("32", "64"),
        "storage_account_type": ('"Premium_LRS"', '"Standard_LRS"'),
        "public_network_access_enabled": ("false", "true"),
    },
    "azurerm_storage_account": {
        "name": ('"s"', '"t"'),
        "account_tier": ('"Standard"', '"Premium"'),
        "min_tls_version": ('"TLS1_2"', '"TLS1_0"'),
        "https_traffic_only_enabled": ("true", "false"),
        "enable_https_traffic_only": ("true", "false"),
        "public_network_access_enabled": ("false", "true"),
        "allow_nested_items_to_be_public": ("false", "true"),
    },
    "azurerm_mssql_server": {
        "name": ('"s"', '"t"'),
        "version": ('"12.0"', '"2.0"'),
        "public_network_access_enabled": ("false", "true"),
        "minimum_tls_version": ('"1.2"', '"1.0"'),
    },
    "azurerm_postgresql_flexible_server": {
        "name": ('"s"', '"t"'),
        "sku_name": ('"B_Standard_B1ms"', '"GP_Standard_D2s_v3"'),
        "public_network_access_enabled": ("false", "true"),
    },
}


def _tf(kind, attributes):
    lines = "".join(f"  {name} = {value}\n" for name, value in attributes.items())
    return f'resource "{kind}" "x" {{\n{lines}}}\n'


def _checked(csx, tmp_path, name, old, new):
    for side, text in (("old", old), ("new", new)):
        folder = tmp_path / name / side
        folder.mkdir(parents=True)
        (folder / "main.tf").write_text(text, encoding="utf-8")
    return csx("check", "--old", tmp_path / name / "old", "--new", tmp_path / name / "new")


def _nsg_rule(name, **more):
    of = {
        "name": f'"{name}"',
        "priority": "100",
        "direction": '"Inbound"',
        "access": '"Allow"',
        "protocol": '"Tcp"',
        "source_port_range": '"*"',
        "destination_port_range": '"22"',
        "source_address_prefix": '"*"',
        "destination_address_prefix": '"*"',
        "network_security_group_name": "azurerm_network_security_group.x.name",
        **more,
    }
    return _tf("azurerm_network_security_rule", of).replace('"x" {', f'"{name}" {{', 1)


def test_C_12_opening_a_dangerous_port_is_block_and_unproven_is_not_checked(csx, tmp_path):
    nsg = _tf("azurerm_network_security_group", {"name": '"n"'})
    inline = _nsg_rule("a").split("{", 1)[1].split("network_security_group_name")[0]
    inline = nsg.replace("}\n", "  security_rule {" + inline + "  }\n}\n")
    wall = _nsg_rule("wall", priority="90", access='"Deny"', destination_port_range='"*"')
    sql = {"start_ip_address": '"0.0.0.0"', "end_ip_address": '"255.255.255.255"'}
    blocked = {
        "rule": (nsg, nsg + _nsg_rule("a")),
        "inline": (nsg, inline),
        "range": (nsg, nsg + _nsg_rule("a", destination_port_range='"3000-4000"')),
        "wallgone": (nsg + _nsg_rule("a") + wall, nsg + _nsg_rule("a")),
        "database": ("", _tf("azurerm_mssql_firewall_rule", sql)),
    }
    for name, (old, new) in blocked.items():
        status, told = _checked(csx, tmp_path, name, old, new)
        assert status == 1 and "Result: BLOCK" in told and "internet" in told, (name, told)
        assert "INV-SEC" not in told, "a rule of AWS was said about Azure"
    unproven = {
        "shadowed": (nsg + wall, nsg + wall + _nsg_rule("a")),
        "variable": (nsg, nsg + _nsg_rule("a", source_address_prefix="var.who")),
        "web": (nsg, nsg + _nsg_rule("a", destination_port_range='"443"')),
        "office": (nsg, nsg + _nsg_rule("a", source_address_prefix='"203.0.113.0/24"')),
        "unknownwall": (
            nsg + wall.replace('"90"', "var.p").replace("90", "var.p"),
            nsg + wall.replace("90", "var.p") + _nsg_rule("a"),
        ),
        "already": (
            nsg + _nsg_rule("a"),
            nsg + _nsg_rule("a").replace('name = "a"', 'name = "renamed"'),
        ),
        "gone": (nsg + _nsg_rule("a"), nsg),
        "other": ("", 'resource "azurerm_key_vault" "k" {\n  name = "k"\n}\n'),
        "local": ("locals {\n  a = 1\n}\n" + nsg, "locals {\n  a = 2\n}\n" + nsg),
    }
    for name, (old, new) in unproven.items():
        status, told = _checked(csx, tmp_path, name, old, new)
        assert status == 2 and "Result: NOT_CHECKED" in told, (name, status, told)
    assert "already open" in _checked(csx, tmp_path, "again", *unproven["already"])[1]
    for side, words in (("old", "one"), ("new", "two")):
        (tmp_path / "notes" / side).mkdir(parents=True)
        (tmp_path / "notes" / side / "main.tf").write_text(nsg, encoding="utf-8")
        (tmp_path / "notes" / side / "README.md").write_text(words, encoding="utf-8")
    sides = (tmp_path / "notes" / "old", tmp_path / "notes" / "new")
    status, told = csx("check", "--old", sides[0], "--new", sides[1])
    assert status == 0 and "Result: PASS" in told, told
    status, told = _checked(csx, tmp_path, "same", nsg + wall, nsg + wall)
    assert status == 0 and "Result: PASS" in told, told


def test_C_12_only_the_changes_of_the_short_table_may_pass(csx, tmp_path):
    assert set(EXAMPLES) == set(PASS_CHANGES), sorted(PASS_CHANGES)
    assert all(reason for table in PASS_CHANGES.values() for reason in table.values())
    passed = []
    for kind, attributes in EXAMPLES.items():
        start = {name: old for name, (old, _new) in attributes.items()}
        changes = {name: new for name, (_old, new) in attributes.items()}
        changes["tags"] = '{ Owner = "x" }'
        changes["count"] = "2"
        changes["something_unknown"] = '"x"'
        for name, new in changes.items():
            status, told = _checked(
                csx,
                tmp_path,
                f"{kind}-{name}",
                _tf(kind, start),
                _tf(kind, {**start, name: new}),
            )
            assert status in (0, 1, 2), told
            if status == 0:
                passed.append((kind, name))
    # Every Pass is in the table, and what the table names does pass when tried the safe way.
    assert all(name in PASS_CHANGES[kind] for kind, name in passed), passed
    assert sorted(passed) == sorted(
        [(kind, "tags") for kind in EXAMPLES] + [("azurerm_network_security_rule", "description")]
    ), passed
    # The safe way of the one-way settings passes; each was tried the unsafe way above.
    for kind, name, old, new in (
        ("azurerm_storage_account", "https_traffic_only_enabled", "false", "true"),
        ("azurerm_storage_account", "public_network_access_enabled", "true", "false"),
        ("azurerm_mssql_server", "public_network_access_enabled", "true", "false"),
    ):
        sides = []
        for side, value in (("old", old), ("new", new)):
            sides.append(tmp_path / f"safe-{kind}-{name}" / side)
            sides[-1].mkdir(parents=True)
            (sides[-1] / "main.tf").write_text(_tf(kind, {name: value}), encoding="utf-8")
        status, told = csx("check", "--old", sides[0], "--new", sides[1])
        assert status == 0 and name in PASS_CHANGES[kind], told
