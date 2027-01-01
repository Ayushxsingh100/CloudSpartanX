"""Second day, phase C: read Azure. No real Azure was used: every answer here is made up."""

import json
from datetime import UTC, datetime, timedelta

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
