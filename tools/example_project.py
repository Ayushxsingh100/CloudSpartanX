"""Fill one new project in a running API with an example, made from a simulated AWS account.

    $env:CSX_API_URL = "http://127.0.0.1:8000"
    $env:CSX_API_TOKEN = "csx_..."
    python tools/example_project.py

With ``--record FILE`` it also saves what the API answers. The website shows that file as its
example data, so the example is real output of the product. No real AWS and no AI model is used.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from example_clouds import snapshots as other_clouds
from moto import mock_aws

from cloudspartanx.api_client import ApiClient
from cloudspartanx.code_bundle import CodeFolder, bundle_hash
from cloudspartanx.fake_aws import simulated_deploy
from cloudspartanx.identity import make_account_ref
from cloudspartanx.scan import scan_aws
from cloudspartanx.snapshot import build_snapshot, observed_findings

FIXTURES: Final = Path(__file__).resolve().parents[1] / "engine/fixtures/canonical_regression"
REGION: Final = "us-east-1"
BUCKET: Final = 'resource "aws_s3_bucket" "reports" {\n  bucket = "example-reports"\n}\n'
BUCKET_CLOSED: Final = BUCKET + """
resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
"""
SERVER: Final = """provider "aws" {
  region = "us-east-1"
}

resource "aws_instance" "web" {
  ami           = "ami-12345678"
  instance_type = "%s"
}
"""


def _snapshot(session: Any) -> dict[str, Any]:
    ref = make_account_ref("000000000000")
    scan = scan_aws(session, include_extended=True)
    snap = build_snapshot(
        scan.inventory,
        account_ref=ref,
        region=REGION,
        coverage=scan.coverage,
        not_checked=scan.not_checked,
    )
    return {**snap, "findings": observed_findings(scan, account_ref=ref, region=REGION)}


def _code(files: dict[str, str]) -> CodeFolder:
    return CodeFolder(files=files, code_hash=bundle_hash(files), other_hash="")


def _fixture(name: str) -> CodeFolder:
    return _code({p.name: p.read_text("utf-8") for p in sorted((FIXTURES / name).glob("*.tf"))})


def _fix(
    api: ApiClient, old: CodeFolder, new: CodeFolder, resource: str, kind: str, finding: str | None
) -> dict[str, Any]:
    job = api.server_check(old, new)
    body = {"before_hash": old.code_hash, "after_hash": new.code_hash, "change_kind": kind}
    more = {"job_id": job["id"], "resource": resource, "finding_id": finding}
    return api.call("POST", "/fixes", {**body, **more})


def _decide(api: ApiClient, fix: dict[str, Any], decision: str, reason: str) -> None:
    body = {"version_hash": fix["version_hash"], "decision": decision, "reason": reason}
    api.call("POST", f"/fixes/{fix['id']}/decision", body)


def _finding(api: ApiClient, rule: str) -> str:
    return str(api.call("GET", f"/findings?type={rule}")["items"][0]["id"])


def fill(api: ApiClient) -> None:
    for words, severity, on in (
        ("No server may be open to the internet on port 22", "Critical", True),
        ("No database may be public", "High", True),
        ("No GPU server may run longer than 6 hours", "High", True),
        ("All buckets must be encrypted", "Medium", False),
    ):
        rule = api.call("POST", "/guard/rules", {"words": words, "severity": severity})
        if on:
            body = {"policy_hash": rule["policy_hash"]}
            api.call("POST", f"/guard/rules/{rule['id']}/on", body)
    # Azure and Google Cloud first, so the newest scan stays the one of AWS.
    for snap in other_clouds():
        api.call("POST", "/snapshots", snap)
    with mock_aws():
        session = simulated_deploy(FIXTURES / "baseline").session
        s3, ec2 = session.client("s3"), session.client("ec2")
        s3.create_bucket(Bucket="example-reports")
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=100, VolumeType="gp3")
        tags = [{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "training"}]}]
        group = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["app"]}])
        ec2.run_instances(
            ImageId=ec2.describe_images()["Images"][0]["ImageId"],
            MinCount=1,
            MaxCount=1,
            InstanceType="g4dn.xlarge",
            TagSpecifications=tags,
            SubnetId=ec2.describe_subnets(
                Filters=[{"Name": "vpc-id", "Values": [group["SecurityGroups"][0]["VpcId"]]}]
            )["Subnets"][0]["SubnetId"],
            SecurityGroupIds=[group["SecurityGroups"][0]["GroupId"]],
        )
        api.call("POST", "/snapshots", _snapshot(session))

        # The bucket: checked, approved, merged, and proven by the next scan.
        old, new = _code({"main.tf": BUCKET}), _code({"main.tf": BUCKET_CLOSED})
        found = _finding(api, "S3_PUBLIC_ACCESS_NOT_BLOCKED")
        fix = _fix(api, old, new, "aws_s3_bucket.reports", "block_public_access", found)
        _decide(api, fix, "approved", "The reports are for our team only.")
        api.call("POST", f"/fixes/{fix['id']}/merged")
        names = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy")
        closed = dict.fromkeys((*names, "RestrictPublicBuckets"), True)
        s3.put_public_access_block(Bucket="example-reports", PublicAccessBlockConfiguration=closed)
        time.sleep(1.1)
        api.call("POST", "/snapshots", _snapshot(session))

    # Open SSH: checked, and waiting for a person. A bigger server: checked, and refused.
    old, new = _code({"main.tf": SERVER % "t3.micro"}), _code({"main.tf": SERVER % "t3.small"})
    fix = _fix(api, old, new, "aws_instance.web", "instance_type", None)
    _decide(api, fix, "rejected", "Not needed before the summer.")
    found = _finding(api, "SSH_OPEN_TO_INTERNET")
    fixed = (_fixture("baseline"), _fixture("patch_safe"))
    _fix(api, *fixed, "aws_security_group_rule.app_ssh_public", "close_ssh", found)
    ends = datetime.now(UTC) + timedelta(days=30)
    accepted = _finding(api, "VPC_FLOW_LOGS_MISSING")
    body = {"reason": "A test network, it is removed next month.", "expires_at": ends.isoformat()}
    api.call("POST", f"/findings/{accepted}/suppress", body)

    note = {"kind": "finding", "subject": found, "text": "We close this in the next change."}
    api.call("POST", "/notes", note)
    api.call("POST", "/report-plans", {"every": "weekly", "timezone": "UTC"})
    api.call("POST", "/connections", {"kind": "findings_import", "name": "Scanner import"})
    api.call("POST", "/chat", {"question": "how many high findings are there"})


class _Recorder:
    """Ask the API like the website does, and keep the answers with stable IDs."""

    def __init__(self, url: str, token: str) -> None:
        self._url, self._token = url, token
        self.answers: dict[str, Any] = {}

    def get(self, path: str) -> dict[str, Any]:
        request = urllib.request.Request(
            self._url + path, headers={"Authorization": f"Bearer {self._token}"}
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=30) as answer:
                data = json.load(answer)
        except urllib.error.HTTPError as exc:
            if exc.code != 429:
                raise
            time.sleep(int(exc.headers.get("Retry-After", "60")) + 1)  # the limit per minute
            return self.get(path)
        self.answers[path] = data
        return dict(data)

    def text(self) -> str:
        text = json.dumps({"made_at": datetime.now(UTC).isoformat(), "answers": self.answers})
        ids: dict[str, str] = {}
        uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        plain = re.sub(
            uuid, lambda m: ids.setdefault(m[0], f"00000000-0000-4000-8000-{len(ids):012x}"), text
        )
        data = json.loads(plain)
        lines = (f"{json.dumps(p)}: {json.dumps(a)}" for p, a in data["answers"].items())
        made = json.dumps(data["made_at"])
        return f'{{"made_at": {made}, "answers": {{\n' + ",\n".join(lines) + "\n}}\n"


def record(url: str, token: str, pid: str) -> str:
    rec = _Recorder(url, token)
    base, page = f"/v1/projects/{pid}", "limit=100"
    rec.get("/v1/me")
    mine = [p for p in rec.get(f"/v1/projects?{page}")["items"] if p["id"] == pid]
    rec.answers[f"/v1/projects?{page}"] = {"items": mine, "next_cursor": None}
    rec.get("/v1/tokens")
    for name in ("members", "guard/rules", "guard/conflicts"):
        rec.get(f"{base}/{name}")
    rec.get(f"{base}/audit?{page}")
    snaps = rec.get(f"{base}/snapshots?{page}")["items"]
    for snap in snaps:
        resources = rec.get(f"{base}/resources?snapshot_id={snap['id']}&{page}")["items"]
        newest = next(s for s in snaps if s["cloud"] == snap["cloud"])
        for res in resources if snap is newest else []:
            where = f"snapshot_id={snap['id']}&resource={urllib.parse.quote(res['resource_key'])}"
            rec.get(f"{base}/graph?{where}&depth=1")
            rec.get(f"{base}/impact?{where}")
    for found in rec.get(f"{base}/findings?{page}")["items"]:
        rec.get(f"{base}/findings/{found['id']}")
    for fix in rec.get(f"{base}/fixes?{page}")["items"]:
        rec.get(f"{base}/runs/{fix['check_run_id']}")
    for rule in rec.answers[f"{base}/guard/rules"]["items"]:
        rec.get(f"{base}/guard/rules/{rule['id']}")
    _record_pages(rec, base, page, snaps)
    return rec.text()


def _quote(text: str) -> str:
    """Like encodeURIComponent of the website."""
    return urllib.parse.quote(text, safe="-_.!~*'()")


def _record_pages(rec: _Recorder, base: str, page: str, snaps: list[dict[str, Any]]) -> None:
    month = datetime.now(UTC).strftime("%Y-%m")
    for name in ("money", "money/whatif", "guardian", "dashboard", "accounts", "reports", "status"):
        rec.get(f"{base}/{name}")
    rec.get(f"{base}/reports/month?month={month}")
    rec.get("/v1/messages")
    rec.get(f"{base}/jobs?{page}")
    for conn in rec.get(f"{base}/connections")["items"]:
        rec.get(f"{base}/connections/{conn['id']}/deliveries")
    for talk in rec.get(f"{base}/chat")["items"]:
        rec.get(f"{base}/chat/{talk['id']}")
    keys: list[str] = []
    for snap in snaps:
        listed = rec.answers[f"{base}/resources?snapshot_id={snap['id']}&{page}"]["items"]
        keys += [r["resource_key"] for r in listed if r["resource_key"]]
    findings = rec.answers[f"{base}/findings?{page}"]["items"]
    keys += [f["resource_key"] for f in findings]
    for key in sorted(set(keys)):
        try:
            found = rec.get(f"{base}/resource?key={_quote(key)}")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:  # a finding can be about something that is no resource
                raise
            continue
        rec.get(f"{base}/notes?kind=resource&subject={_quote(key)}")
        for used in [u for side in ("direct", "indirect") for u in found["impact"][side]]:
            keys.append(used["key"])
    for found in findings:
        rec.get(f"{base}/findings/{found['id']}/page")
        rec.get(f"{base}/notes?kind=finding&subject={found['id']}")
    for fix in rec.answers[f"{base}/fixes?{page}"]["items"]:
        rec.get(f"{base}/fixes/{fix['id']}/page")
        rec.get(f"{base}/notes?kind=fix&subject={fix['id']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--name", default="Example project")
    parser.add_argument("--record", type=Path, help="Save the answers of the API in this file")
    args = parser.parse_args()
    url = os.environ.get("CSX_API_URL", "").strip().rstrip("/")
    token = os.environ.get("CSX_API_TOKEN", "").strip()
    api = ApiClient("0" * 8 + "-0000-0000-0000-" + "0" * 12)
    api._base = f"{url}/v1/projects"  # noqa: SLF001
    pid = str(api.call("POST", "", {"name": args.name})["id"])
    fill(ApiClient(pid))
    print(f"Made the project {args.name}: {pid}")
    if args.record:
        args.record.write_text(record(url, token, pid), encoding="utf-8", newline="\n")
        print(f"Saved the answers in {args.record}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
