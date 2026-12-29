"""Phase 7 API & PostgreSQL tests: migration 0002, RLS isolation, snapshots, findings."""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from cloudspartanx_api.admin import create_user
from cloudspartanx_api.app import create_app
from cloudspartanx_api.config import Settings
from cloudspartanx_api.db import connect

REPO_ROOT = Path(__file__).resolve().parents[2]
_ACCOUNT = "a" * 64
ALEMBIC_INI = REPO_ROOT / "src" / "cloudspartanx_api" / "migrations" / "alembic.ini"


def _role_url(owner_url: str, role: str, password: str) -> str:
    p = urllib.parse.urlparse(owner_url)
    hostport = f"{p.hostname}:{p.port}" if p.port else (p.hostname or "localhost")
    netloc = f"{role}:{urllib.parse.quote(password, safe='')}@{hostport}"
    return urllib.parse.urlunparse((p.scheme, netloc, p.path, p.params, p.query, p.fragment))


def _run_alembic(owner_url: str, *args: str) -> None:
    env = dict(os.environ)
    env["CSX_MIGRATION_DATABASE_URL"] = owner_url
    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"alembic {' '.join(args)} failed:\n{proc.stderr}\n{proc.stdout}"


@pytest.fixture()
def pg_api_env() -> dict[str, Any]:
    owner_url = os.environ.get("CSX_TEST_DATABASE_URL", "")
    if not owner_url:
        pytest.skip("CSX_TEST_DATABASE_URL not set")
    _run_alembic(owner_url, "upgrade", "head")
    api_pw = secrets.token_urlsafe(16)
    with connect(owner_url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute(f"ALTER ROLE csx_api WITH LOGIN PASSWORD '{api_pw}'")
    api_url = _role_url(owner_url, "csx_api", api_pw)
    app = create_app(Settings(database_url=api_url))
    return {"owner_url": owner_url, "api_url": api_url, "client": TestClient(app)}


def _make_user_token(owner_url: str, name: str) -> tuple[str, dict[str, str]]:
    uid, token = create_user(owner_url, display_name=name)
    return str(uid), {"Authorization": f"Bearer {token}"}


def _sample_snapshot(
    captured_at: datetime,
    *,
    coverage: dict[str, str] | None = None,
    findings: list[dict[str, Any]] | None = None,
    vpcs: list[str] | None = None,
) -> dict[str, Any]:
    resources = [
        {
            "key": f"aws:{_ACCOUNT}:us-east-1:ec2:vpc:{vid}",
            "service": "ec2",
            "resource_type": "vpc",
            "aws_id": vid,
            "region": "us-east-1",
            "name": vid,
            "read": "ec2:vpcs",
            "attributes": {"cidr_block": "10.0.0.0/16"},
        }
        for vid in (vpcs or ["vpc-1"])
    ]
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": captured_at.isoformat(),
        "account_hash": _ACCOUNT,
        "account_last4": "9012",
        "region": "us-east-1",
        "coverage": coverage or {"ec2:vpcs": "complete", "ec2:security_group_rules": "complete"},
        "resources": resources,
        "not_checked": [],
        "findings": findings or [],
    }


def test_phase7_snapshots_findings_and_rls_isolation(pg_api_env: dict[str, Any]) -> None:
    owner_url = pg_api_env["owner_url"]
    client: TestClient = pg_api_env["client"]

    # Verify migration 0002 downgrades and upgrades cleanly
    _run_alembic(owner_url, "downgrade", "0001_initial")
    _run_alembic(owner_url, "upgrade", "head")

    _, hdr_a = _make_user_token(owner_url, "Alice")
    _, hdr_b = _make_user_token(owner_url, "Bob")

    proj_a = client.post(
        "/v1/projects", json={"name": f"A-{uuid.uuid4().hex[:6]}"}, headers=hdr_a
    ).json()["id"]
    proj_b = client.post(
        "/v1/projects", json={"name": f"B-{uuid.uuid4().hex[:6]}"}, headers=hdr_b
    ).json()["id"]

    t0 = datetime(2026, 12, 28, 10, 0, 0, tzinfo=UTC)
    finding_in = {
        "resource_key": f"aws:{_ACCOUNT}:us-east-1:ec2:security_group_rule:sgr-1",
        "rule": "SSH_OPEN_TO_INTERNET",
        "cause": "0.0.0.0/0",
        "severity": "High",
        "required_reads": ["ec2:security_group_rules"],
        "internet_reachable": True,
        "reaches_db": True,
        "sensitive_data": False,
    }
    r1 = client.post(
        f"/v1/projects/{proj_a}/snapshots",
        json=_sample_snapshot(t0, findings=[finding_in]),
        headers=hdr_a,
    )
    assert r1.status_code == 201, r1.text
    snap1_id = r1.json()["id"]

    # Cross-project isolation: Bob gets 404 on Alice's snapshot, resources, and findings
    assert (
        client.get(f"/v1/projects/{proj_a}/snapshots/{snap1_id}", headers=hdr_b).status_code == 404
    )
    assert client.get(f"/v1/projects/{proj_a}/resources", headers=hdr_b).status_code == 404
    assert client.get(f"/v1/projects/{proj_a}/findings", headers=hdr_b).status_code == 404

    flist = client.get(f"/v1/projects/{proj_a}/findings?state=open&min_score=80", headers=hdr_a)
    assert flist.status_code == 200
    items = flist.json()["items"]
    assert len(items) == 1
    fid = items[0]["id"]
    assert items[0]["risk_score"] == 85

    # Suppress then end suppression
    exp = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    sr = client.post(
        f"/v1/projects/{proj_a}/findings/{fid}/suppress",
        json={"reason": "maintenance window", "expires_at": exp},
        headers=hdr_a,
    )
    assert sr.status_code == 200, sr.text
    assert (
        client.delete(f"/v1/projects/{proj_a}/findings/{fid}/suppress", headers=hdr_b).status_code
        == 404
    )
    assert (
        client.delete(f"/v1/projects/{proj_a}/findings/{fid}/suppress", headers=hdr_a).status_code
        == 204
    )

    detail = client.get(f"/v1/projects/{proj_a}/findings/{fid}", headers=hdr_a).json()
    assert detail["state"] == "reopened"
    assert [e["event_type"] for e in detail["events"]] == [
        "opened",
        "suppressed",
        "suppression_ended",
    ]

    # Concurrent snapshot uploads do not fail or corrupt state
    def _upload(offset: int) -> int:
        resp = client.post(
            f"/v1/projects/{proj_b}/snapshots",
            json=_sample_snapshot(t0 + timedelta(minutes=offset), vpcs=[f"vpc-{offset}"]),
            headers=hdr_b,
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        codes = list(pool.map(_upload, range(1, 5)))
    assert all(c == 201 for c in codes)


def test_phase7_repairs(pg_api_env: dict[str, Any]) -> None:
    owner_url = pg_api_env["owner_url"]
    client: TestClient = pg_api_env["client"]
    _, hdr = _make_user_token(owner_url, "Repairs")
    now = datetime.now(UTC)
    finding = {
        "resource_key": f"aws:{_ACCOUNT}:us-east-1:lambda:function:f",
        "rule": "LAMBDA_PUBLIC_POLICY",
        "cause": "policy_principal=*",
        "severity": "Low",
        "required_reads": ["ec2:vpcs"],
    }

    def _project() -> str:
        return client.post("/v1/projects", json={"name": "r"}, headers=hdr).json()["id"]

    def _send(pid: str, hours_ago: float, **over: Any) -> Any:
        found = over.pop("findings", [])
        snap = {**_sample_snapshot(now - timedelta(hours=hours_ago), findings=found), **over}
        return client.post(f"/v1/projects/{pid}/snapshots", json=snap, headers=hdr)

    def _items(pid: str, query: str = "") -> list[dict[str, Any]]:
        return client.get(f"/v1/projects/{pid}/findings{query}", headers=hdr).json()["items"]

    pid = _project()
    assert _send(pid, 5, findings=[finding]).status_code == 201

    # A scan of another account or region never fixes this finding.
    assert _send(pid, 4, account_hash="b" * 64, resources=[]).status_code == 201
    assert _send(pid, 4, region="eu-west-1", resources=[]).status_code == 201
    assert _items(pid)[0]["state"] == "open"

    # A newer scan updates the risk score too.
    worse = {**finding, "severity": "Critical", "internet_reachable": True}
    assert _send(pid, 3, findings=[worse]).status_code == 201
    assert _items(pid)[0]["risk_score"] == 90

    # A suppression that has ended is shown as reopened, without a new upload.
    fid = _items(pid)[0]["id"]
    until = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    body = {"reason": "test", "expires_at": until}
    path = f"/v1/projects/{pid}/findings/{fid}"
    assert client.post(f"{path}/suppress", json=body, headers=hdr).status_code == 200
    assert _items(pid, "?state=suppressed")
    assert client.get(path, headers=hdr).json()["accepted"]["reason"] == "test"
    with connect(owner_url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("UPDATE suppressions SET expires_at = now() WHERE finding_id = %s", (fid,))
    assert _items(pid, "?state=reopened") and not _items(pid, "?state=suppressed")
    ended = client.get(path, headers=hdr).json()
    assert ended["state"] == "reopened" and ended["accepted"] is None
    scans = client.get(f"/v1/projects/{pid}/snapshots", headers=hdr).json()["items"]
    assert {s["freshness"] for s in scans} <= {"fresh", "stale", "partial", "unknown"}

    # Refused: a time in the future, a planted secret, a wrong key, an unknown severity.
    assert _send(pid, -24).status_code == 400
    vpc = _sample_snapshot(now)["resources"][0]
    for change in (
        {"attributes": {"Environment": {"Variables": {"DB_PASS": "planted-value"}}}},
        {"attributes": {"cidr_block": {"nested": "planted-value"}}},
        {"UserData": "planted-value"},
        {"key": f"aws:{'b' * 64}:us-east-1:ec2:vpc:vpc-1"},
        {"resource_type": "unknown"},
    ):
        refused = _send(pid, 1, resources=[{**vpc, **change}])
        assert refused.status_code == 400, change
        assert "planted-value" not in refused.text
    other = {**finding, "resource_key": "aws:other:us-east-1:lambda:function:f"}
    assert _send(pid, 1, findings=[other]).status_code == 400
    assert _send(pid, 1, findings=[{**finding, "severity": "Huge"}]).status_code in (400, 422)

    # Reads that nobody asked for are not "complete".
    asked = _send(pid, 2, coverage={"ec2:vpcs": "not_asked"}).json()
    assert asked["is_complete"] is False and asked["state"] == "unknown"

    # An older scan that arrives late does not open what a newer scan no longer sees.
    late = _project()
    assert _send(late, 1).status_code == 201
    assert _send(late, 5, findings=[finding]).status_code == 201
    assert _items(late) == []

    # Every resource can be reached page by page.
    many = [
        {**vpc, "key": f"aws:{_ACCOUNT}:us-east-1:ec2:vpc:v{i}", "aws_id": f"v{i}"}
        for i in range(25)
    ]
    big = _project()
    sid = _send(big, 1, resources=many).json()["id"]
    seen: set[str] = set()
    cursor = ""
    for _ in range(5):
        url = f"/v1/projects/{big}/resources?snapshot_id={sid}&limit=10{cursor}"
        page = client.get(url, headers=hdr).json()
        seen |= {r["aws_id"] for r in page["items"]}
        if not page["next_cursor"]:
            break
        cursor = f"&cursor={page['next_cursor']}"
    assert len(seen) == 25
    several = [{**finding, "cause": f"c{i}"} for i in range(5)]
    assert _send(big, 0.5, findings=several).status_code == 201
    first = client.get(f"/v1/projects/{big}/findings?limit=3", headers=hdr).json()
    rest = client.get(
        f"/v1/projects/{big}/findings?limit=3&cursor={first['next_cursor']}", headers=hdr
    ).json()
    assert {f["cause"] for f in first["items"] + rest["items"]} == {f"c{i}" for i in range(5)}
    assert rest["next_cursor"] is None

    # The history cannot be changed by hand, but it goes when its project or user goes.
    with connect(owner_url, autocommit=True) as conn, conn.cursor() as cur:
        for sql in ("DELETE FROM finding_events", "UPDATE finding_events SET reason = 'x'"):
            with pytest.raises(Exception, match="append-only"):
                cur.execute(sql)
    assert client.delete(f"/v1/projects/{pid}", headers=hdr).status_code == 204
    assert client.delete("/v1/me", headers=hdr).status_code == 204
