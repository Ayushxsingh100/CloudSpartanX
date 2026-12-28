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
    uid = create_user(owner_url, display_name=name)
    # Create a bootstrap token via owner connection to avoid needing Supabase JWT
    plain = "csx_" + secrets.token_urlsafe(32)
    import hashlib

    digest = hashlib.sha256(plain.encode("utf-8")).hexdigest()
    with connect(owner_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO api_tokens (user_id, token_hash, label, read_only, expires_at)
            VALUES (%s, %s, 'test', false, now() + interval '10 days')
            """,
            (uid, digest),
        )
    return uid, {"Authorization": f"Bearer {plain}"}


def _sample_snapshot(
    captured_at: datetime,
    *,
    coverage: dict[str, str] | None = None,
    findings: list[dict[str, Any]] | None = None,
    vpcs: list[str] | None = None,
) -> dict[str, Any]:
    resources = [
        {
            "key": f"aws:abc:us-east-1:ec2:vpc:{vid}",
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
        "account_hash": "a" * 64,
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
        "resource_key": "aws:abc:us-east-1:ec2:security_group_rule:sgr-1",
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
