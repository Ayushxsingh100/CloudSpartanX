"""Phase 6 tests: API separation, auth, PostgreSQL RLS, audit chain, jobs, and worker."""

from __future__ import annotations

import ast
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

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from pydantic import ValidationError

from cloudspartanx_api.admin import create_user
from cloudspartanx_api.app import create_app
from cloudspartanx_api.auth import (
    Principal,
    can_perform,
    verify_supabase_jwt,
)
from cloudspartanx_api.config import Settings
from cloudspartanx_api.db import append_audit_event, connect, user_tx, verify_audit_chain
from cloudspartanx_api.schemas import UploadRunRequest, redact_and_scrub, validate_tf_bundle
from cloudspartanx_api.worker import (
    claim_next_job,
    cleanup_expired_inputs,
    process_job,
    run_once,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ALEMBIC_INI = REPO_ROOT / "src" / "cloudspartanx_api" / "migrations" / "alembic.ini"
FIXTURES = REPO_ROOT / "engine" / "fixtures" / "canonical_regression"


def _db_name_from_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return parsed.path.lstrip("/").split("?", 1)[0]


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


def _sample_run_payload(status: str = "trusted", severity: str = "high") -> dict[str, Any]:
    return {
        "schema": "cloudspartanx-run-1",
        "created_at": datetime.now(UTC).isoformat(),
        "simulated_aws": True,
        "status": status,
        "model": "scripted",
        "model_notice": "",
        "finding": {
            "address": "aws_security_group_rule.app_ssh_public",
            "group": "sg-demo",
            "type": "open_ssh",
            "severity": severity,
            "file": "main.tf",
            "line": 12,
            "description": "SSH open to 0.0.0.0/0",
        },
        "tries": [{"number": 1, "result": "PASS", "reason": "ok", "documents": []}],
        "check": {
            "outcome": "PASS",
            "rules": [{"rule": "inv1", "outcome": "PASS", "pair": "a->b", "reason": "ok"}],
            "not_checked": [],
            "existing_problems": [],
        },
        "diff": "--- a/main.tf\n+++ b/main.tf\n",
        "second_scan": {"trusted": True, "reasons": []},
    }


def _tf_bundle(folder: Path) -> dict[str, str]:
    return {
        p.name: p.read_text(encoding="utf-8")
        for p in sorted(folder.iterdir())
        if p.is_file() and p.suffix == ".tf"
    }


@pytest.fixture(scope="module")
def pg_env() -> dict[str, str]:
    raw_url = os.environ.get("CSX_TEST_DATABASE_URL", "").strip()
    if not raw_url:
        if os.environ.get("CI", "").lower() == "true":
            pytest.fail("CSX_TEST_DATABASE_URL must be set in CI")
        pytest.skip("CSX_TEST_DATABASE_URL not set locally")
    db_name = _db_name_from_url(raw_url)
    if not db_name.endswith("_test"):
        raise RuntimeError(f"Refusing to run destructive tests on non-_test database: {db_name!r}")

    _run_alembic(raw_url, "downgrade", "base")
    _run_alembic(raw_url, "upgrade", "head")

    api_pw = secrets.token_urlsafe(18)
    worker_pw = secrets.token_urlsafe(18)
    with connect(raw_url, autocommit=True) as conn, conn.cursor() as cur:
        from psycopg import sql

        cur.execute(
            sql.SQL("ALTER ROLE csx_api WITH LOGIN PASSWORD {}").format(sql.Literal(api_pw))
        )
        cur.execute(
            sql.SQL("ALTER ROLE csx_worker WITH LOGIN PASSWORD {}").format(sql.Literal(worker_pw))
        )

    return {
        "owner": raw_url,
        "api": _role_url(raw_url, "csx_api", api_pw),
        "worker": _role_url(raw_url, "csx_worker", worker_pw),
    }


# ---------------------------------------------------------------------------
# Pure Python tests (always run, no PostgreSQL needed)
# ---------------------------------------------------------------------------


def test_cloudspartanx_never_imports_api() -> None:
    pkg_dir = REPO_ROOT / "src" / "cloudspartanx"
    for path in pkg_dir.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("cloudspartanx_api"), str(path)
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("cloudspartanx_api"), str(path)


def test_schemas_reject_unknown_fields_and_redact_secrets() -> None:
    payload = _sample_run_payload()
    payload["extra_field"] = "nope"
    with pytest.raises(ValidationError):
        UploadRunRequest.model_validate(payload)

    scrubbed = redact_and_scrub(
        {
            "msg": "leak at C:\\Users\\alice\\secret.tf and /home/alice/key.pem "
            "in 123456789012 by alice@example.com"
        }
    )
    assert "123456789012" not in scrubbed["msg"]
    assert "alice" not in scrubbed["msg"]
    assert "<path>" in scrubbed["msg"]


def test_tf_bundle_rejects_traversal_and_non_tf() -> None:
    with pytest.raises(ValueError):
        validate_tf_bundle({"../evil.tf": "x"}, "old_files")
    with pytest.raises(ValueError):
        validate_tf_bundle({"main.py": "print(1)"}, "old_files")
    with pytest.raises(ValueError):
        validate_tf_bundle({"CON.tf": "x"}, "old_files")
    with pytest.raises(ValueError):
        validate_tf_bundle({"Main.tf": "a", "main.tf": "b"}, "old_files")
    for names in (
        ["main.tf", "./main.tf"],
        ["a//x.tf", "a/x.tf"],
        ["a.tf", "a.tf/b.tf"],
        [".terraform/x.tf"],
        ["CON .tf"],
        ["a\n.tf"],
        ["C:x.tf"],
    ):
        with pytest.raises(ValueError):
            validate_tf_bundle(dict.fromkeys(names, "x"), "new_files")
    assert validate_tf_bundle({"envs/prod/main.tf": "resource {}"}, "old_files")


def test_supabase_jwt_accepts_valid_rs256_and_es256_and_rejects_bad() -> None:
    settings = Settings(
        database_url="",
        supabase_jwks_url="https://example.supabase.co/auth/v1/.well-known/jwks.json",
        supabase_issuer="https://example.supabase.co/auth/v1",
        supabase_audience="authenticated",
    )
    now = datetime.now(UTC)
    claims = {
        "sub": "user-123",
        "iss": settings.supabase_issuer,
        "aud": settings.supabase_audience,
        "exp": now + timedelta(minutes=5),
    }

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rs_tok = jwt.encode(claims, rsa_key, algorithm="RS256")
    assert verify_supabase_jwt(rs_tok, settings, jwks_key=rsa_key.public_key())["sub"] == "user-123"

    ec_key = ec.generate_private_key(ec.SECP256R1())
    es_tok = jwt.encode(claims, ec_key, algorithm="ES256")
    assert verify_supabase_jwt(es_tok, settings, jwks_key=ec_key.public_key())["sub"] == "user-123"

    hs_tok = jwt.encode(claims, "symmetric-secret-for-test-only-1234", algorithm="HS256")
    with pytest.raises(jwt.InvalidTokenError):
        verify_supabase_jwt(hs_tok, settings, jwks_key=rsa_key.public_key())

    bad_aud = dict(claims, aud="wrong")
    with pytest.raises(jwt.InvalidTokenError):
        verify_supabase_jwt(
            jwt.encode(bad_aud, rsa_key, algorithm="RS256"),
            settings,
            jwks_key=rsa_key.public_key(),
        )

    expired = dict(claims, exp=now - timedelta(minutes=5))
    with pytest.raises(jwt.InvalidTokenError):
        verify_supabase_jwt(
            jwt.encode(expired, rsa_key, algorithm="RS256"),
            settings,
            jwks_key=rsa_key.public_key(),
        )

    with pytest.raises(jwt.InvalidTokenError):
        verify_supabase_jwt(rs_tok, Settings(database_url=""), jwks_key=rsa_key.public_key())


def test_rbac_matrix_and_token_scoping() -> None:
    p = Principal(user_id="u1")
    assert can_perform(p, "viewer", action="read", project_id="p1")
    assert not can_perform(p, "viewer", action="write_ops", project_id="p1")
    assert not can_perform(p, "viewer", action="audit", project_id="p1")
    assert can_perform(p, "approver", action="write_ops", project_id="p1")
    assert can_perform(p, "approver", action="audit", project_id="p1")
    assert not can_perform(p, "approver", action="admin", project_id="p1")
    assert can_perform(p, "owner", action="admin", project_id="p1")

    ro = Principal(user_id="u1", read_only=True, scoped_project_id="p1")
    assert ro.read_only
    assert can_perform(ro, "owner", action="read", project_id="p1")
    assert not can_perform(ro, "owner", action="write_ops", project_id="p1")
    assert not can_perform(ro, "owner", action="read", project_id="p2")


# ---------------------------------------------------------------------------
# PostgreSQL integration tests (CSX_TEST_DATABASE_URL ending in _test)
# ---------------------------------------------------------------------------


def _make_client(api_url: str) -> Any:
    from fastapi.testclient import TestClient

    return TestClient(create_app(Settings(database_url=api_url)))


def test_migrations_up_down_up(pg_env: dict[str, str]) -> None:
    _run_alembic(pg_env["owner"], "downgrade", "base")
    _run_alembic(pg_env["owner"], "upgrade", "head")
    with connect(pg_env["owner"]) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT count(*) AS n FROM information_schema.tables WHERE table_schema='public'"
        )
        assert int(cur.fetchone()["n"]) >= 10


def test_rls_blocks_without_user_id_and_across_projects(pg_env: dict[str, str]) -> None:
    u1, _ = create_user(pg_env["owner"], "alice")
    u2, _ = create_user(pg_env["owner"], "bob")
    with connect(pg_env["owner"]) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("INSERT INTO projects (name) VALUES ('p-alice') RETURNING id")
        pid = str(cur.fetchone()["id"])
        cur.execute(
            "INSERT INTO members (project_id, user_id, role) VALUES (%s, %s, 'owner')", (pid, u1)
        )

    # Without app.user_id, csx_api sees nothing
    with connect(pg_env["api"]) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM projects")
        assert int(cur.fetchone()["n"]) == 0

    # Bob sees zero projects; Alice sees hers
    with connect(pg_env["api"]) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT set_config('app.user_id', %s, true)", (u2,))
        cur.execute("SELECT count(*) AS n FROM projects WHERE id = %s", (pid,))
        assert int(cur.fetchone()["n"]) == 0
    with connect(pg_env["api"]) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT set_config('app.user_id', %s, true)", (u1,))
        cur.execute("SELECT count(*) AS n FROM projects WHERE id = %s", (pid,))
        assert int(cur.fetchone()["n"]) == 1

    # Bob cannot let himself in, read accounts or tokens, or fake a server result
    import psycopg

    with connect(pg_env["api"]) as conn, user_tx(conn, u2) as cur:
        cur.execute("SELECT count(*) AS n FROM users")
        assert int(cur.fetchone()["n"]) == 1
        cur.execute("SELECT count(*) AS n FROM api_tokens WHERE user_id = %s", (u1,))
        assert int(cur.fetchone()["n"]) == 0
    for user, statement in (
        (u2, "INSERT INTO members (project_id, user_id, role) VALUES (%(p)s, %(u)s, 'owner')"),
        (
            u1,
            "INSERT INTO runs (project_id, source, status, payload) "
            "VALUES (%(p)s, 'server_check', 'pass', '{}')",
        ),
        (u1, "SELECT csx_append_audit(%(p)s, gen_random_uuid(), 'a.fake', '')"),
    ):
        with (
            connect(pg_env["api"]) as conn,
            pytest.raises(psycopg.Error),
            user_tx(conn, user) as cur,
        ):
            cur.execute(statement, {"p": pid, "u": user})


def test_runtime_roles_least_privilege_and_audit_immutable(pg_env: dict[str, str]) -> None:
    import psycopg

    with connect(pg_env["owner"]) as conn, conn.cursor() as cur:
        cur.execute("""
            SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole
            FROM pg_roles WHERE rolname IN ('csx_api', 'csx_worker')
            """)
        rows = cur.fetchall()
        assert len(rows) == 2
        for r in rows:
            assert not r["rolsuper"]
            assert not r["rolbypassrls"]
            assert not r["rolcreatedb"]
            assert not r["rolcreaterole"]

    with (
        connect(pg_env["api"]) as conn,
        conn.transaction(),
        conn.cursor() as cur,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        cur.execute("DELETE FROM audit_events")
    with (
        connect(pg_env["worker"]) as conn,
        conn.transaction(),
        conn.cursor() as cur,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        cur.execute("SELECT * FROM api_tokens")


def test_audit_hash_chain_detects_tampering(pg_env: dict[str, str]) -> None:
    u1, _ = create_user(pg_env["owner"], "chain-user")
    with connect(pg_env["owner"]) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("INSERT INTO projects (name) VALUES ('chain-proj') RETURNING id")
        pid = str(cur.fetchone()["id"])
        append_audit_event(cur, project_id=pid, actor_id=u1, action="a.one", target_id="1")
        append_audit_event(cur, project_id=pid, actor_id=u1, action="a.two", target_id="2")
        assert verify_audit_chain(cur, pid)

        # Trigger forbids UPDATE even for owner
        import psycopg

        with pytest.raises(psycopg.errors.RaiseException):
            cur.execute("UPDATE audit_events SET action = 'tampered' WHERE project_id = %s", (pid,))


def test_healthz_and_readyz_no_details(pg_env: dict[str, str]) -> None:
    client = _make_client(pg_env["api"])
    r1 = client.get("/healthz")
    assert r1.status_code == 200
    assert r1.json() == {"status": "ok"}
    r2 = client.get("/readyz")
    assert r2.status_code == 200
    assert r2.json() == {"status": "ok"}


def test_auth_rejects_missing_expired_revoked_and_bad_token(pg_env: dict[str, str]) -> None:
    client = _make_client(pg_env["api"])
    assert client.get("/v1/me").status_code == 401
    assert client.get("/v1/me", headers={"Authorization": "Bearer csx_bad"}).status_code == 401

    _, tok = create_user(pg_env["owner"], "auth-user")
    h = {"Authorization": f"Bearer {tok}"}
    assert client.get("/v1/me", headers=h).status_code == 200
    tokens = client.get("/v1/tokens", headers=h).json()["items"]
    tid = tokens[0]["id"]
    assert client.delete(f"/v1/tokens/{tid}", headers=h).status_code == 204
    assert client.get("/v1/me", headers=h).status_code == 401


def test_tokens_create_list_revoke_and_scope_limits(pg_env: dict[str, str]) -> None:
    _, tok = create_user(pg_env["owner"], "tok-user")
    client = _make_client(pg_env["api"])
    h = {"Authorization": f"Bearer {tok}"}
    p1 = client.post("/v1/projects", json={"name": "tp1"}, headers=h).json()["id"]
    p2 = client.post("/v1/projects", json={"name": "tp2"}, headers=h).json()["id"]

    ro = client.post(
        "/v1/tokens",
        json={"label": "ro", "days": 7, "project_id": p1, "read_only": True},
        headers=h,
    ).json()
    roh = {"Authorization": f"Bearer {ro['token']}"}
    assert client.get(f"/v1/projects/{p1}", headers=roh).status_code == 200
    assert client.get(f"/v1/projects/{p2}", headers=roh).status_code == 404
    assert (
        client.post(f"/v1/projects/{p1}/runs", json=_sample_run_payload(), headers=roh).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/tokens", json={"label": "escalate", "read_only": False}, headers=roh
        ).status_code
        == 403
    )
    # A limited token sees and revokes only itself
    seen = client.get("/v1/tokens", headers=roh).json()["items"]
    assert [t["id"] for t in seen] == [ro["id"]]
    main_id = client.get("/v1/tokens", headers=h).json()["items"][-1]["id"]
    assert client.delete(f"/v1/tokens/{main_id}", headers=roh).status_code == 404


def test_projects_crud_and_non_member_404(pg_env: dict[str, str]) -> None:
    _, t1 = create_user(pg_env["owner"], "proj-u1")
    _, t2 = create_user(pg_env["owner"], "proj-u2")
    client = _make_client(pg_env["api"])
    h1, h2 = {"Authorization": f"Bearer {t1}"}, {"Authorization": f"Bearer {t2}"}

    proj = client.post("/v1/projects", json={"name": "orig"}, headers=h1).json()
    pid = proj["id"]
    assert client.get(f"/v1/projects/{pid}", headers=h2).status_code == 404
    assert (
        client.patch(f"/v1/projects/{pid}", json={"name": "new"}, headers=h1).json()["name"]
        == "new"
    )
    assert client.delete(f"/v1/projects/{pid}", headers=h1).status_code == 204
    assert client.get(f"/v1/projects/{pid}", headers=h1).status_code == 404


def test_members_rbac_and_last_owner_conflict_409(pg_env: dict[str, str]) -> None:
    u1, t1 = create_user(pg_env["owner"], "m-owner")
    u2, t2 = create_user(pg_env["owner"], "m-viewer")
    client = _make_client(pg_env["api"])
    h1, h2 = {"Authorization": f"Bearer {t1}"}, {"Authorization": f"Bearer {t2}"}
    pid = client.post("/v1/projects", json={"name": "mp"}, headers=h1).json()["id"]

    # Cannot remove or demote sole owner
    assert client.delete(f"/v1/projects/{pid}/members/{u1}", headers=h1).status_code == 409
    assert (
        client.put(
            f"/v1/projects/{pid}/members/{u1}", json={"user_id": u1, "role": "viewer"}, headers=h1
        ).status_code
        == 409
    )
    # Two owners who demote each other at the same moment: one owner always stays
    for _ in range(5):
        race = client.post("/v1/projects", json={"name": "race"}, headers=h1).json()["id"]
        url = f"/v1/projects/{race}/members/"
        client.put(url + u2, json={"user_id": u2, "role": "owner"}, headers=h1)
        with ThreadPoolExecutor(2) as pool:
            list(
                pool.map(
                    lambda who, url=url: client.put(
                        url + who[0], json={"user_id": who[0], "role": "viewer"}, headers=who[1]
                    ),
                    [(u1, h1), (u2, h2)],
                )
            )
        members = client.get(f"/v1/projects/{race}/members", headers=h1).json()["items"]
        assert [m["role"] for m in members].count("owner") >= 1
    nobody = str(uuid.uuid4())
    unknown = {"user_id": nobody, "role": "viewer"}
    url = f"/v1/projects/{pid}/members/{nobody}"
    assert client.put(url, json=unknown, headers=h1).status_code == 404

    # Add viewer
    assert (
        client.put(
            f"/v1/projects/{pid}/members/{u2}", json={"user_id": u2, "role": "viewer"}, headers=h1
        ).status_code
        == 200
    )
    assert client.get(f"/v1/projects/{pid}/runs", headers=h2).status_code == 200
    assert client.get(f"/v1/projects/{pid}/audit", headers=h2).status_code == 403
    assert (
        client.post(f"/v1/projects/{pid}/runs", json=_sample_run_payload(), headers=h2).status_code
        == 403
    )


def test_delete_me_refuses_last_owner_of_shared_project(pg_env: dict[str, str]) -> None:
    _, t1 = create_user(pg_env["owner"], "del-owner")
    u2, _ = create_user(pg_env["owner"], "del-member")
    client = _make_client(pg_env["api"])
    h1 = {"Authorization": f"Bearer {t1}"}
    pid = client.post("/v1/projects", json={"name": "shared"}, headers=h1).json()["id"]
    client.put(
        f"/v1/projects/{pid}/members/{u2}", json={"user_id": u2, "role": "viewer"}, headers=h1
    )

    assert client.delete("/v1/me", headers=h1).status_code == 409


def test_runs_upload_source_paging_filters_and_idempotency(pg_env: dict[str, str]) -> None:
    _, t1 = create_user(pg_env["owner"], "runs-u")
    client = _make_client(pg_env["api"])
    h1 = {"Authorization": f"Bearer {t1}"}
    pid = client.post("/v1/projects", json={"name": "rp"}, headers=h1).json()["id"]

    same_payload = _sample_run_payload("trusted", "high")
    r1 = client.post(
        f"/v1/projects/{pid}/runs",
        json=same_payload,
        headers={**h1, "Idempotency-Key": "k1"},
    )
    assert r1.status_code == 201
    assert r1.json()["source"] == "uploaded"
    assert r1.json()["reported_status"] == "trusted"
    assert r1.json()["status"] == "claim"

    # Same key + same payload replays 201 with same id
    r1_dup = client.post(
        f"/v1/projects/{pid}/runs",
        json=same_payload,
        headers={**h1, "Idempotency-Key": "k1"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["id"] == r1.json()["id"]

    # Same key at the same moment gives one run
    with ThreadPoolExecutor(6) as pool:
        answers = list(
            pool.map(
                lambda _: client.post(
                    f"/v1/projects/{pid}/runs",
                    json=same_payload,
                    headers={**h1, "Idempotency-Key": "k2"},
                ),
                range(6),
            )
        )
    assert len({a.json()["id"] for a in answers}) == 1
    # A deleted run leaves no copy behind the key
    second = answers[0].json()["id"]
    assert client.delete(f"/v1/projects/{pid}/runs/{second}", headers=h1).status_code == 204
    with connect(pg_env["owner"]) as conn, conn.cursor() as cur:
        cur.execute("SELECT response_body FROM idempotency_keys WHERE idem_key = 'k2'")
        assert cur.fetchone()["response_body"] == {"id": second}

    # Same key + different payload returns 409
    r1_bad = client.post(
        f"/v1/projects/{pid}/runs",
        json=_sample_run_payload("needs_person", "low"),
        headers={**h1, "Idempotency-Key": "k1"},
    )
    assert r1_bad.status_code == 409

    # Upload a second run and test cursor paging + filter
    client.post(
        f"/v1/projects/{pid}/runs", json=_sample_run_payload("needs_person", "low"), headers=h1
    )
    page1 = client.get(f"/v1/projects/{pid}/runs?limit=1", headers=h1).json()
    assert len(page1["items"]) == 1 and page1["next_cursor"]
    page2 = client.get(
        f"/v1/projects/{pid}/runs?limit=1&cursor={page1['next_cursor']}", headers=h1
    ).json()
    assert len(page2["items"]) == 1
    assert page1["items"][0]["id"] != page2["items"][0]["id"]
    filtered = client.get(f"/v1/projects/{pid}/runs?severity=low", headers=h1).json()["items"]
    assert len(filtered) == 1 and filtered[0]["severity"] == "low"


def test_error_format_problem_json_and_body_size_limit_413(pg_env: dict[str, str]) -> None:
    _, t1 = create_user(pg_env["owner"], "err-u")
    client = _make_client(pg_env["api"])
    h1 = {"Authorization": f"Bearer {t1}"}

    r404 = client.get("/v1/projects/not-a-uuid", headers=h1)
    assert r404.status_code == 404
    assert r404.headers["content-type"].startswith("application/problem+json")
    body = r404.json()
    assert body["code"] == "not_found" and body["request_id"]

    big = b'{"x":"' + b"a" * 1_100_000 + b'"}'
    r413 = client.post(
        "/v1/projects",
        content=big,
        headers={**h1, "Content-Type": "application/json"},
    )
    assert r413.status_code == 413
    assert r413.headers["content-type"].startswith("application/problem+json")

    nul = client.post("/v1/projects", json={"name": "a\0b"}, headers=h1)
    assert nul.status_code == 422


def test_rate_limit_returns_429_with_retry_after(pg_env: dict[str, str]) -> None:
    from cloudspartanx_api.app import ApiError, _check_rate_limit

    _check_rate_limit(pg_env["api"], "test-bucket-429", limit=1, window_seconds=60)
    with pytest.raises(ApiError) as exc_info:
        _check_rate_limit(pg_env["api"], "test-bucket-429", limit=1, window_seconds=60)
    assert exc_info.value.status_code == 429
    assert "Retry-After" in exc_info.value.headers


def test_worker_claims_executes_creates_server_check_and_deletes_inputs(
    pg_env: dict[str, str],
) -> None:
    _, t1 = create_user(pg_env["owner"], "wk-u")
    client = _make_client(pg_env["api"])
    h1 = {"Authorization": f"Bearer {t1}"}
    pid = client.post("/v1/projects", json={"name": "wp"}, headers=h1).json()["id"]

    old_files = _tf_bundle(FIXTURES / "baseline")
    new_files = _tf_bundle(FIXTURES / "patch_safe")
    resp = client.post(
        f"/v1/projects/{pid}/checks",
        json={"old_files": old_files, "new_files": new_files},
        headers=h1,
    )
    assert resp.status_code == 202
    jid = resp.json()["id"]

    assert run_once(pg_env["worker"]) is True
    job = client.get(f"/v1/projects/{pid}/jobs/{jid}", headers=h1).json()
    assert job["status"] == "done"
    assert job["result"]["outcome"] == "PASS"

    runs = client.get(f"/v1/projects/{pid}/runs", headers=h1).json()["items"]
    assert any(r["source"] == "server_check" and r["status"] == "pass" for r in runs)

    with connect(pg_env["owner"]) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM job_inputs WHERE job_id = %s", (jid,))
        assert int(cur.fetchone()["n"]) == 0
        # The worker writes into the same chain as the API
        assert verify_audit_chain(cur, pid)
        assert verify_audit_chain(cur, None)

    # Not checked says what was not checked
    broken = {"main.tf": 'module "x" {\n  source = "./gone"\n}\n'}
    jid = client.post(
        f"/v1/projects/{pid}/checks", json={"old_files": old_files, "new_files": broken}, headers=h1
    ).json()["id"]
    assert run_once(pg_env["worker"]) is True
    result = client.get(f"/v1/projects/{pid}/jobs/{jid}", headers=h1).json()["result"]
    assert result["outcome"] == "NOT_CHECKED" and result["not_checked"]
    assert "cost" in result


def test_worker_timeout_fails_after_three_tries_and_retry_needs_the_files(
    pg_env: dict[str, str],
) -> None:
    _, t1 = create_user(pg_env["owner"], "wk-retry")
    client = _make_client(pg_env["api"])
    h1 = {"Authorization": f"Bearer {t1}"}
    pid = client.post("/v1/projects", json={"name": "wr"}, headers=h1).json()["id"]
    files = {
        "old_files": _tf_bundle(FIXTURES / "baseline"),
        "new_files": _tf_bundle(FIXTURES / "patch_safe"),
    }
    jid = client.post(f"/v1/projects/{pid}/checks", json=files, headers=h1).json()["id"]
    for _ in range(3):
        assert run_once(pg_env["worker"], timeout_seconds=0) is True
    url = f"/v1/projects/{pid}/jobs/{jid}"
    job = client.get(url, headers=h1).json()
    assert job["status"] == "failed" and job["error"] == "check timed out" and not job["result"]
    assert client.get(f"/v1/projects/{pid}/runs", headers=h1).json()["items"] == []
    assert client.post(f"{url}/retry", headers=h1).status_code == 422
    assert client.post(f"{url}/retry", json=files, headers=h1).status_code == 200
    assert run_once(pg_env["worker"]) is True
    assert client.get(url, headers=h1).json()["result"]["outcome"] == "PASS"


def test_worker_cancel_deletes_inputs_and_cleanup_removes_expired(pg_env: dict[str, str]) -> None:
    _, t1 = create_user(pg_env["owner"], "wk-cancel")
    client = _make_client(pg_env["api"])
    h1 = {"Authorization": f"Bearer {t1}"}
    pid = client.post("/v1/projects", json={"name": "wc"}, headers=h1).json()["id"]

    j1 = client.post(
        f"/v1/projects/{pid}/checks",
        json={"old_files": {"main.tf": "x"}, "new_files": {"main.tf": "y"}},
        headers=h1,
    ).json()["id"]
    assert (
        client.post(f"/v1/projects/{pid}/jobs/{j1}/cancel", headers=h1).json()["status"]
        == "cancelled"
    )
    with connect(pg_env["owner"]) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM job_inputs WHERE job_id = %s", (j1,))
        assert int(cur.fetchone()["n"]) == 0

    j2 = client.post(
        f"/v1/projects/{pid}/checks",
        json={"old_files": {"main.tf": "x"}, "new_files": {"main.tf": "y"}},
        headers=h1,
    ).json()["id"]
    with connect(pg_env["owner"]) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "UPDATE job_inputs SET expires_at = now() - interval '2 hours' WHERE job_id = %s", (j2,)
        )
    assert cleanup_expired_inputs(pg_env["worker"]) >= 1
    client.post(f"/v1/projects/{pid}/jobs/{j2}/cancel", headers=h1)


def test_worker_fencing_token_prevents_stale_overwrite(pg_env: dict[str, str]) -> None:
    _, t1 = create_user(pg_env["owner"], "wk-fence")
    client = _make_client(pg_env["api"])
    h1 = {"Authorization": f"Bearer {t1}"}
    pid = client.post("/v1/projects", json={"name": "wf"}, headers=h1).json()["id"]

    jid = client.post(
        f"/v1/projects/{pid}/checks",
        json={
            "old_files": _tf_bundle(FIXTURES / "baseline"),
            "new_files": _tf_bundle(FIXTURES / "patch_safe"),
        },
        headers=h1,
    ).json()["id"]
    claimed = claim_next_job(pg_env["worker"])
    assert claimed is not None and claimed["id"] == jid

    # Simulate lease takeover by another worker (new lease_token)
    with connect(pg_env["owner"]) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE jobs SET lease_token = gen_random_uuid() WHERE id = %s", (jid,))

    assert process_job(pg_env["worker"], claimed) is False
    # Stale worker did not mark job done
    assert client.get(f"/v1/projects/{pid}/jobs/{jid}", headers=h1).json()["status"] == "running"
