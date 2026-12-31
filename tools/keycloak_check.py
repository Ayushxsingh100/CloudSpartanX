"""Sign in at a real Keycloak and call the API (GitHub job ``containers``).

It starts its own PostgreSQL and Keycloak containers on 127.0.0.1, runs the API from this
checkout against them, and removes them again. The people in the realm file are made up and have
no password there: every password is made here, used once and never stored.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parents[1]
POSTGRES = "postgres:17@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57"
KEYCLOAK = (
    "quay.io/keycloak/keycloak:26.8.4"
    "@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"
)
NAMES = ("csx-keycloak-db", "csx-keycloak")
KC = "http://127.0.0.1:8081"
API = "http://127.0.0.1:8010"
ISSUER = f"{KC}/realms/cloudspartanx"
AUDIENCE = "cloudspartanx-api"


def call(
    method: str, url: str, token: str = "", body: Any = None, form: dict[str, str] | None = None
) -> tuple[int, Any]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
    elif body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            status, raw = answer.status, answer.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    return status, json.loads(raw) if raw else None


def wait_for(url: str, seconds: int) -> None:
    end = time.monotonic() + seconds
    while True:
        try:
            with urllib.request.urlopen(url, timeout=5):
                return
        except OSError:
            if time.monotonic() > end:
                raise
            time.sleep(2)


def docker(*args: str, env: dict[str, str] | None = None) -> None:
    subprocess.run(["docker", *args], check=True, env={**os.environ, **(env or {})})


def expect(what: str, found: Any, wanted: Any) -> None:
    if found != wanted:
        raise SystemExit(f"FAIL {what}: expected {wanted!r}, found {found!r}")
    print(f"ok {what}: {found!r}")


def token_of(admin: str, username: str) -> str:
    """Give the made-up person a password of this run, then sign in with it."""
    people = f"{KC}/admin/realms/cloudspartanx/users"
    _, found = call("GET", f"{people}?username={username}&exact=true", admin)
    password = secrets.token_urlsafe(24)
    status, _ = call(
        "PUT",
        f"{people}/{found[0]['id']}/reset-password",
        admin,
        {"type": "password", "value": password, "temporary": False},
    )
    expect(f"password set for {username}", status, 204)
    status, answer = call(
        "POST",
        f"{ISSUER}/protocol/openid-connect/token",
        form={
            "grant_type": "password",
            "client_id": "cloudspartanx-test",
            "username": username,
            "password": password,
        },
    )
    expect(f"sign-in of {username}", status, 200)
    return str(answer["access_token"])


def checks(admin_password: str, owner_url: str, api_password: str) -> None:
    providers = Path(tempfile.mkdtemp()) / "providers.json"
    providers.write_text(
        json.dumps(
            [
                {
                    "name": "keycloak",
                    "issuer": ISSUER,
                    "audience": AUDIENCE,
                    "jwks_url": f"{ISSUER}/protocol/openid-connect/certs",
                    "groups_claim": "groups",
                }
            ]
        ),
        encoding="utf-8",
    )
    env = {**os.environ, "CSX_MIGRATION_DATABASE_URL": owner_url}
    ini = ROOT / "src/cloudspartanx_api/migrations/alembic.ini"
    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ini), "upgrade", "head"], check=True, env=env
    )
    with psycopg.connect(owner_url, autocommit=True) as conn:
        conn.execute(
            sql.SQL("ALTER ROLE csx_api WITH LOGIN PASSWORD {}").format(sql.Literal(api_password))
        )
    port = owner_url.rsplit("@", 1)[1]
    env["CSX_DATABASE_URL"] = f"postgresql://csx_api:{api_password}@{port}"
    env["CSX_OIDC_PROVIDERS"] = str(providers)
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "cloudspartanx_api.app:app", "--port", "8010"], env=env
    )
    try:
        wait_for(f"{API}/readyz", 60)
        status, answer = call(
            "POST",
            f"{KC}/realms/master/protocol/openid-connect/token",
            form={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": admin_password,
            },
        )
        expect("administrator of Keycloak", status, 200)
        admin = str(answer["access_token"])
        ada = token_of(admin, "ada")
        status, me = call("GET", f"{API}/v1/me", ada)
        expect("the API accepts the Keycloak token", status, 200)
        status, project = call("POST", f"{API}/v1/projects", ada, {"name": "Keycloak check"})
        expect("a project is made", status, 201)
        ben = token_of(admin, "ben")
        status, _ = call("GET", f"{API}/v1/projects/{project['id']}", ben)
        expect("another person cannot see it", status, 404)
        head, claims, signature = ada.split(".")
        broken = f"{head}.{claims}.{'A' if signature[0] != 'A' else 'B'}{signature[1:]}"
        status, _ = call("GET", f"{API}/v1/me", broken)
        expect("a changed signature is refused", status, 401)
        status, _ = call("POST", f"{API}/v1/me/sign-out-everywhere", ada)
        expect("sign out everywhere", status, 200)
        status, _ = call("GET", f"{API}/v1/me", ada)
        expect("the old token is refused after it", status, 401)
    finally:
        server.terminate()
        server.wait(timeout=20)


def main() -> int:
    admin_password, db_password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    try:
        docker(
            "run", "-d", "--name", NAMES[0], "-p", "127.0.0.1:5433:5432",
            "-e", "POSTGRES_PASSWORD", "-e", "POSTGRES_DB=csx", POSTGRES,
            env={"POSTGRES_PASSWORD": db_password},
        )  # fmt: skip
        realm = ROOT / "deploy/keycloak"
        docker(
            "run", "-d", "--name", NAMES[1], "-p", "127.0.0.1:8081:8080",
            "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD",
            "-v", f"{realm}:/opt/keycloak/data/import:ro",
            KEYCLOAK, "start-dev", "--import-realm",
            env={"KC_BOOTSTRAP_ADMIN_PASSWORD": admin_password},
        )  # fmt: skip
        wait_for(f"{ISSUER}/.well-known/openid-configuration", 240)
        owner_url = f"postgresql://postgres:{db_password}@127.0.0.1:5433/csx"
        end = time.monotonic() + 60
        while True:
            try:
                psycopg.connect(owner_url).close()
                break
            except psycopg.OperationalError:
                if time.monotonic() > end:
                    raise
                time.sleep(1)
        checks(admin_password, owner_url, secrets.token_urlsafe(24))
    except BaseException:
        for name in NAMES:
            subprocess.run(["docker", "logs", "--tail", "40", name], check=False)
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", *NAMES], check=False)
    print("Keycloak check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
