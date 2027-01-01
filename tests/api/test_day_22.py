"""Phase 22 of the day run: organisations, teams, rights, approval rules and sign-in."""

import http.server
import json
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from cloudspartanx.code_bundle import bundle_hash

ROOT = Path(__file__).resolve().parents[2]
NOBODY = "00000000-0000-4000-8000-000000000000"
ACCOUNT = "c" * 64
OLD = {"main.tf": 'resource "aws_vpc" "a" {\n  cidr_block = "10.0.0.0/16"\n}\n'}
NEW = {"main.tf": OLD["main.tf"] + "# a note\n"}
TAGGED = {"main.tf": OLD["main.tf"].replace("\n}\n", '\n  tags = { team = "a" }\n}\n')}
REASON = "the login service is down for every customer now"
HUMAN = ["owner", "approver", "engineer", "analyst", "auditor", "viewer"]


def _ok(answer, status=(200, 201)):
    code, body = answer
    assert code in ((status,) if isinstance(status, int) else status), (code, body)
    return body


def _add(api, owner, pid, user_id, role):
    body = {"user_id": user_id, "role": role}
    _ok(api(owner, "PUT", f"/v1/projects/{pid}/members/{user_id}", body))


def _team_of(api, *roles):
    """A project with its owner and one more person for every role that is named."""
    people = {"owner": api.user("Owner")}
    pid = api.project(people["owner"][1])
    for role in roles:
        people[role] = api.user(role.title())
        _add(api, people["owner"][1], pid, people[role][0], role)
    return pid, people


def _fix(api, token, pid, new=NEW, **more):
    """A real check by the worker, then the fix of exactly this content."""
    base = f"/v1/projects/{pid}"
    files = {"old_files": OLD, "new_files": new}
    job = _ok(api(token, "POST", f"{base}/checks", files), 202)["id"]
    api.work()
    body = {
        "job_id": job,
        "before_hash": bundle_hash(OLD),
        "after_hash": bundle_hash(new),
        "resource": "aws_vpc.a",
        "change_kind": "note",
        **more,
    }
    return _ok(api(token, "POST", f"{base}/fixes", body), 201)


def _yes(fix, decision="approved"):
    return {"version_hash": fix["version_hash"], "decision": decision, "reason": "looks right"}


def _verify(api, token, pid, fix, new=NEW):
    body = {"before_hash": bundle_hash(OLD), "after_hash": bundle_hash(new)}
    return _ok(api(token, "POST", f"/v1/projects/{pid}/fixes/{fix['id']}/verify", body))


def _alembic(url, *step):
    ini = ROOT / "src/cloudspartanx_api/migrations/alembic.ini"
    done = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ini), *step],
        check=False,
        env={**__import__("os").environ, "CSX_MIGRATION_DATABASE_URL": url},
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr[-2000:]


class Provider:
    """A local OpenID provider with the token form of Keycloak. Its keys can change."""

    def __init__(self, name):
        self.name, self.keys, self.kid = name, {}, ""
        self.issuer = f"https://{name}.example.test/realms/cloudspartanx"
        self.new_key()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                keys = []
                for kid, key in outer.keys.items():
                    public = key.public_key()
                    algorithm = (
                        jwt.algorithms.RSAAlgorithm
                        if isinstance(key, rsa.RSAPrivateKey)
                        else jwt.algorithms.ECAlgorithm
                    )
                    keys.append({**json.loads(algorithm.to_jwk(public)), "kid": kid, "use": "sig"})
                raw = json.dumps({"keys": keys}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.jwks = f"http://127.0.0.1:{self.server.server_address[1]}/certs"

    def new_key(self):
        """Only the new key is published from now on."""
        self.kid = uuid.uuid4().hex
        self.keys = {self.kid: rsa.generate_private_key(public_exponent=65537, key_size=2048)}

    def settings(self):
        return {
            "name": self.name,
            "issuer": self.issuer,
            "audience": "cloudspartanx-api",
            "jwks_url": self.jwks,
            "groups_claim": "groups",
        }

    def token(self, sub, key=None, kid=None, algorithm="RS256", **claims):
        now = int(datetime.now(UTC).timestamp())
        body = {
            "iss": self.issuer,
            "aud": "cloudspartanx-api",
            "sub": sub,
            "iat": now,
            "exp": now + 300,
            "name": f"{sub} of {self.name}",
            **claims,
        }
        body = {k: v for k, v in body.items() if v is not None}
        key = self.keys[self.kid] if key is None else key
        return jwt.encode(body, key, algorithm=algorithm, headers={"kid": kid or self.kid})


@pytest.fixture
def providers():
    made = [Provider("first"), Provider("second")]
    yield made
    for one in made:
        one.server.shutdown()


@pytest.fixture
def signin(api, providers):
    """The same API, with the two providers in its settings."""
    from fastapi.testclient import TestClient

    from cloudspartanx_api.app import create_app
    from cloudspartanx_api.auth import read_providers
    from cloudspartanx_api.config import Settings

    settings = Settings(
        database_url=api.role_url("csx_api"),
        oidc=read_providers([p.settings() for p in providers]),
    )
    client = TestClient(create_app(settings), raise_server_exceptions=False)

    def call(token, method, path, body=None):
        api.sql("DELETE FROM rate_limits")
        answer = client.request(
            method, path, json=body, headers={"Authorization": f"Bearer {token}"}
        )
        return answer.status_code, (answer.json() if answer.content else None)

    return call


def test_22_01_organisations_and_the_migration_loses_nothing(api):
    pid, people = _team_of(api, "viewer")
    owner = people["owner"][1]
    fix = _fix(api, owner, pid)
    made = _ok(api(owner, "POST", "/v1/organisations", {"name": "Acme"}), 201)
    _ok(api(owner, "PATCH", f"/v1/organisations/{made['id']}", {"name": "Acme Two"}))
    listed = _ok(api(owner, "GET", "/v1/organisations"))["items"]
    assert "Acme Two" in [o["name"] for o in listed] and len(listed) == 2

    count = (
        "SELECT (SELECT count(*) FROM projects) p, (SELECT count(*) FROM members) m, "
        "(SELECT count(*) FROM findings) f, (SELECT count(*) FROM fixes) x, "
        "(SELECT count(*) FROM audit_events) a"
    )
    before = api.sql(count)[0]
    _alembic(api.owner_url, "downgrade", "0007_ai_tasks_and_chat")
    _alembic(api.owner_url, "upgrade", "head")
    assert api.sql(count)[0] == before
    orphan = api.sql(
        "SELECT count(*) AS n FROM projects p WHERE NOT EXISTS ("
        "SELECT 1 FROM organisation_admins a JOIN members m ON m.user_id = a.user_id "
        "AND m.project_id = p.id AND m.role = 'owner' "
        "WHERE a.organisation_id = p.organisation_id)"
    )
    assert orphan[0]["n"] == 0
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}/fixes/{fix['id']}"))["state"] == "waiting"


def test_22_02_environments_and_everything_unsaid_is_production(api):
    pid, people = _team_of(api, "approver")
    owner = people["owner"][1]
    base = f"/v1/projects/{pid}"
    unsaid = _fix(api, owner, pid)
    assert unsaid["environment"] == "production"
    claimed = _fix(api, owner, pid, account_hash=ACCOUNT, environment="development")
    assert claimed["environment"] == "production"
    engineer_id, engineer = api.user("Engineer")
    _add(api, owner, pid, engineer_id, "engineer")

    _ok(api(owner, "PUT", f"{base}/environments/{ACCOUNT}", {"environment": "development"}))
    assert _fix(api, owner, pid, account_hash=ACCOUNT)["environment"] == "development"
    # Only who may decide can name the account that makes the rules weaker.
    assert _fix(api, engineer, pid, account_hash=ACCOUNT)["environment"] == "production"
    stricter = _fix(api, owner, pid, account_hash=ACCOUNT, environment="staging")
    assert stricter["environment"] == "staging"
    shown = _ok(api(owner, "GET", f"{base}/environments"))
    assert shown["not_said"] == "production" and len(shown["accounts"]) == 1


# The table is written by hand. A route that is not here fails the test.
# open: no sign-in. account: any signed-in person. org: who manages the organisation.
_P = "/v1/projects/{project_id}"
_O = "/v1/organisations/{organisation_id}"
_FIX = {"version_hash": "0" * 64}
_RULE = {"words": "No security group open to the internet"}
_RUN_BODY = {
    "schema": "cloudspartanx-run-1",
    "created_at": "2026-01-01T00:00:00Z",
    "simulated_aws": True,
    "status": "needs_person",
    "model": "m",
    "model_notice": "n",
    "finding": {
        "address": "a",
        "group": "g",
        "type": "t",
        "severity": "Low",
        "file": "f",
        "line": 1,
        "description": "d",
    },
    "tries": [],
    "check": {"outcome": "o", "rules": [], "not_checked": [], "existing_problems": []},
    "diff": "",
    "second_scan": None,
}
_SNAPSHOT = {
    "schema": "cloudspartanx-snapshot-1",
    "captured_at": "2026-01-01T00:00:00Z",
    "account_hash": ACCOUNT,
    "account_last4": "0000",
    "region": "us-east-1",
    "coverage": {},
}
_FILES = {"old_files": OLD, "new_files": NEW}
_HASHES = {"before_hash": "0" * 64, "after_hash": "0" * 64}
TABLE = [
    ("GET", "/healthz", "open", None),
    ("GET", "/readyz", "open", None),
    ("GET", "/v1/me", "account", None),
    ("DELETE", "/v1/me", "account", None),
    ("POST", "/v1/me/sign-out-everywhere", "account", None),
    ("POST", "/v1/tokens", "account", {"label": "t"}),
    ("GET", "/v1/tokens", "account", None),
    ("DELETE", "/v1/tokens/{token_id}", "account", None),
    ("POST", "/v1/projects", "account", {"name": "x"}),
    ("GET", "/v1/projects", "account", None),
    ("POST", "/v1/organisations", "account", {"name": "x"}),
    ("GET", "/v1/organisations", "account", None),
    ("POST", "/v1/invitations/accept", "account", {"code": "inv_none"}),
    ("PATCH", _O, "org", {"name": "x"}),
    ("POST", _O + "/blocked", "org", {"user_id": NOBODY}),
    ("DELETE", _O + "/blocked/{user_id}", "org", None),
    ("POST", _O + "/teams", "org", {"name": "x"}),
    ("GET", _O + "/teams", "org_read", None),
    ("DELETE", _O + "/teams/{team_id}", "org", None),
    ("PATCH", _O + "/teams/{team_id}", "org", {"name": "x"}),
    ("GET", _O + "/people", "org", None),
    ("PUT", _O + "/administrators/{user_id}", "org", None),
    ("DELETE", _O + "/administrators/{user_id}", "org", None),
    ("DELETE", _O + "/people/{user_id}", "org", None),
    ("POST", _O + "/leave", "account", None),
    ("POST", _P + "/leave", "account", None),
    ("PUT", _O + "/teams/{team_id}/members/{user_id}", "org", None),
    ("DELETE", _O + "/teams/{team_id}/members/{user_id}", "org", None),
    ("PUT", _O + "/teams/{team_id}/groups", "org", {"provider": "first", "groups": []}),
    ("GET", _P, "read", None),
    ("PATCH", _P, "admin", {"name": "renamed"}),
    ("GET", _P + "/members", "read", None),
    ("PUT", _P + "/members/{member_user_id}", "admin", {"user_id": NOBODY, "role": "viewer"}),
    ("DELETE", _P + "/members/{member_user_id}", "admin", None),
    ("POST", _P + "/runs", "write_ops", _RUN_BODY),
    ("GET", _P + "/runs", "read", None),
    ("GET", _P + "/runs/{run_id}", "read", None),
    ("DELETE", _P + "/runs/{run_id}", "admin", None),
    ("POST", _P + "/checks", "write_ops", _FILES),
    ("GET", _P + "/jobs", "read", None),
    ("GET", _P + "/jobs/{job_id}", "read", None),
    ("POST", _P + "/jobs/{job_id}/cancel", "write_ops", None),
    ("POST", _P + "/jobs/{job_id}/retry", "write_ops", _FILES),
    ("GET", _P + "/audit", "audit", None),
    ("POST", _P + "/snapshots", "write_ops", _SNAPSHOT),
    ("GET", _P + "/snapshots", "read", None),
    ("GET", _P + "/snapshots/compare?old=" + NOBODY + "&new=" + NOBODY, "read", None),
    ("GET", _P + "/snapshots/{snapshot_id}", "read", None),
    ("GET", _P + "/accounts", "read", None),
    ("GET", _P + "/resources", "read", None),
    ("GET", _P + "/findings", "read", None),
    ("GET", _P + "/findings/{finding_id}", "read", None),
    (
        "POST",
        _P + "/findings/{finding_id}/suppress",
        "triage",
        {"reason": "r", "expires_at": "2027-06-01T00:00:00Z"},
    ),
    ("DELETE", _P + "/findings/{finding_id}/suppress", "triage", None),
    ("POST", _P + "/findings/{finding_id}/acknowledge", "triage", None),
    ("POST", _P + "/guard/read", "read", _RULE),
    ("GET", _P + "/guard/rules", "read", None),
    ("POST", _P + "/guard/rules", "rules_write", _RULE),
    ("GET", _P + "/guard/conflicts", "read", None),
    ("GET", _P + "/guard/rules/{rule_id}", "read", None),
    ("PUT", _P + "/guard/rules/{rule_id}", "rules_write", _RULE),
    ("DELETE", _P + "/guard/rules/{rule_id}", "rules_write", None),
    ("POST", _P + "/guard/rules/{rule_id}/on", "rules_switch", {"policy_hash": "0" * 64}),
    ("POST", _P + "/guard/rules/{rule_id}/off", "rules_switch", None),
    ("GET", _P + "/guard/rules/{rule_id}/try", "read", None),
    ("GET", _P + "/guard/rules/{rule_id}/replay", "read", None),
    (
        "POST",
        _P + "/fixes",
        "write_ops",
        {**_HASHES, "job_id": NOBODY, "resource": "aws_vpc.a", "change_kind": "note"},
    ),
    ("GET", _P + "/fixes", "read", None),
    ("GET", _P + "/fixes/{fix_id}", "read", None),
    (
        "POST",
        _P + "/fixes/{fix_id}/decision",
        "decide",
        {**_FIX, "decision": "approved", "reason": "r"},
    ),
    ("POST", _P + "/fixes/{fix_id}/verify", "read", _HASHES),
    ("POST", _P + "/fixes/{fix_id}/changes", "decide", {**_FIX, "comment": "c"}),
    ("POST", _P + "/fixes/{fix_id}/pass", "decide", {**_FIX, "comment": "c", "user_id": NOBODY}),
    ("POST", _P + "/fixes/{fix_id}/emergency", "decide", {**_FIX, "reason": REASON}),
    ("POST", _P + "/fixes/{fix_id}/review", "decide", None),
    ("POST", _P + "/fixes/{fix_id}/merged", "write_ops", None),
    ("GET", _P + "/ai", "read", None),
    ("PUT", _P + "/ai/switch", "admin", {"task": "*", "on": True}),
    ("PUT", _P + "/ai/limits", "admin", {"task": "*"}),
    ("POST", _P + "/ai/tasks/{task_name}", "read", {}),
    ("GET", _P + "/ai/runs/{run_id}", "read", None),
    ("POST", _P + "/chat", "read", {"question": "what is open"}),
    ("GET", _P + "/chat", "read", None),
    ("GET", _P + "/chat/{talk_id}", "read", None),
    ("DELETE", _P + "/chat/{talk_id}", "read", None),
    ("GET", _P + "/graph?snapshot_id=" + NOBODY + "&resource=a", "read", None),
    ("GET", _P + "/impact?snapshot_id=" + NOBODY + "&resource=a", "read", None),
    ("GET", _P + "/teams", "read", None),
    ("PUT", _P + "/teams/{team_id}", "admin", {"role": "viewer"}),
    ("DELETE", _P + "/teams/{team_id}", "admin", None),
    ("GET", _P + "/invitations", "admin", None),
    ("POST", _P + "/invitations", "admin", {"role": "viewer"}),
    ("DELETE", _P + "/invitations/{invitation_id}", "admin", None),
    ("GET", _P + "/automation-tokens", "admin", None),
    ("POST", _P + "/automation-tokens", "admin", {"name": "ci"}),
    ("DELETE", _P + "/automation-tokens/{token_id}", "admin", None),
    ("GET", _P + "/environments", "read", None),
    ("PUT", _P + "/environments/{account_hash}", "admin", {"environment": "test"}),
    ("GET", _P + "/approval-rules", "read", None),
    ("PUT", _P + "/approval-rules/{environment}", "admin", {}),
    (
        "PUT",
        _P + "/auto-approval/{environment}",
        "admin",
        {"enabled": False, "kinds": ["tags"], "daily_limit": 1},
    ),
    ("PUT", _P + "/emergency", "admin", {"enabled": False}),
    ("POST", _P + "/connections", "admin", {"kind": "slack", "name": "s"}),
    ("GET", _P + "/connections", "admin", None),
    ("PATCH", _P + "/connections/{connection_id}", "admin", {"name": "s"}),
    ("DELETE", _P + "/connections/{connection_id}", "admin", None),
    ("POST", _P + "/connections/{connection_id}/test", "admin", None),
    ("POST", _P + "/connections/{connection_id}/pause", "admin", None),
    ("POST", _P + "/connections/{connection_id}/resume", "admin", None),
    ("GET", _P + "/connections/{connection_id}/deliveries", "admin", None),
    ("POST", _P + "/connections/{connection_id}/deliveries/{delivery_id}/resend", "admin", None),
    ("POST", _P + "/connections/{connection_id}/findings", "write_ops", {"document": {}}),
    ("GET", _P + "/external-findings", "read", None),
    ("GET", _P + "/scan-wishes", "read", None),
    ("POST", "/v1/hooks/github/{connection_id}", "open", None),
    ("GET", _P + "/money", "read", None),
    ("PUT", _P + "/money/settings", "admin", {"timezone": "UTC"}),
    (
        "GET",
        _P + "/money/why?from=2026-12-02&to=2026-12-02&against=2026-12-01&until=2026-12-01",
        "read",
        None,
    ),
    ("GET", _P + "/money/whatif", "read", None),
    ("GET", _P + "/guardian", "read", None),
    ("POST", _P + "/architect", "read", {}),
    ("GET", _P + "/resource?key=aws:none", "read", None),
    ("GET", _P + "/findings/{finding_id}/page", "read", None),
    ("GET", _P + "/fixes/{fix_id}/page", "read", None),
    ("GET", _P + "/search?q=web", "read", None),
    ("GET", "/v1/messages", "account", None),
    ("POST", "/v1/messages/read", "account", {"ids": [NOBODY]}),
    ("GET", _P + "/dashboard", "read", None),
    ("PUT", _P + "/dashboard", "read", {"tiles": []}),
    ("GET", _P + "/notes?kind=fix&subject=" + NOBODY, "read", None),
    ("POST", _P + "/notes", "read", {"kind": "fix", "subject": NOBODY, "text": "a"}),
    ("PATCH", _P + "/notes/{note_id}", "read", {"text": "a"}),
    ("DELETE", _P + "/notes/{note_id}", "read", None),
    ("GET", _P + "/reports/month", "read", None),
    ("GET", _P + "/reports", "read", None),
    ("POST", _P + "/report-plans", "write_ops", {"every": "weekly"}),
    ("DELETE", _P + "/report-plans/{plan_id}", "write_ops", None),
    ("GET", _P + "/status", "read", None),
    ("GET", _P + "/incidents", "audit", None),
    ("GET", _P + "/incidents/{incident_id}", "audit", None),
    ("POST", _P + "/incidents/{incident_id}/state", "admin", {"state": "contained"}),
    ("POST", _P + "/incidents/{incident_id}/actions", "admin", {"action": "ai_on"}),
    ("GET", _P + "/retention", "read", None),
    ("PUT", _P + "/retention", "admin", {"days": {}}),
    ("POST", _P + "/retention/run", "admin", {"trial": True}),
    ("GET", _O + "/export", "org", None),
    ("DELETE", _O, "org", {"name": "not its name"}),
    ("DELETE", _P, "admin", None),  # last: it takes the project away
]
# The rights of the roles, written by hand from the table of the phase.
ALLOWED = {
    "read": {"owner", "approver", "viewer", "analyst", "engineer", "auditor", "automation"},
    "audit": {"owner", "approver", "auditor"},
    "write_ops": {"owner", "approver", "engineer", "automation"},
    "triage": {"owner", "approver", "analyst"},
    "rules_write": {"owner", "approver", "analyst"},
    "rules_switch": {"owner", "approver"},
    "decide": {"owner", "approver"},
    "admin": {"owner"},
}


def _routes(routes):
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            yield from _routes(inner.routes)
        elif getattr(route, "methods", None) and getattr(route, "include_in_schema", False):
            yield from ((m, route.path) for m in route.methods if m != "HEAD")


def test_22_03_every_route_against_the_table_written_by_hand(api):
    listed = {(method, path.split("?")[0]) for method, path, _, _ in TABLE}
    running = set(_routes(api.app.routes))
    spec = {(m.upper(), p) for p, ops in api.app.openapi()["paths"].items() for m in ops}
    assert running | spec == listed, sorted((running | spec) ^ listed)

    pid, people = _team_of(api, *HUMAN[1:])
    owner = people["owner"][1]
    program = _ok(api(owner, "POST", f"/v1/projects/{pid}/automation-tokens", {"name": "ci"}), 201)
    people["automation"] = ("", program["token"])
    outsider = api.user("Outsider")[1]
    oid = _ok(api(owner, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    names = {
        "project_id": pid,
        "organisation_id": oid,
        "environment": "test",
        "task_name": "explain_finding",
        "account_hash": ACCOUNT,
    }
    wrong = []
    order = ["viewer", "auditor", "analyst", "engineer", "automation", "approver", "owner"]
    for method, path, right, body in TABLE:
        url = path
        for name in [part.split("}")[0] for part in path.split("{")[1:]]:
            url = url.replace("{" + name + "}", names.get(name, NOBODY))
        if right == "open":
            continue
        if api(None, method, url, body)[0] != 401:
            wrong.append(("nobody", method, path))
        if right == "account":
            continue
        if api(outsider, method, url, body)[0] != 404:
            wrong.append(("outsider", method, path))
        if right.startswith("org"):
            status = api(people["viewer"][1], method, url, body)[0]
            if status != (200 if right == "org_read" else 403):
                wrong.append(("viewer", method, path, status))
            if api(people["automation"][1], method, url, body)[0] != 403:
                wrong.append(("automation", method, path))
            continue
        for role in order:
            status = api(people[role][1], method, url, body)[0]
            if (status in (401, 403)) == (role in ALLOWED[right]) or status >= 500:
                wrong.append((role, method, path, status))
    assert wrong == [], wrong


def test_22_04_the_database_says_the_same_as_python(api):
    from cloudspartanx_api.auth import RIGHTS
    from cloudspartanx_api.db import connect, user_tx

    for right, roles in ALLOWED.items():
        said = api.sql("SELECT csx_right_roles(%s) AS roles", (right,))[0]["roles"]
        assert set(said) == roles == set(RIGHTS[right])

    pid, people = _team_of(api, "viewer", "engineer")
    owner = people["owner"][1]
    _fix(api, owner, pid)
    _ok(api(owner, "POST", f"/v1/projects/{pid}/invitations", {"role": "viewer"}), 201)
    _ok(api(owner, "PUT", f"/v1/projects/{pid}/approval-rules/test", {"approvals": 2}))
    outsider = api.user("Outsider")[0]
    url = api.role_url("csx_api")
    tables = [
        r["relname"]
        for r in api.sql(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relrowsecurity"
        )
    ]
    new = {"organisations", "teams", "invitations", "approval_rules", "auto_rules", "fix_approvals"}
    assert new <= set(tables)

    seen = []
    with connect(url) as conn:
        for table in tables:
            columns = {
                r["column_name"]
                for r in api.sql(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = %s",
                    (table,),
                )
            }
            if "project_id" not in columns:
                continue
            try:
                with user_tx(conn, outsider) as cur:
                    cur.execute(f"SELECT count(*) AS n FROM {table} WHERE project_id = %s", (pid,))
                    if cur.fetchone()["n"]:
                        seen.append(table)
            except psycopg.errors.InsufficientPrivilege:
                conn.rollback()
        changed = []
        for who, table, statement in [
            (people["viewer"][0], "fixes", "UPDATE fixes SET note = 'x' WHERE project_id = %s"),
            (
                people["engineer"][0],
                "rules",
                "UPDATE approval_rules SET approvals = 1 WHERE project_id = %s",
            ),
            (
                people["engineer"][0],
                "members",
                "UPDATE members SET role = 'owner' WHERE project_id = %s",
            ),
            (people["viewer"][0], "invitations", "DELETE FROM invitations WHERE project_id = %s"),
            (people["viewer"][0], "audit", "DELETE FROM audit_events WHERE project_id = %s"),
            (outsider, "projects", "UPDATE projects SET name = 'x' WHERE id = %s"),
        ]:
            try:
                with user_tx(conn, who) as cur:
                    cur.execute(statement, (pid,))
                    if cur.rowcount:
                        changed.append(table)
            except psycopg.errors.Error:
                conn.rollback()
    assert seen == [] and changed == []


def test_22_05_two_organisations_never_see_each_other(api):
    pid, people = _team_of(api)
    owner = people["owner"][1]
    other_id, other = api.user("Other")
    other_pid = api.project(other)
    oid = _ok(api(owner, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    before = _ok(api(other, "GET", "/v1/projects")), _ok(api(other, "GET", "/v1/organisations"))
    team = _ok(api(owner, "POST", f"/v1/organisations/{oid}/teams", {"name": "Secret team"}), 201)
    fix = _fix(api, owner, pid)
    answers = [
        api(other, "GET", f"/v1/projects/{pid}"),
        api(other, "GET", f"/v1/projects/{pid}/fixes/{fix['id']}"),
        api(other, "GET", f"/v1/projects/{other_pid}/fixes/{fix['id']}"),
        api(other, "GET", f"/v1/organisations/{oid}/teams"),
        api(other, "PATCH", f"/v1/organisations/{oid}", {"name": "x"}),
        api(other, "PUT", f"/v1/organisations/{oid}/teams/{team['id']}/members/{other_id}"),
        api(other, "PUT", f"/v1/projects/{other_pid}/teams/{team['id']}", {"role": "viewer"}),
    ]
    assert [status for status, _ in answers] == [404] * len(answers)
    text = json.dumps([body for _, body in answers])
    assert "Secret team" not in text and pid not in text
    after = _ok(api(other, "GET", "/v1/projects")), _ok(api(other, "GET", "/v1/organisations"))
    assert after == before


def test_22_06_teams_give_and_take_rights_and_one_administrator_stays(api):
    pid, people = _team_of(api, "viewer")
    owner_id, owner = people["owner"]
    who, token = people["viewer"]
    oid = _ok(api(owner, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    team = _ok(api(owner, "POST", f"/v1/organisations/{oid}/teams", {"name": "Ops"}), 201)["id"]
    _ok(api(owner, "PUT", f"/v1/projects/{pid}/teams/{team}", {"role": "engineer"}))
    checks = f"/v1/projects/{pid}/checks"
    body = {"old_files": OLD, "new_files": NEW}
    assert api(token, "POST", checks, body)[0] == 403
    member = f"/v1/organisations/{oid}/teams/{team}/members/{who}"
    _ok(api(owner, "PUT", member))
    assert api(token, "POST", checks, body)[0] == 202
    assert api(owner, "DELETE", member)[0] == 204
    assert api(token, "POST", checks, body)[0] == 403

    assert api(owner, "DELETE", f"/v1/projects/{pid}/members/{owner_id}")[0] == 409
    second_id, second = api.user("Second")
    _add(api, owner, pid, second_id, "owner")

    def leave(pair):
        user_id, their = pair
        change = {"user_id": user_id, "role": "viewer"}
        return api(their, "PUT", f"/v1/projects/{pid}/members/{user_id}", change)[0]

    with ThreadPoolExecutor(2) as pool:
        codes = sorted(pool.map(leave, [(owner_id, owner), (second_id, second)]))
    assert codes == [200, 409]
    left = api.sql(
        "SELECT count(*) AS n FROM members WHERE project_id = %s AND role = 'owner'", (pid,)
    )
    assert left[0]["n"] == 1


def test_22_07_invitations_work_once_for_seven_days_and_keep_only_a_hash(api):
    pid, people = _team_of(api, "approver")
    owner = people["owner"][1]
    invitations = f"/v1/projects/{pid}/invitations"
    assert api(people["approver"][1], "POST", invitations, {"role": "owner"})[0] == 403
    made = _ok(api(owner, "POST", invitations, {"role": "analyst"}), 201)
    days = datetime.fromisoformat(made["expires_at"]) - datetime.now(UTC)
    assert timedelta(days=6, hours=23) < days <= timedelta(days=7)
    stored = json.dumps(
        api.sql("SELECT * FROM invitations WHERE project_id = %s", (pid,)), default=str
    )
    assert made["code"] not in stored
    assert made["code"] not in json.dumps(_ok(api(owner, "GET", invitations)))
    outbox = api.sql("SELECT count(*) AS n FROM outbox_events WHERE project_id = %s", (pid,))
    assert outbox[0]["n"] == 0

    guest = api.user("Guest")[1]
    accept = "/v1/invitations/accept"
    assert _ok(api(guest, "POST", accept, {"code": made["code"]}))["role"] == "analyst"
    assert api(api.user("Late")[1], "POST", accept, {"code": made["code"]})[0] == 404
    taken = _ok(api(owner, "POST", invitations, {"role": "viewer"}), 201)
    assert api(owner, "DELETE", f"{invitations}/{taken['id']}")[0] == 204
    assert api(api.user("A")[1], "POST", accept, {"code": taken["code"]})[0] == 404
    old = _ok(api(owner, "POST", invitations, {"role": "viewer"}), 201)
    api.sql("UPDATE invitations SET expires_at = now() WHERE id = %s", (old["id"],))
    assert api(api.user("B")[1], "POST", accept, {"code": old["code"]})[0] == 404


def test_22_08_rules_for_approvals_per_environment(api):
    pid, people = _team_of(api, "approver", "engineer")
    owner, approver = people["owner"][1], people["approver"][1]
    base = f"/v1/projects/{pid}"
    author = people["engineer"][1]
    assert _ok(api(owner, "GET", f"{base}/approval-rules"))["rules"]["production"]["approvals"] == 1
    fix = _fix(api, author, pid)
    one = f"{base}/fixes/{fix['id']}"
    rule = f"{base}/approval-rules/production"
    _ok(api(owner, "PUT", rule, {"approvals": 2}))  # counts for the fix that waits

    first = _ok(api(approver, "POST", f"{one}/decision", _yes(fix)))
    assert first["state"] == "waiting" and len(first["approvals"]) == 1
    assert api(approver, "POST", f"{one}/decision", _yes(fix))[0] == 409
    assert _verify(api, owner, pid, fix)["ok"] is False
    assert _ok(api(owner, "POST", f"{one}/decision", _yes(fix)))["state"] == "approved"
    assert _verify(api, owner, pid, fix)["ok"] is True
    _ok(api(owner, "PUT", rule, {"approvals": 3}))
    assert _verify(api, owner, pid, fix)["ok"] is False

    second = _fix(api, author, pid)
    two = f"{base}/fixes/{second['id']}/decision"
    always = [
        {
            "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
            "from": "00:00",
            "to": "00:00",
            "timezone": "Asia/Kolkata",
        }
    ]
    _ok(api(owner, "PUT", rule, {"frozen": always}))
    assert api(approver, "POST", two, _yes(second))[1]["code"] == "frozen"
    _ok(api(owner, "PUT", rule, {"roles": ["owner"]}))
    assert api(approver, "POST", two, _yes(second))[0] == 403
    _ok(api(owner, "PUT", rule, {"fresh_scan": True}))
    assert api(owner, "POST", two, _yes(second))[1]["code"] == "no_fresh_scan"
    assert api(owner, "PUT", rule, {"approvals": 4})[0] == 422


def test_22_09_changes_passing_on_and_the_author(api):
    pid, people = _team_of(api, "approver", "engineer")
    owner, approver = people["owner"][1], people["approver"][1]
    base = f"/v1/projects/{pid}"
    fix = _fix(api, owner, pid)
    one = f"{base}/fixes/{fix['id']}"
    version = {"version_hash": fix["version_hash"], "comment": "use a smaller range"}
    assert api(owner, "POST", f"{one}/decision", _yes(fix))[0] == 403
    asked = _ok(api(approver, "POST", f"{one}/changes", version))
    assert asked["changes_comment"] == "use a smaller range" and asked["state"] == "waiting"

    second_id, second = api.user("Second")
    _add(api, owner, pid, second_id, "approver")
    nobody = {**version, "user_id": people["engineer"][0]}
    assert api(approver, "POST", f"{one}/pass", nobody)[1]["code"] == "cannot_decide"
    passed = _ok(api(approver, "POST", f"{one}/pass", {**version, "user_id": second_id}))
    assert passed["assigned_to"] == second_id
    assert api(approver, "POST", f"{one}/decision", _yes(fix))[0] == 403

    _ok(api(owner, "PUT", f"{base}/approval-rules/production", {"approvals": 2}))
    newer = _fix(api, owner, pid)
    _ok(api(second, "POST", f"{base}/fixes/{newer['id']}/decision", _yes(newer)))
    newest = _fix(api, owner, pid)
    ended = api.sql("SELECT ended FROM fix_approvals WHERE fix_id = %s", (newer["id"],))
    assert [r["ended"] for r in ended] == [True] and newest["approvals"] == []

    alone = api.user("Alone")[1]
    solo = api.project(alone)
    mine = _fix(api, alone, solo)
    done = _ok(api(alone, "POST", f"/v1/projects/{solo}/fixes/{mine['id']}/decision", _yes(mine)))
    assert done["state"] == "approved" and done["self_approved"] is True


def test_22_10_automatic_approval_only_for_small_changes(api):
    pid, people = _team_of(api)
    owner = people["owner"][1]
    base = f"/v1/projects/{pid}"
    _ok(api(owner, "PUT", f"{base}/environments/{ACCOUNT}", {"environment": "development"}))
    off = _fix(api, owner, pid, TAGGED, account_hash=ACCOUNT)
    assert off["state"] == "waiting"
    setting = {"enabled": True, "kinds": ["tags"], "daily_limit": 1}
    never = api(owner, "PUT", f"{base}/auto-approval/production", setting)
    assert never[0] == 409
    saved = _ok(api(owner, "PUT", f"{base}/auto-approval/development", setting))

    # Not a small change, whatever the request calls it. Then production. Then one a day.
    assert _fix(api, owner, pid, account_hash=ACCOUNT, change_kind="tags")["state"] == "waiting"
    assert _fix(api, owner, pid, TAGGED)["state"] == "waiting"
    database = _fix(api, owner, pid, TAGGED, account_hash=ACCOUNT, resource="aws_db_instance.a")
    assert database["state"] == "waiting"
    done = _fix(api, owner, pid, TAGGED, account_hash=ACCOUNT)
    assert done["state"] == "approved" and done["automatic"] is True
    assert done["automatic_rule_version"] == saved["version"] and done["approver_id"] is None
    assert _verify(api, owner, pid, done, TAGGED)["ok"] is True
    assert _fix(api, owner, pid, TAGGED, account_hash=ACCOUNT)["state"] == "waiting"


def test_22_11_the_emergency_path(api, monkeypatch):
    pid, people = _team_of(api, "approver", "engineer")
    owner, approver = people["owner"][1], people["approver"][1]
    base = f"/v1/projects/{pid}"
    _ok(api(owner, "PUT", f"{base}/approval-rules/production", {"approvals": 3}))
    fix = _fix(api, people["engineer"][1], pid)
    one = f"{base}/fixes/{fix['id']}"
    body = {"version_hash": fix["version_hash"], "reason": REASON}
    assert api(approver, "POST", f"{one}/emergency", body)[1]["code"] == "emergency_off"
    _ok(api(owner, "PUT", f"{base}/emergency", {"enabled": True}))
    short = {**body, "reason": "1234567890 1234567890 now"}
    assert api(approver, "POST", f"{one}/emergency", short)[0] == 422
    done = _ok(api(approver, "POST", f"{one}/emergency", body))
    assert done["state"] == "approved" and done["emergency"] is True
    assert done["emergency_review"] == "waiting" and done["emergency_reason"] == REASON
    sent = api.sql(
        "SELECT payload FROM outbox_events WHERE project_id = %s AND kind = 'fix.emergency'", (pid,)
    )
    assert sent[0]["payload"]["for_owners"] == [people["owner"][0]]
    assert api(approver, "POST", f"{one}/review")[0] == 403
    later = datetime.now(UTC) + timedelta(hours=25)  # nobody can change the time of an approval
    monkeypatch.setattr("cloudspartanx_api.fix_routes.utc_now", lambda: later)
    assert _ok(api(owner, "GET", one))["emergency_review"] == "overdue"
    assert _ok(api(owner, "POST", f"{one}/review"))["emergency_review"] == "done"

    # A change that the server did not pass never becomes a fix, so it has no emergency path.
    bad = {"main.tf": OLD["main.tf"] + 'resource "aws_lambda_function" "f" {}\n'}
    job = _ok(api(owner, "POST", f"{base}/checks", {"old_files": OLD, "new_files": bad}), 202)
    api.work()
    register = {
        "job_id": job["id"],
        "before_hash": bundle_hash(OLD),
        "after_hash": bundle_hash(bad),
        "resource": "aws_vpc.a",
        "change_kind": "note",
    }
    assert api(owner, "POST", f"{base}/fixes", register)[1]["code"] == "check_not_passed"


def test_22_12_tokens_for_programs(api):
    pid, people = _team_of(api)
    owner = people["owner"][1]
    base = f"/v1/projects/{pid}"
    other = api.project(owner)
    made = _ok(api(owner, "POST", f"{base}/automation-tokens", {"name": "ci", "days": 2}), 201)
    token = made["token"]
    assert made["role"] == "automation" and made["name"] == "ci"
    assert datetime.fromisoformat(made["expires_at"]) - datetime.now(UTC) <= timedelta(days=2)
    fix = _fix(api, token, pid)
    assert fix["state"] == "waiting"
    assert api(token, "POST", f"{base}/fixes/{fix['id']}/decision", _yes(fix))[0] == 403
    assert (
        api(token, "PUT", f"{base}/members/{NOBODY}", {"user_id": NOBODY, "role": "viewer"})[0]
        == 403
    )
    assert api(token, "POST", "/v1/tokens", {"label": "more", "project_id": pid})[0] == 403
    assert api(token, "POST", "/v1/projects", {"name": "mine"})[0] == 403
    assert api(token, "GET", "/v1/me")[0] == 403
    assert api(token, "GET", f"/v1/projects/{other}")[0] == 404
    listed = _ok(api(owner, "GET", f"{base}/automation-tokens"))["items"]
    assert [t["name"] for t in listed] == ["ci"]
    assert api(owner, "DELETE", f"{base}/automation-tokens/{made['id']}")[0] == 204
    assert api(token, "GET", base)[0] == 401


def test_22_13_sign_in_with_any_openid_provider(api, providers, signin):
    first, second = providers
    status, me = signin(first.token("same-person"), "GET", "/v1/me")
    assert status == 200 and me["display_name"] == "same-person of first"
    status, twin = signin(second.token("same-person"), "GET", "/v1/me")
    assert status == 200 and twin["id"] != me["id"]

    now = int(datetime.now(UTC).timestamp())
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    refused = [
        first.token("a", iss="https://elsewhere.example.test"),
        first.token("a", aud="another-api"),
        first.token("a", key="", algorithm="none"),
        first.token("a", key="s" * 40, algorithm="HS256"),
        first.token("a", exp=now - 10, iat=now - 100),
        first.token("a", nbf=now + 600),
        first.token("a", key=stranger),
        first.token("a", key=stranger, kid="unknown"),
        first.token("same-person", iss=second.issuer),
        first.token("a", exp=None),
        first.token("a", iat=None),
    ]
    assert [signin(t, "GET", "/v1/me")[0] for t in refused] == [401] * len(refused)

    first.new_key()  # no restart
    time.sleep(2.1)  # the provider is asked again at most once in two seconds
    status, after = signin(first.token("same-person"), "GET", "/v1/me")
    assert (status, after.get("id")) == (200, me["id"]), after
    first.keys = {"e": ec.generate_private_key(ec.SECP256R1())}
    first.kid = "e"
    time.sleep(2.1)
    assert signin(first.token("same-person", algorithm="ES256"), "GET", "/v1/me")[0] == 200

    # A group gives a team only as an owner set it, and an email joins nobody.
    boss = api.user("Boss")[1]
    pid = api.project(boss)
    oid = _ok(api(boss, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    team = _ok(api(boss, "POST", f"/v1/organisations/{oid}/teams", {"name": "Ops"}), 201)["id"]
    _ok(api(boss, "PUT", f"/v1/projects/{pid}/teams/{team}", {"role": "viewer"}))

    def grouped():
        return second.token("g", groups=["platform-team"], email="boss@example.test")

    assert signin(grouped(), "GET", f"/v1/projects/{pid}")[0] == 404
    groups = {"provider": "second", "groups": ["platform-team"]}
    _ok(api(boss, "PUT", f"/v1/organisations/{oid}/teams/{team}/groups", groups))
    assert signin(grouped(), "GET", f"/v1/projects/{pid}")[1]["role"] == "viewer"
    assert signin(second.token("g", groups=[]), "GET", f"/v1/projects/{pid}")[0] == 404


def test_22_14_the_keycloak_realm_and_its_job(api, providers, signin):
    realm = json.loads((ROOT / "deploy/keycloak/cloudspartanx-realm.json").read_text("utf-8"))
    assert realm["realm"] == "cloudspartanx"
    assert all(u["email"].endswith("@example.test") for u in realm["users"])
    assert all("credentials" not in u for u in realm["users"])
    workflow = (ROOT / ".github/workflows/ci.yml").read_text("utf-8")
    assert "python tools/keycloak_check.py" in workflow
    script = (ROOT / "tools/keycloak_check.py").read_text("utf-8")
    assert "quay.io/keycloak/keycloak:" in script and "@sha256:" in script
    mappers = {m["protocolMapper"] for m in realm["clients"][0]["protocolMappers"]}
    assert {"oidc-audience-mapper", "oidc-group-membership-mapper"} <= mappers

    # A token with the form of Keycloak, from the local provider.
    token = providers[0].token(
        str(uuid.uuid4()),
        typ="Bearer",
        azp="cloudspartanx-test",
        preferred_username="ada",
        groups=["platform-team"],
        aud=["cloudspartanx-api", "account"],
    )
    assert signin(token, "POST", "/v1/projects", {"name": "from keycloak"})[0] == 201
    assert api(api.user("X")[1], "GET", "/v1/me")[0] == 200


def test_22_15_no_access_at_the_next_request(api, providers, signin):
    pid, people = _team_of(api, "viewer")
    owner = people["owner"][1]
    token = providers[0].token("leaver")
    who = signin(token, "GET", "/v1/me")[1]["id"]
    _add(api, owner, pid, who, "engineer")
    assert signin(token, "GET", f"/v1/projects/{pid}")[0] == 200
    assert api(owner, "DELETE", f"/v1/projects/{pid}/members/{who}")[0] == 204
    assert signin(token, "GET", f"/v1/projects/{pid}")[0] == 404

    _add(api, owner, pid, who, "engineer")
    oid = _ok(api(owner, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    _ok(api(owner, "POST", f"/v1/organisations/{oid}/blocked", {"user_id": who}), 201)
    assert signin(token, "GET", f"/v1/projects/{pid}")[0] == 404
    assert api(owner, "DELETE", f"/v1/organisations/{oid}/blocked/{who}")[0] == 204
    assert signin(token, "GET", f"/v1/projects/{pid}")[0] == 200

    own = signin(token, "POST", "/v1/tokens", {"label": "cli"})[1]["token"]
    assert api(own, "GET", f"/v1/projects/{pid}")[0] == 200
    assert signin(token, "POST", "/v1/me/sign-out-everywhere")[0] == 200
    assert signin(token, "GET", "/v1/me")[0] == 401
    assert api(own, "GET", "/v1/me")[0] == 401


def test_22_16_everything_is_in_the_audit_and_old_clients_work(api):
    pid, people = _team_of(api, "viewer")
    owner_id, owner = people["owner"]
    base = f"/v1/projects/{pid}"
    oid = _ok(api(owner, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    team = _ok(api(owner, "POST", f"/v1/organisations/{oid}/teams", {"name": "Ops"}), 201)["id"]
    _ok(api(owner, "PUT", f"{base}/teams/{team}", {"role": "auditor"}))
    _ok(api(owner, "POST", f"{base}/invitations", {"role": "viewer"}), 201)
    _ok(api(owner, "PUT", f"{base}/approval-rules/test", {"approvals": 2}))
    _ok(api(owner, "PUT", f"{base}/emergency", {"enabled": True}))
    _ok(api(owner, "POST", f"{base}/automation-tokens", {"name": "ci"}), 201)
    log = _ok(api(owner, "GET", f"{base}/audit"))["items"]
    actions = {e["action"] for e in log}
    wanted = {
        "team.role_set",
        "invitation.created",
        "approval_rule.set",
        "emergency.on",
        "automation_token.created",
    }
    assert wanted <= actions
    assert all(e["actor_id"] == owner_id and e["created_at"] for e in log if e["action"] in wanted)

    from cloudspartanx_api.db import connect

    with connect(api.owner_url) as conn, conn.cursor() as cur:
        from cloudspartanx_api.db import verify_audit_chain

        assert verify_audit_chain(cur, pid)
    # An old client knows three roles and these fields.
    assert _ok(api(people["viewer"][1], "GET", base))["role"] == "viewer"
    assert _ok(api(owner, "GET", base))["role"] == "owner"
