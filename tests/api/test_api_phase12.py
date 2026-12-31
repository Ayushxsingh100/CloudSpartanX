"""Phase 12 in the API: approvals, their limits, Trusted, messages, and project separation."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import secrets
import ssl
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
import uvicorn
from test_api_phase7 import (
    _ACCOUNT,
    _make_user_token,
    _role_url,
    _run_alembic,
    _sample_snapshot,
    pg_api_env,
)

from cloudspartanx.cli import main
from cloudspartanx.code_bundle import bundle_hash
from cloudspartanx.webhook import WebhookRefusedError
from cloudspartanx_api import sender
from cloudspartanx_api.app import create_app
from cloudspartanx_api.config import Settings
from cloudspartanx_api.db import connect
from cloudspartanx_api.worker import claim_next_job, process_job

__all__ = ["pg_api_env"]
OLD = {"main.tf": 'resource "aws_vpc" "a" {\n  cidr_block = "10.0.0.0/16"\n}\n'}
NEW = {"main.tf": OLD["main.tf"] + "# a note\n"}
SGR = f"aws:{_ACCOUNT}:us-east-1:ec2:security_group_rule:sgr-1"


def _password(owner_url: str, role: str) -> str:
    pw = secrets.token_urlsafe(16)
    with connect(owner_url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute(f"ALTER ROLE {role} WITH LOGIN PASSWORD '{pw}'")
    return _role_url(owner_url, role, pw)


@pytest.fixture()
def env(pg_api_env: dict[str, Any]) -> dict[str, Any]:  # noqa: F811
    owner_url, client = pg_api_env["owner_url"], pg_api_env["client"]
    with connect(owner_url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM jobs")
        cur.execute("DELETE FROM outbox_events")
    ann_id, ann = _make_user_token(owner_url, "Ann")
    bob_id, bob = _make_user_token(owner_url, "Bob")
    pid = client.post("/v1/projects", json={"name": uuid.uuid4().hex[:8]}, headers=ann).json()["id"]
    out = {**pg_api_env, "ann": ann, "bob": bob, "ann_id": ann_id, "bob_id": bob_id, "pid": pid}
    return {**out, "base": f"/v1/projects/{pid}", "worker_url": _password(owner_url, "csx_worker")}


def _checked(env: dict[str, Any], old: Any = OLD, new: Any = NEW) -> str:
    body = {"old_files": old, "new_files": new}
    job = env["client"].post(f"{env['base']}/checks", json=body, headers=env["ann"]).json()["id"]
    claimed = claim_next_job(env["worker_url"])
    assert claimed is not None and claimed["id"] == job
    assert process_job(env["worker_url"], claimed)
    return job


def _fix_body(job: str, new: Any = NEW, **more: Any) -> dict[str, Any]:
    return {
        "job_id": job,
        "before_hash": bundle_hash(OLD),
        "after_hash": bundle_hash(new),
        "resource": "aws_vpc.a",
        "change_kind": "note",
        **more,
    }


def _role(env: dict[str, Any], role: str) -> None:
    body = {"user_id": env["bob_id"], "role": role}
    url = f"{env['base']}/members/{env['bob_id']}"
    assert env["client"].put(url, json=body, headers=env["ann"]).is_success


def test_approval_rules(env: dict[str, Any]) -> None:
    client, ann, bob = env["client"], env["ann"], env["bob"]
    fixes = f"{env['base']}/fixes"
    _run_alembic(env["owner_url"], "downgrade", "0004_guard_rules")
    _run_alembic(env["owner_url"], "upgrade", "head")
    env["worker_url"] = _password(env["owner_url"], "csx_worker")
    job = _checked(env)

    # Other code than the server saw, a check that did not pass, and a check of nobody.
    other = {"main.tf": NEW["main.tf"] + "#"}
    for body in (_fix_body(job, other), _fix_body(str(uuid.uuid4()))):
        assert client.post(fixes, json=body, headers=ann).status_code == 409
    open_ssh = {"main.tf": OLD["main.tf"] + 'resource "aws_lambda_function" "f" {}\n'}
    bad = client.post(
        fixes, json=_fix_body(_checked(env, OLD, open_ssh), open_ssh), headers=ann
    ).json()
    assert bad["code"] == "check_not_passed"
    assert client.post(fixes, json=_fix_body(job), headers=bob).status_code == 404

    _role(env, "viewer")
    fix = client.post(fixes, json=_fix_body(job), headers=ann).json()
    one = f"{fixes}/{fix['id']}"
    yes = {"version_hash": fix["version_hash"], "decision": "approved", "reason": "looks right"}
    # The own change, a viewer, and another version.
    assert client.post(f"{one}/decision", json=yes, headers=ann).status_code == 403
    assert client.post(f"{one}/decision", json=yes, headers=bob).status_code == 403
    _role(env, "approver")
    wrong = {**yes, "version_hash": "0" * 64}
    assert client.post(f"{one}/decision", json=wrong, headers=bob).status_code == 409

    # Two decisions at the same moment give one result.
    no = {**yes, "decision": "rejected"}
    with ThreadPoolExecutor(2) as pool:
        codes = sorted(
            r.status_code
            for r in pool.map(
                lambda b: client.post(f"{one}/decision", json=b, headers=bob), (yes, no)
            )
        )
    assert codes == [200, 409]

    # Approved: only this code, only as long as the approver keeps the role and the time runs.
    fix = client.post(fixes, json=_fix_body(job), headers=ann).json()
    one = f"{fixes}/{fix['id']}"
    yes["version_hash"] = fix["version_hash"]
    code = {k: _fix_body(job)[k] for k in ("before_hash", "after_hash")}
    verify = f"{one}/verify"
    assert client.post(verify, json=code, headers=ann).json()["ok"] is False
    assert client.post(f"{one}/decision", json=yes, headers=bob).json()["state"] == "approved"
    assert client.post(verify, json=code, headers=ann).json()["ok"] is True
    for change in ({"after_hash": bundle_hash(other)}, {"other_hash": "1" * 64}):
        assert client.post(verify, json={**code, **change}, headers=ann).json()["ok"] is False
    with connect(env["owner_url"], autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("ALTER TABLE fixes DISABLE TRIGGER fixes_guard")
        cur.execute("UPDATE fixes SET expires_at = now() WHERE id = %s", (fix["id"],))
        assert client.get(one, headers=ann).json()["state"] == "expired"
        assert "expired" in client.post(verify, json=code, headers=ann).json()["reason"]
        cur.execute(
            "UPDATE fixes SET expires_at = now() + interval '1 day' WHERE id = %s", (fix["id"],)
        )
        cur.execute("ALTER TABLE fixes ENABLE TRIGGER fixes_guard")
    assert client.post(verify, json=code, headers=ann).json()["ok"] is True
    _role(env, "viewer")
    assert client.post(verify, json=code, headers=ann).json()["ok"] is False
    _role(env, "approver")  # the role is back, and the old approval is not
    assert client.post(verify, json=code, headers=ann).json()["ok"] is False

    # A new version replaces the one before.
    first = client.post(fixes, json=_fix_body(job), headers=ann).json()
    client.post(fixes, json=_fix_body(job), headers=ann)
    assert client.get(f"{fixes}/{first['id']}", headers=ann).json()["state"] == "replaced"
    page = client.get(f"{fixes}?limit=1", headers=ann).json()
    assert len(page["items"]) == 1 and page["next_cursor"]

    # An uploaded result is only a claim. The database refuses these too, without the API.
    with connect(env["api_url"]) as conn, conn.cursor() as cur:
        cur.execute("SELECT set_config('app.user_id', %s, false)", (env["ann_id"],))
        for sql in (
            "UPDATE fixes SET after_hash = repeat('0', 64) WHERE project_id = %s",
            "UPDATE fixes SET state = 'approved', approver_id = created_by, decided_at = now(),"
            " expires_at = now() WHERE project_id = %s AND state = 'waiting'",
            "INSERT INTO runs (project_id, source, reported_status, status, payload, old_hash)"
            " VALUES (%s, 'uploaded', 'trusted', 'claim', '{}', repeat('0', 64))",
        ):
            with pytest.raises(psycopg.Error), conn.transaction():
                cur.execute(sql, (env["pid"],))
        cur.execute("SELECT set_config('app.user_id', %s, false)", (str(uuid.uuid4()),))
        cur.execute("SELECT count(*) AS n FROM fixes")
        assert cur.fetchone()["n"] == 0
    # A deleted user and a deleted project still work.
    assert client.delete("/v1/me", headers=bob).status_code == 204
    assert client.delete(env["base"], headers=ann).status_code == 204


def test_merged_is_not_trusted_until_a_complete_scan(env: dict[str, Any]) -> None:
    client, ann = env["client"], env["ann"]
    ssh = {
        "resource_key": SGR,
        "rule": "SSH_OPEN_TO_INTERNET",
        "cause": "0.0.0.0/0",
        "severity": "High",
        "required_reads": ["ec2:security_group_rules"],
    }

    def upload(minutes: float, found: list[Any], rules_read: str = "complete") -> None:
        reads = {"ec2:vpcs": "complete", "ec2:security_group_rules": rules_read}
        at = datetime.now(UTC) + timedelta(minutes=minutes)
        body = _sample_snapshot(at, coverage=reads, findings=found)
        assert client.post(f"{env['base']}/snapshots", json=body, headers=ann).status_code == 201

    upload(-5, [ssh])
    fid = client.get(f"{env['base']}/findings", headers=ann).json()["items"][0]["id"]
    body = _fix_body(_checked(env), finding_id=fid)
    fix = client.post(f"{env['base']}/fixes", json=body, headers=ann).json()
    one = f"{env['base']}/fixes/{fix['id']}"
    # A project with one member: allowed, and the history says so.
    yes = {"version_hash": fix["version_hash"], "decision": "approved", "reason": "ok"}
    done = client.post(f"{one}/decision", json=yes, headers=ann).json()
    assert done["self_approved"] and "same person" in done["note"]
    actions = [e["action"] for e in client.get(f"{env['base']}/audit", headers=ann).json()["items"]]
    assert "fix.approved_by_same_person" in actions

    assert client.post(f"{one}/merged", headers=ann).json()["trusted"] is False
    upload(1, [], "partial")
    assert client.get(one, headers=ann).json()["trusted"] is False
    upload(2, [ssh])
    assert client.get(one, headers=ann).json()["trusted"] is False
    upload(3, [{**ssh, "cause": "::/0"}])  # gone, and something new broke
    assert client.get(one, headers=ann).json()["trusted"] is False
    upload(4, [])
    assert client.get(one, headers=ann).json()["trusted"] is True

    # Phase 17: "acknowledged" and "in_repair" are states of the server too.
    upload(4.5, [{**ssh, "cause": "10.0.0.0/8"}])
    url = f"{env['base']}/findings?state=open"
    seen = client.get(url, headers=ann).json()["items"][0]["id"]

    def state() -> str:
        return client.get(f"{env['base']}/findings/{seen}", headers=ann).json()["state"]

    acknowledge = f"{env['base']}/findings/{seen}/acknowledge"
    _role(env, "viewer")
    assert client.post(acknowledge, headers=env["bob"]).status_code == 403
    assert client.post(acknowledge, headers=ann).json()["state"] == "acknowledged"
    assert state() == "acknowledged" and client.post(acknowledge, headers=ann).status_code == 409
    actions = [e["action"] for e in client.get(f"{env['base']}/audit", headers=ann).json()["items"]]
    assert "finding.acknowledged" in actions

    _role(env, "approver")
    for decision in ("rejected", "approved"):
        body = _fix_body(_checked(env), finding_id=seen)
        fix = client.post(f"{env['base']}/fixes", json=body, headers=ann).json()
        assert state() == "in_repair"
        said = {"version_hash": fix["version_hash"], "decision": decision, "reason": "seen"}
        where = f"{env['base']}/fixes/{fix['id']}/decision"
        assert client.post(where, json=said, headers=env["bob"]).status_code == 200
        if decision == "rejected":
            assert state() == "open"  # a refused fix opens it again
    assert state() == "in_repair"
    with connect(env["owner_url"], autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("ALTER TABLE fixes DISABLE TRIGGER fixes_guard")
        cur.execute("UPDATE fixes SET expires_at = now() WHERE id = %s", (fix["id"],))
        cur.execute("ALTER TABLE fixes ENABLE TRIGGER fixes_guard")
    assert state() == "open"  # so does one that has expired

    # Migration 0006 goes down and up, and keeps both as open problems.
    _run_alembic(env["owner_url"], "downgrade", "0005_fixes_and_outbox")
    with connect(env["owner_url"], autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT state FROM findings WHERE id = %s", (seen,))
        assert cur.fetchone()["state"] == "open"
    _run_alembic(env["owner_url"], "upgrade", "head")
    assert state() == "open"


class _Hook(http.server.BaseHTTPRequestHandler):
    seen: list[tuple[str, dict[str, str], bytes]] = []
    answer = 200

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.seen.append((self.path, dict(self.headers), body))
        self.send_response(self.answer)
        if self.answer == 302:
            self.send_header("Location", "https://hook.test/other")
        self.end_headers()

    def log_message(self, *_: Any) -> None:
        pass


def _certificate(folder: Path) -> Path:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "hook.test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("hook.test")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path = folder / "hook.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    return path


def test_messages_are_signed_and_never_redirected(
    env: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, ann = env["client"], env["ann"]
    client.post(f"{env['base']}/fixes", json=_fix_body(_checked(env)), headers=ann)
    secret = secrets.token_urlsafe(32)
    pem = _certificate(tmp_path)
    server = http.server.HTTPServer(("127.0.0.1", 0), _Hook)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(pem)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    trusted = ssl.create_default_context(cafile=str(pem))
    settings = sender.SenderSettings(
        database_url=_password(env["owner_url"], "csx_sender"),
        url=f"https://hook.test:{server.server_port}/in?key=planted",
        secret=secret.encode(),
    )

    def _post(*args: Any) -> int:
        return sender.post_message(*args, context=trusted)

    def _again() -> None:
        with connect(env["owner_url"], autocommit=True) as conn, conn.cursor() as cur:
            cur.execute("UPDATE outbox_events SET next_try_at = now()")

    # A private address is refused before anything is sent.
    with monkeypatch.context() as patch:
        inner = [(0, 0, 0, "", ("10.0.0.1",))]
        patch.setattr("cloudspartanx.webhook.socket.getaddrinfo", lambda *_, **__: inner)
        assert sender.send_next(settings, post=_post) == "waiting" and not _Hook.seen
    with pytest.raises(WebhookRefusedError):
        sender.post_message("https://127.0.0.1/x", b"", {})
    monkeypatch.setattr(sender, "validate_webhook_url", lambda _: ["127.0.0.1"])

    _again()
    _Hook.answer = 302
    assert sender.send_next(settings, post=_post) == "waiting"
    assert [p for p, _, _ in _Hook.seen] == ["/in?key=planted"]
    _again()
    _Hook.answer = 200
    assert sender.send_next(settings, post=_post) == "sent"
    assert sender.send_next(settings, post=_post) is None
    _, headers, body = _Hook.seen[-1]
    signed = f"{headers['X-CSX-Timestamp']}.{headers['X-CSX-Event-Id']}.".encode() + body
    good = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    assert headers["X-CSX-Signature"] == f"sha256={good}"
    assert json.loads(body)["event"] == "fix.waiting" and b"aws_vpc" not in body

    # After five tries it is marked as failed, and no log holds the secret or the address.
    client.post(f"{env['base']}/fixes", json=_fix_body(_checked(env)), headers=ann)
    results = []
    for _ in range(5):
        _again()
        results.append(sender.send_next(settings, post=lambda *_: 500))
    _again()
    assert results == ["waiting"] * 4 + ["failed"] and sender.send_next(settings) is None
    server.shutdown()
    logs = capsys.readouterr()
    assert secret not in logs.out + logs.err + repr(settings)
    assert "planted" not in logs.out + logs.err + repr(settings)


def test_commands_from_request_to_yes(
    env: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    config = uvicorn.Config(
        create_app(Settings(database_url=env["api_url"])), port=0, log_level="error"
    )
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    port = server.servers[0].sockets[0].getsockname()[1]
    monkeypatch.setenv("CSX_API_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("CSX_API_TOKEN", env["ann"]["Authorization"].split()[1])
    old, new = tmp_path / "old", tmp_path / "new"
    for folder, files in ((old, OLD), (new, NEW)):
        folder.mkdir()
        (folder / "main.tf").write_bytes(files["main.tf"].replace("\n", "\r\n").encode())
    stop = threading.Event()

    def _work() -> None:
        while not stop.is_set():
            job = claim_next_job(env["worker_url"])
            if job:
                process_job(env["worker_url"], job)
            time.sleep(0.1)

    threading.Thread(target=_work, daemon=True).start()
    project = ["--project", env["pid"]]
    sides = ["--old", str(old), "--new", str(new)]
    asked = main(["approval", "request", *project, *sides, "--resource", "aws_vpc.a"])
    stop.set()
    assert asked == 0, capsys.readouterr()
    fix = env["client"].get(f"{env['base']}/fixes", headers=env["ann"]).json()["items"][0]
    named = [*project, "--id", fix["id"]]
    verify = ["approval", "verify", *named, *sides]
    assert main(verify) == 1
    approve = ["approval", "approve", *named, "--reason", "ok", "--version"]
    assert main([*approve, "0" * 12]) == 2
    assert main([*approve, fix["version_hash"][:12]]) == 0
    assert main(verify) == 0
    # The same code with other line endings keeps the approval, one more letter ends it.
    (new / "main.tf").write_bytes(NEW["main.tf"].encode())
    assert main(verify) == 0
    (new / "main.tf").write_bytes(NEW["main.tf"].encode() + b"#")
    assert main(verify) == 1
    (new / "main.tf").write_bytes(NEW["main.tf"].encode())
    (new / "a.auto.tfvars").write_text("x = 1", encoding="utf-8")
    assert main(verify) == 1
    (new / "a.auto.tfvars").unlink()
    server.should_exit = True
    time.sleep(0.5)
    monkeypatch.setenv("CSX_API_URL", "http://127.0.0.1:9")
    assert main(verify) == 1
    assert "cannot reach the server" in capsys.readouterr().out
