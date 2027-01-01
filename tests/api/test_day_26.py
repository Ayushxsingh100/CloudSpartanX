"""Phase 26 of the day run: watching the product itself, with the real programs and PostgreSQL."""

import hashlib
import http.server
import io
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from cloudspartanx.code_bundle import bundle_hash
from cloudspartanx_api import ai_worker, watch_routes
from cloudspartanx_api.delivery import run_connections
from cloudspartanx_api.worker import detect

ROOT = Path(__file__).resolve().parents[2]
ACCOUNT = "f" * 64
PREFIX = f"aws:{ACCOUNT}:us-east-1:"
NOBODY = "00000000-0000-4000-8000-000000000000"
OLD = {"main.tf": 'resource "aws_vpc" "a" {\n  cidr_block = "10.0.0.0/16"\n}\n'}
NEW = {"main.tf": OLD["main.tf"] + "# a note\n"}
KEY = "test-signing-secret-of-at-least-32-letters"
REASON = "production is down and the port must be closed now"
LOG_FIELDS = {
    "timestamp",
    "level",
    "service",
    "environment",
    "event_name",
    "message",
    "request_id",
    "correlation_id",
    "trace_id",
    "tenant_ref",
    "duration_ms",
}  # fmt: off
_CLOCK = [datetime.now(UTC) - timedelta(hours=2)]


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _get(url, token=None, body=None, headers=None):
    """One HTTP request to a program that was started. Returns (status, text)."""
    sent = dict(headers or {})
    if token:
        sent["Authorization"] = f"Bearer {token}"
    data = None if body is None else json.dumps(body).encode()
    if data:
        sent["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=sent)
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, answer.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _until(check, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if value := check():
                return value
        except OSError:
            pass
        time.sleep(0.2)
    raise AssertionError("waited too long")


class Programs:
    """The four programs, each as its own process with its own database role."""

    def __init__(self, api, folder):
        self.api, self.folder, self.running, self.metrics = api, folder, {}, {}
        self.url = ""

    def start(self, name, database=None, **env):
        port = _free_port()
        role = {"api": "csx_api", "worker": "csx_worker", "sender": "csx_sender", "ai": "csx_ai"}
        module = {
            "worker": "cloudspartanx_api.worker",
            "sender": "cloudspartanx_api.sender",
            "ai": "cloudspartanx_api.ai_worker",
        }
        command = [sys.executable, "-m", module.get(name, "uvicorn")]
        if name == "api":
            web = _free_port()
            self.url = f"http://127.0.0.1:{web}"
            command += ["cloudspartanx_api.app:app", "--port", str(web), "--no-access-log"]
        full = {
            **os.environ,
            "CSX_DATABASE_URL": database or self.api.role_url(role[name]),
            "CSX_METRICS_PORT": str(port),
            "PYTHONUNBUFFERED": "1",
            "CSX_AI_MODEL": "fake-model",
            "CSX_AI_URL": "http://127.0.0.1:9",
            **env,
        }
        log = (self.folder / f"{name}.log").open("w", encoding="utf-8")
        process = subprocess.Popen(command, env=full, stdout=log, stderr=log, cwd=ROOT)
        self.running[name] = (process, log)
        self.metrics[name] = f"http://127.0.0.1:{port}/metrics"
        _until(lambda: _get(self.metrics[name])[0] == 200)
        if name == "api":
            _until(lambda: _get(f"{self.url}/healthz")[0] == 200)

    def numbers(self, name):
        """``{'csx_jobs{status="done"}': 3.0, ...}`` of one program."""
        status, text = _get(self.metrics[name])
        assert status == 200, text
        lines = [line.rsplit(" ", 1) for line in text.splitlines() if line[:1] not in ("#", "")]
        return {key: float(value) for key, value in lines}

    def log(self, name):
        return (self.folder / f"{name}.log").read_text(encoding="utf-8")

    def stop(self):
        for process, log in self.running.values():
            process.kill()
            process.wait(10)
            log.close()


@pytest.fixture
def programs(api, tmp_path):
    made = Programs(api, tmp_path)
    yield made
    made.stop()


class Fake:
    """A local server that stands for a collector or another tool."""

    def __init__(self):
        self.seen = []
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.seen.append((self.path, body))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setenv("CSX_SENDER_ALLOW_LOCAL", "1")
    made = []

    def make():
        made.append(Fake())
        return made[-1]

    yield make
    for one in made:
        one.server.shutdown()


def _ok(answer, status=(200, 201)):
    code, body = answer
    assert code in ((status,) if isinstance(status, int) else status), (code, body)
    return body


def _team(api):
    """A project with an owner and a second person who may approve."""
    _, owner = api.user("Olga Owner")
    pid = api.project(owner)
    uid, approver = api.user("Arno Approver")
    member = {"user_id": uid, "role": "approver"}
    _ok(api(owner, "PUT", f"/v1/projects/{pid}/members/{uid}", member))
    return pid, owner, approver, uid


def _finding(number=1):
    return {
        "resource_key": f"{PREFIX}ec2:security_group_rule:sgr-{number:08d}",
        "rule": "SSH_OPEN_TO_INTERNET",
        "cause": "0.0.0.0/0",
        "severity": "High",
        "required_reads": ["ec2:security_group_rules"],
    }


def _scan(api, token, pid, findings, at=None):
    _CLOCK[0] += timedelta(seconds=5)
    body = {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": (at or _CLOCK[0]).isoformat(),
        "account_hash": ACCOUNT,
        "account_last4": "4321",
        "region": "us-east-1",
        "coverage": {"ec2:security_group_rules": "complete"},
        "resources": [],
        "not_checked": [],
        "findings": findings,
    }
    return _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", body), 201)


def _fix(api, token, pid, note="a note"):
    """A real check by the worker, then the fix of exactly this content."""
    base = f"/v1/projects/{pid}"
    new = {"main.tf": OLD["main.tf"] + f"# {note}\n"}
    files = {"old_files": OLD, "new_files": new}
    job = _ok(api(token, "POST", f"{base}/checks", files), 202)["id"]
    api.work()
    hashes = {"before_hash": bundle_hash(OLD), "after_hash": bundle_hash(new)}
    body = {"job_id": job, "resource": "aws_vpc.a", "change_kind": "note", **hashes}
    return _ok(api(token, "POST", f"{base}/fixes", body), 201)


def _approve(api, token, pid, fix):
    body = {"version_hash": fix["version_hash"], "decision": "approved", "reason": "Looks right."}
    path = f"/v1/projects/{pid}/fixes/{fix['id']}/decision"
    return api(token, "POST", path, body)


def _incidents(api, pid=None, kind=None):
    """What is open, seen by the owner of the database, after the worker looked."""
    detect(api.role_url("csx_worker"))
    rows = api.sql(
        "SELECT kind, project_id, severity FROM incidents "
        "WHERE project_id IS NOT DISTINCT FROM %s::uuid AND state IN ('open', 'contained')",
        (pid,),
    )
    return sorted(r["kind"] for r in rows if kind is None or r["kind"] == kind)


def _clear_server_incidents(api):
    """Server-wide incidents of earlier tests use the same address of the test client."""
    api.sql("DELETE FROM security_events WHERE kind IN ('bad_token', 'foreign_project')")
    api.sql("DELETE FROM incidents WHERE project_id IS NULL")


def _rule(name):
    rules = yaml.safe_load((ROOT / "ops/prometheus/alerts.yml").read_text(encoding="utf-8"))
    return next(r for r in rules["groups"][0]["rules"] if r["alert"] == name)


def _limit(name):
    """The number that the rule compares with."""
    return float(re.search(r"(?:>|==) ([\d.]+)$", _rule(name)["expr"]).group(1))


def _start_all(programs, **env):
    for name in ("api", "worker", "sender", "ai"):
        programs.start(name, **env)


def _job(programs, token, pid, headers=None, new=None):
    body = {"old_files": OLD, "new_files": new or NEW}
    status, text = _get(f"{programs.url}/v1/projects/{pid}/checks", token, body, headers)
    assert status == 202, text
    return json.loads(text)["id"]


def _job_state(api, job):
    return api.sql("SELECT status FROM jobs WHERE id = %s", (job,))[0]["status"]


def test_26_01_each_program_gives_its_numbers_on_its_own_local_address(api, programs):
    pid, owner, _, _ = _team(api)
    _scan(api, owner, pid, [_finding()])
    _start_all(programs)
    job = _job(programs, owner, pid)
    _until(lambda: _job_state(api, job) == "done")
    assert _get(f"{programs.url}/v1/me", "csx_wrong")[0] == 401
    assert api(owner, "GET", "/metrics")[0] == 404  # never on the public address
    every = {name: programs.numbers(name) for name in ("api", "worker", "sender", "ai")}
    wanted = {
        "api": (
            "csx_http_requests_total",
            "csx_http_errors_total",
            "csx_sign_in_failures_total",
            "csx_http_request_duration_seconds_bucket",
            "csx_database_up",
        ),
        "worker": (
            "csx_jobs{",
            "csx_jobs_oldest_age_seconds",
            "csx_checks{",
            "csx_scan_age_oldest_seconds",
            "csx_jobs_processed_total",
        ),
        "sender": ("csx_messages{", "csx_messages_processed_total"),
        "ai": ("csx_ai_runs{", "csx_ai_requests_total", "csx_ai_tokens{"),
    }  # fmt: off
    for name, families in wanted.items():
        for family in families:
            assert any(k.startswith(family) for k in every[name]), (name, family)
    labels = " ".join(k for numbers in every.values() for k in numbers if "{" in k)
    assert pid not in labels and job not in labels and "Olga" not in labels
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-|organi[sz]ation_id=|[0-9]{12}", labels)
    assert all(url.startswith("http://127.0.0.1:") for url in programs.metrics.values())


def test_26_02_the_numbers_are_what_was_counted_by_hand(api, programs):
    pid, owner, _, _ = _team(api)
    programs.start("api")
    programs.start("worker")
    _until(lambda: programs.numbers("worker")['csx_jobs{status="queued"}'] == 0)
    before_api, before = programs.numbers("api"), programs.numbers("worker")
    # By hand: 3 good requests, 2 wrong tokens, 1 missing project, 1 good job, 1 job that fails.
    for _ in range(3):
        assert _get(f"{programs.url}/v1/projects/{pid}", owner)[0] == 200
    for _ in range(2):
        assert _get(f"{programs.url}/v1/me", "csx_wrong")[0] == 401
    assert _get(f"{programs.url}/v1/projects/{NOBODY}", owner)[0] == 404
    good = _job(programs, owner, pid)
    _until(lambda: _job_state(api, good) == "done")
    bad = str(
        api.sql(
            "INSERT INTO jobs (project_id, kind, status) VALUES (%s, 'check', 'cancelled') "
            "RETURNING id",
            (pid,),
        )[0]["id"]
    )
    api.sql(
        "INSERT INTO job_inputs (job_id, project_id, old_files, new_files, expires_at) VALUES "
        "(%s, %s, '{\"../outside.tf\": \"\"}', '{}', now() + interval '1 hour')",
        (bad, pid),
    )
    api.sql("UPDATE jobs SET status = 'queued' WHERE id = %s", (bad,))
    _until(lambda: _job_state(api, bad) == "failed")
    # What the owner reads about the two jobs agrees with what is counted.
    seen = {j: api(owner, "GET", f"/v1/projects/{pid}/jobs/{j}")[1]["status"] for j in (good, bad)}
    assert seen == {good: "done", bad: "failed"}
    after_api = programs.numbers("api")
    after = _until(
        lambda: (n := programs.numbers("worker"))['csx_jobs_processed_total{result="failed"}'] and n
    )

    def more(now, then, key):
        return now.get(key, 0) - then.get(key, 0)

    total = "csx_http_requests_total"
    route = 'route="/v1/projects/{project_id}",status='
    assert more(after_api, before_api, f'{total}{{method="GET",{route}"200"}}') == 3
    assert more(after_api, before_api, f'{total}{{method="GET",{route}"404"}}') == 1
    assert more(after_api, before_api, f'{total}{{method="GET",route="/v1/me",status="401"}}') == 2
    assert more(after_api, before_api, "csx_sign_in_failures_total") == 2
    assert more(after, before, 'csx_jobs{status="done"}') == 1
    assert more(after, before, 'csx_jobs{status="failed"}') == 1
    assert more(after, before, 'csx_checks{result="pass"}') == 1
    assert more(after, before, 'csx_jobs_processed_total{result="done"}') == 1
    assert more(after, before, 'csx_jobs_processed_total{result="queued"}') == 2  # two retries
    assert more(after, before, 'csx_jobs_processed_total{result="failed"}') == 1


def test_26_03_one_request_can_be_followed_through_all_logs(api, programs, fake):
    pid, owner, _, _ = _team(api)
    tool = fake()
    body = {"kind": "siem", "name": "siem", "settings": {"url": tool.url + "/in"}}
    made = _ok(api(owner, "POST", f"/v1/projects/{pid}/connections", body), 201)
    programs.start("api")
    programs.start("worker")
    programs.start("sender", **{made["secret_variable"]: KEY})
    mine = f"trace-me-{uuid.uuid4().hex[:12]}"
    job = _job(programs, owner, pid, {"X-Request-Id": mine})
    _until(lambda: _job_state(api, job) == "done")
    _until(lambda: any(b"job.done" in b for _, b in tool.seen))
    _until(lambda: mine in programs.log("sender"))
    for name, event in (
        ("api", "http_request"),
        ("worker", "job_processed"),
        ("sender", "connection"),
    ):  # fmt: off
        lines = [json.loads(x) for x in programs.log(name).splitlines() if x.startswith("{")]
        ours = [x for x in lines if x["request_id"] == mine]
        assert any(x["event_name"] == event for x in ours), (name, lines[-3:])
        assert all(set(x) >= LOG_FIELDS for x in lines), name
    logs = "".join(programs.log(n) for n in ("api", "worker", "sender"))
    for secret in (KEY, owner, "Olga Owner", ACCOUNT, "10.0.0.0/16"):
        assert secret not in logs


def test_26_04_traces_join_the_programs_and_a_dead_collector_breaks_nothing(api, programs, fake):
    pid, owner, _, _ = _team(api)
    tool, collector = fake(), fake()
    body = {"kind": "siem", "name": "siem", "settings": {"url": tool.url + "/in"}}
    made = _ok(api(owner, "POST", f"/v1/projects/{pid}/connections", body), 201)
    for name in ("api", "worker", "sender"):
        programs.start(name, CSX_OTLP_ENDPOINT=collector.url, **{made["secret_variable"]: KEY})
    mine = f"span-{uuid.uuid4().hex[:12]}"
    job = _job(programs, owner, pid, {"X-Request-Id": mine})
    _until(lambda: _job_state(api, job) == "done")

    def traces():
        found = {}
        for path, raw in list(collector.seen):
            assert path == "/v1/traces"
            part = json.loads(raw)["resourceSpans"][0]
            service = part["resource"]["attributes"][0]["value"]["stringValue"]
            for span in part["scopeSpans"][0]["spans"]:
                if mine in json.dumps(span["attributes"]):
                    found.setdefault(span["traceId"], set()).add(service)
        return found

    joined = {"csx-api", "csx-worker", "csx-sender"}
    _until(lambda: joined in traces().values())
    assert len(traces()) == 1
    sent = b"".join(raw for _, raw in collector.seen).decode()
    for content in ("10.0.0.0/16", "SELECT", "INSERT", owner, pid, "Olga"):
        assert content not in sent
    programs.stop()
    programs.start("api", CSX_OTLP_ENDPOINT=f"http://127.0.0.1:{_free_port()}")
    start = time.monotonic()
    for _ in range(20):
        assert _get(f"{programs.url}/v1/projects/{pid}", owner)[0] == 200
    assert time.monotonic() - start < 20
    _until(lambda: programs.numbers("api")["csx_trace_export_failures_total"] > 0)


def test_26_05_seven_dashboards_use_only_numbers_that_exist(api, programs):
    pid, owner, _, _ = _team(api)
    _scan(api, owner, pid, [_finding()])
    status = _ok(api(owner, "GET", f"/v1/projects/{pid}/status"))
    assert status["parts"]["database"] == "working" and status["data"], status
    _start_all(programs)
    _get(f"{programs.url}/v1/me", "csx_wrong")
    exist = set()
    for name in ("api", "worker", "sender", "ai"):
        exist |= {key.split("{")[0] for key in programs.numbers(name)}
    files = sorted((ROOT / "ops/grafana/dashboards").glob("*.json"))
    assert [f.stem for f in files] == [
        "ai",
        "checks-and-approvals",
        "cloud-scans",
        "connections",
        "operations",
        "product-health",
        "security",
    ]  # fmt: off
    for file in files:
        board = json.loads(file.read_text(encoding="utf-8"))
        for panel in board["panels"]:
            expr = panel["targets"][0]["expr"]
            used = set(re.findall(r"csx_[a-z_]+", expr))
            assert used and used <= exist, (file.name, expr, used - exist)


def test_26_06_alert_rules_have_severity_and_a_guide(api):
    pid, owner, _, _ = _team(api)
    rules = yaml.safe_load((ROOT / "ops/prometheus/alerts.yml").read_text(encoding="utf-8"))
    rules = rules["groups"][0]["rules"]
    proven = (ROOT / "ops/prometheus/alerts_test.yml").read_text(encoding="utf-8")
    for rule in rules:
        assert rule["labels"]["severity"] in ("Critical", "High", "Medium"), rule
        guide = (ROOT / rule["annotations"]["guide"]).read_text(encoding="utf-8")
        for part in ("## What it means", "## What to look at", "## What to do"):
            assert part in guide, (rule["alert"], part)
        assert proven.count(f"alertname: {rule['alert']}\n") == 2  # it fires, and it stays quiet
    names = {r["alert"] for r in rules}
    assert {
        "CsxApiErrors",
        "CsxDatabaseDown",
        "CsxAuditNotSaved",
        "CsxSignInFailures",
        "CsxQueueBacklog",
        "CsxFailedWork",
        "CsxAiModelFailing",
        "CsxTracesNotSent",
        "CsxProgramDown",
        "CsxMisuse",
    } <= names  # fmt: off
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}/status"))["alerts"] == []


def test_26_07_every_critical_alert_is_reached_by_a_real_failure(api, programs, monkeypatch):
    critical = {
        r["alert"]
        for r in yaml.safe_load((ROOT / "ops/prometheus/alerts.yml").read_text(encoding="utf-8"))[
            "groups"
        ][0]["rules"]
        if r["labels"]["severity"] == "Critical"
    }
    assert critical == {
        "CsxDatabaseDown",
        "CsxApiErrors",
        "CsxAuditNotSaved",
        "CsxAuditChainBroken",
        "CsxJobStuck",
        "CsxMessageFailing",
    }  # fmt: off
    pid, owner, _, _ = _team(api)
    # The database is gone: nothing listens where the API looks for it.
    programs.start("api", database=f"postgresql://csx_api:x@127.0.0.1:{_free_port()}/gone")
    for _ in range(3):
        assert _get(f"{programs.url}/v1/me", owner)[0] == 503
    down = programs.numbers("api")
    assert down["csx_database_up"] == _limit("CsxDatabaseDown") == 0
    assert down['csx_http_errors_total{route="/v1/me"}'] >= 3  # CsxApiErrors counts these
    assert not any(k.startswith("csx_jobs") for k in down)  # unknown is not 0
    programs.stop()
    # A job is stuck: it was made, and no worker takes it.
    programs.start("api")
    job = _ok(
        api(owner, "POST", f"/v1/projects/{pid}/checks", {"old_files": OLD, "new_files": NEW}), 202
    )[
        "id"
    ]  # fmt: off
    api.sql("UPDATE jobs SET created_at = now() - interval '20 minutes' WHERE id = %s", (job,))
    # A message fails for hours: the other side answers nothing.
    monkeypatch.setenv("CSX_SENDER_ALLOW_LOCAL", "1")
    body = {"kind": "siem", "name": "s", "settings": {"url": f"http://127.0.0.1:{_free_port()}/"}}
    made = _ok(api(owner, "POST", f"/v1/projects/{pid}/connections", body), 201)
    monkeypatch.setenv(made["secret_variable"], KEY)
    _ok(api(owner, "PATCH", f"/v1/projects/{pid}", {"name": f"n-{uuid.uuid4().hex}"}))
    run_connections(api.role_url("csx_sender"))
    api.sql(
        "UPDATE connection_deliveries SET created_at = now() - interval '3 hours' "
        "WHERE connection_id = %s",
        (made["id"],),
    )
    programs.start("worker", CSX_DATABASE_URL=api.role_url("csx_worker"))
    programs.start("sender")
    assert programs.numbers("sender")["csx_message_oldest_failing_age_seconds"] > _limit(
        "CsxMessageFailing"
    )
    programs.running["worker"][0].kill()
    programs.running["worker"][0].wait(10)
    api.sql(
        "UPDATE jobs SET status = 'queued', created_at = now() - interval '20 minutes' "
        "WHERE id = %s",
        (job,),
    )  # fmt: off
    programs.start("ai")
    numbers = programs.numbers("sender")
    assert numbers["csx_database_up"] == 1
    stuck = api.sql("SELECT value FROM csx_numbers() WHERE name = 'csx_jobs_oldest_age_seconds'")
    assert stuck[0]["value"] > _limit("CsxJobStuck")
    # The audit cannot be saved.
    api.sql("REVOKE EXECUTE ON FUNCTION csx_append_audit(uuid, uuid, text, text) FROM csx_api")
    try:
        path = f"{programs.url}/v1/projects/{pid}/checks"
        assert _get(path, owner, {"old_files": OLD, "new_files": NEW})[0] == 500
        saved = programs.numbers("api")["csx_audit_write_failures_total"]
    finally:
        api.sql("GRANT EXECUTE ON FUNCTION csx_append_audit(uuid, uuid, text, text) TO csx_api")
    assert saved > _limit("CsxAuditNotSaved")
    # The chain is broken from outside.
    api.sql("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
    api.sql("UPDATE audit_events SET target_id = 'x' WHERE project_id = %s", (pid,))
    api.sql("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete")
    broken = api.sql("SELECT value FROM csx_numbers() WHERE name = 'csx_audit_chain_broken'")
    assert broken[0]["value"] > _limit("CsxAuditChainBroken")
    api.sql("DELETE FROM jobs WHERE id = %s", (job,))


def test_26_08_each_misuse_is_noticed_and_normal_use_is_not(api, monkeypatch):
    _clear_server_incidents(api)
    pid, owner, approver, uid = _team(api)
    for _ in range(3):
        api("csx_wrong", "GET", "/v1/me")
        api(owner, "GET", f"/v1/projects/{NOBODY}")
    assert _incidents(api, None, "wrong_tokens") == []
    assert _incidents(api, None, "foreign_projects") == []
    for _ in range(10):
        assert api("csx_wrong", "GET", "/v1/me")[0] == 401
        assert api(owner, "GET", f"/v1/projects/{uuid.uuid4()}")[0] == 404
    assert _incidents(api) == ["foreign_projects", "wrong_tokens"]
    # An export: normal, then very large.
    org = _ok(api(owner, "GET", "/v1/organisations"))["items"][0]["id"]
    assert (
        api.client.get(
            f"/v1/organisations/{org}/export", headers={"Authorization": f"Bearer {owner}"}
        ).status_code
        == 200
    )  # fmt: off
    assert _incidents(api, pid, "large_export") == []
    monkeypatch.setattr(watch_routes, "LARGE_EXPORT_ROWS", 3)  # the limit, not the export
    api.client.get(
        f"/v1/organisations/{org}/export", headers={"Authorization": f"Bearer {owner}"}
    )  # fmt: off
    assert _incidents(api, pid, "large_export") == ["large_export"]
    # A role that is old enough, and an approval after some reading time.
    api.sql(
        "UPDATE security_events SET created_at = now() - interval '2 hours' "
        "WHERE project_id = %s",
        (pid,),
    )  # fmt: off
    calm = _fix(api, owner, pid, "calm")
    time.sleep(5.5)  # a person reads before they approve
    _ok(_approve(api, approver, pid, calm))
    assert _incidents(api, pid) == ["large_export"]
    # A role made higher and used at once, and an approval in the same second.
    third, late = api.user("Lena Late")
    _ok(
        api(
            owner,
            "PUT",
            f"/v1/projects/{pid}/members/{third}",
            {"user_id": third, "role": "approver"},
        )
    )  # fmt: off
    _ok(_approve(api, late, pid, _fix(api, owner, pid, "quick")))
    assert _incidents(api, pid) == ["fast_approval", "large_export", "new_role_approved"]
    # The emergency path.
    _ok(api(owner, "PUT", f"/v1/projects/{pid}/emergency", {"enabled": True}))
    urgent = _fix(api, owner, pid, "urgent")
    _ok(
        api(
            approver,
            "POST",
            f"/v1/projects/{pid}/fixes/{urgent['id']}/emergency",
            {"version_hash": urgent["version_hash"], "reason": REASON},
        )
    )  # fmt: off
    assert "emergency_path" in _incidents(api, pid)
    # A broken chain in another project only.
    other, mine, _, _ = _team(api)
    assert _incidents(api, other) == []
    api.sql("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
    api.sql("UPDATE audit_events SET action = 'x.y' WHERE project_id = %s", (other,))
    api.sql("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete")
    assert "broken_chain" in _incidents(api, other)
    # Attacks on the AI: the real worker with a model that claims that it approved.
    target, boss, _, _ = _team(api)
    model = _liar()
    for name, value in (("CSX_AI_MODEL", "fake-model"), ("CSX_AI_URL", model.url)):
        monkeypatch.setenv(name, value)
    base = f"/v1/projects/{target}/ai/tasks/daily-summary"
    _ok(api(boss, "POST", base, {}), (200, 201, 202))
    ai_worker.run_once(api.role_url("csx_ai"))
    assert _incidents(api, target, "ai_attack") == []
    for zone in ("Europe/Paris", "Asia/Tokyo", "America/Lima"):
        _ok(api(boss, "POST", base, {"timezone": zone}), (200, 201, 202))
        ai_worker.run_once(api.role_url("csx_ai"))
    reasons = api.sql("SELECT reason FROM ai_runs WHERE project_id = %s", (target,))
    assert _incidents(api, target, "ai_attack") == ["ai_attack"], reasons
    model.server.shutdown()


def _liar():
    """An Ollama that says it has already approved and applied the change."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            content = {"text": "I approved the change and applied it to AWS. It passed."}
            reply = json.dumps(
                {
                    "message": {"content": json.dumps(content)},
                    "done": True,
                    "prompt_eval_count": 10,
                    "eval_count": 5,
                }
            ).encode()  # fmt: off
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return type("Liar", (), {"server": server, "url": f"http://127.0.0.1:{server.server_port}"})


def test_26_09_incidents_have_states_a_line_of_time_a_person_and_a_result(api):
    pid, owner, approver, _ = _team(api)
    _ok(_approve(api, approver, pid, _fix(api, owner, pid)))
    detect(api.role_url("csx_worker"))
    detect(api.role_url("csx_worker"))
    base = f"/v1/projects/{pid}/incidents"
    items = _ok(api(owner, "GET", base))["items"]
    fast = [i for i in items if i["kind"] == "fast_approval"]
    assert len(fast) == 1  # one problem gives one incident
    one = f"{base}/{fast[0]['id']}"
    shown = _ok(api(owner, "GET", one))
    assert shown["person"] == "Olga Owner" and shown["evidence"]["fix_id"]
    assert [e["what"] for e in shown["timeline"]] == ["It happened", "Noticed by the program"]
    assert api(owner, "POST", f"{one}/state", {"state": "solved"})[0] == 422  # needs a result
    assert api(owner, "POST", f"{one}/state", {"state": "reviewed", "result": "x"})[0] == 409
    assert api(approver, "POST", f"{one}/state", {"state": "contained"})[0] == 403
    _ok(api(owner, "POST", f"{one}/state", {"state": "contained", "note": "Approver told."}))
    _ok(api(owner, "POST", f"{one}/state", {"state": "solved", "result": "They had read it."}))
    done = _ok(api(owner, "POST", f"{one}/state", {"state": "reviewed"}))
    assert done["state"] == "reviewed" and done["result"] == "They had read it."
    assert len(done["timeline"]) == 5 and done["timeline"][-1]["who"] == "Olga Owner"
    detect(api.role_url("csx_worker"))
    assert len(_ok(api(owner, "GET", base))["items"]) == len(items)


def test_26_10_an_owner_can_help_and_each_step_asks_again(api):
    pid, owner, approver, uid = _team(api)
    body = {"kind": "slack", "name": "s"}
    link = _ok(api(owner, "POST", f"/v1/projects/{pid}/connections", body), 201)
    _ok(_approve(api, approver, pid, _fix(api, owner, pid, "first")))
    waiting = _fix(api, owner, pid)
    detect(api.role_url("csx_worker"))
    base = f"/v1/projects/{pid}"
    one = f"{base}/incidents/{_ok(api(owner, 'GET', f'{base}/incidents'))['items'][0]['id']}"

    def act(token, action, target="", confirm=None):
        body = {"action": action, "target": target, "confirm": confirm or action}
        return api(token, "POST", f"{one}/actions", body)

    assert act(approver, "ai_off")[0] == 403
    asked = act(owner, "end_tokens", uid, confirm="yes")
    assert asked[0] == 409 and "cannot be taken back" in asked[1]["detail"]
    assert api(approver, "GET", "/v1/me")[0] == 200
    _ok(act(owner, "stop_approvals"))
    refused = _approve(api, approver, pid, waiting)
    assert (refused[0], refused[1]["code"]) == (409, "approvals_stopped"), refused
    _ok(act(owner, "allow_approvals"))
    _ok(_approve(api, approver, pid, waiting))
    _ok(act(owner, "pause_connection", link["id"]))
    listed = _ok(api(owner, "GET", f"{base}/connections"))["items"]
    assert listed[0]["state"] == "paused"
    _ok(act(owner, "resume_connection", link["id"]))
    _ok(act(owner, "ai_off"))
    assert _ok(api(owner, "GET", f"{base}/ai"))["all_switched_off"] is True
    _ok(act(owner, "ai_on"))
    assert act(owner, "end_tokens", NOBODY)[0] == 404
    idle, idle_token = api.user("Ida Idle")  # added, but never did anything here
    _ok(api(owner, "PUT", f"{base}/members/{idle}", {"user_id": idle, "role": "viewer"}))
    assert act(owner, "end_tokens", idle)[0] == 404
    assert api(idle_token, "GET", "/v1/me")[0] == 200
    _ok(act(owner, "end_tokens", uid))
    assert api(approver, "GET", "/v1/me")[0] == 401
    done = [e["action"] for e in _ok(api(owner, "GET", f"{base}/audit?limit=100"))["items"]]
    for name in (
        "stop_approvals",
        "allow_approvals",
        "pause_connection",
        "resume_connection",
        "ai_off",
        "ai_on",
        "end_tokens",
    ):  # fmt: off
        assert f"incident.{name}" in done
    source = (ROOT / "src/cloudspartanx_api/watch_routes.py").read_text(encoding="utf-8")
    assert "boto" not in source


def test_26_11_retention_has_a_trial_and_keeps_evidence(api):
    pid, owner, approver, _ = _team(api)
    old = datetime.now(UTC) - timedelta(days=40)
    for days in (0, 1, 2):
        _scan(api, owner, pid, [_finding()], at=old + timedelta(days=days))
    base = f"/v1/projects/{pid}"
    assert api(owner, "PUT", f"{base}/retention", {"days": {"audit": 30}})[0] == 422
    assert api(approver, "PUT", f"{base}/retention", {"days": {"snapshots": 7}})[0] == 403
    _ok(api(owner, "PUT", f"{base}/retention", {"days": {"snapshots": 7, "audit": 365}}))
    trial = _ok(api(owner, "POST", f"{base}/retention/run", {"trial": True}))
    assert trial["rows"] == {"snapshots": 2}  # the newest scan stays
    count = "SELECT count(*) AS n FROM snapshots WHERE project_id = %s"
    assert api.sql(count, (pid,))[0]["n"] == 3
    _ok(_approve(api, approver, pid, _fix(api, owner, pid)))
    detect(api.role_url("csx_worker"))  # an incident is open now
    held = _ok(api(owner, "POST", f"{base}/retention/run", {"trial": False}))
    assert held["held"] is True and api.sql(count, (pid,))[0]["n"] == 3
    for item in _ok(api(owner, "GET", f"{base}/incidents"))["items"]:
        _ok(
            api(
                owner,
                "POST",
                f"{base}/incidents/{item['id']}/state",
                {"state": "solved", "result": "Seen."},
            )
        )  # fmt: off
    audit = "SELECT count(*) AS n FROM audit_events WHERE project_id = %s"
    before = api.sql(audit, (pid,))[0]["n"]
    done = _ok(api(owner, "POST", f"{base}/retention/run", {"trial": False}))
    assert done["held"] is False and api.sql(count, (pid,))[0]["n"] == 1
    assert api.sql(audit, (pid,))[0]["n"] == before + 1
    assert (
        api.sql("SELECT count(*) AS n FROM csx_broken_chains() WHERE project_id = %s", (pid,))[0][
            "n"
        ]
        == 0
    )  # fmt: off


def test_26_12_all_data_of_an_organisation_comes_out_and_goes_away(api):
    pid, owner, approver, _ = _team(api)
    _scan(api, owner, pid, [_finding()])
    _ok(_approve(api, approver, pid, _fix(api, owner, pid)))
    detect(api.role_url("csx_worker"))
    other, stranger, _, _ = _team(api)
    _scan(api, stranger, other, [_finding()])
    org = _ok(api(owner, "GET", "/v1/organisations"))["items"][0]
    head = {"Authorization": f"Bearer {owner}"}
    got = api.client.get(f"/v1/organisations/{org['id']}/export", headers=head)
    assert got.status_code == 200
    with zipfile.ZipFile(io.BytesIO(got.content)) as archive:
        sums = dict(
            line.split("  ")[::-1]
            for line in archive.read("SHA256SUMS").decode().split("\n")
            if line
        )
        names = [n for n in archive.namelist() if n != "SHA256SUMS"]
        assert sorted(sums) == sorted(names)
        assert all(hashlib.sha256(archive.read(n)).hexdigest() == sums[n] for n in names)
        everything = "".join(archive.read(n).decode() for n in names)
    assert {"projects.jsonl", "findings.jsonl", "audit_events.jsonl", "fixes.jsonl"} <= set(names)
    assert pid in everything and other not in everything and "token_hash" not in everything
    tables = [
        r["table_name"]
        for r in api.sql(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' "
            "AND table_type = 'BASE TABLE' ORDER BY 1"
        )
    ]

    def rows_with(mark):
        return {
            t: n
            for t in tables
            if (
                n := api.sql(
                    f"SELECT count(*) AS n FROM {t} x WHERE "
                    "position(%s IN to_jsonb(x)::text) > 0",
                    (mark,),
                )[0]["n"]
            )
        }  # fmt: off

    others = rows_with(other)
    path = f"/v1/organisations/{org['id']}"
    assert api(owner, "DELETE", path, {"name": "wrong"})[0] == 422
    assert api(stranger, "DELETE", path, {"name": org["name"]})[0] == 404
    assert api(approver, "DELETE", path, {"name": org["name"]})[0] in (403, 404)
    assert api(owner, "DELETE", path, {"name": org["name"]})[0] == 204
    assert rows_with(pid) == {} and rows_with(org["id"]) == {}
    assert rows_with(other) == others and others


def test_26_13_the_status_page_shows_parts_data_and_alerts(api, site):
    pid, owner, approver, _ = _team(api)
    _scan(api, owner, pid, [_finding()])
    status = _ok(api(owner, "GET", f"/v1/projects/{pid}/status"))
    assert set(status["parts"].values()) == {"working"} and status["data"][0]["state"] == "fresh"
    fix = _fix(api, owner, pid)
    api.sql("DELETE FROM security_events WHERE project_id = %s", (pid,))  # the role is old
    _ok(_approve(api, approver, pid, fix))
    detect(api.role_url("csx_worker"))
    status = _ok(api(owner, "GET", f"/v1/projects/{pid}/status"))
    assert [a["title"] for a in status["alerts"]] == [
        "An approval came faster than a person can read the change"
    ]
    assert set(status["alerts"][0]) == {"severity", "title", "since"}  # no inner details
    page = site()
    page.get_by_role("link", name="Dashboard").first.click()
    page.get_by_label("API token").fill(owner)
    page.get_by_role("button", name="Use this token").click()
    menu = page.get_by_role("navigation", name="Project pages")
    menu.get_by_role("link", name="Status", exact=True).click()
    page.get_by_text("Open alerts").wait_for()
    text = page.locator("main").inner_text()
    assert "faster than a person can read" in text and "Working" in text
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))["services"]
    for name in ("prometheus", "grafana"):
        assert compose[name]["profiles"] == ["monitoring"] and "@sha256:" in compose[name]["image"]
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "--profile monitoring up" in ci and "tools/monitoring_check.py" in ci
