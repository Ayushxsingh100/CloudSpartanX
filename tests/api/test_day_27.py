"""Phase 27 of the day run: load, failures and recovery, with the real programs and PostgreSQL."""

# The fixture ``programs`` is imported and then asked for by name.
# ruff: noqa: F811

import contextlib
import http.client
import http.server
import json
import os
import random
import select
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from pathlib import Path

import psycopg

# The starter of the programs of Phase 26 is used again.
from test_day_26 import (
    KEY,
    NEW,
    NOBODY,
    OLD,
    _finding,
    _get,
    _ok,
    _scan,
    _team,
    _until,
    programs,  # noqa: F401  (a fixture)
)

from cloudspartanx_api import sender

ROOT = Path(__file__).resolve().parents[2]


def _tool(name, *args, timeout=1800):
    done = subprocess.run(
        [sys.executable, str(ROOT / "tools" / name), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=timeout,
        cwd=ROOT,
    )
    return done.returncode, done.stdout + done.stderr


class Receiver:
    """A local server that stands for the other side of a webhook, or for a slow AI model."""

    def __init__(self, delay=0.0, status=200):
        self.delay, self.status, self.ids = delay, status, []
        receiver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                time.sleep(receiver.delay)
                if receiver.status == 200:
                    receiver.ids.append(json.loads(body).get("id"))
                self.send_response(receiver.status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


class Proxy:
    """Stands between the programs and PostgreSQL, so that the database can go away."""

    def __init__(self, database_url):
        parsed = urllib.parse.urlparse(database_url)
        self.target = (parsed.hostname, parsed.port or 5432)
        self.down = False
        self.open = []
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def url(self, database_url):
        parsed = urllib.parse.urlparse(database_url)
        login = parsed.netloc.rsplit("@", 1)[0]
        return parsed._replace(netloc=f"{login}@127.0.0.1:{self.port}").geturl()

    def _accept(self):
        while True:
            try:
                near, _ = self.server.accept()
            except OSError:
                return
            if self.down:
                near.close()
                continue
            far = socket.create_connection(self.target)
            self.open += [near, far]
            threading.Thread(target=self._carry, args=(near, far), daemon=True).start()

    def _carry(self, near, far):
        try:
            while True:
                for one in select.select([near, far], [], [])[0]:
                    data = one.recv(65536)
                    if not data:
                        return
                    (far if one is near else near).sendall(data)
        except (OSError, ValueError):
            pass
        finally:
            near.close()
            far.close()

    def cut(self):
        self.down = True
        for one in self.open:
            with contextlib.suppress(OSError):
                one.shutdown(socket.SHUT_RDWR)
        self.open = []

    def restore(self):
        self.down = False


def _head(url, path, headers):
    """Send only the head of a request and read the answer: no content is ever sent."""
    where = urllib.parse.urlparse(url)
    conn = http.client.HTTPConnection(where.hostname, where.port, timeout=15)
    try:
        conn.putrequest("POST", path)
        for name, value in headers.items():
            conn.putheader(name, value)
        conn.endheaders()
        answer = conn.getresponse()
        return answer.status, answer.read().decode()
    finally:
        conn.close()


def test_27_01_fifty_people_at_once_get_no_wrong_answer(api, programs):
    _, watcher = api.user("Wanda Watcher")
    pid = api.project(watcher)
    before = _ok(api(watcher, "GET", f"/v1/projects/{pid}/findings"))
    programs.start("api")
    workers = [
        subprocess.Popen(
            [sys.executable, "-m", "cloudspartanx_api.worker"],
            env={**os.environ, "CSX_DATABASE_URL": api.role_url("csx_worker")},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=ROOT,
        )
        for _ in range(4)
    ]
    try:
        code, out = _tool(
            "load.py",
            "--api",
            programs.url,
            "--database",
            api.owner_url,
            "--seconds",
            "30",
            "--people",
            "50",
            "--resources",
            "5000",
        )
    finally:
        for worker in workers:
            worker.kill()
            worker.wait(10)
    assert code == 0, out[-4000:]
    result = json.loads(out[out.index("{") : out.rindex("}") + 1])
    assert result["people"] == 50 and result["resources"] == 5000
    assert result["wrong"] == [] and result["errors_5xx"] == 0
    assert {"list", "detail", "upload", "check", "approval"} <= set(result["times"]), result
    assert result["before"]["resources"] == result["after"]["resources"] == 5000
    assert result["before"]["findings"] == result["after"]["findings"]
    made = result["after"]["fixes"] - result["before"]["fixes"]
    assert made == result["done"]["approval"] > 0
    # The load changed nothing in the project of somebody else.
    assert _ok(api(watcher, "GET", f"/v1/projects/{pid}/findings")) == before
    # Many scans of one region never take away the newest scan of another one.
    base = f"/v1/projects/{pid}"
    upload = {
        "schema": "cloudspartanx-snapshot-1",
        "account_hash": "c" * 64,
        "account_last4": "1111",
        "coverage": {"ec2:vpcs": "complete"},
        "not_checked": [],
        "findings": [],
    }
    key = f"aws:{'c' * 64}:us-east-1:ec2:vpc:vpc-rare"
    rare = {
        "key": key,
        "service": "ec2",
        "resource_type": "vpc",
        "aws_id": "vpc-rare",
        "region": "us-east-1",
        "name": "",
        "read": "ec2:vpcs",
        "attributes": {},
        "tags": {},
    }
    start = datetime.now(UTC) - timedelta(hours=1)
    first = {**upload, "region": "us-east-1", "resources": [rare]}
    _ok(api(watcher, "POST", f"{base}/snapshots", {**first, "captured_at": start.isoformat()}))
    for number in range(1, 106):
        at = (start + timedelta(seconds=number)).isoformat()
        often = {**upload, "region": "eu-west-1", "resources": [], "captured_at": at}
        _ok(api(watcher, "POST", f"{base}/snapshots", often))
    kept = _ok(api(watcher, "GET", f"{base}/resources"))["items"]
    assert [r["resource_key"] for r in kept] == [key]
    assert (
        api.sql("SELECT count(*) AS n FROM snapshots WHERE project_id = %s", (pid,))[0]["n"] == 101
    )


def test_27_02_a_small_pool_never_shows_one_person_another_persons_rows(api, programs):
    organisations = []
    for number in (1, 2):
        pid, owner, approver, _ = _team(api)
        people = [owner, approver]
        for name in ("Mia", "Noa", "Kim"):
            uid, token = api.user(f"{name} {number}")
            member = {"user_id": uid, "role": "viewer"}
            _ok(api(owner, "PUT", f"/v1/projects/{pid}/members/{uid}", member))
            people.append(token)
        _scan(api, owner, pid, [_finding(number)])
        organisations.append((pid, people, _finding(number)["resource_key"]))
    named = api.role_url("csx_api") + "?application_name=pool_of_the_program"
    programs.start("api", database=named, CSX_DB_POOL_SIZE="3")

    def one(number):
        mine, other = organisations[number % 2], organisations[(number + 1) % 2]
        pid, people, key = mine
        token = people[number % len(people)]
        kind = number % 5
        if kind == 0:
            status, text = _get(f"{programs.url}/v1/projects/{pid}/findings", token)
            return status == 200 and [i["resource_key"] for i in json.loads(text)["items"]] == [key]
        if kind == 1:
            status, text = _get(f"{programs.url}/v1/projects/{pid}", token)
            return status == 200 and json.loads(text)["id"] == pid
        if kind == 2:
            status, text = _get(f"{programs.url}/v1/projects", token)
            return status == 200 and [p["id"] for p in json.loads(text)["items"]] == [pid]
        if kind == 3:  # somebody else's project does not exist
            status, text = _get(f"{programs.url}/v1/projects/{other[0]}/findings", token)
            return status == 404 and other[2] not in text
        status, text = _get(f"{programs.url}/v1/projects/{NOBODY}", token)
        return status == 404

    with ThreadPoolExecutor(40) as threads:
        answers = list(threads.map(one, range(500)))
    assert len(answers) == 500 and all(answers), answers.count(False)
    open_now = api.sql(
        "SELECT count(*) AS n FROM pg_stat_activity "
        "WHERE application_name = 'pool_of_the_program'"
    )[0]["n"]
    assert 1 <= open_now <= 3, open_now  # kept and used again, never more than the pool
    # One process serves one database. A new address closes the pool of the one before:
    # without this, the whole suite in one process used up the connections of PostgreSQL.
    token = organisations[0][1][0]
    for _ in range(12):  # each has its own password, so its own address
        assert api.__class__(api.owner_url)(token, "GET", "/v1/projects")[0] == 200
    time.sleep(1)
    kept = api.sql(
        "SELECT count(*) AS n FROM pg_stat_activity "
        "WHERE usename = 'csx_api' AND application_name = '' AND datname = current_database()"
    )[0]["n"]
    assert kept <= 2, kept


def test_27_03_too_much_load_is_refused_quickly_and_passes(api, programs):
    pid, owner, approver, _ = _team(api)
    programs.start("api", CSX_MAX_REQUESTS="4", CSX_DB_POOL_SIZE="2", CSX_DB_POOL_WAIT="2")
    address = f"{programs.url}/v1/projects/{pid}"

    def ask(_):
        started = time.monotonic()
        request = urllib.request.Request(address, headers={"Authorization": f"Bearer {owner}"})
        try:
            with urllib.request.urlopen(request, timeout=60) as got:
                status, later = got.status, None
        except urllib.error.HTTPError as exc:
            status, later = exc.code, exc.headers.get("Retry-After")
        return status, later, time.monotonic() - started

    with psycopg.connect(api.owner_url) as holder, ThreadPoolExecutor(20) as threads:
        holder.execute("LOCK TABLE projects IN ACCESS EXCLUSIVE MODE")  # every answer is slow now
        waiting = [threads.submit(ask, n) for n in range(20)]
        time.sleep(1)
        started = time.monotonic()
        assert _get(f"{programs.url}/healthz")[0] == 200
        assert time.monotonic() - started < 2
        time.sleep(4)
        holder.rollback()
        answers = [w.result() for w in waiting]
    refused = [a for a in answers if a[0] == 503]
    assert len(refused) >= 14, answers
    assert all(later and int(later) > 0 and took < 8 for _, later, took in refused), refused
    assert {a[0] for a in answers} <= {200, 503}
    # Afterwards everything works again, without a restart.
    assert [ask(n)[0] for n in range(10)] == [200] * 10
    codes = [_get(address, approver)[0] for _ in range(125)]
    assert 429 in codes and set(codes) <= {200, 429}
    assert _get(f"{programs.url}/healthz")[0] == 200
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}"))["id"] == pid


def test_27_04_a_large_request_without_a_token_is_refused_before_it_is_read(api, programs):
    pid, owner, _, _ = _team(api)
    programs.start("api")
    path = f"/v1/projects/{pid}/snapshots"
    large = {"Content-Type": "application/json", "Content-Length": str(7 * 1_048_576)}
    started = time.monotonic()
    status, text = _head(programs.url, path, large)
    assert status == 401 and time.monotonic() - started < 5, (status, text)
    wrong = {**large, "Authorization": "Bearer csx_wrong"}
    assert _head(programs.url, path, wrong)[0] == 401
    unknown_length = {"Content-Type": "application/json", "Transfer-Encoding": "chunked"}
    assert _head(programs.url, path, unknown_length)[0] == 401
    # With a good token a large body is read as before.
    body = {"name": "x" * 70_000}
    status, text = _get(f"{programs.url}/v1/projects", owner, body)
    assert status == 422, (status, text)
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}"))["id"] == pid


def test_27_05_the_database_goes_away_for_a_minute(api, programs, monkeypatch):
    pid, owner, _, _ = _team(api)
    tool = Receiver()
    monkeypatch.setenv("CSX_SENDER_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CSX_AI_MODEL", "fake-model")
    body = {"kind": "webhook", "name": "w", "settings": {"url": tool.url + "/in"}}
    made = _ok(api(owner, "POST", f"/v1/projects/{pid}/connections", body), 201)
    proxy = Proxy(api.owner_url)
    slow = {"CSX_JOB_LEASE_SECONDS": "5", "CSX_AI_LEASE_SECONDS": "5"}
    secret = {made["secret_variable"]: KEY}
    for name, role in (("api", "csx_api"), ("worker", "csx_worker")):
        programs.start(name, database=proxy.url(api.role_url(role)), **slow, **secret)
    for name, role in (("sender", "csx_sender"), ("ai", "csx_ai")):
        programs.start(name, database=proxy.url(api.role_url(role)), **slow, **secret)
    _scan(api, owner, pid, [_finding(1)])
    _until(lambda: tool.ids, 60)
    tool.status = 500  # what is made now is still waiting when the database goes away
    _scan(api, owner, pid, [_finding(1), _finding(2)])
    files = {"old_files": OLD, "new_files": NEW}
    jobs = [_ok(api(owner, "POST", f"/v1/projects/{pid}/checks", files), 202) for _ in range(5)]
    base = f"/v1/projects/{pid}/ai/tasks/daily-summary"
    _ok(api(owner, "POST", base, {}), (200, 201, 202))
    proxy.cut()
    tool.status = 200
    _until(lambda: _get(f"{programs.url}/readyz")[0] == 503, 20)
    assert _get(f"{programs.url}/healthz")[0] == 200
    time.sleep(60)
    assert _get(f"{programs.url}/readyz")[0] == 503
    proxy.restore()
    _until(lambda: _get(f"{programs.url}/readyz")[0] == 200, 30)

    def open_work():
        return api.sql(
            "SELECT (SELECT count(*) FROM jobs WHERE project_id = %(p)s AND status <> 'done') "
            "+ (SELECT count(*) FROM ai_runs WHERE project_id = %(p)s AND state <> 'done') "
            "+ (SELECT count(*) FROM connection_deliveries WHERE project_id = %(p)s "
            "AND status <> 'sent') AS n",
            {"p": pid},
        )[0]["n"]

    _until(lambda: open_work() == 0, 120)
    assert all(process.poll() is None for process, _ in programs.running.values())  # none ended
    runs = api.sql(
        "SELECT job_id, count(*) AS n FROM runs WHERE project_id = %s GROUP BY job_id", (pid,)
    )
    assert sorted(str(r["job_id"]) for r in runs) == sorted(j["id"] for j in jobs)
    assert {r["n"] for r in runs} == {1}
    sent = api.sql("SELECT id FROM connection_deliveries WHERE project_id = %s", (pid,))
    assert sorted(tool.ids) == sorted(str(r["id"]) for r in sent)  # none lost, none twice
    tool.server.shutdown()


def test_27_06_programs_ended_hard_again_and_again_lose_nothing(api, programs, monkeypatch):
    pid, owner, _, _ = _team(api)
    tool, model = Receiver(delay=0.4), Receiver(delay=1.0, status=500)
    monkeypatch.setenv("CSX_SENDER_ALLOW_LOCAL", "1")
    monkeypatch.setenv("CSX_AI_MODEL", "fake-model")
    body = {"kind": "webhook", "name": "w", "settings": {"url": tool.url + "/in"}}
    made = _ok(api(owner, "POST", f"/v1/projects/{pid}/connections", body), 201)
    env = {
        "CSX_JOB_LEASE_SECONDS": "2",
        "CSX_AI_LEASE_SECONDS": "2",
        "CSX_AI_URL": model.url,
        made["secret_variable"]: KEY,
    }
    for number in range(1, 9):
        _scan(api, owner, pid, [_finding(n) for n in range(1, number + 1)])
    files = {"old_files": OLD, "new_files": NEW}
    jobs = [_ok(api(owner, "POST", f"/v1/projects/{pid}/checks", files), 202) for _ in range(20)]
    base = f"/v1/projects/{pid}/ai/tasks/daily-summary"
    zones = ("UTC", "Europe/Paris", "Asia/Tokyo", "America/Lima", "Africa/Cairo", "Asia/Kolkata")
    for zone in zones:
        _ok(api(owner, "POST", base, {"timezone": zone}), (200, 201, 202))
    names = ("worker", "sender", "ai")
    for name in names:
        programs.start(name, **env)
    pick = random.Random(27)
    kills = {name: 0 for name in names}
    for turn in range(24):
        name = names[turn % 3]
        time.sleep(pick.uniform(0.1, 1.5))
        process, log = programs.running[name]
        process.kill()
        process.wait(10)
        log.close()
        kills[name] += 1
        programs.start(name, **env)
    assert kills == {"worker": 8, "sender": 8, "ai": 8}

    def left():
        return api.sql(
            "SELECT (SELECT count(*) FROM jobs WHERE project_id = %(p)s "
            "AND status IN ('queued', 'running')) "
            "+ (SELECT count(*) FROM ai_runs WHERE project_id = %(p)s AND state <> 'done') "
            "+ (SELECT count(*) FROM connection_deliveries WHERE project_id = %(p)s "
            "AND status = 'waiting') AS n",
            {"p": pid},
        )[0]["n"]

    _until(lambda: left() == 0, 240)
    ended = api.sql("SELECT id, status, lost FROM jobs WHERE project_id = %s", (pid,))
    assert {r["status"] for r in ended} == {"done"} and len(ended) == 20, ended
    assert sum(r["lost"] for r in ended) > 0  # workers did stop in the middle of a job
    runs = api.sql("SELECT job_id, status FROM runs WHERE project_id = %s", (pid,))
    assert sorted(str(r["job_id"]) for r in runs) == sorted(j["id"] for j in jobs)
    assert {r["status"] for r in runs} == {"pass"}
    reasons = api.sql("SELECT reason FROM ai_runs WHERE project_id = %s", (pid,))
    assert len(reasons) == 6 and not any("too often" in r["reason"] for r in reasons), reasons
    sent = api.sql("SELECT id, status FROM connection_deliveries WHERE project_id = %s", (pid,))
    assert {r["status"] for r in sent} == {"sent"}
    # A sender that stops after sending sends again, with the same ID. Nothing is lost.
    assert set(tool.ids) == {str(r["id"]) for r in sent}
    # A webhook message whose sender stopped on the last try is still sent, not stuck.
    event = api.sql(
        "INSERT INTO outbox_events (project_id, kind, payload, names, attempts) "
        "VALUES (%s, 'fix.approved', '{}', '[]', %s) RETURNING id",
        (pid, sender.MAX_ATTEMPTS),
    )[0]["id"]
    api.sql("UPDATE outbox_events SET status = 'sent' WHERE id <> %s", (event,))
    settings = sender.SenderSettings(
        api.role_url("csx_sender"), "https://hooks.invalid/x", b"k" * 32
    )
    assert sender.send_next(settings, post=lambda *_: 200) == "sent"
    tool.server.shutdown()
    model.server.shutdown()


def test_27_07_a_long_run_stays_flat(api):
    _, owner = api.user("Lena Long")
    pid = api.project(owner)
    code, out = _tool(
        "soak.py",
        "--database",
        api.owner_url,
        "--worker",
        api.role_url("csx_worker"),
        "--project",
        pid,
        "--rounds",
        "2000",
        "--jobs",
        "2000",
    )
    assert code == 0, out[-3000:]
    result = json.loads([x for x in out.splitlines() if x.startswith('{"rounds"')][0])
    assert result["rounds"] == 2000 and result["states"] == {"done": 2000}
    assert result["wrong"] == []
    done = _ok(api(owner, "GET", f"/v1/projects/{pid}/runs?limit=1"))["items"]
    assert done[0]["status"] == "pass"


def test_27_08_the_state_of_a_minute_before_the_damage_comes_back(api):
    _, owner = api.user("Rita Restore")
    pid = api.project(owner)
    code, out = _tool("drill.py")
    assert code == 0, out[-4000:]
    result = json.loads(out[out.index("{") : out.rindex("}") + 1])
    assert result["ok"] is True and all(result["checks"].values()), result
    assert {"rows", "row level security", "table rights"} <= set(result["damage_was_real"])
    assert result["projects"] == ["after the backup", "before the backup"]
    assert 0 < result["seconds_to_recover"] < 600
    # The drill had its own server: the database of the tests is as it was.
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}"))["id"] == pid


def test_27_09_a_list_of_all_parts_that_agrees_with_the_lock_files(api, tmp_path):
    _, owner = api.user("Sam Bill")
    assert _ok(api(owner, "GET", "/v1/me"))["display_name"] == "Sam Bill"  # these parts run it
    code, out = _tool("sbom.py", "check")
    assert code == 0, out
    lists = {}
    for name in ("python", "web"):
        made = json.loads((ROOT / f"docs/sbom/{name}.cdx.json").read_text(encoding="utf-8"))
        assert made["bomFormat"] == "CycloneDX"
        for part in made["components"]:
            assert part["version"] and part["hashes"], part["name"]
            assert part["licenses"][0]["license"]["name"], part["name"]
        lists[name] = {p["name"]: p for p in made["components"]}
    assert lists["python"]["psycopg-pool"]["version"] == version("psycopg-pool")
    assert "next" in lists["web"] and "fastapi" in lists["python"]
    code, out = _tool("sbom.py", "write", "--folder", str(tmp_path))
    assert code == 0, out
    broken = json.loads((tmp_path / "web.cdx.json").read_text(encoding="utf-8"))
    broken["components"][0]["version"] = "0.0.0"
    broken["components"][0]["purl"] = "pkg:npm/invented@0.0.0"
    (tmp_path / "web.cdx.json").write_text(json.dumps(broken), encoding="utf-8")
    code, out = _tool("sbom.py", "check", "--folder", str(tmp_path))
    assert code == 1 and "differs from the lock file" in out, out
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "python tools/sbom.py check" in workflow
