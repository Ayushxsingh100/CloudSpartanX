"""Phase 24 of the day run: connections to other tools, tested with local fake servers."""

import hashlib
import hmac
import http.server
import json
import logging
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cloudspartanx import clock
from cloudspartanx.code_bundle import bundle_hash
from cloudspartanx_api import connectors
from cloudspartanx_api.delivery import run_connections

ROOT = Path(__file__).resolve().parents[2]
NOBODY = "00000000-0000-4000-8000-000000000000"
ACCOUNT = "d" * 64
PREFIX = f"aws:{ACCOUNT}:us-east-1:"
KEY = "test-signing-secret-of-at-least-32-letters"
READS = {"ec2:security_group_rules": "complete"}
OLD = {"main.tf": 'resource "aws_vpc" "a" {\n  cidr_block = "10.0.0.0/16"\n}\n'}
NEW = {"main.tf": OLD["main.tf"] + "# a note\n"}
PR = "https://github.com/acme/infra/pull/7"


class Fake:
    """A local server that stands for another tool. It remembers every request."""

    def __init__(self):
        self.seen, self.issues, self.comments = [], [], {}
        self.status, self.headers, self.wait, self.lose = 200, {}, 0.0, 0
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.seen.append((self.command, self.path, dict(self.headers), raw))
                time.sleep(fake.wait)
                status, answer = fake.status, {}
                if status == 200:
                    status, answer = fake.answer(self.command, self.path, raw)
                if fake.lose and self.command == "POST":
                    fake.lose -= 1  # it was done, but the answer is lost
                    status = 500
                body = json.dumps(answer).encode()
                try:
                    self.send_response(status)
                    for name, value in fake.headers.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            do_GET = do_POST = _serve

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def answer(self, method, path, raw):
        """The small part of the APIs of Jira and GitHub that the product uses."""
        body = json.loads(raw) if raw and raw[:1] == b"{" and path != "/in" else {}
        jira = path.startswith("/rest/api/2/")
        if "comment" in path:
            ticket = path.split("?")[0].split("/")[-2]
            if method == "POST":
                self.comments.setdefault(ticket, []).append(body["body"])
                return 201, {}
            found = [{"body": text} for text in self.comments.get(ticket, [])]
            return 200, ({"comments": found} if jira else found)
        if method == "POST" and path.endswith(("/issue", "/issues")):
            number = len(self.issues) + 1
            labels = body["fields"]["labels"] if jira else body["labels"]
            issue = {
                "key": f"OPS-{number}",
                "number": number,
                "labels": labels,
                "sent": body,
                "html_url": f"https://github.com/acme/infra/issues/{number}",
            }
            self.issues.append(issue)
            return 201, issue
        if "/search?" in path:
            return 200, {"issues": [i for i in self.issues if i["labels"][0] in path]}
        if "/issues?labels=" in path:
            return 200, [i for i in self.issues if i["labels"][0] in path]
        return 200, {}

    def bodies(self):
        return [raw.decode() for method, _, _, raw in self.seen if method == "POST"]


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


def _project(api):
    _, owner = api.user("Owner")
    return api.project(owner), owner


def _connect(api, monkeypatch, owner, pid, kind, settings=None, secret=None, **more):
    """A connection, and its secret in the environment of the sender."""
    body = {"kind": kind, "name": kind, "settings": settings or {}, **more}
    made = _ok(api(owner, "POST", f"/v1/projects/{pid}/connections", body), 201)
    if secret is not None:
        monkeypatch.setenv(made["secret_variable"], secret)
    return made


def _state(api, owner, pid, cid):
    items = _ok(api(owner, "GET", f"/v1/projects/{pid}/connections"))["items"]
    return next(c for c in items if c["id"] == cid)


def _send(api):
    return run_connections(api.role_url("csx_sender"))


def _finding(n=1, severity="High", cause="0.0.0.0/0"):
    return {
        "resource_key": f"{PREFIX}ec2:security_group_rule:sgr-{n:08d}",
        "rule": "SSH_OPEN_TO_INTERNET",
        "cause": cause,
        "severity": severity,
        "required_reads": ["ec2:security_group_rules"],
    }


_CLOCK = [datetime.now(UTC) - timedelta(hours=2)]


def _scan(api, owner, pid, findings):
    _CLOCK[0] += timedelta(seconds=5)
    body = {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": _CLOCK[0].isoformat(),
        "account_hash": ACCOUNT,
        "account_last4": "9012",
        "region": "us-east-1",
        "coverage": READS,
        "resources": [],
        "not_checked": [],
        "findings": findings,
    }
    _ok(api(owner, "POST", f"/v1/projects/{pid}/snapshots", body), 201)


def _deliveries(api, owner, pid, cid):
    url = f"/v1/projects/{pid}/connections/{cid}/deliveries"
    return list(reversed(_ok(api(owner, "GET", url))["items"]))


def _hook(api, cid, body, secret=KEY, event="pull_request", delivery=None, signature=None):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    signed = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    headers = {
        "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery or str(uuid.uuid4()),
        "X-Hub-Signature-256": signature or signed,
    }
    api.sql("DELETE FROM rate_limits")
    answer = api.client.post(f"/v1/hooks/github/{cid}", content=raw, headers=headers)
    return answer.status_code, answer.json()


def _merged(number=7, repository="acme/infra"):
    return {
        "action": "closed",
        "repository": {"full_name": repository, "default_branch": "main"},
        "pull_request": {
            "merged": True,
            "html_url": f"https://github.com/{repository}/pull/{number}",
        },
    }


def _fix(api, owner, pid):
    base = f"/v1/projects/{pid}"
    files = {"old_files": OLD, "new_files": NEW}
    job = _ok(api(owner, "POST", f"{base}/checks", files), 202)["id"]
    api.work()
    body = {
        "job_id": job,
        "before_hash": bundle_hash(OLD),
        "after_hash": bundle_hash(NEW),
        "resource": "aws_vpc.a",
        "change_kind": "note",
        "pr_url": PR,
    }
    return _ok(api(owner, "POST", f"{base}/fixes", body), 201)


def test_24_01_connections_have_a_kind_and_a_state(api, fake, monkeypatch):
    pid, owner = _project(api)
    tool = fake()
    wanted = {
        "slack": {},
        "jira": {"base_url": tool.url, "project_key": "OPS"},
        "github_issues": {"repository": "acme/infra", "api_url": tool.url},
        "webhook": {"url": tool.url + "/in"},
        "siem": {"url": tool.url + "/in"},
        "github_events": {"repository": "acme/infra"},
        "findings_import": {},
    }
    made = {k: _connect(api, monkeypatch, owner, pid, k, v) for k, v in wanted.items()}
    assert made["slack"]["state"] == "needs_secret"
    hex_id = made["slack"]["id"].replace("-", "").upper()
    assert made["slack"]["secret_variable"] == f"CSX_CONNECTION_{hex_id}"
    base = f"/v1/projects/{pid}/connections/{made['webhook']['id']}"
    monkeypatch.setenv(made["webhook"]["secret_variable"], KEY)
    _send(api)
    assert _state(api, owner, pid, made["webhook"]["id"])["state"] == "not_tested"
    assert _ok(api(owner, "POST", f"{base}/pause"))["state"] == "paused"
    _ok(api(owner, "POST", f"{base}/resume"))
    assert _ok(api(owner, "PATCH", base, {"name": "new name"}))["name"] == "new name"
    moved = api(owner, "PATCH", base, {"settings": {"url": "https://elsewhere.example.com/x"}})
    assert (moved[0], moved[1]["code"]) == (409, "address_fixed")
    assert api(owner, "DELETE", base)[0] == 204
    listed = _ok(api(owner, "GET", f"/v1/projects/{pid}/connections"))["items"]
    assert len(listed) == 6
    bad = {"kind": "slack", "name": "x", "settings": {"url": "https://example.test"}}
    assert api(owner, "POST", f"/v1/projects/{pid}/connections", bad)[0] == 422

    # The old settings of the whole server still work.
    from cloudspartanx_api import sender

    monkeypatch.setenv("CSX_WEBHOOK_URL", "https://hooks.example.test/x")
    monkeypatch.setenv("CSX_WEBHOOK_SECRET", KEY)
    assert sender.SenderSettings.from_env().url.endswith("/x")


def test_24_02_a_secret_is_nowhere(api, fake, monkeypatch, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    pid, owner = _project(api)
    tool = fake()
    secrets = [
        "xyz-webhook-" + uuid.uuid4().hex,
        "me@example.test:jira-" + uuid.uuid4().hex,
        "ghp_" + uuid.uuid4().hex,
        tool.url + "/services/" + uuid.uuid4().hex,
    ]
    _connect(api, monkeypatch, owner, pid, "webhook", {"url": tool.url + "/in"}, secrets[0])
    _connect(
        api,
        monkeypatch,
        owner,
        pid,
        "jira",
        {"base_url": tool.url, "project_key": "OPS"},
        secrets[1],
    )
    _connect(
        api,
        monkeypatch,
        owner,
        pid,
        "github_issues",
        {"repository": "a/b", "api_url": tool.url},
        secrets[2],
    )
    _connect(api, monkeypatch, owner, pid, "slack", secret=secrets[3])
    _scan(api, owner, pid, [_finding()])
    _send(api)
    tool.status = 401
    _scan(api, owner, pid, [_finding(), _finding(2)])
    _send(api)
    answers = [
        _ok(api(owner, "GET", f"/v1/projects/{pid}/connections")),
        _ok(api(owner, "GET", f"/v1/projects/{pid}/audit")),
    ]
    answers += [_deliveries(api, owner, pid, c["id"]) for c in answers[0]["items"]]
    tables = api.sql("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
    dump = "".join(str(api.sql(f"SELECT * FROM {t['tablename']}")) for t in tables)
    out = capsys.readouterr()
    everything = dump + json.dumps(answers, default=str) + out.out + out.err + caplog.text
    assert [s for s in secrets if s.split("/")[-1].split(":")[-1] in everything] == []
    assert tool.seen and "connection" in everything


def test_24_03_a_test_sends_one_marked_message_and_makes_nothing(api, fake, monkeypatch):
    pid, owner = _project(api)
    tool = fake()
    made = _connect(
        api,
        monkeypatch,
        owner,
        pid,
        "jira",
        {"base_url": tool.url, "project_key": "OPS"},
        "a@b.test:t",
    )
    slack = _connect(api, monkeypatch, owner, pid, "slack", secret=tool.url + "/slack")
    base = f"/v1/projects/{pid}/connections"
    for one in (made, slack):
        assert api(owner, "POST", f"{base}/{one['id']}/test")[0] == 202
    _send(api)
    assert [_state(api, owner, pid, c["id"])["test_passed"] for c in (made, slack)] == [True, True]
    assert tool.issues == [] and len(tool.bodies()) == 1 and "test message" in tool.bodies()[0]
    tool.status = 500
    _ok(api(owner, "POST", f"{base}/{slack['id']}/test"), 202)
    _send(api)
    state = _state(api, owner, pid, slack["id"])
    assert state["test_passed"] is False and state["state"] == "broken"
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}/findings"))["items"] == []


def test_24_04_paused_keeps_removed_stops_failed_is_sent_again(api, fake, monkeypatch):
    pid, owner = _project(api)
    tool = fake()
    hook = _connect(api, monkeypatch, owner, pid, "webhook", {"url": tool.url + "/in"}, KEY)
    base = f"/v1/projects/{pid}/connections/{hook['id']}"
    _ok(api(owner, "POST", f"{base}/pause"))
    _scan(api, owner, pid, [_finding()])
    _send(api)
    assert tool.seen == []
    _ok(api(owner, "POST", f"{base}/resume"))
    _send(api)
    sent = len(tool.seen)
    assert sent >= 1
    tool.status = 404
    _scan(api, owner, pid, [_finding(), _finding(2)])
    _send(api)
    failed = [d for d in _deliveries(api, owner, pid, hook["id"]) if d["status"] == "failed"]
    assert failed and failed[0]["error"] == "answer 404"
    tool.status = 200
    assert _ok(api(owner, "POST", f"{base}/deliveries/{failed[0]['id']}/resend"))
    _send(api)
    now = {d["id"]: d["status"] for d in _deliveries(api, owner, pid, hook["id"])}
    assert now[failed[0]["id"]] == "sent"
    before = len(tool.seen)
    assert api(owner, "DELETE", base)[0] == 204
    _scan(api, owner, pid, [_finding(3)])
    _send(api)
    assert len(tool.seen) == before


def test_24_05_filters_states_and_names(api, fake, monkeypatch):
    pid, owner = _project(api)
    good, bad = fake(), fake()
    bad.status = 500
    broken = _connect(api, monkeypatch, owner, pid, "webhook", {"url": bad.url + "/in"}, KEY)
    named = _connect(
        api,
        monkeypatch,
        owner,
        pid,
        "webhook",
        {"url": good.url + "/in"},
        KEY,
        news=["problem.new"],
        send_names=True,
    )
    quiet = _connect(
        api,
        monkeypatch,
        owner,
        pid,
        "webhook",
        {"url": good.url + "/q"},
        KEY,
        min_severity="Critical",
        environments=["production"],
    )
    _scan(api, owner, pid, [_finding(12345678, "High")])
    _send(api)
    listed = api(owner, "GET", f"/v1/projects/{pid}/connections")[1]["items"]
    by_id = {c["id"]: c["state"] for c in listed}
    states = [by_id[c["id"]] for c in (broken, named, quiet)]
    assert states[0] == "broken" and states[1] == "works" and states[2] != "broken"
    messages = [json.loads(raw) for _, path, _, raw in good.seen if path == "/in"]
    assert [m["event"] for m in messages] == ["problem.new"]
    assert messages[0]["names"] == [f"{PREFIX}ec2:security_group_rule:sgr-12345678"]
    assert not [path for _, path, _, _ in good.seen if path == "/q"]
    _scan(api, owner, pid, [_finding(12345678, "High"), _finding(2, "Critical")])
    _send(api)
    critical = [json.loads(raw) for _, path, _, raw in good.seen if path == "/q"]
    assert critical and all("names" not in m for m in critical)


def test_24_06_slack_new_solved_returned_and_no_tricks(api, fake, monkeypatch):
    pid, owner = _project(api)
    tool = fake()
    _connect(
        api,
        monkeypatch,
        owner,
        pid,
        "slack",
        secret=tool.url + "/slack",
        news=["problem.new", "problem.solved", "problem.returned"],
    )
    evil = "<!channel> @here <https://evil.test|click> *bold*"
    _scan(api, owner, pid, [_finding(1, cause=evil)])
    _send(api)
    _scan(api, owner, pid, [])
    _send(api)
    _scan(api, owner, pid, [_finding(1, cause=evil)])
    _send(api)
    cid = api(owner, "GET", f"/v1/projects/{pid}/connections")[1]["items"][0]["id"]
    rows = api(owner, "GET", f"/v1/projects/{pid}/connections/{cid}/deliveries")[1]["items"]
    assert [r["status"] for r in rows] == ["sent", "sent", "sent"]
    messages = [json.loads(body) for body in tool.bodies()]
    assert [m["text"] for m in messages] == ["New problem", "Solved problem", "Returned problem"]
    for message in messages:
        assert message["mrkdwn"] is False and message["unfurl_links"] is False
        assert {b["text"]["type"] for b in message["blocks"]} == {"plain_text"}
    from cloudspartanx_api.connectors import slack_message

    short = slack_message([evil])["text"]
    assert "<" not in short and "@here" not in short and "https://" not in short


@pytest.mark.parametrize("kind", ["jira", "github_issues"])
def test_24_07_one_ticket_for_one_problem(api, fake, monkeypatch, kind):
    pid, owner = _project(api)
    tool = fake()
    settings = (
        {"base_url": tool.url, "project_key": "OPS"}
        if kind == "jira"
        else {"repository": "acme/infra", "api_url": tool.url}
    )
    made = _connect(api, monkeypatch, owner, pid, kind, settings, "a@b.test:token")
    resume = f"/v1/projects/{pid}/connections/{made['id']}/resume"
    tool.lose = 1  # the ticket is made, and the program never hears of it
    _scan(api, owner, pid, [_finding()])
    _send(api)
    for _ in range(3):
        _ok(api(owner, "POST", resume))
        _send(api)
    assert len(tool.issues) == 1
    _scan(api, owner, pid, [])
    _send(api)
    comments = [text for texts in tool.comments.values() for text in texts]
    assert len(comments) == 1 and "no longer finds" in comments[0]
    _scan(api, owner, pid, [_finding()])
    _send(api)
    assert len(tool.issues) == 1 and len([t for v in tool.comments.values() for t in v]) == 2
    # What happens to the ticket there never changes the finding here.
    findings = _ok(api(owner, "GET", f"/v1/projects/{pid}/findings"))["items"]
    assert [f["state"] for f in findings] == ["reopened"]


def test_24_08_github_issues_hold_text_as_code(api, fake, monkeypatch):
    pid, owner = _project(api)
    tool = fake()
    _connect(
        api,
        monkeypatch,
        owner,
        pid,
        "github_issues",
        {"repository": "acme/infra", "api_url": tool.url},
        "ghp_token",
    )
    _scan(api, owner, pid, [_finding(cause="@everyone ``` [x](https://evil.test)")])
    _send(api)
    _send(api)
    assert len(tool.issues) == 1
    sent = tool.issues[0]["sent"]
    assert sent["body"].startswith("```\n") and sent["body"].count("```") == 2
    assert "@e" not in sent["title"] and sent["labels"][0].startswith("csx-")
    posts = [(path, head) for method, path, head, _ in tool.seen if method == "POST"]
    assert posts[0][0] == "/repos/acme/infra/issues"
    assert posts[0][1]["Authorization"] == "Bearer ghp_token"
    listed = api(owner, "GET", f"/v1/projects/{pid}/connections")[1]["items"]
    assert [(c["kind"], c["state"]) for c in listed] == [("github_issues", "works")]


def test_24_09_siem_lines_in_order_signed_and_nothing_missing(api, fake, monkeypatch):
    pid, owner = _project(api)
    tool = fake()
    made = _connect(api, monkeypatch, owner, pid, "siem", {"url": tool.url + "/in"}, KEY)
    resume = f"/v1/projects/{pid}/connections/{made['id']}/resume"
    tool.status = 503
    _scan(api, owner, pid, [_finding()])
    _send(api)
    _scan(api, owner, pid, [_finding(), _finding(2)])
    tool.status, tool.lose = 200, 1
    _ok(api(owner, "POST", resume))
    _send(api)  # taken by the other side, answer lost
    _ok(api(owner, "POST", resume))
    _send(api)
    batches = [(head, raw) for _, _, head, raw in tool.seen]
    head, raw = batches[-1]
    text = f"{head['X-CSX-Timestamp']}.{head['X-CSX-Event-Id']}.".encode() + raw
    signed = "sha256=" + hmac.new(KEY.encode(), text, hashlib.sha256).hexdigest()
    assert head["X-CSX-Signature"] == signed
    lines = [json.loads(line) for line in raw.decode().splitlines()]
    assert [x["mark"] for x in lines] == sorted(x["mark"] for x in lines)
    events = [x["event"] for x in lines]
    assert events.count("problem.new") == 2 and "audit" in events
    before = {json.loads(x)["id"] for x in batches[-2][1].decode().splitlines()}
    assert before <= {x["id"] for x in lines}
    waiting = [d for d in _deliveries(api, owner, pid, made["id"]) if d["status"] != "sent"]
    assert waiting == []


@pytest.mark.usefixtures("fake")
def test_24_10_a_signed_event_of_github(api, monkeypatch, csx, tmp_path):
    pid, owner = _project(api)
    fix = _fix(api, owner, pid)
    made = _connect(
        api, monkeypatch, owner, pid, "github_events", {"repository": "acme/infra"}, KEY
    )
    assert _hook(api, made["id"], _merged()) == (202, {"received": True})
    _send(api)
    one = f"/v1/projects/{pid}/fixes/{fix['id']}"
    assert _ok(api(owner, "GET", one))["merged_at"] is not None
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}/scan-wishes"))["wanted_at"] is None

    # watch with the API sees the wish of a push to the main branch and scans at once.
    import uvicorn

    from cloudspartanx_api.app import create_app
    from cloudspartanx_api.config import Settings

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(Settings(database_url=api.role_url("csx_api"))),
            host="127.0.0.1",
            port=port,
            log_level="error",
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    monkeypatch.setenv("CSX_API_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("CSX_API_TOKEN", owner)
    push = {
        "ref": "refs/heads/main",
        "repository": {"full_name": "acme/infra", "default_branch": "main"},
    }
    pauses = []

    def pause(seconds):
        pauses.append(seconds)
        if len(pauses) == 1:
            _hook(api, made["id"], push, event="push")
            _send(api)
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr(clock, "pause", pause)
    try:
        code, text = csx(
            "watch", "--fake", "--data", tmp_path / "w", "--every", "1h", "--project", pid
        )
    finally:
        server.should_exit = True
        thread.join(10)
    assert code == 0 and "A new scan was wished for" in text
    assert text.count("Watch round complete") == 2 and max(pauses) <= 20


@pytest.mark.usefixtures("fake")
def test_24_11_twice_is_once_and_the_wrong_changes_nothing(api, monkeypatch):
    pid, owner = _project(api)
    fix = _fix(api, owner, pid)
    made = _connect(
        api, monkeypatch, owner, pid, "github_events", {"repository": "acme/infra"}, KEY
    )
    one = f"/v1/projects/{pid}/fixes/{fix['id']}"
    merged_audit = (
        "SELECT count(*) AS n FROM audit_events "
        "WHERE project_id = %s AND action = 'fix.merged_by_github'"
    )
    good = (202, {"received": True})
    answers = [
        _hook(api, made["id"], _merged(), secret="another-secret" * 3),
        _hook(api, made["id"], _merged(), signature="sha256=" + "0" * 64),
        _hook(api, made["id"], _merged(repository="other/repo")),
        _hook(api, made["id"], _merged(), event="issues"),
        _hook(api, made["id"], b"not json"),
        _hook(api, NOBODY, _merged()),
        _hook(api, "not-an-id", _merged()),
    ]
    assert answers == [good] * len(answers)
    unsigned = [api(None, "POST", f"/v1/hooks/github/{c}", {})[0] for c in (made["id"], NOBODY)]
    assert unsigned == [401, 401]
    assert _hook(api, made["id"], b"x" * 1_100_000)[0] == 413
    _send(api)
    assert _ok(api(owner, "GET", one))["merged_at"] is None
    delivery = str(uuid.uuid4())
    for _ in range(2):
        assert _hook(api, made["id"], _merged(), delivery=delivery) == good
    assert _hook(api, made["id"], _merged()) == good
    _send(api)
    assert api.sql(merged_audit, (pid,))[0]["n"] == 1
    left = api.sql("SELECT count(*) AS n FROM github_inbox WHERE connection_id = %s", (made["id"],))
    assert left[0]["n"] == 0


def _sarif(*rules, tool="OtherScanner", ok=True):
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool}},
                "invocations": [{"executionSuccessful": ok}],
                "results": [
                    {
                        "ruleId": rule,
                        "level": "error",
                        "message": {"text": f"{rule} found"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "main.tf"}}}
                        ],
                    }
                    for rule in rules
                ],
            }
        ],
    }


@pytest.mark.usefixtures("fake")
def test_24_12_findings_of_other_tools(api, monkeypatch, csx, tmp_path):
    pid, owner = _project(api)
    made = _connect(api, monkeypatch, owner, pid, "findings_import")
    url = f"/v1/projects/{pid}/connections/{made['id']}/findings"
    listed = f"/v1/projects/{pid}/external-findings"
    first = _ok(api(owner, "POST", url, {"document": _sarif("A", "B")}))
    assert first["tools"] == [{"tool": "OtherScanner", "new": 2, "seen": 0, "solved": 0}]
    again = _ok(api(owner, "POST", url, {"document": _sarif("A", "B")}))
    assert again["tools"][0]["new"] == 0 and len(_ok(api(owner, "GET", listed))["items"]) == 2
    # Only a complete new file of the same tool may solve them.
    for body in (
        {"document": _sarif("A")},
        {"document": _sarif("A", ok=False), "complete": True},
        {"document": _sarif(tool="Another"), "complete": True},
    ):
        assert _ok(api(owner, "POST", url, body))["tools"][0]["solved"] == 0
    two_runs = _sarif("A")
    two_runs["runs"].append(_sarif("B")["runs"][0])
    both = _ok(api(owner, "POST", url, {"document": two_runs, "complete": True}))
    assert both["tools"] == [{"tool": "OtherScanner", "new": 0, "seen": 2, "solved": 0}]
    whole = _ok(api(owner, "POST", url, {"document": _sarif("A"), "complete": True}))
    assert whole["tools"][0]["solved"] == 1
    hub = {
        "Findings": [
            {
                "Id": "arn:aws:securityhub:us-east-1:123456789012:finding/1",
                "Title": "Bucket open",
                "ProductName": "Security Hub",
                "Severity": {"Label": "CRITICAL"},
                "Resources": [{"Id": "arn:aws:s3:::x-123456789012"}],
            }
        ]
    }
    _ok(api(owner, "POST", url, {"document": hub}))
    shown = _ok(api(owner, "GET", listed))
    assert "123456789012" not in json.dumps(shown) and "did not check" in shown["note"]
    assert {i["tool"] for i in shown["items"]} == {"OtherScanner", "AWS Security Hub: Security Hub"}
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}/findings"))["items"] == []
    assert api(owner, "POST", url, {"document": {"runs": "x", "version": "2.1.0"}})[0] == 422
    huge = {"document": _sarif(*[f"R{n}" for n in range(10_001)])}
    assert api(owner, "POST", url, huge)[0] in (413, 422)

    report = tmp_path / "report.sarif"
    report.write_text(json.dumps(_sarif("A", "B")), encoding="utf-8")
    data = tmp_path / "data"
    code, text = csx("findings", "import", report, "--data", data)
    assert code == 0 and "2 new" in text and "never make a Pass" in text
    assert "0 new, 2 seen again" in csx("findings", "import", report, "--data", data)[1]
    assert "OtherScanner: [High] open A" in csx("findings", "--data", data)[1]
    report.write_text(json.dumps(_sarif("A"))[:-5], encoding="utf-8")
    assert csx("findings", "import", report, "--data", data, "--complete")[0] == 3
    assert "open B" in csx("findings", "--data", data)[1]


def _snapshot_file(path, count):
    resources = [
        {
            "key": f"{PREFIX}ec2:instance:i-{n:08d}",
            "service": "ec2",
            "resource_type": "instance",
            "aws_id": f"i-{n:08d}",
            "region": "us-east-1",
            "name": "=cmd()" if n == 0 else f"server {n}",
            "read": "ec2:instances",
            "attributes": {"instance_type": "t3.micro", "state": "running"},
        }
        for n in range(count)
    ]
    body = {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": "2026-12-31T10:00:00+00:00",
        "account_hash": ACCOUNT,
        "account_last4": "9012",
        "region": "us-east-1",
        "coverage": {"ec2:instances": "complete"},
        "resources": resources,
        "not_checked": [],
        "findings": [_finding()],
    }
    path.write_text(json.dumps(body), encoding="utf-8")


_PEAK = """
import sys
from cloudspartanx.cli import main
code = main(sys.argv[1:])
if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes
    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (n, ctypes.c_size_t) for n in ("peak", "a", "b", "c", "d", "e", "f", "g")]
    c = Counters()
    c.cb = ctypes.sizeof(c)
    kernel = ctypes.WinDLL("kernel32")
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    assert kernel.K32GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(c), c.cb)
    peak = c.peak
else:
    # VmHWM is the peak of this program alone. On Linux ru_maxrss also keeps the memory of the
    # test program that started this one.
    with open("/proc/self/status", encoding="ascii") as status:
        peak = next(int(line.split()[1]) * 1024 for line in status if line.startswith("VmHWM:"))
print("PEAK", peak, "CODE", code)
"""


def test_24_13_export_data_as_csv_and_parquet(csx, tmp_path):
    import csv
    from decimal import Decimal

    import pyarrow.parquet as pq

    snap, out = tmp_path / "snap.json", tmp_path / "out"
    _snapshot_file(snap, 3)
    code, text = csx("export-data", "--snapshot", snap, "--out", out)
    assert code == 0, text
    for table in ("findings", "resources", "costs"):
        with (out / f"{table}.csv").open(encoding="utf-8", newline="") as handle:
            written = list(csv.DictReader(handle))
        read = pq.read_table(out / f"{table}.parquet")
        assert read.num_rows == len(written) > 0 and read.column_names == list(written[0])
        keys = [row["resource_key"] for row in written]
        assert read.column("resource_key").to_pylist() == keys
    costs = pq.read_table(out / "costs.parquet")
    assert str(costs.schema.field("monthly_usd").type) == "decimal128(20, 4)"
    money = costs.column("monthly_usd").to_pylist()
    assert all(value is None or isinstance(value, Decimal) for value in money)
    assert "'=cmd()" in (out / "resources.csv").read_text(encoding="utf-8")

    big = tmp_path / "big.json"
    _snapshot_file(big, 100_000)
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            _PEAK,
            "export-data",
            "--snapshot",
            str(big),
            "--out",
            str(tmp_path / "big"),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    assert "resources.parquet: 100000 rows" in done.stdout, done.stdout + done.stderr
    words = done.stdout.strip().splitlines()[-1].split()
    assert words[3] == "0" and int(words[1]) < 500 * 1024 * 1024, words


def test_24_14_the_other_tool_is_down_slow_busy_or_says_no(api, fake, monkeypatch):
    pid, owner = _project(api)
    tool = fake()
    made = _connect(api, monkeypatch, owner, pid, "webhook", {"url": tool.url + "/in"}, KEY)
    base = f"/v1/projects/{pid}/connections/{made['id']}"
    wait = "SELECT next_try_at - now() AS left FROM connection_deliveries WHERE connection_id = %s"
    _scan(api, owner, pid, [_finding()])
    pauses = []
    for _ in range(3):
        tool.status = 500
        _send(api)
        pauses.append(api.sql(wait, (made["id"],))[0]["left"].total_seconds())
        _ok(api(owner, "POST", f"{base}/resume"))
    assert pauses[0] < pauses[1] < pauses[2], pauses

    tool.status, tool.headers = 429, {"Retry-After": "1200"}
    _send(api)
    assert 1100 < api.sql(wait, (made["id"],))[0]["left"].total_seconds() <= 1200
    seen = len(tool.seen)
    _send(api)
    assert len(tool.seen) == seen  # the waiting time is respected
    _ok(api(owner, "POST", f"{base}/resume"))

    monkeypatch.setattr(connectors, "TIMEOUT_SECONDS", 1)
    tool.status, tool.headers, tool.wait = 200, {}, 2.0
    _send(api)
    assert _state(api, owner, pid, made["id"])["reason"] == "too slow"
    _ok(api(owner, "POST", f"{base}/resume"))

    tool.status, tool.wait = 401, 0.0
    _send(api)
    state = _state(api, owner, pid, made["id"])
    assert state["state"] == "paused" and "sign-in was refused" in state["reason"]
    tool.status, tool.headers = 302, {"Location": tool.url + "/elsewhere"}
    _ok(api(owner, "POST", f"{base}/resume"))
    _send(api)
    assert not [p for _, p, _, _ in tool.seen if p == "/elsewhere"]
    statuses = [d["status"] for d in _deliveries(api, owner, pid, made["id"])]
    assert set(statuses) == {"waiting"}  # nothing is lost

    create = f"/v1/projects/{pid}/connections"
    monkeypatch.delenv("CSX_SENDER_ALLOW_LOCAL")
    refused = [
        "http://example.com/x",
        "https://127.0.0.1/x",
        "https://10.0.0.1/x",
        "https://169.254.169.254/x",
        "https://[::1]/x",
        "https://u:p@example.com/",
    ]
    for url in refused:
        body = {"kind": "webhook", "name": "x", "settings": {"url": url}}
        assert api(owner, "POST", create, body)[0] == 422, url
    connected, lookups = [], []

    def lookup(host, port, *_, **__):
        lookups.append(host)
        address = "93.184.216.34" if len(lookups) == 1 else "10.0.0.9"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    def dial(address, *_, **__):
        connected.append(address[0])
        raise OSError("no network in a test")

    with monkeypatch.context() as patched:
        patched.setattr(socket, "getaddrinfo", lookup)
        patched.setattr(socket, "create_connection", dial)
        for reason in ("cannot reach", "address refused"):
            with pytest.raises(connectors.SendError, match=reason):
                connectors.request("POST", "https://rebind.example.test/x", b"", {})
    assert connected == ["93.184.216.34"]


@pytest.mark.usefixtures("fake")
def test_24_15_rights_audit_and_nothing_from_outside_decides(api, monkeypatch):
    pid, owner = _project(api)
    viewer_id, viewer = api.user("Viewer")
    _ok(
        api(
            owner,
            "PUT",
            f"/v1/projects/{pid}/members/{viewer_id}",
            {"user_id": viewer_id, "role": "approver"},
        )
    )
    base = f"/v1/projects/{pid}/connections"
    assert api(viewer, "POST", base, {"kind": "slack", "name": "x"})[0] == 403
    fix = _fix(api, owner, pid)
    made = _connect(
        api, monkeypatch, owner, pid, "github_events", {"repository": "acme/infra"}, KEY
    )
    for action in ("test", "pause", "resume"):
        _ok(api(owner, "POST", f"{base}/{made['id']}/{action}"), (200, 202))
    approve = {**_merged(), "action": "submitted", "review": {"state": "approved"}}
    for event in ("pull_request", "push"):
        _hook(api, made["id"], approve, event=event)
    _send(api)
    after = _ok(api(owner, "GET", f"/v1/projects/{pid}/fixes/{fix['id']}"))
    assert after["state"] == "waiting" and after["merged_at"] is None
    assert _ok(api(owner, "GET", f"/v1/projects/{pid}/guard/rules"))["items"] == []
    assert api(owner, "DELETE", f"{base}/{made['id']}")[0] == 204
    actions = {e["action"] for e in _ok(api(owner, "GET", f"/v1/projects/{pid}/audit"))["items"]}
    wanted = {"created", "tested", "paused", "resumed", "removed"}
    assert {f"connection.{name}" for name in wanted} <= actions
