"""Phase 25: the whole website, in a real browser against a real API with PostgreSQL."""

import json
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cloudspartanx.code_bundle import bundle_hash
from cloudspartanx_api.reports import make_due_reports

ROOT = Path(__file__).resolve().parents[2]
ACCOUNT = "e" * 64
PREFIX = f"aws:{ACCOUNT}:us-east-1:"
SERVER = f"{PREFIX}ec2:instance:i-00000001"
RULE = f"{PREFIX}ec2:security_group_rule:sgr-00000001"
OLD = {"main.tf": 'resource "aws_vpc" "a" {\n  cidr_block = "10.0.0.0/16"\n}\n'}
NEW = {"main.tf": OLD["main.tf"] + "# a note\n"}
PAGES = (
    "Dashboard",
    "Messages",
    "Accounts",
    "Resources",
    "Map",
    "Findings",
    "Guard rules",
    "Guardian",
    "Fixes",
    "Architect",
    "Spending",
    "Chat",
    "History",
    "Reports",
    "Jobs",
    "Connections",
    "Settings",
)  # fmt: off
AREAS = (
    "Overview",
    "Cloud",
    "Inventory",
    "Security",
    "Changes",
    "Money",
    "Assistant",
    "Evidence",
    "Operations",
    "Settings",
)  # fmt: off
_CLOCK = [datetime.now(UTC) - timedelta(hours=3)]


def _ok(answer, status=(200, 201)):
    code, body = answer
    assert code in ((status,) if isinstance(status, int) else status), (code, body)
    return body


def _resource(kind, ident, name, attributes, service="ec2", tags=None):
    record = {
        "key": f"{PREFIX}{service}:{kind}:{ident}",
        "service": service,
        "resource_type": kind,
        "aws_id": ident,
        "region": "us-east-1",
        "name": name,
        "read": f"{service}:{kind}s",
        "attributes": attributes,
    }
    return record | ({"tags": tags} if tags is not None else {})


def _finding(severity="High", number=1):
    return {
        "resource_key": f"{PREFIX}ec2:security_group_rule:sgr-{number:08d}",
        "rule": "SSH_OPEN_TO_INTERNET",
        "cause": "0.0.0.0/0",
        "severity": severity,
        "required_reads": ["ec2:security_group_rules"],
    }


def _snapshot(findings, size="t3.micro", extra=(), at=None, whole=False):
    _CLOCK[0] += timedelta(seconds=30)
    server = {"instance_type": size, "state": "running"}
    open_rule = {"cidr_ipv4": "0.0.0.0/0", "from_port": 22, "to_port": 22, "is_egress": False}
    open_rule |= {"ip_protocol": "tcp"}
    if whole and not findings:  # the port was closed
        open_rule["cidr_ipv4"] = "10.0.0.0/8"
    if whole:  # the port rule also reads the security group of the server
        open_rule["group_id"] = "sg-00000001"
        extra = (*extra, _resource("security_group", "sg-00000001", "web", {}))
    groups = {"ec2:security_groups": "complete"} if whole else {}
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": (at or _CLOCK[0]).isoformat(),
        "account_hash": ACCOUNT,
        "account_last4": "9012",
        "region": "us-east-1",
        "coverage": {
            "ec2:instances": "complete",
            "ec2:security_group_rules": "complete",
            **groups,
            "rds:db_instances": "complete" if whole else "failed",
        },
        "resources": [
            _resource("instance", "i-00000001", "web server", server, tags={"Name": "web"}),
            _resource("security_group_rule", "sgr-00000001", "ssh", open_rule),
            _resource("instance", "i-00000002", "gpu box", server | {"instance_type": "x9.odd"}),
            *extra,
        ],
        "not_checked": [],
        "findings": findings,
    }


def _scan(api, token, pid, findings, **more):
    body = _snapshot(findings, **more)
    _ok(api(token, "POST", f"/v1/projects/{pid}/snapshots", body), 201)
    return body


def _member(api, owner, pid, role, name):
    uid, token = api.user(name)
    body = {"user_id": uid, "role": role}
    _ok(api(owner, "PUT", f"/v1/projects/{pid}/members/{uid}", body))
    return token


def _fix(api, token, pid, **more):
    """A real check by the worker, then the fix of exactly this content."""
    base = f"/v1/projects/{pid}"
    files = {"old_files": OLD, "new_files": NEW}
    job = _ok(api(token, "POST", f"{base}/checks", files), 202)["id"]
    api.work()
    hashes = {"before_hash": bundle_hash(OLD), "after_hash": bundle_hash(NEW)}
    body = {"job_id": job, "resource": "aws_vpc.a", "change_kind": "note", **hashes, **more}
    return _ok(api(token, "POST", f"{base}/fixes", body), 201)


def _filled(api):
    """A project with two scans, a rule, a waiting fix and a second person who may approve."""
    _, owner = api.user("Olive Owner")
    pid = api.project(owner)
    approver = _member(api, owner, pid, "approver", "Ada Approver")
    base = f"/v1/projects/{pid}"
    words = {"words": "No server may be open to the internet on port 22", "severity": "High"}
    rule = _ok(api(owner, "POST", f"{base}/guard/rules", words), 201)
    _ok(
        api(
            owner,
            "POST",
            f"{base}/guard/rules/{rule['id']}/on",
            {"policy_hash": rule["policy_hash"]},
        )
    )
    _scan(api, owner, pid, [_finding()])
    _scan(api, owner, pid, [_finding()], size="t3.small")
    items = _ok(api(owner, "GET", f"{base}/findings"))["items"]
    finding = next(f for f in items if f["rule"] == "SSH_OPEN_TO_INTERNET")
    fix = _fix(api, owner, pid, finding_id=finding["id"])
    return {"pid": pid, "owner": owner, "approver": approver, "finding": finding["id"], "fix": fix}


def _enter(page, token):
    page.get_by_role("link", name="Dashboard").first.click()
    page.get_by_label("API token").fill(token)
    page.get_by_role("button", name="Use this token").click()
    page.get_by_role("navigation", name="Project pages").wait_for()
    _settled(page)


def _sign_in_again(page, token):
    _open(page, "Dashboard")
    page.get_by_role("button", name="Forget token").click()
    page.get_by_label("API token").fill(token)
    page.get_by_role("button", name="Use this token").click()
    page.get_by_role("navigation", name="Project pages").wait_for()
    _settled(page)


def _settled(page):
    page.wait_for_load_state("networkidle")
    for _ in range(2):  # a page may start to load a moment after the click
        page.wait_for_timeout(250)
        page.wait_for_function("() => !document.body.innerText.includes('Loading…')")


def _open(page, name):
    menu = page.get_by_role("navigation", name="Project pages")
    menu.get_by_role("link", name=name, exact=True).click()
    page.wait_for_function(
        "name => document.querySelector('.menu a[aria-current=page]')?.textContent === name",
        arg=name,
    )
    _settled(page)


def _text(page):
    return page.locator("main").inner_text()


def test_25_01_menu_areas_and_every_page_without_browser_errors(api, site):
    made = _filled(api)
    for example in (True, False):
        page = site(example=example)
        if example:
            page.get_by_role("link", name="Dashboard").first.click()
            _settled(page)
        else:
            _enter(page, made["owner"])
        menu = page.get_by_role("navigation", name="Project pages")
        names = [group.get_attribute("aria-label") for group in menu.get_by_role("group").all()]
        assert names == list(AREAS)
        for name in PAGES:
            api.sql("DELETE FROM rate_limits")  # as if a minute passed
            _open(page, name)
            text = _text(page)
            assert len(text) > 150 and "This did not work" not in text, (name, text)
            assert "does not have this part" not in text, (name, text)
        if example:
            page.close()
    empty = api.user("Nobody Yet")[1]
    api.project(empty)
    _sign_in_again(page, empty)
    for name in PAGES:
        if name in ("Architect", "History", "Settings"):  # these always have something
            continue
        api.sql("DELETE FROM rate_limits")
        _open(page, name)
        text = _text(page)
        assert re.search(
            r"No data yet|no scan|No rule|no rule yet|No fix|0 unread|0 of 0|0 events", text
        ), (
            name,
            text,
        )


def test_25_02_dashboard_numbers_lead_to_lists_with_the_same_number(api, site):
    made = _filled(api)
    page = site()
    _enter(page, made["owner"])
    text = _text(page)
    for part in ("What was not checked", "Fixes that", "Money this month", "Three points"):
        assert part.split()[0] in text, part
    high = page.locator("a.card", has_text="High").first
    number = int(high.locator(".big").inner_text())
    high.click()
    page.locator("table tbody tr").first.wait_for()
    assert number >= 1 and page.locator("table tbody tr").count() == number
    _open(page, "Dashboard")
    waiting = page.get_by_role("link", name=re.compile("waiting for a decision"))
    count = int(waiting.inner_text().split()[0])
    waiting.click()
    page.locator("table tbody tr").first.wait_for()
    assert count == 1 and page.locator("table tbody tr").count() == count
    _open(page, "Dashboard")
    gaps = page.get_by_role("link", name=re.compile("reads are not complete"))
    missing = int(gaps.inner_text().split()[0])
    gaps.click()
    page.get_by_text("Not checked: ").first.wait_for()
    assert missing == 1 and _text(page).count("Not checked: ") == missing


def test_25_03_connected_accounts_and_jobs_with_cancel_and_try_again(api, site, tmp_path):
    made = _filled(api)
    base = f"/v1/projects/{made['pid']}"
    files = {"old_files": OLD, "new_files": NEW}
    job = _ok(api(made["owner"], "POST", f"{base}/checks", files), 202)["id"]
    page = site()
    _enter(page, made["owner"])
    _open(page, "Accounts")
    text = _text(page)
    assert "us-east-1" in text and "ago" in text or "just now" in text
    assert "rds:db_instances" in text and "Not checked: Failed" in text
    _open(page, "Jobs")
    page.get_by_role("button", name="Cancel").click()
    page.get_by_text(re.compile("Cancelled, try")).wait_for()
    assert _ok(api(made["owner"], "GET", f"{base}/jobs/{job}"))["status"] == "cancelled"
    api.sql("UPDATE jobs SET status = 'failed' WHERE id = %s", (job,))  # as a broken worker does
    page.get_by_role("button", name="Read again").click()
    page.get_by_role("button", name="Try again").click()
    for label, files in (("Files before the change", OLD), ("Files after the change", NEW)):
        (tmp_path / label).mkdir()
        (tmp_path / label / "main.tf").write_text(files["main.tf"], encoding="utf-8")
        page.get_by_label(label).set_input_files(tmp_path / label / "main.tf")
    page.get_by_role("button", name="Send and try again").click()
    page.get_by_role("button", name="Cancel").wait_for()
    assert _ok(api(made["owner"], "GET", f"{base}/jobs/{job}"))["status"] == "queued"


def test_25_04_a_resource_has_its_own_page(api, site):
    made = _filled(api)
    page = site()
    _enter(page, made["owner"])
    _open(page, "Resources")
    page.get_by_role("link", name="web server").click()
    page.get_by_role("heading", name="Settings", exact=True).wait_for()
    _settled(page)
    assert "/resource?" in page.url and "key=" in page.url
    text = _text(page)
    for part in ("Tags", "Problems", "What depends on it", "Changes between scans", "Cost"):
        assert part in text, part
    assert 'instance_type: "t3.micro" to "t3.small"' in text
    assert re.search(r"\$\d+\.\d{4} a month", text) and "Not known: no registered fix" in text


def test_25_05_a_finding_has_its_own_page(api, site):
    made = _filled(api)
    page = site()
    _enter(page, made["owner"])
    _open(page, "Findings")
    page.get_by_role("link", name="SSH open to internet").first.click()
    page.get_by_role("heading", name="Evidence").wait_for()
    _settled(page)
    assert f"id={made['finding']}" in page.url
    text = _text(page)
    for part in ("Risk score", "History", "Explanation", "Tickets", "What you can do"):
        assert part in text, part
    assert "0.0.0.0/0" in text and "no AI was asked" in text
    viewer = _member(api, made["owner"], made["pid"], "viewer", "Vera Viewer")
    path = f"/v1/projects/{made['pid']}/findings/{made['finding']}/page"
    assert _ok(api(viewer, "GET", path))["actions"] == []


def test_25_06_a_fix_has_its_own_page_with_the_actions_of_phase_22(api, site):
    made = _filled(api)
    page = site()
    _enter(page, made["approver"])
    _open(page, "Fixes")
    page.get_by_role("link", name="aws_vpc.a").click()
    page.get_by_role("heading", name="The exact change").wait_for()
    _settled(page)
    text = _text(page)
    for part in ("The check", "What else is touched", "All decisions", "Proof", "Not checked"):
        assert part in text, part
    for name in ("Approve this version", "Ask for changes", "Approve as emergency", "Pass on"):
        assert page.get_by_role("button", name=name).count() == 1, name
    page.get_by_label("Reason").fill("Please add a tag first.")
    page.get_by_role("button", name="Ask for changes").click()
    page.get_by_text("Ada Approver asked for changes: Please add a tag first.").wait_for()
    _settled(page)
    base = f"/v1/projects/{made['pid']}"
    shown = _ok(api(made["owner"], "GET", f"{base}/audit?limit=100"))["items"]
    assert "fix.changes_requested" in [e["action"] for e in shown]


def test_25_07_the_proof_is_one_line_of_time_and_a_broken_chain_is_red(api, site):
    made = _filled(api)
    base, fix = f"/v1/projects/{made['pid']}", made["fix"]
    body = {"version_hash": fix["version_hash"], "decision": "approved", "reason": "Looks right."}
    _ok(api(made["approver"], "POST", f"{base}/fixes/{fix['id']}/decision", body))
    _ok(api(made["owner"], "POST", f"{base}/fixes/{fix['id']}/merged"))
    time.sleep(1.1)
    _scan(api, made["owner"], made["pid"], [], at=datetime.now(UTC), whole=True)
    proof = _ok(api(made["owner"], "GET", f"{base}/fixes/{fix['id']}/page"))
    words = [step["what"] for step in proof["timeline"]]
    order = [
        "Problem found",
        "Checked",
        "registered",
        "Approval",
        "Merged",
        "later scan",
        "Trusted",
    ]
    assert [
        next(w for w in order if w in line) for line in words if "Decision" not in line
    ] == order
    assert all(step["at"] and step["who"] for step in proof["timeline"])
    page = site()
    _enter(page, made["owner"])
    _open(page, "Fixes")
    page.get_by_role("link", name="aws_vpc.a").click()
    page.get_by_role("heading", name="Proof").wait_for()
    _settled(page)
    text = _text(page)
    assert "Audit chain: right" in text and "Ada Approver" in text and "Trusted" in text
    api.sql("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
    api.sql(
        "UPDATE audit_events SET action = 'fix.changed' "
        "WHERE project_id = %s AND action = 'fix.merged'",
        (made["pid"],),
    )
    api.sql("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete")
    _open(page, "Fixes")
    page.get_by_role("link", name="aws_vpc.a").click()
    alert = page.get_by_role("alert").filter(has_text="audit chain is broken")
    alert.wait_for()
    assert "notice-block" in alert.get_attribute("class")


def test_25_08_money_shows_the_numbers_of_the_command(api, site, csx, tmp_path):
    made = _filled(api)
    day = datetime.now(UTC).replace(hour=1, minute=0, second=0, microsecond=0)
    for at in (day - timedelta(days=1), day - timedelta(days=1) + timedelta(minutes=30)):
        _scan(api, made["owner"], made["pid"], [_finding()], at=at)
    newest = _scan(api, made["owner"], made["pid"], [_finding()], size="t3.large")
    (tmp_path / "snap.json").write_text(json.dumps(newest), encoding="utf-8")
    code, out = csx("money", "today", "--snapshot", tmp_path / "snap.json")
    today = json.loads(out)
    code2, out2 = csx("money", "emergency", "--snapshot", tmp_path / "snap.json")
    assert code == 0 and code2 == 0, out + out2
    page = site()
    _enter(page, made["owner"])
    _open(page, "Spending")
    text = _text(page)
    assert today["monthly_label"] in text and f"${today['daily_usd']} a day" in text
    assert "price unknown" in text and "Forecast: not enough data" in text
    command = next(r["stop_command"] for r in json.loads(out2)["resources"] if r["stop_command"])
    assert command in text
    page.get_by_label("Budget in USD a month").fill("250")
    page.get_by_role("button", name="Save budget").click()
    page.get_by_text("Budget: $250").wait_for()
    today_text, before = day.date().isoformat(), (day - timedelta(days=1)).date().isoformat()
    for name, value in (
        ("From", today_text),
        ("To", today_text),
        ("Compared with from", before),
        ("Compared to", before),
    ):
        page.get_by_label(name, exact=True).fill(value)
    page.get_by_role("button", name="Explain").click()
    page.get_by_text(re.compile("difference")).wait_for()
    assert "What if servers had to stop earlier?" in _text(page)


def test_25_09_guardian_and_architect(api, site, csx, tmp_path):
    made = _filled(api)
    newest = _scan(api, made["owner"], made["pid"], [_finding()])
    (tmp_path / "snap.json").write_text(json.dumps(newest), encoding="utf-8")
    code, out = csx("guardian", "--snapshot", tmp_path / "snap.json")
    checks = json.loads(out)["findings"]
    assert code == 0 and checks, out
    page = site()
    _enter(page, made["owner"])
    _open(page, "Guardian")
    text = _text(page)
    assert "Three points of the week" in text and "Habits" in text
    assert f"All checks that found something ({len(checks)})" in text
    assert checks[0]["title"] in text
    _open(page, "Architect")
    page.get_by_role("button", name="Recommend").click()
    card = page.get_by_role("region", name="Recommendation")
    card.wait_for()
    assert card.locator("li").count() == 3  # it asks what it does not know
    page.get_by_label("What kind of app is it?").select_option("web")
    page.get_by_label("Does it need a database?").select_option("yes")
    page.get_by_label("Monthly budget in USD").fill("100")
    page.get_by_role("button", name="Recommend").click()
    page.get_by_text("Terraform to copy").wait_for()
    shown = card.inner_text()
    assert re.search(r"\$\d+\.\d\d/month", shown) and 'resource "aws_db_instance"' in shown
    assert "publicly_accessible         = false" in shown


def test_25_10_chat_says_who_said_what_and_links_its_sources(api, site):
    made = _filled(api)
    page = site()
    _enter(page, made["owner"])
    _open(page, "Chat")
    page.get_by_label("Your question").fill("how many high findings are there")
    page.get_by_role("button", name="Ask").click()
    talk = page.get_by_role("region", name="One talk")
    talk.get_by_text("The program said:").wait_for()
    _settled(page)
    assert "No model text" in talk.inner_text() or "A model said" in talk.inner_text()
    assert talk.get_by_role("link", name="Finding").count() >= 1
    page.get_by_label("Your question").fill("warn me when a server runs at night")
    page.get_by_role("button", name="Ask").click()
    page.get_by_text("A draft of a rule. It is off.").wait_for()
    page.get_by_role("button", name="Delete this talk").click()
    page.get_by_text("No data yet: ask your first question.").wait_for()
    assert _ok(api(made["owner"], "GET", f"/v1/projects/{made['pid']}/chat"))["items"] == []


def test_25_11_connections_make_test_pause_repeat_remove(api, site):
    made = _filled(api)
    base = f"/v1/projects/{made['pid']}/connections"
    page = site()
    _enter(page, made["owner"])
    _open(page, "Connections")
    page.get_by_label("Name", exact=True).fill("my hook")
    page.get_by_label("URL", exact=True).or_(page.get_by_label("Url", exact=True)).fill(
        "https://hooks.example.com/in"
    )
    page.get_by_role("button", name="Make connection").click()
    card = page.get_by_role("region", name="my hook")
    card.wait_for()
    cid = _ok(api(made["owner"], "GET", base))["items"][0]["id"]
    assert f"CSX_CONNECTION_{cid.replace('-', '').upper()}" in card.inner_text()
    card.get_by_role("button", name="Test").click()
    card.get_by_text("A test waits for the sender.").wait_for()
    card.get_by_role("button", name="Pause").click()
    card.get_by_role("button", name="Resume").click()
    card.get_by_role("button", name="Pause").wait_for()
    card.get_by_role("button", name="Show last messages").click()
    card.get_by_text("No data yet: nothing was sent.").wait_for()
    card.get_by_role("button", name="Remove").click()
    page.get_by_text("No data yet: there is no connection.").wait_for()
    assert _ok(api(made["owner"], "GET", base))["items"] == []


def test_25_12_search_opens_with_slash_and_stays_fast_with_5000_resources(api, site):
    made = _filled(api)
    many = [
        _resource("volume", f"vol-{n:08d}", f"disk number {n}", {"size": 1}) for n in range(5000)
    ]
    _scan(api, made["owner"], made["pid"], [_finding()], extra=many)
    other = api.user("Other")[1]
    theirs = api.project(other)
    _scan(api, other, theirs, [], extra=[_resource("volume", "vol-9", "disk secret", {})])
    page = site()
    _enter(page, made["owner"])
    page.keyboard.press("/")
    box = page.get_by_role("dialog", name="Search")
    started = time.monotonic()
    box.get_by_label("Search resources").fill("disk number 4999")
    box.get_by_role("link", name="disk number 4999").wait_for()
    assert time.monotonic() - started < 3
    box.get_by_label("Search resources").fill("disk secret")
    box.get_by_text("Nothing is found.").wait_for()
    assert "disk secret" not in box.get_by_role("list").all_inner_texts()
    box.get_by_label("Search resources").fill("spend")
    box.get_by_role("link", name="Spending").click()
    page.get_by_role("heading", name="Budget").wait_for()
    hidden = api(made["owner"], "GET", f"/v1/projects/{theirs}/search?q=disk")
    assert hidden[0] == 404


def test_25_13_messages_read_and_unread_for_each_person(api, site):
    made = _filled(api)
    stranger = api.user("Stranger")[1]
    assert _ok(api(stranger, "GET", "/v1/messages")) == {"items": [], "unread": 0}
    before = _ok(api(made["owner"], "GET", "/v1/messages"))["unread"]
    page = site()
    _enter(page, made["owner"])
    _open(page, "Messages")
    assert f"{before} unread." in _text(page) and before >= 2
    page.get_by_role("button", name="Mark read").first.click()
    page.get_by_text(f"{before - 1} unread.").wait_for()
    assert _ok(api(made["approver"], "GET", "/v1/messages"))["unread"] == before
    page.get_by_label("About").select_option("fix")
    _settled(page)
    rows = page.locator("main section li")
    one = "() => document.querySelectorAll('main section li').length === 1"
    page.wait_for_function(one)
    assert rows.count() == 1 and "Fix registered" in rows.first.inner_text()
    page.get_by_label("About").select_option("")
    page.get_by_label("Read or unread").select_option("read")
    page.wait_for_function(one)
    assert page.locator("main section li").count() == 1


def test_25_14_reports_to_read_and_planned_ones_made_once_by_the_worker(api, site):
    made = _filled(api)
    base = f"/v1/projects/{made['pid']}"
    page = site()
    _enter(page, made["owner"])
    _open(page, "Reports")
    page.get_by_text("New problems").wait_for()
    text = _text(page)
    assert "Report of" in text and "Save as CSV" in text and "Print" in text
    page.get_by_label("Time zone").fill("Asia/Kolkata")
    page.get_by_role("button", name="Add plan").click()
    page.get_by_text("Weekly, Asia/Kolkata").wait_for()
    worker = api.role_url("csx_worker")
    assert make_due_reports(worker) == 0  # the first week has not ended
    api.sql("UPDATE report_plans SET created_at = now() - interval '22 days'")
    first = make_due_reports(worker)
    assert first >= 3 and make_due_reports(worker) == 0
    api.sql(
        "DELETE FROM reports WHERE project_id = %s AND period_start = "
        "(SELECT max(period_start) FROM reports WHERE project_id = %s)",
        (made["pid"], made["pid"]),
    )
    assert make_due_reports(worker) == 1  # also after a break
    items = _ok(api(made["owner"], "GET", f"{base}/reports"))["items"]
    assert len(items) == 3 and len({i["period_start"] for i in items}) == 3
    _open(page, "Dashboard")
    _open(page, "Reports")
    page.get_by_text(re.compile("Weekly from")).first.wait_for()


def test_25_15_own_dashboard_tiles_for_each_person(api, site):
    made = _filled(api)
    base = f"/v1/projects/{made['pid']}/dashboard"
    page = site()
    _enter(page, made["owner"])
    page.get_by_role("button", name="Choose tiles").click()
    choose = page.get_by_role("region", name="Choose tiles")
    row = choose.locator("li", has_text="What was not checked")
    row.get_by_role("button", name="Up").click()
    _settled(page)
    choose.locator("li", has_text="Guard rules").get_by_role("button", name="Remove").click()
    choose.locator("li", has_text="Guard rules").get_by_role("button", name="Add").wait_for()
    mine = _ok(api(made["owner"], "GET", base))["tiles"]
    assert mine.index("gaps") == 1 and "rules" not in mine
    _open(page, "Findings")
    _open(page, "Dashboard")
    shown = [t.get_attribute("data-tile") for t in page.locator("[data-tile]").all()]
    assert shown == mine
    assert "rules" in _ok(api(made["approver"], "GET", base))["tiles"]


def test_25_16_a_rule_is_tried_before_saving_and_notes_keep_their_history(api, site):
    made = _filled(api)
    base = f"/v1/projects/{made['pid']}"
    _scan(api, made["owner"], made["pid"], [_finding()], whole=True)
    page = site()
    _enter(page, made["owner"])
    _open(page, "Guard rules")
    words = "No server may be open to the internet on port 22"
    page.get_by_label("Write it in plain English").fill(words)
    page.get_by_role("button", name="Show what it checks").click()
    page.get_by_text("In your newest scan it would find 1").wait_for()
    assert len(_ok(api(made["owner"], "GET", f"{base}/guard/rules"))["items"]) == 1
    _open(page, "Findings")
    page.get_by_role("link", name="SSH open to internet").first.click()
    page.get_by_label("New note").fill("We fix this on Friday.")
    page.get_by_role("button", name="Save note").click()
    page.get_by_role("button", name="Change").click()
    page.get_by_label("Change your note").fill("We fix this on Monday.")
    page.get_by_role("button", name="Save note").click()
    page.get_by_text("Earlier versions").click()
    assert "We fix this on Friday." in _text(page) and "We fix this on Monday." in _text(page)
    where = f"{base}/notes?kind=finding&subject={made['finding']}"
    note = _ok(api(made["approver"], "GET", where))["items"][0]
    assert note["mine"] is False and len(note["history"]) == 2
    changed = api(made["approver"], "PATCH", f"{base}/notes/{note['id']}", {"text": "Mine now"})
    assert changed[0] == 403


def _tab_to(page, pattern, most=150):
    """Press Tab until the wanted control has the focus, and check that the focus is visible."""
    for _ in range(most):
        page.keyboard.press("Tab")
        found = page.evaluate(
            "() => { const e = document.activeElement;"
            " const name = e.getAttribute('aria-label') || e.labels?.[0]?.innerText || e.innerText;"
            " return [name || '', getComputedStyle(e).outlineStyle]; }"
        )
        if re.fullmatch(pattern, found[0].strip()):
            assert found[1] != "none", f"the focus of {pattern} is not visible"
            return
    raise AssertionError(f"the keyboard does not reach {pattern}")


def _serious(page):
    page.add_script_tag(path=str(ROOT / "web" / "node_modules" / "axe-core" / "axe.min.js"))
    return page.evaluate(
        "async () => (await axe.run()).violations"
        ".filter(v => ['serious', 'critical'].includes(v.impact))"
        ".map(v => v.id + ' ' + v.nodes[0].target)"
    )


def test_25_17_keyboard_only_and_no_serious_accessibility_problem(api, site):
    made = _filled(api)
    page = site()
    _tab_to(page, "Dashboard")
    page.keyboard.press("Enter")
    page.get_by_label("API token").wait_for()
    _tab_to(page, "API token")
    page.keyboard.type(made["approver"])
    page.keyboard.press("Enter")
    page.get_by_role("navigation", name="Project pages").wait_for()
    _settled(page)
    _tab_to(page, "Findings")
    page.keyboard.press("Enter")
    # The dashboard has a link of the same name: wait for what only the list of findings has.
    page.get_by_role("columnheader", name="Score").wait_for()
    _tab_to(page, "SSH open to internet")
    page.keyboard.press("Enter")
    page.get_by_role("heading", name="What you can do").wait_for()
    _tab_to(page, "Fix of aws_vpc.a")
    page.keyboard.press("Enter")
    page.get_by_role("button", name="Approve this version").wait_for()
    _tab_to(page, "Reason")
    page.keyboard.type("Checked by keyboard.")
    _tab_to(page, "Approve this version")
    page.keyboard.press("Enter")
    page.get_by_text("Decision by Ada Approver").wait_for()
    path = f"/v1/projects/{made['pid']}/fixes/{made['fix']['id']}"
    assert _ok(api(made["owner"], "GET", path))["state"] == "approved"
    problems = {}
    for scheme in ("light", "dark"):
        page.emulate_media(color_scheme=scheme)
        for name in PAGES:
            api.sql("DELETE FROM rate_limits")  # as if a minute passed
            _open(page, name)
            if found := _serious(page):
                problems[f"{scheme} {name}"] = found
        page.go_back()
    assert problems == {}, json.dumps(problems, indent=1)


def _wide(page):
    return page.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")


def test_25_18_phone_no_button_without_right_and_clear_messages(api, site):
    made = _filled(api)
    viewer = _member(api, made["owner"], made["pid"], "viewer", "Vera Viewer")
    page = site(phone=True)
    _enter(page, made["approver"])
    wide = {}
    for name in PAGES:
        api.sql("DELETE FROM rate_limits")
        _open(page, name)
        if _wide(page) > 0:
            wide[name] = _wide(page)
    _open(page, "Resources")
    page.get_by_role("link", name="web server").click()
    page.get_by_role("heading", name="Cost").wait_for()
    wide["resource"] = max(_wide(page), 0)
    _open(page, "Fixes")
    page.get_by_role("link", name="aws_vpc.a").click()
    page.get_by_role("heading", name="Proof").wait_for()
    wide["fix"] = max(_wide(page), 0)
    assert {k: v for k, v in wide.items() if v} == {}
    page.get_by_label("Reason").fill("Approved on the phone.")
    page.get_by_role("button", name="Approve this version").tap()
    page.get_by_text("Decision by Ada Approver").wait_for()

    looking = page
    _sign_in_again(looking, viewer)
    _open(looking, "Fixes")
    looking.get_by_role("link", name="aws_vpc.a").click()
    looking.get_by_role("heading", name="Proof").wait_for()
    _settled(looking)
    for name in ("Approve this version", "Reject", "It is merged and applied", "Pass on"):
        assert looking.get_by_role("button", name=name).count() == 0, name
    _open(looking, "Findings")
    looking.get_by_role("link", name="SSH open to internet").first.click()
    looking.get_by_text("Your role can only look.").wait_for()
    assert looking.get_by_role("button", name="Accept", exact=True).count() == 0

    cors = {"Access-Control-Allow-Origin": "*"}
    cases = (
        (lambda route: route.abort(), "The API does not answer."),
        (lambda route: route.fulfill(status=429, headers=cors), "Too many requests."),
        (
            lambda route: route.fulfill(status=401, headers=cors),
            "sign-in is not valid or has ended",
        ),
        (
            lambda route: route.fulfill(status=200, headers=cors, body='{"odd": true}'),
            "an answer that this page does not know",
        ),
    )
    for handler, words in cases:
        _open(looking, "Dashboard")
        looking.route("**/money", handler)
        _open(looking, "Spending")
        looking.get_by_role("alert").filter(has_text=words).wait_for()
        assert looking.get_by_role("navigation", name="Project pages").is_visible()
        looking.unroute("**/money")
    looking.problems.clear()  # the refusals above are meant
