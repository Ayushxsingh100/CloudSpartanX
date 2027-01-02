"""Second day, phase A: a second look at the first day."""

import io
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

import psycopg
import pytest
import test_day_24 as tools
from conftest import _Pages, _Server
from test_day_25 import (
    ACCOUNT,
    NEW,
    OLD,
    PAGES,
    PREFIX,
    _enter,
    _finding,
    _fix,
    _member,
    _ok,
    _open,
    _scan,
    _settled,
    _sign_in_again,
    _snapshot,
    _text,
)

from cloudspartanx.approval_cli import _print_open_problems
from cloudspartanx.cli import _scan_wish
from cloudspartanx.clock import utc_now
from cloudspartanx.code_bundle import bundle_hash
from cloudspartanx_api import connectors, delivery
from cloudspartanx_api.db import connect, user_tx, verify_audit_chain

ROOT = Path(__file__).resolve().parents[2]
NOBODY = "00000000-0000-0000-0000-000000000000"
OPEN = ("GET /healthz", "GET /readyz", "POST /v1/hooks/github/{connection_id}")


@pytest.fixture(autouse=True)
def _no_ai_request_stays_waiting(_migrated):
    """Other test files share this database, and their AI worker takes the oldest request."""
    yield
    with connect(_migrated, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM ai_runs WHERE state = 'waiting'")


def _own_id(api, token):
    return _ok(api(token, "GET", "/v1/me"))["id"]


def test_A_01_pages_for_teams(api, site):
    _, olga = api.user("Olga Owner")
    ben_id, ben = api.user("Ben Builder")
    pid = api.project(olga, "shop")
    viewer = _member(api, olga, pid, "viewer", "Vera Viewer")
    olga_id = _own_id(api, olga)

    page = site()
    _enter(page, olga)
    _open(page, "Organisations")
    page.get_by_label("New organisation name").fill("Acme")
    page.get_by_role("button", name="Make organisation").click()
    acme = page.get_by_role("region", name="Acme", exact=True)
    acme.get_by_label("Name of the organisation").fill("Acme Two")
    acme.get_by_role("button", name="Rename organisation").click()
    acme = page.get_by_role("region", name="Acme Two", exact=True)
    acme.get_by_label("New team name").fill("Ops")
    acme.get_by_role("button", name="Make team").click()
    team = acme.get_by_role("group", name="Team Ops")
    team.get_by_label("Name of the team").fill("Operations")
    team.get_by_role("button", name="Rename team").click()
    team = acme.get_by_role("group", name="Team Operations")
    team.get_by_label("User ID to add").fill(ben_id)
    team.get_by_role("button", name="Add to team").click()
    team.get_by_text("Ben Builder").wait_for()

    # The only administrator cannot be removed or lose the role, and the page says why.
    mine = acme.get_by_role("listitem", name="Olga Owner")
    mine.get_by_role("button", name="Remove from organisation").click()
    acme.get_by_text("the only administrator").wait_for()
    assert "Make somebody else an administrator first" in _text(page)
    page.problems.clear()  # the refusal of the API is also in the console of the browser

    bens = acme.get_by_role("listitem", name="Ben Builder")
    bens.get_by_role("button", name="Make administrator").click()
    bens.get_by_role("button", name="Make member").wait_for()
    acmes = [o for o in _ok(api(ben, "GET", "/v1/organisations"))["items"] if o["owner"]]
    assert [o["name"] for o in acmes] == ["Acme Two"]
    oid = acmes[0]["id"]
    teams = _ok(api(olga, "GET", f"/v1/organisations/{oid}/teams"))["items"]
    assert [(t["name"], t["members"]) for t in teams] == [("Operations", [ben_id])]

    # Ben leaves: he is not in the organisation any more, and Olga still is.
    _sign_in_again(page, ben)
    _open_without_project(page, "Organisations")
    page.get_by_role("region", name="Acme Two").get_by_role(
        "button", name="Leave organisation"
    ).click()
    page.get_by_role("region", name="Acme Two").wait_for(state="detached")
    people = _ok(api(olga, "GET", f"/v1/organisations/{oid}/people"))["items"]
    assert [(p["user_id"], p["administrator"]) for p in people] == [(olga_id, True)]

    # A viewer leaves the project from its settings. The last administrator cannot.
    _sign_in_again(page, viewer)
    _settled(page)
    _open(page, "Settings")
    page.get_by_role("button", name="Leave this project").click()
    page.get_by_text("No project yet").wait_for()
    page.goto(page.base)
    _enter(page, olga)
    _open(page, "Settings")
    page.get_by_role("button", name="Leave this project").click()
    page.get_by_text("at least one Administrator").wait_for()
    page.problems.clear()
    members = _ok(api(olga, "GET", f"/v1/projects/{pid}/members"))["items"]
    assert [m["user_id"] for m in members] == [olga_id]


def _open_without_project(page, name):
    """For a person with no project, the menu leads to the pages that need none."""
    menu = page.get_by_role("navigation", name="Project pages")
    menu.get_by_role("link", name=name, exact=True).click()
    _settled(page)


def _use(page, code):
    page.get_by_label("Invitation code").fill(code)
    page.get_by_role("button", name="Use this code").click()


def _make_code(page, role):
    page.get_by_label("Role of the new member").select_option(label=role)
    page.get_by_role("button", name="Make invitation").click()
    shown = page.get_by_role("status").filter(has_text="shown only once")
    code = shown.locator(".mono").inner_text()
    shown.get_by_role("button", name="I have it").click()
    return code


def test_A_02_pages_for_invitations(api, site):
    _, olga = api.user("Olga Owner")
    _, ben = api.user("Ben Builder")
    _, cara = api.user("Cara Late")
    pid = api.project(olga, "shop")
    path = f"/v1/projects/{pid}"

    page = site()
    _enter(page, olga)
    _open(page, "Invitations")
    first = _make_code(page, "Engineer")
    assert first.startswith("inv_") and first not in _text(page)  # shown once

    # Ben has no project yet. The code brings him in, and only once.
    _sign_in_again(page, ben)
    _open_without_project(page, "Invitations")
    _use(page, first)
    page.get_by_text("You are now in the project").wait_for()
    assert [(p["id"], p["role"]) for p in _ok(api(ben, "GET", "/v1/projects"))["items"]] == [
        (pid, "engineer")
    ]
    _sign_in_again(page, cara)
    _open_without_project(page, "Invitations")
    _use(page, first)  # already used
    page.get_by_text("This code does not work").wait_for()
    assert "Ask an Administrator of the project for a new one" in _text(page)
    page.problems.clear()  # the refusal of the API is also in the console of the browser

    # A code that was taken back, and one that is too old, get the same clear message.
    _sign_in_again(page, olga)
    _open(page, "Invitations")
    taken, old = _make_code(page, "Viewer"), _make_code(page, "Auditor")
    waiting = page.get_by_role("listitem").filter(has_text="Viewer")
    waiting.get_by_role("button", name="Take it back").click()
    waiting.get_by_text("taken back").wait_for()
    api.sql(
        "UPDATE invitations SET expires_at = now() - interval '1 day' "
        "WHERE project_id = %s AND role = 'auditor'",
        (pid,),
    )
    _sign_in_again(page, cara)
    _open_without_project(page, "Invitations")
    for code in (taken, old):
        _use(page, code)
        page.get_by_text("This code does not work").wait_for()
        page.get_by_label("Invitation code").fill("")
    page.problems.clear()
    assert _ok(api(cara, "GET", "/v1/projects"))["items"] == []
    states = _ok(api(olga, "GET", f"{path}/invitations"))["items"]
    assert [(i["role"], i["used"], i["revoked"]) for i in states] == [
        ("engineer", True, False),
        ("viewer", False, True),
        ("auditor", False, False),
    ]


def test_A_03_pages_for_approval_rules_and_overdue_emergencies(api, site):
    _, olga = api.user("Olga Owner")
    pid = api.project(olga, "shop")
    path = f"/v1/projects/{pid}"
    second = _member(api, olga, pid, "owner", "Otto Owner")
    approver = _member(api, olga, pid, "approver", "Ada Approver")
    viewer = _member(api, olga, pid, "viewer", "Vera Viewer")
    _scan(api, olga, pid, [], whole=True)  # complete: the rule asks for a fresh scan

    page = site()
    _enter(page, olga)
    _open(page, "Approval rules")
    production = page.get_by_role("region", name="Rules for production")
    assert production.get_by_text("automatic approval").count() == 0  # never for production
    production.get_by_label("Approvals needed").select_option("2")
    production.get_by_label("Needs a scan of the last 24 hours").check()
    production.get_by_label("sat", exact=True).check()
    production.get_by_label("sun", exact=True).check()
    production.get_by_label("Time zone").fill("Europe/Berlin")
    production.get_by_role("button", name="Add frozen time").click()
    production.get_by_role("button", name="Save rule").click()
    production.get_by_text("Saved.").wait_for()
    page.get_by_label("Environment of the account ending 9012").select_option("test")
    page.get_by_text("The environment is saved.").wait_for()

    # Each dangerous switch asks again, with a warning, before anything changes.
    development = page.get_by_role("region", name="Rules for development")
    development.get_by_label("tags", exact=True).check()
    development.get_by_label("Most in one day").fill("3")
    development.get_by_role("button", name="Switch on automatic approval").click()
    development.get_by_text("approved without any person").wait_for()
    assert _ok(api(olga, "GET", f"{path}/approval-rules"))["automatic"] == []
    development.get_by_role("button", name="Yes, switch it on").click()
    development.get_by_role("button", name="Switch off automatic approval").wait_for()
    emergency = page.get_by_role("region", name="Emergency path")
    emergency.get_by_role("button", name="Switch on the emergency path").click()
    emergency.get_by_text("one person alone can approve").wait_for()
    assert _ok(api(olga, "GET", f"{path}/approval-rules"))["emergency_path"] is False
    emergency.get_by_role("button", name="Yes, switch it on").click()
    emergency.get_by_role("button", name="Switch off the emergency path").wait_for()

    rules = _ok(api(olga, "GET", f"{path}/approval-rules"))
    prod = rules["rules"]["production"]
    assert (prod["approvals"], prod["fresh_scan"]) == (2, True)
    assert prod["frozen"] == [
        {"days": ["sat", "sun"], "from": "00:00", "to": "00:00", "timezone": "Europe/Berlin"}
    ]
    assert rules["emergency_path"] is True
    assert [(a["environment"], a["enabled"], a["daily_limit"]) for a in rules["automatic"]] == [
        ("development", True, 3)
    ]
    accounts = _ok(api(olga, "GET", f"{path}/environments"))["accounts"]
    assert [a["environment"] for a in accounts] == ["test"]

    # Not production: its frozen time above is the weekend, and then nothing is approved.
    fix = _fix(api, olga, pid, account_hash=ACCOUNT)  # the account that is marked "test" above
    reason = "The shop is down and nobody else is awake."
    body = {"version_hash": fix["version_hash"], "reason": reason}
    _ok(api(approver, "POST", f"{path}/fixes/{fix['id']}/emergency", body))
    api.sql("ALTER TABLE fixes DISABLE TRIGGER USER")
    api.sql("UPDATE fixes SET emergency_at = now() - interval '25 hours'")
    api.sql("ALTER TABLE fixes ENABLE TRIGGER USER")
    for token in (second, olga):
        _sign_in_again(page, token)
        late = page.get_by_role("region", name="Emergencies nobody has checked")
        late.get_by_role("link", name="aws_vpc.a").wait_for()
        assert reason in late.inner_text()
    _sign_in_again(page, viewer)
    assert page.get_by_role("region", name="Emergencies nobody has checked").count() == 0


def test_A_04_settings_for_ai(api, site, monkeypatch):
    monkeypatch.setenv("CSX_AI_MODEL", "fake-model")  # nothing is asked: no AI worker runs
    _, olga = api.user("Olga Owner")
    pid = api.project(olga, "shop")
    path = f"/v1/projects/{pid}"
    viewer = _member(api, olga, pid, "viewer", "Vera Viewer")

    def ask(name="daily-summary"):
        return _ok(api(olga, "POST", f"{path}/ai/tasks/{name}", {}))["ai"]

    page = site()
    _enter(page, olga)
    _open(page, "AI settings")
    whole = page.get_by_role("region", name="The whole project")
    whole.get_by_text("Used today: 0 of 100 requests").wait_for()
    whole.get_by_label("Requests a day").fill("1")
    whole.get_by_role("button", name="Save limits").click()
    whole.get_by_text("Used today: 0 of 1 requests").wait_for()
    assert ask()["state"] == "waiting"
    assert ask()["reason"] == "the limit of requests of the project for today is reached"
    _sign_in_again(page, olga)  # reads everything anew
    _open(page, "AI settings")
    whole.get_by_text("Used today: 1 of 1 requests").wait_for()

    # A limit of the project can only be stricter than the one of the server.
    whole.get_by_label("Requests a day").fill("100000")
    whole.get_by_role("button", name="Save limits").click()
    whole.get_by_text("Used today: 1 of 100 requests").wait_for()
    summary = page.get_by_role("group", name="Summary of one day")
    summary.get_by_label("Requests a day").fill("1")
    summary.get_by_role("button", name="Save limits").click()
    summary.get_by_text("of 1 requests").wait_for()
    assert "of the task daily-summary" in ask()["reason"]
    summary.get_by_role("button", name="Switch off").click()
    summary.get_by_role("button", name="Switch on").wait_for()
    assert ask()["reason"] == "AI is switched off for this task"
    whole.get_by_role("button", name="Switch off all AI").click()
    whole.get_by_role("button", name="Switch AI on again").wait_for()

    status = _ok(api(olga, "GET", f"{path}/ai"))
    assert status["all_switched_off"] is True
    assert status["day_limits"]["requests_per_day"] == 100
    task = next(t for t in status["tasks"] if t["name"] == "daily-summary")
    assert (task["switched_off"], task["day_limits"]["requests_per_day"]) == (True, 1)

    _sign_in_again(page, viewer)
    _open(page, "AI settings")
    whole.get_by_text("Used today:").wait_for()
    assert page.get_by_role("button", name="Save limits").count() == 0
    assert page.get_by_role("button", name="Switch off all AI").count() == 0


def test_A_05_every_route_is_used_or_explained(api, site):
    table = json.loads((ROOT / "docs" / "day2" / "routes.json").read_text(encoding="utf-8"))
    paths = api.app.openapi()["paths"]
    running = sorted(f"{method.upper()} {path}" for path, ops in paths.items() for method in ops)
    assert sorted(table) == running, sorted(set(table) ^ set(running))
    for route, row in table.items():
        method, path = route.split(" ", 1)
        if "by" in row:
            code = (ROOT / row["by"]).read_text(encoding="utf-8")
            assert row["text"] in code, (route, row["by"])
            last = [part for part in path.split("/") if part and "{" not in part][-1]
            assert last in code, (route, row["by"], last)
        else:
            assert len(row["why_not"]) > 30, route
        if route not in OPEN:  # the route is really there, and asks who is asking
            url = path
            for name in [part.split("}")[0] for part in path.split("{")[1:]]:
                url = url.replace("{" + name + "}", NOBODY)
            assert api(None, method, url, {})[0] == 401, route

    # Two things had a route and no button: seeing a finding, and checking an emergency.
    _, olga = api.user("Olga Owner")
    pid = api.project(olga, "shop")
    path = f"/v1/projects/{pid}"
    approver = _member(api, olga, pid, "approver", "Ada Approver")
    _scan(api, olga, pid, [_finding()])
    _ok(api(olga, "PUT", f"{path}/emergency", {"enabled": True}))
    fix = _fix(api, olga, pid)
    reason = "The shop is down and nobody else is awake."
    body = {"version_hash": fix["version_hash"], "reason": reason}
    _ok(api(approver, "POST", f"{path}/fixes/{fix['id']}/emergency", body))
    finding = _ok(api(olga, "GET", f"{path}/findings"))["items"][0]["id"]

    page = site()
    _enter(page, olga)
    _open(page, "Findings")
    page.get_by_role("link", name="SSH open to internet").first.click()
    page.get_by_role("button", name="I have seen it").click()
    page.get_by_role("button", name="I have seen it").wait_for(state="detached")
    seen = _ok(api(olga, "GET", f"{path}/findings/{finding}"))
    assert seen["state"] == "acknowledged"
    _open(page, "Fixes")
    page.get_by_role("link", name="aws_vpc.a").first.click()
    page.get_by_role("button", name="I have checked this emergency").click()
    page.get_by_text("Another person has checked this emergency.").wait_for()
    assert _ok(api(olga, "GET", f"{path}/fixes/{fix['id']}"))["emergency_review"] == "done"


def test_A_06_two_people_do_the_whole_story_in_the_browser(api, site, tmp_path):
    _, olga = api.user("Olga Owner")
    pid = api.project(olga, "shop")
    path = f"/v1/projects/{pid}"
    ada = _member(api, olga, pid, "approver", "Ada Approver")
    _scan(api, olga, pid, [_finding()], whole=True)  # the scanner program finds the problem
    for folder, code in (
        ("old", OLD["main.tf"]),
        ("new", NEW["main.tf"]),
        ("again", NEW["main.tf"] + "# smaller\n"),
    ):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "main.tf").write_text(code, encoding="utf-8", newline="\n")

    first = site()
    # The second person has an own browser window, against the same API and website.
    context = first.context.browser.new_context(viewport={"width": 1280, "height": 900})
    second = context.new_page()
    errors = []
    second.on("pageerror", lambda error: errors.append(str(error)))
    second.on("console", lambda line: errors.append(line.text) if line.type == "error" else None)
    second.goto(first.base)
    _enter(first, olga)
    _open(first, "Findings")
    first.get_by_role("link", name="SSH open to internet").first.click()
    first.get_by_role("button", name="I have seen it").click()
    first.get_by_role("button", name="I have seen it").wait_for(state="detached")

    def register(new_folder):
        _open(first, "Jobs")
        first.get_by_label("Old Terraform files").set_input_files(tmp_path / "old" / "main.tf")
        after = first.get_by_label("New Terraform files")
        after.set_input_files(tmp_path / new_folder / "main.tf")
        first.get_by_role("button", name="Send for a check").click()
        first.get_by_text("queued").wait_for()
        api.work()
        first.get_by_role("button", name="Read again").click()
        first.get_by_role("button", name="Register this fix").first.click()
        first.locator("main form select").select_option(index=1)
        first.get_by_label("Resource", exact=True).fill("aws_vpc.a")
        first.get_by_label("Short name of the change").fill("note")
        first.get_by_role("button", name="Register", exact=True).click()
        first.get_by_role("link", name="Open the fix").click()
        first.get_by_role("region", name="One fix").get_by_text("Waits for a decision").wait_for()

    def decide(button, reason):
        _open(second, "Fixes")
        second.get_by_role("link", name="aws_vpc.a").first.click()
        second.get_by_label("Reason").fill(reason)
        second.get_by_role("button", name=button).click()

    register("new")
    _enter(second, ada)
    decide("Ask for changes", "Please make it smaller.")
    second.get_by_text("Ada Approver asked for changes: Please make it smaller.").wait_for()
    register("again")
    decide("Approve this version", "This is right now.")
    second.get_by_role("region", name="One fix").get_by_text("Approved").first.wait_for()

    _open(first, "Fixes")
    first.get_by_role("link", name="aws_vpc.a").first.click()
    first.get_by_role("button", name="It is merged and applied").click()
    first.get_by_text("Proof: waiting for a complete scan").wait_for()
    _scan(api, olga, pid, [], whole=True, at=datetime.now(UTC))  # the scan after the merge
    _sign_in_again(first, olga)  # reads everything anew
    _open(first, "Fixes")
    first.get_by_role("link", name="aws_vpc.a").first.click()
    first.get_by_role("region", name="One fix").get_by_text("Trusted").first.wait_for()

    story = [
        ("Problem found by a scan", "the program"),
        ("Checked: pass", "the program"),
        ("Fix registered", "Olga Owner"),
        ("Changes asked for", "Ada Approver"),
        ("Checked: pass", "the program"),
        ("Fix registered", "Olga Owner"),
        ("Approval given", "Ada Approver"),
        ("Decision: approved", "Ada Approver"),
        ("Merged and applied", "Olga Owner"),
        ("A later scan no longer finds the problem", "the program"),
        ("Trusted", "the program"),
    ]
    first.get_by_text("Audit chain: right").wait_for()
    steps = first.locator("ol.timeline li").all_inner_texts()
    assert len(steps) == len(story), steps
    for shown, (what, who) in zip(steps, story, strict=True):
        head, detail = shown.strip().split("\n", 1)
        assert head.strip() == what, steps
        assert detail.strip().endswith(who), (what, who, detail)
    fixes = _ok(api(olga, "GET", f"{path}/fixes"))["items"]
    assert sorted((f["state"], f["trusted"]) for f in fixes) == [
        ("approved", True),
        ("replaced", False),
    ]
    assert errors == []
    context.close()


# -- A-07: the tests that were missing for a mistake of docs/day2/MUTATIONS.md ----------------


def _as(api, user_id, statement, values=()):
    """One statement as this person, straight to the database. Returns rows changed, or why not."""
    with connect(api.role_url("csx_api")) as conn:
        try:
            with user_tx(conn, user_id) as cur:
                cur.execute(statement, values)
                return cur.rowcount
        except psycopg.errors.Error as error:
            return str(error).splitlines()[0]


def _person(api, owner, pid, role, name):
    uid, token = api.user(name)
    body = {"user_id": uid, "role": role}
    _ok(api(owner, "PUT", f"/v1/projects/{pid}/members/{uid}", body))
    return uid, token


def _approve(api, token, pid, fix):
    body = {"version_hash": fix["version_hash"], "decision": "approved", "reason": "looks right"}
    return api(token, "POST", f"/v1/projects/{pid}/fixes/{fix['id']}/decision", body)


def test_A_07_the_database_itself_keeps_people_apart(api):
    owner_id, owner = api.user("Olga Owner")
    pid = api.project(owner)
    base = f"/v1/projects/{pid}"
    viewer_id, _ = _person(api, owner, pid, "viewer", "Vera Viewer")
    ada_id, _ = _person(api, owner, pid, "approver", "Ada Approver")
    outsider = api.user("Out")[0]
    _ok(api(owner, "POST", f"{base}/invitations", {"role": "viewer"}), 201)
    _ok(api(owner, "PUT", f"{base}/environments/{ACCOUNT}", {"environment": "test"}))
    fix = _fix(api, owner, pid)
    organisation = api.sql("SELECT organisation_id FROM projects WHERE id = %s", (pid,))[0]

    invitations = "SELECT id FROM invitations WHERE project_id = %s"
    assert _as(api, owner_id, invitations, (pid,)) == 1
    assert _as(api, viewer_id, invitations, (pid,)) == 0

    in_another_name = (
        "INSERT INTO fix_approvals (fix_id, project_id, user_id, comment, rule_version) "
        "VALUES (%s, %s, %s, 'x', 0)"
    )
    said = _as(api, ada_id, in_another_name, (fix["id"], pid, viewer_id))
    assert "row-level security" in said, said

    environments = "SELECT account_hash FROM account_environments WHERE project_id = %s"
    assert _as(api, viewer_id, environments, (pid,)) == 1
    assert _as(api, outsider, environments, (pid,)) == 0

    team = "INSERT INTO teams (organisation_id, name) VALUES (%s, 'mine')"
    said = _as(api, viewer_id, team, (organisation["organisation_id"],))
    assert "row-level security" in str(said), said


def test_A_07_the_database_itself_holds_the_rules_for_approvals(api):
    owner_id, owner = api.user("Olga Owner")
    pid = api.project(owner)
    base = f"/v1/projects/{pid}"
    ada_id, ada = _person(api, owner, pid, "approver", "Ada Approver")
    straight = (
        "UPDATE fixes SET state = 'approved', approver_id = %s, decided_at = now(), "
        "expires_at = now() + interval '1 day' WHERE id = %s"
    )

    own = _fix(api, ada, pid)
    assert "own change" in str(_as(api, ada_id, straight, (ada_id, own["id"])))

    _ok(api(owner, "PUT", f"{base}/approval-rules/production", {"approvals": 2}))
    fix = _fix(api, owner, pid)
    assert "not enough approvals" in str(_as(api, ada_id, straight, (ada_id, fix["id"])))

    _ok(api(owner, "PUT", f"{base}/emergency", {"enabled": True}))
    no_reason = (
        "UPDATE fixes SET state = 'approved', approver_id = %s, decided_at = now(), "
        "expires_at = now() + interval '1 day', emergency_at = now(), emergency_by = %s, "
        "emergency_reason = 'x' WHERE id = %s"
    )
    said = _as(api, ada_id, no_reason, (ada_id, ada_id, fix["id"]))
    assert "emergency path is not open" in str(said), said

    body = {"version_hash": fix["version_hash"], "decision": "rejected", "reason": "no"}
    _ok(api(ada, "POST", f"{base}/fixes/{fix['id']}/decision", body))
    again = "UPDATE fixes SET state = 'waiting' WHERE id = %s"
    assert "already decided" in str(_as(api, owner_id, again, (fix["id"],)))


def test_A_07_asked_changes_and_ended_approvals_count(api):
    _, owner = api.user("Olga Owner")
    pid = api.project(owner)
    base = f"/v1/projects/{pid}"
    _, ada = _person(api, owner, pid, "approver", "Ada Approver")
    _, bo = _person(api, owner, pid, "approver", "Bo Approver")
    _ok(api(owner, "PUT", f"{base}/approval-rules/production", {"approvals": 2}))
    fix = _fix(api, owner, pid)
    assert _ok(_approve(api, ada, pid, fix))["state"] == "waiting"
    comment = {"version_hash": fix["version_hash"], "comment": "smaller, please"}
    _ok(api(bo, "POST", f"{base}/fixes/{fix['id']}/changes", comment))
    assert _approve(api, ada, pid, fix)[1]["code"] == "changes_asked"
    after = _ok(_approve(api, bo, pid, fix))  # Ada's approval ended when changes were asked
    assert (after["state"], after["note"]) == ("waiting", "1 of 2 approvals")


def test_A_07_an_old_scan_is_not_a_fresh_one(api):
    _, owner = api.user("Olga Owner")
    pid = api.project(owner)
    base = f"/v1/projects/{pid}"
    _, ada = _person(api, owner, pid, "approver", "Ada Approver")
    rule = {"approvals": 1, "fresh_scan": True}
    _ok(api(owner, "PUT", f"{base}/approval-rules/production", rule))
    _scan(api, owner, pid, [], whole=True, at=datetime.now(UTC) - timedelta(days=3))
    fix = _fix(api, owner, pid)
    assert _approve(api, ada, pid, fix)[1]["code"] == "no_fresh_scan"
    _scan(api, owner, pid, [], whole=True, at=datetime.now(UTC))
    assert _ok(_approve(api, ada, pid, fix))["state"] == "approved"


def test_A_07_secrets_and_account_numbers_are_not_kept(api):
    _, owner = api.user("Olga Owner")
    pid = api.project(owner)
    base = f"/v1/projects/{pid}"
    _, ada = _person(api, owner, pid, "approver", "Ada Approver")
    fix = _fix(api, owner, pid)
    key, number = "AKIA" + "Q7XKZ2MD" * 2, "4" * 6 + "8" * 6  # made up, built from parts
    comment = {"version_hash": fix["version_hash"], "comment": f"use {key} of account {number}"}
    _ok(api(ada, "POST", f"{base}/fixes/{fix['id']}/changes", comment))
    kept = api.sql("SELECT changes_comment FROM fixes WHERE id = %s", (fix["id"],))[0]
    assert key not in kept["changes_comment"], "the key was stored"
    assert number not in kept["changes_comment"], "the account number was stored"


def test_A_07_the_money_limit_counts_the_new_request(api, monkeypatch, tmp_path):
    price = {"input_usd_per_1k": "1", "output_usd_per_1k": "1"}
    limits = {"limits": {"usd_per_day": "0.000001"}, "prices": {"fake-model": price}}
    settings = tmp_path / "ai.json"
    settings.write_text(json.dumps(limits), encoding="utf-8")
    monkeypatch.setenv("CSX_AI_SETTINGS", str(settings))
    monkeypatch.setenv("CSX_AI_MODEL", "fake-model")  # nothing is asked: no AI worker runs
    _, owner = api.user("Olga Owner")
    pid = api.project(owner)
    got = _ok(api(owner, "POST", f"/v1/projects/{pid}/ai/tasks/daily-summary", {}))
    assert got["ai"]["state"] == "facts", got["ai"]
    assert got["ai"]["reason"].startswith("the money limit of the project")


def test_A_07_money_without_a_price_or_a_whole_day_is_at_least(api):
    _, owner = api.user("Olga Owner")
    pid = api.project(owner)
    base = f"/v1/projects/{pid}"
    yesterday = datetime.now(UTC).replace(hour=10, minute=0, second=0) - timedelta(days=1)
    for days in (1, 0):  # one of the servers has a size that has no price
        for minutes in (0, 30, 60):
            _scan(api, owner, pid, [], at=yesterday - timedelta(days=days, minutes=-minutes))
    day = yesterday.date().isoformat()
    before = (yesterday - timedelta(days=1)).date().isoformat()
    why = f"{base}/money/why?from={day}&to={day}&against={before}&until={before}"
    got = api(owner, "GET", why)
    assert got[0] == 200 and got[1]["at_least"] is True, got
    shown = _ok(api(owner, "GET", f"{base}/money"))["days"]["days"]
    assert [d["at_least"] for d in shown] == [True, True], shown


def test_A_07_an_expired_token_and_a_large_body_without_a_length(api):
    uid, token = api.user("Olga Owner")
    assert api(token, "GET", "/v1/me")[0] == 200
    sent = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def pieces():  # no length is declared, so only counting while reading can stop it
        yield b'{"name": "'
        for _ in range(20):
            yield b"x" * 100_000
        yield b'"}'

    got = api.client.post("/v1/projects", content=pieces(), headers=sent)
    assert got.status_code == 413, got.text

    api.sql(
        "UPDATE api_tokens SET expires_at = now() - interval '1 hour' WHERE user_id = %s", (uid,)
    )
    assert api(token, "GET", "/v1/me")[0] == 401


def test_A_07_a_program_finds_every_mistake(api):
    sys.path.insert(0, str(ROOT / "tools"))
    import mutate

    wanted = mutate.mutations()
    assert len(wanted) >= 25
    areas = {m["area"] for m in wanted}
    assert areas == {"rights", "rls", "limits", "approvals", "secrets", "money"}
    for m in wanted:  # the list still fits the code
        assert (ROOT / m["file"]).read_text(encoding="utf-8").count(m["before"]) == 1, m["id"]
    table = mutate.LIST.read_text(encoding="utf-8").split(mutate.START)[1].split(mutate.END)[0]
    rows = [line for line in table.splitlines() if line.startswith("| M")]
    assert [row.split("|")[1].strip() for row in rows] == [m["id"] for m in wanted]
    assert all("| caught by test_" in row for row in rows), table
    assert api(None, "GET", "/v1/projects")[0] == 401  # the unchanged product asks who it is
    again = mutate.check(["M02", "M09", "M14"])  # three of them, really run again
    assert [again[i].split(" by ")[0] for i in ("M02", "M09", "M14")] == ["caught"] * 3, again


def _at_once(*calls):
    """Start all at the same moment. Returns their answers in the same order."""
    start = threading.Barrier(len(calls))

    def run(call):
        start.wait(10)
        return call()

    with ThreadPoolExecutor(len(calls)) as pool:
        return list(pool.map(run, calls))


def test_A_08_at_the_same_moment_there_is_one_right_result(api, monkeypatch):
    monkeypatch.setenv("CSX_AI_MODEL", "fake-model")  # nothing is asked: no AI worker runs
    owner_id, owner = api.user("Olga Owner")
    pid = api.project(owner, "shop")
    base = f"/v1/projects/{pid}"
    _, ada = _person(api, owner, pid, "approver", "Ada Approver")
    _, bo = _person(api, owner, pid, "approver", "Bo Approver")
    job = _ok(api(owner, "POST", f"{base}/checks", {"old_files": OLD, "new_files": NEW}), 202)
    api.work()

    def register(resource, link=""):
        body = {"job_id": job["id"], "resource": resource, "change_kind": "note", "pr_url": link}
        body |= {"before_hash": bundle_hash(OLD), "after_hash": bundle_hash(NEW)}
        return api(owner, "POST", f"{base}/fixes", body)

    def state_of(fix):
        return _ok(api(owner, "GET", f"{base}/fixes/{fix['id']}"))

    # Two approvals of a rule that needs two, and one of the two people sends it twice.
    _ok(api(owner, "PUT", f"{base}/approval-rules/production", {"approvals": 2}))
    for n in range(50):
        fix = _ok(register(f"aws_vpc.two_{n}"))
        codes = [
            a[0] for a in _at_once(*[partial(_approve, api, t, pid, fix) for t in (ada, bo, ada)])
        ]
        assert sorted(codes) == [200, 200, 409], (n, codes)
        assert state_of(fix)["state"] == "approved", n
        counted = api.sql("SELECT user_id FROM fix_approvals WHERE fix_id = %s", (fix["id"],))
        assert len(counted) == len({r["user_id"] for r in counted}) == 2, (n, counted)

    # Two new versions of the fix of one resource: one waits, the other is replaced.
    for n in range(50):
        resource = f"aws_vpc.new_{n}"
        links = [f"https://github.com/shop/infra/pull/{n * 2 + i}" for i in (1, 2)]
        codes = [a[0] for a in _at_once(*[partial(register, resource, u) for u in links])]
        assert codes == [201, 201], (n, codes)
        rows = api.sql(
            "SELECT state FROM fixes WHERE project_id = %s AND resource = %s", (pid, resource)
        )
        assert sorted(r["state"] for r in rows) == ["replaced", "waiting"], (n, rows)

    # Two people use one invitation: one of them becomes a member.
    for n in range(50):
        code = _ok(api(owner, "POST", f"{base}/invitations", {"role": "viewer"}), 201)["code"]
        guests = [api.user(f"Guest {n} {i}") for i in (1, 2)]
        got = _at_once(
            *[partial(api, t, "POST", "/v1/invitations/accept", {"code": code}) for _, t in guests]
        )
        assert sorted(a[0] for a in got) == [200, 404], (n, got)
        joined = api.sql(
            "SELECT count(*) AS n FROM members WHERE project_id = %s AND user_id = ANY(%s::uuid[])",
            (pid, [uid for uid, _ in guests]),
        )
        assert joined[0]["n"] == 1, n

    # A limit of one AI request a day: two at once give exactly one.
    for n in range(50):
        other = api.project(owner, f"ai{n}")
        limit = {"task": "*", "requests_per_day": 1}
        _ok(api(owner, "PUT", f"/v1/projects/{other}/ai/limits", limit))
        url = f"/v1/projects/{other}/ai/tasks/daily-summary"
        got = _at_once(*[partial(api, owner, "POST", url, {})] * 2)
        assert sorted(a[1]["ai"]["state"] for a in got) == ["facts", "waiting"], (n, got)

    # Somebody is taken out of the team that lets them approve, while they approve.
    _ok(api(owner, "PUT", f"{base}/approval-rules/production", {"approvals": 1}))
    oid = _ok(api(owner, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    team = _ok(api(owner, "POST", f"/v1/organisations/{oid}/teams", {"name": "Ops"}), 201)["id"]
    _ok(api(owner, "PUT", f"{base}/teams/{team}", {"role": "approver"}))
    tina_id, tina = api.user("Tina Team")
    member = f"/v1/organisations/{oid}/teams/{team}/members/{tina_id}"
    seen = set()
    for n in range(50):
        _ok(api(owner, "PUT", member))
        fix = _ok(register(f"aws_vpc.team_{n}"))
        approve = partial(_approve, api, tina, pid, fix)
        leave = partial(api, owner, "DELETE", member)
        if n % 2:  # give each side a head start half of the time
            decided, left = _at_once(approve, leave)
        else:
            left, decided = _at_once(leave, approve)
        assert left[0] == 204, (n, left)
        assert decided[0] in (200, 403, 404), (n, decided)
        after = state_of(fix)["state"]
        assert after == ("expired" if decided[0] == 200 else "waiting"), (n, decided[0], after)
        seen.add(decided[0] == 200)
    assert seen  # which side came first is chance; each order is right


class _SlowSearch(tools.Fake):
    """Another tool whose search shows a new ticket only 30 seconds later."""

    def __init__(self, clock):
        self.clock = clock
        super().__init__()

    def answer(self, method, path, raw):
        status, body = super().answer(method, path, raw)
        if method == "POST" and status == 201 and "comment" not in path:
            self.issues[-1]["made_at"] = self.clock()
        shown = [i for i in self.issues if self.clock() - i.get("made_at", 0) >= 30]
        if "/search?" in path:
            return 200, {"issues": [i for i in body["issues"] if i in shown]}
        if "/issues?labels=" in path:
            return 200, [i for i in body if i in shown]
        return status, body


class _Ended(BaseException):
    """The sender program is ended in the middle of its work."""


@pytest.mark.parametrize("kind", ["jira", "github_issues"])
@pytest.mark.parametrize("when", ["after", "before"])
def test_A_09_a_crash_never_makes_a_second_ticket(api, monkeypatch, kind, when):
    monkeypatch.setenv("CSX_SENDER_ALLOW_LOCAL", "1")
    ahead = [0.0]
    monkeypatch.setattr(delivery, "utc_now", lambda: utc_now() + timedelta(seconds=ahead[0]))
    tool = _SlowSearch(lambda: ahead[0])
    _, owner = api.user("Owner")
    pid = api.project(owner)
    settings = (
        {"base_url": tool.url, "project_key": "OPS"}
        if kind == "jira"
        else {"repository": "acme/infra", "api_url": tool.url}
    )
    made = tools._connect(api, monkeypatch, owner, pid, kind, settings, "a@b.test:token")
    ticket = connectors.Jira if kind == "jira" else connectors.GitHubIssues
    real, crashes = ticket.create, [1]

    def create(self, label, lines):
        if when == "before" and crashes:
            crashes.pop()
            raise _Ended
        answer = real(self, label, lines)
        if crashes:
            crashes.pop()
            raise _Ended  # the ticket is made, and nothing of it is saved
        return answer

    monkeypatch.setattr(ticket, "create", create)
    _scan(api, owner, pid, [_finding()])
    with pytest.raises(_Ended):
        tools._send(api)
    resume = f"/v1/projects/{pid}/connections/{made['id']}/resume"
    saved = "SELECT external_id FROM connection_tickets WHERE connection_id = %s"
    for seconds in (1, 5, 10, 20, 29, 45, 120, 700, 800):
        ahead[0] = seconds
        _ok(api(owner, "POST", resume))  # a person who wants it now does not make a second one
        tools._send(api)
        assert len(tool.issues) <= 1, seconds
    tool.server.shutdown()
    assert len(tool.issues) == 1
    assert len(api.sql(saved, (made["id"],))) == 1


MAIN = "10c0cef5f2dabe5559b5b4814dcbee8e1ed021fc"
# Run by the code of `main`, with its own API and worker, to fill its own database.
_FILL = """
import json, sys, uuid
from fastapi.testclient import TestClient
from cloudspartanx.code_bundle import bundle_hash
from cloudspartanx_api.admin import create_user
from cloudspartanx_api.app import create_app
from cloudspartanx_api.config import Settings
from cloudspartanx_api.db import connect
from cloudspartanx_api.worker import claim_next_job, process_job

owner_url, given = sys.argv[1], json.load(open(sys.argv[2], encoding="utf-8"))
def role(name):
    word = uuid.uuid4().hex
    with connect(owner_url, autocommit=True) as conn:
        conn.execute(f"ALTER ROLE {name} WITH LOGIN PASSWORD '{word}'")
    return f"postgresql://{name}:{word}@{owner_url.split('@', 1)[1]}"
client = TestClient(create_app(Settings(database_url=role("csx_api"))))
def call(token, method, path, body=None):
    head = {"Authorization": f"Bearer {token}"}
    got = client.request(method, path, json=body, headers=head)
    assert got.status_code < 300, (method, path, got.status_code, got.text)
    return got.json() if got.content else None
owner_id, owner = create_user(owner_url, "Olga Owner")
ada_id, ada = create_user(owner_url, "Ada Approver")
pid = call(owner, "POST", "/v1/projects", {"name": "shop"})["id"]
base = f"/v1/projects/{pid}"
member = {"user_id": str(ada_id), "role": "approver"}
call(owner, "PUT", f"{base}/members/{ada_id}", member)
call(owner, "POST", f"{base}/snapshots", given["snapshot"])
finding = call(owner, "GET", f"{base}/findings")["items"][0]["id"]
files = {"old_files": given["old"], "new_files": given["new"]}
job = call(owner, "POST", f"{base}/checks", files)["id"]
worker = role("csx_worker")
while (waiting := claim_next_job(worker)) is not None:
    process_job(worker, waiting)
body = {"job_id": job, "resource": "aws_vpc.a", "change_kind": "note", "finding_id": finding}
body |= {"before_hash": bundle_hash(given["old"]), "after_hash": bundle_hash(given["new"])}
fix = call(owner, "POST", f"{base}/fixes", body)
yes = {"version_hash": fix["version_hash"], "decision": "approved", "reason": "looks right"}
call(ada, "POST", f"{base}/fixes/{fix['id']}/decision", yes)
print(json.dumps({"owner": owner, "ada": ada, "pid": pid, "fix": fix["id"]}))
"""


_FILL_HEAD = """
import sys
from alembic.config import Config
from alembic.script import ScriptDirectory

config = Config(sys.argv[1] + "/cloudspartanx_api/migrations/alembic.ini")
print(ScriptDirectory.from_config(config).get_current_head())
"""


def _command(source, *args):
    env = {**os.environ, "PYTHONPATH": str(source)}
    done = subprocess.run(
        [sys.executable, *args],
        check=False,
        cwd=source,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert done.returncode == 0, done.stderr[-3000:]
    return done.stdout


def _migrate(source, url, *step):
    ini = source / "cloudspartanx_api" / "migrations" / "alembic.ini"
    os.environ["CSX_MIGRATION_DATABASE_URL"] = url
    try:
        _command(source, "-m", "alembic", "-c", str(ini), *step)
    finally:
        del os.environ["CSX_MIGRATION_DATABASE_URL"]


def test_A_10_a_database_of_main_goes_up_down_and_up(api, tmp_path):
    archive = subprocess.run(
        ["git", "archive", "--format=tar", MAIN, "src"], cwd=ROOT, check=True, capture_output=True
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as packed:
        packed.extractall(tmp_path, filter="data")
    old, new = tmp_path / "src", ROOT / "src"
    server = api.owner_url.rsplit("/", 1)[0]
    name = f"csx_upgrade_{uuid.uuid4().hex[:12]}_test"
    url = f"{server}/{name}"
    with psycopg.connect(f"{server}/postgres", autocommit=True) as conn:
        conn.execute(f"CREATE DATABASE {name}")
    try:
        _migrate(old, url, "upgrade", "head")
        head = _command(old, "-c", _FILL_HEAD, str(old)).strip()
        given = {"snapshot": _snapshot([_finding()], whole=True), "old": OLD, "new": NEW}
        (tmp_path / "given.json").write_text(json.dumps(given), encoding="utf-8")
        (tmp_path / "fill.py").write_text(_FILL, encoding="utf-8")
        made = _command(old, str(tmp_path / "fill.py"), url, str(tmp_path / "given.json"))
        made = json.loads(made.splitlines()[-1])

        upgraded = type(api)(url)
        columns = {}
        for row in upgraded.sql(
            "SELECT table_name t, column_name c FROM information_schema.columns "
            "WHERE table_schema = 'public' ORDER BY table_name, ordinal_position"
        ):
            if row["t"] not in ("alembic_version", "rate_limits"):
                columns.setdefault(row["t"], []).append(row["c"])

        def rows():
            out = {}
            for table, names in columns.items():
                listed = ", ".join(names)
                query = f"SELECT to_jsonb(t)::text AS r FROM (SELECT {listed} FROM {table}) t"
                out[table] = sorted(r["r"] for r in upgraded.sql(query))
            return out

        before = rows()
        assert all(before[t] for t in ("fixes", "findings", "audit_events", "api_tokens", "jobs"))
        for step in (("upgrade", "head"), ("downgrade", head), ("upgrade", "head")):
            _migrate(new, url, *step)
            after = rows()
            for table in columns:
                assert after[table] == before[table], (step, table)

        with connect(url) as conn, conn.cursor() as cur:
            assert verify_audit_chain(cur, made["pid"]) and verify_audit_chain(cur, None)
        api = type(api)(url)
        base = f"/v1/projects/{made['pid']}"
        for who in ("owner", "ada"):
            assert api(made[who], "GET", "/v1/me")[0] == 200, who
        fix = _ok(api(made["owner"], "GET", f"{base}/fixes/{made['fix']}"))
        assert fix["state"] == "approved"
        hashes = {"before_hash": bundle_hash(OLD), "after_hash": bundle_hash(NEW)}
        used = _ok(api(made["owner"], "POST", f"{base}/fixes/{made['fix']}/verify", hashes))
        assert used["ok"] is True, used  # an approval of before still counts
    finally:
        with psycopg.connect(f"{server}/postgres", autocommit=True) as conn:
            conn.execute(f"DROP DATABASE {name} WITH (FORCE)")


def test_A_11_no_file_is_refused_and_no_page_forgets_the_token(api, site):
    # The first cause: the web server of the tests let only 5 connections wait. A refused file
    # makes the website load the whole page again, and then the typed token is gone.
    server = _Server(("127.0.0.1", 0), _Pages)  # busy: it takes nothing yet
    waiting = []
    try:
        for _ in range(40):
            waiting.append(socket.create_connection(server.server_address, timeout=2))
    finally:
        for one in waiting:
            one.close()
        server.server_close()
    assert len(waiting) == 40

    # The second cause: the build started one worker for every processor and ran out of memory.
    asked = "import('./next.config.mjs').then(c => console.log(c.default.experimental?.cpus))"
    node = subprocess.run(
        [shutil.which("node"), "-e", asked],
        cwd=ROOT / "web",
        check=True,
        capture_output=True,
        text=True,
    )
    assert node.stdout.strip() == "4"

    _, owner = api.user("Olive Owner")
    api.project(owner)
    page = site()
    _enter(page, owner)
    loads = []
    page.on("request", lambda r: loads.append(r.url) if r.resource_type == "document" else None)
    for name in PAGES:
        api.sql("DELETE FROM rate_limits")  # as if a minute passed
        _open(page, name)
    assert loads == []  # no page was loaded whole, so nobody was signed out
    assert page.get_by_label("API token").count() == 0


def test_A_11_names_are_found_without_asking_about_every_project(api):
    """The pages of the website took longer with every run, until the browser gave up."""
    mia_id, mia = api.user("Mia Owner")
    pid = api.project(mia, "shop")
    oid = _ok(api(mia, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    vic_id, vic = api.user("Vic Viewer")
    bo_id, _bo = api.user("Bo Blocked")
    for who in (vic_id, bo_id):
        body = {"user_id": who, "role": "viewer"}
        _ok(api(mia, "PUT", f"/v1/projects/{pid}/members/{who}", body))
    tina_id, tina = api.user("Tina Team")
    team = _ok(api(mia, "POST", f"/v1/organisations/{oid}/teams", {"name": "Ops"}), 201)["id"]
    _ok(api(mia, "PUT", f"/v1/projects/{pid}/teams/{team}", {"role": "approver"}))
    _ok(api(mia, "PUT", f"/v1/organisations/{oid}/teams/{team}/members/{tina_id}"))
    api.sql(
        "INSERT INTO organisation_blocked (organisation_id, user_id) VALUES (%s, %s)", (oid, bo_id)
    )
    sid, stranger = api.user("Sam Stranger")
    for n in range(20):
        api.project(stranger, f"other{n}")

    def seen_by(user_id):
        """The people this person sees, and how often the database looked up a role for that."""
        with psycopg.connect(api.owner_url) as conn, conn.cursor() as cur:
            cur.execute("SET track_functions = 'all'")
            cur.execute("SELECT set_config('app.user_id', %s, true)", (user_id,))
            cur.execute("SET LOCAL ROLE csx_api")
            cur.execute("SELECT id FROM users")
            people = {str(r[0]) for r in cur.fetchall()}
            cur.execute("RESET ROLE")
            cur.execute(
                "SELECT coalesce(sum(calls), 0) FROM pg_stat_xact_user_functions "
                "WHERE funcname = 'csx_roles_raw'"
            )
            looked = cur.fetchone()[0]
            cur.execute("SELECT count(*) FROM users")
            return people, looked, cur.fetchone()[0]

    together = {mia_id, vic_id, tina_id}
    for asks, sees in (
        (vic_id, together),
        (tina_id, together),
        (mia_id, together | {bo_id}),  # who runs the organisation also sees who is blocked
        (sid, {sid}),
        (bo_id, {bo_id}),
    ):
        people, looked, everybody = seen_by(asks)
        assert people == sees, asks
        # one or two projects of one's own: a few looks for each person, however many projects
        projects = 20 if asks == sid else 1
        assert looked <= 2 * projects * everybody + 10, (asks, looked, everybody)


def _story():
    """The command blocks of the story in the guide, as lists of lines."""
    guide = (ROOT / "docs" / "USER_GUIDE.md").read_text(encoding="utf-8")
    title = "## One story: from the first start to Trusted"
    assert title in guide, "the guide has no story"
    part = guide.split(title, 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"```powershell\n(.*?)```", part, re.DOTALL)
    return [[x.strip() for x in b.splitlines() if x.strip()[:1] not in ("", "#")] for b in blocks]


def _words(line):
    words = shlex.split(line)
    assert words[0] in ("python", "cloudspartanx"), f"the story has an unknown command: {line}"
    program = sys.executable
    if words[0] == "cloudspartanx":
        program = shutil.which("cloudspartanx", path=os.path.dirname(sys.executable))
        program = program or shutil.which("cloudspartanx")
    return [program, *words[1:]]


def _free(port):
    with socket.socket() as sock:
        return sock.connect_ex(("127.0.0.1", port)) != 0


def test_A_12_the_story_of_the_guide_runs_word_by_word(tmp_path, csx, monkeypatch):
    (start, *rest), *blocks = _story()
    assert start == "python tools/try_locally.py" and not rest
    assert _free(8000), "the story needs port 8000: stop the program that uses it"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "CSX_"))}
    env |= {"AWS_CONFIG_FILE": str(tmp_path / "none"), "AWS_EC2_METADATA_DISABLED": "true"}
    env |= {"AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "none"), "PYTHONUNBUFFERED": "1"}
    group = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    first = subprocess.Popen(
        _words(start),
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=group,
    )
    guard = threading.Timer(900, first.kill)
    guard.start()
    said = {}
    try:
        shown = []
        for line in first.stdout:
            shown.append(line)
            if found := re.match(r"(API token|Project): (\S+)", line):
                said["token" if found[1] == "API token" else "project"] = found[2]
            if line.startswith("Ready."):
                break
        assert set(said) == {"token", "project"}, "".join(shown)
        outputs = []
        for line in [x for block in blocks for x in block]:
            line = re.sub(r"<(\w+)>", lambda m: said[m[1]], line)
            if found := re.fullmatch(r'\$env:(\w+) = "(.*)"', line):
                env[found[1]] = found[2]
                continue
            done = subprocess.run(
                _words(line),
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=400,
                check=False,
            )
            out = done.stdout + done.stderr
            assert done.returncode == 0, f"{line}\n{out}"
            outputs.append((line, out))
            if found := re.search(r"Open problem (\S+)\s+\S+\s+SSH_OPEN_TO_INTERNET", out):
                said["finding"] = found[1]
            if found := re.search(r"Waiting for approval: (\S+)\s+.*version (\w+)", out):
                said["fix"], said["version"] = found[1], found[2]
        uploads = [out for line, out in outputs if " upload " in line]
        assert len(uploads) == 2, outputs
        assert "SSH_OPEN_TO_INTERNET" in uploads[0] and "SSH_OPEN_TO_INTERNET" not in uploads[1]
        verify = next(out for line, out in outputs if " approval verify " in line)
        assert "Yes: this exact code is approved" in verify
        last_line, last = outputs[-1]
        assert " approval list " in last_line
        trusted = rf"{said['fix']}\s+trusted\s+aws_security_group_rule\.app_ssh_public"
        assert re.search(trusted, last)
        # The product that the story started says the same to a command from outside it.
        monkeypatch.setenv("CSX_API_URL", env["CSX_API_URL"])
        monkeypatch.setenv("CSX_API_TOKEN", env["CSX_API_TOKEN"])
        code, text = csx("approval", "list", "--project", said["project"])
        assert code == 0 and re.search(trusted, text), text
    finally:
        # Ctrl+C in the first window stops the product.
        first.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
        try:
            first.wait(timeout=60)
        finally:
            first.kill()
            guard.cancel()
    assert _free(8000), "the product still runs after Ctrl+C"


def test_A_12_each_error_of_the_new_commands_says_what_to_do(csx, tmp_path, capsys, monkeypatch):
    (tmp_path / "bad.json").write_text("not json", encoding="utf-8")
    (tmp_path / "empty.json").write_text("{}", encoding="utf-8")
    sarif = (
        "Next: give a SARIF 2.1.0 or Security Hub file that exists: findings import FILE --data DIR"
    )
    scan = "Next: make a snapshot with `cloudspartanx scan --snapshot-out FILE` and give that file"
    evals = "Next: give two result files that `cloudspartanx eval --model` wrote"
    for words, next_step in (
        (("findings", "import", "none.sarif", "--data", "d"), sarif),
        (("findings", "import", "bad.json", "--data", "d"), sarif),
        (("findings", "import", "empty.json", "--data", "d"), sarif),
        (("findings", "export"), sarif),
        (("export-data", "--snapshot", "none.json", "--out", "o"), scan),
        (("export-data", "--snapshot", "bad.json", "--out", "o"), scan),
        (("eval", "compare", "none.json", "none.json"), evals),
        (("eval", "compare", "empty.json", "empty.json"), evals),
        (("eval",), "Next: add --model, for example --model ollama:llama3"),
        (("ai", "search"), "Next: give a question in quotes, or --measure evals/search.json"),
        (("ai", "search", "--measure", "none.json"), "Next: give a question in quotes"),
    ):
        code, text = csx(*words)
        assert code in (2, 3) and "Error: " in text, (words, text)
        assert next_step in text, (words, text)
    assert not (tmp_path / "d" / "external-findings.json").exists()

    # `watch --project` asks the server for wishes. Here no server listens.
    monkeypatch.setenv("CSX_API_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("CSX_API_TOKEN", "csx_" + "x" * 20)
    wished = _scan_wish("00000000-0000-0000-0000-000000000000")
    capsys.readouterr()
    assert wished() is None
    said = capsys.readouterr().err
    assert "Cannot ask for scan wishes: " in said, said
    assert "Next: check CSX_API_URL and CSX_API_TOKEN. The watch goes on." in said, said


def test_A_12_each_error_of_the_website_says_what_to_do(api, site):
    _, token = api.user("Erin Errors")
    api.project(token, "shop")
    page = site()
    _enter(page, token)
    cors = {"Access-Control-Allow-Origin": "*"}

    def answers(status, detail):
        body = json.dumps({"detail": detail})
        return lambda route: route.fulfill(
            status=status, headers=cors, body=body, content_type="application/json"
        )

    for route, said in (
        (
            lambda r: r.abort(),
            "The API does not answer. Check that it runs and that CSX_CORS_ORIGINS holds the "
            "address of this website.",
        ),
        (
            answers(403, "Forbidden"),
            "This does not exist, or your role may not see or do it. Choose another project, or "
            "ask an Administrator of the project.",
        ),
        (
            answers(409, "Somebody else changed it"),
            "Somebody else changed it. Reload the page and try again.",
        ),
        (
            answers(422, "the name is too long"),
            "the name is too long. Correct what you entered and try again.",
        ),
        (
            answers(500, "Internal error"),
            "Internal error. Try again. If it happens again, tell the person who runs the server.",
        ),
        (answers(429, "slow down"), "Too many requests. Wait a minute, then try again."),
        (
            lambda r: r.fulfill(status=200, headers=cors, body="{}"),
            "Reload the page. If it happens again, update the website and the API to the same "
            "version.",
        ),
    ):
        page.route("**/v1/projects/*/findings*", route)
        _open(page, "Findings")
        page.get_by_role("alert").get_by_text(said).wait_for()
        assert page.get_by_role("navigation", name="Project pages").is_visible()
        page.unroute("**/v1/projects/*/findings*")
        _open(page, "Dashboard")
    assert page.get_by_role("alert").get_by_text("This did not work").count() == 0
    page.problems.clear()  # the refusals above are meant


def test_A_01_a_name_is_never_blank_or_made_to_mislead(api):
    """A name that shows as nothing, or turns the text around, cannot be told from another one."""
    _, owner = api.user("Nora Names")
    api.project(owner, "p")
    oid = _ok(api(owner, "GET", "/v1/projects"))["items"][0]["organisation_id"]
    team = _ok(api(owner, "POST", f"/v1/organisations/{oid}/teams", {"name": "Ops"}), 201)["id"]
    asks = (
        ("POST", "/v1/organisations"),
        ("PATCH", f"/v1/organisations/{oid}"),
        ("POST", f"/v1/organisations/{oid}/teams"),
        ("PATCH", f"/v1/organisations/{oid}/teams/{team}"),
    )
    for name in ("   ", "line\nbreak", "\x1b[31mred", "ad\u202emin", "\u200b"):
        for method, path in asks:
            code, answer = api(owner, method, path, {"name": name})
            assert code == 422, (name, method, path, code, answer)
    for name in ("Müller & Söhne", "<b>x</b>", "क्\u200dष team"):
        made = _ok(api(owner, "POST", f"/v1/organisations/{oid}/teams", {"name": name}), 201)
        assert made["name"] == name
    listed = _ok(api(owner, "GET", f"/v1/organisations/{oid}/teams"))["items"]
    assert sorted(t["name"] for t in listed) == sorted(
        ["Ops", "Müller & Söhne", "<b>x</b>", "क्\u200dष team"]
    )


def test_A_12_upload_shows_cloud_names_as_plain_text(api, capsys):
    """A name from the cloud is data: it must not move the cursor or change colours."""
    _, owner = api.user("Uma Upload")
    pid = api.project(owner)
    odd = _finding() | {"resource_key": f"{PREFIX}ec2:volume:vol\x1b[2J\nOpen problem 2"}
    _scan(api, owner, pid, [odd])

    class Client:  # what the command uses, answered by the real API
        def call(self, method, path):
            return _ok(api(owner, method, f"/v1/projects/{pid}{path}"))

    _print_open_problems(Client())
    said = capsys.readouterr().out
    assert said.endswith("SSH_OPEN_TO_INTERNET  ec2:volume:vol?[2J?Open problem 2\n"), repr(said)
    assert "\x1b" not in said and said.count("\n") == 1
