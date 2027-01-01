"""Second day, phase A: a second look at the first day."""

import json
from datetime import UTC, datetime
from pathlib import Path

from test_day_25 import (
    NEW,
    OLD,
    _enter,
    _finding,
    _fix,
    _member,
    _ok,
    _open,
    _scan,
    _settled,
    _sign_in_again,
    _text,
)

ROOT = Path(__file__).resolve().parents[2]
NOBODY = "00000000-0000-0000-0000-000000000000"
OPEN = ("GET /healthz", "GET /readyz", "POST /v1/hooks/github/{connection_id}")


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

    # An emergency that nobody checked for a day is shown to every owner, and to no viewer.
    fix = _fix(api, olga, pid)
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
