"""Second day, phase A: a second look at the first day."""

from test_day_25 import _enter, _member, _ok, _open, _settled, _sign_in_again, _text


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
