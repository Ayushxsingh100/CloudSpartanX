"""Second day, phase G: ready for version 1.0. No real cloud and no account are used."""

import io
import json
import re
import shlex
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _commands(text):
    """The numbered commands at the end of `start`."""
    return re.findall(r"(?m)^  [123]\. (.+)$", text)


def test_G_01_start_asks_at_most_five_questions_and_shows_three_commands(
    csx, monkeypatch, tmp_path
):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.delenv(name)  # no account

    def start(*answers):
        monkeypatch.setattr("sys.stdin", io.StringIO("".join(f"{a}\n" for a in answers)))
        before = sorted(p.as_posix() for p in tmp_path.rglob("*"))
        code, text = csx("start")
        assert code == 0, text
        assert sorted(p.as_posix() for p in tmp_path.rglob("*")) == before  # changes nothing
        assert 1 <= len(re.findall(r"(?m)^Question \d", text)) <= 5, text
        assert len(_commands(text)) == 3, text
        return _commands(text)

    (tmp_path / "my code").mkdir()
    # Someone who only looks, someone with code, someone with an Azure and a Google account.
    looking = start("none", "", "terminal")
    coding = start("aws", "no", "my code", "terminal")
    azure = start("azure", "yes", "", "website")
    google = start("gcp", "yes", "", "terminal")
    assert any('"my code"' in c for c in coding), coding
    assert azure[0].startswith("cloudspartanx azure connect template")
    assert "--subscription" in azure[1] and "scan --azure" in azure[2]
    assert "gcp connect template" in google[0] and "--project" in google[1]
    assert "my code" not in " ".join(looking) and looking != coding != azure != google
    # Nothing typed at all, and a word that is no answer: it still ends with commands.
    assert start() == looking
    assert start("what?", "what?", "what?") == looking
    # The three commands for a person who only looks really run, in the folder of the repository.
    shutil.copytree(ROOT / "demo" / "terraform", tmp_path / "demo" / "terraform")
    for command in looking:
        words = shlex.split(command)
        assert words[0] == "cloudspartanx", command
        code, text = csx(*words[1:])
        assert code == 0, (command, text)
    # With a website wish the last command starts the product on this computer.
    assert start("none", "", "website")[2] == "python tools/try_locally.py"
    assert (ROOT / "tools" / "try_locally.py").is_file()


def _tab_to(page, name):
    """Move with the Tab key until the button with this name has the keyboard."""
    for _ in range(60):
        page.keyboard.press("Tab")
        if page.evaluate("document.activeElement.textContent.trim()") == name:
            return
    raise AssertionError(f"the keyboard never reaches {name!r}")


def test_G_02_a_tour_of_seven_steps_from_the_problem_to_the_proof(site):
    run = json.loads((ROOT / "web" / "data" / "demo-run.json").read_text(encoding="utf-8"))
    page = site(example=True, phone=True)
    tour = page.get_by_role("region", name="Tour")
    tour.get_by_text("Step 1 of 7").wait_for()
    seen = [tour.inner_text()]
    _tab_to(page, "Next in the tour")
    for number in range(2, 8):
        page.keyboard.press("Enter")  # the keyboard stays on the button
        tour.get_by_text(f"Step {number} of 7").wait_for()
        seen.append(tour.inner_text())
        assert page.evaluate("document.documentElement.scrollWidth") <= 390, number
    assert run["finding"]["description"] in seen[0]  # the problem
    assert f"{run['finding']['file']}, line {run['finding']['line']}" in seen[1]
    assert run["tries"][0]["reason"] in seen[2]  # a try that the checker refused
    assert "ingress     = []" in seen[3]  # the change that passed
    assert run["check"]["rules"][0]["rule"] in seen[4]
    assert "a person" in seen[5].lower()
    assert run["second_scan"]["reasons"][1] in seen[6] and "Trusted" in seen[6]  # the proof
    assert len(set(seen)) == 7 and all(len(step) < 900 for step in seen), [len(s) for s in seen]
    page.keyboard.press("Shift+Tab")  # back to "Back in the tour"
    page.keyboard.press("Enter")
    tour.get_by_text("Step 6 of 7").wait_for()

    # Closed for ever: also after the page is loaded again.
    _tab_to(page, "Close the tour")
    page.keyboard.press("Enter")
    tour.wait_for(state="detached")
    page.reload()
    page.get_by_role("button", name="Show the tour").wait_for()
    assert page.get_by_role("region", name="Tour").count() == 0
    # The one thing that the browser keeps says that the tour is closed.
    kept = page.evaluate("""async () => {
        const out = { local: localStorage.length, session: sessionStorage.length,
                      cookie: document.cookie, rows: [] };
        for (const { name } of await indexedDB.databases()) {
            const db = await new Promise((done) => {
                indexedDB.open(name).onsuccess = (e) => done(e.target.result); });
            for (const store of db.objectStoreNames) {
                const values = await new Promise((done) => {
                    db.transaction(store).objectStore(store).getAll().onsuccess =
                        (e) => done(e.target.result); });
                out.rows.push([name, store, values]);
            }
            db.close();
        }
        return out;
    }""")
    assert kept == {
        "local": 0,
        "session": 0,
        "cookie": "",
        "rows": [["csx-tour", "state", ["closed"]]],
    }
    # A person who wants it again gets it from the first step.
    page.get_by_role("button", name="Show the tour").click()
    page.get_by_role("region", name="Tour").get_by_text("Step 1 of 7").wait_for()


def test_G_03_the_front_page_says_plainly_what_it_does_not_and_what_is_untried(site):
    page = site(example=True, phone=True)
    about = page.get_by_role("region", name="What this product does")
    about.wait_for()
    text = about.inner_text()
    for heading in ("What it does", "What it does not do", "Not tried on real clouds yet"):
        assert about.get_by_role("heading", name=heading, exact=True).count() == 1, heading
    does, rest = text.split("What it does not do")
    does_not, untried = rest.split("Not tried on real clouds yet")
    for word in ("AWS", "Azure", "Google", "read", "Terraform", "Not checked"):
        assert word in does, word
    assert "never changes your cloud" in does_not and "only for AWS" in does_not
    assert "real AWS, Azure or Google Cloud account" in untried and "real AI model" in untried
    # No number stands here, so none stands without a source.
    assert not re.search(r"\d", text), text
    # What the page calls untried, the release list says too.
    release = (ROOT / "docs" / "RELEASE_CHECK.md").read_text(encoding="utf-8")
    rows = [line for line in release.splitlines() if "real AWS account" in line]
    assert rows and all("NOT RUN" in line for line in rows), rows
    link = about.get_by_role("link", name="The release list")
    assert link.get_attribute("href").endswith("/docs/RELEASE_CHECK.md")
    assert page.evaluate("document.documentElement.scrollWidth") <= 390
