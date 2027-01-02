"""Second day, phase G: ready for version 1.0. No real cloud and no account are used."""

import ast
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import tomllib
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


_MAIN = "import sys; from cloudspartanx.cli import main; sys.exit(main(sys.argv[1:]))"


def _readme_commands():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    # Every block of the README is a block of commands, so none stays unrun.
    assert re.findall(r"(?m)^```(\w*)$", text)[::2] == ["powershell"] * (text.count("```") // 2)
    blocks = re.findall(r"```powershell\n(.*?)```", text, re.DOTALL)
    lines = [x.strip() for block in blocks for x in block.splitlines()]
    return text, [x for x in lines if x and not x.startswith("#")]


def _do(words, cwd, env=None, timeout=900):
    done = subprocess.run(
        words,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    assert done.returncode == 0, f"{words}\n{done.stdout[-3000:]}{done.stderr[-3000:]}"
    return done.stdout + done.stderr


def _run_until_ready(words, cwd, env):
    """Start the product as the README says, wait for it, and stop it as Ctrl+C does."""
    group = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    first = subprocess.Popen(
        words,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=group,
    )
    guard = threading.Timer(600, first.kill)
    guard.start()
    try:
        shown = []
        for line in first.stdout:
            shown.append(line)
            if line.startswith("Ready."):
                break
        assert shown and shown[-1].startswith("Ready."), "".join(shown)
    finally:
        first.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
        try:
            first.wait(timeout=60)
        finally:
            first.kill()
            guard.cancel()


def test_G_04_every_command_of_the_new_readme_runs(csx, monkeypatch, tmp_path):
    text, lines = _readme_commands()
    for heading in ("What it is", "Try it in five minutes", "Pictures", "Honest limits"):
        assert f"\n## {heading}\n" in text, heading
    assert "real AWS" in text and "Not checked" in text
    assert "Vanshdeep Srivastava" in text
    pictures = re.findall(r"!\[[^\]]*\]\((docs/images/[\w-]+\.svg)\)", text)
    assert len(pictures) >= 2 and all((ROOT / p).is_file() for p in pictures), pictures

    clone = tmp_path / "CloudSpartanX"
    # GitHub installs for real into a new .venv. Elsewhere pip only checks the command, because
    # this test must not install anything on a person's computer.
    full = os.environ.get("GITHUB_ACTIONS") == "true"
    python = sys.executable
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "CSX_"))}
    env |= {"AWS_CONFIG_FILE": str(tmp_path / "none"), "PYTHONIOENCODING": "utf-8"}
    env |= {"AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "none"), "PYTHONUNBUFFERED": "1"}
    ran = set()
    for line in lines:
        words = shlex.split(line.replace("\\", "/"))
        if words[:2] == ["git", "clone"]:
            assert words[2] == "https://github.com/Ayushxsingh100/CloudSpartanX.git"
            _do(["git", "clone", "--quiet", str(ROOT), str(clone)], tmp_path)
            # The clone has the committed files. The files of this work folder go over them.
            names = _do(["git", "ls-files", "-co", "--exclude-standard"], ROOT).splitlines()
            for name in names:
                if (ROOT / name).is_file():
                    (clone / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(ROOT / name, clone / name)
        elif words == ["cd", "CloudSpartanX"]:
            monkeypatch.chdir(clone)
        elif words[:3] in (["py", "-3.12", "-m"], ["python3.12", "-m", "venv"]):
            make = words if os.name == "nt" else ["python3.12", "-m", "venv", ".venv"]
            _do(make, clone)
        elif words[0].endswith("activate"):
            scripts = clone / ".venv" / ("Scripts" if os.name == "nt" else "bin")
            assert (scripts / ("activate" if os.name != "nt" else "activate.bat")).is_file()
            if full:
                python = str(scripts / ("python.exe" if os.name == "nt" else "python"))
        elif words[:4] == ["python", "-m", "pip", "install"]:
            check = [] if full else ["--dry-run", "--no-deps"]
            _do([python, *words[1:4], *check, *words[4:]], clone, env)
        elif words == ["python", "tools/try_locally.py"]:
            _run_until_ready([python, words[1]], clone, env)
        elif words[0] == "python":
            _do([python, *words[1:]], clone, env)
        elif words[0] == "cloudspartanx":
            monkeypatch.setattr("sys.stdin", io.StringIO("none\n\nterminal\n"))
            code, said = csx(*words[1:])
            assert code == 0, (line, said)
        else:
            raise AssertionError(f"the README has a command that no test runs: {line}")
        ran.add(words[0])
    assert {"git", "cd", "python", "cloudspartanx"} <= ran, ran
    # A command that the text only names exists too: its help opens.
    inline = re.findall(r"`(cloudspartanx [a-z -]+)`", text)
    names = {tuple(w for w in x.split()[1:] if not w.startswith("-"))[:2] for x in inline}
    names |= {("propose",), ("verify",), ("money",), ("cost",)}
    assert len(names) >= 8, names
    for words in sorted(names):
        _do([sys.executable, "-c", _MAIN, *words, "--help"], clone, env)
    # The pictures of the README are what the script makes today.
    for name in pictures:
        made = (clone / name).read_text(encoding="utf-8")
        assert made == (ROOT / name).read_text(encoding="utf-8"), name


def _filled(value, known):
    """An example with its ``$names`` filled in."""
    if isinstance(value, dict):
        return {k: _filled(v, known) for k, v in value.items()}
    if isinstance(value, list):
        return [_filled(v, known) for v in value]
    if isinstance(value, str):
        return re.sub(r"\$([a-z_]+)", lambda m: str(known[m[1]]), value)
    return value


def _picked(answer, path):
    for part in path.split("."):
        answer = answer[int(part)] if part.isdigit() else answer[part]
    return answer


def test_G_05_the_api_text_is_made_from_the_code_and_every_route_has_an_example(
    api, monkeypatch, tmp_path
):
    from cloudspartanx_api.delivery import run_connections
    from cloudspartanx_api.worker import detect

    steps = json.loads((ROOT / "docs" / "api_examples.json").read_text(encoding="utf-8"))
    spec = api.app.openapi()["paths"]
    routes = {f"{m.upper()} {p}" for p, ops in spec.items() for m in ops}
    assert routes == {s["route"] for s in steps}, routes ^ {s["route"] for s in steps}

    # A model is named, so AI runs are queued. No worker asks it: nothing is sent anywhere.
    monkeypatch.setenv("CSX_AI_MODEL", "fake-model")
    known, tokens = {}, {None: None}
    for who in ("owner", "approver", "second", "viewer", "stranger", "newcomer", "leaving", "gone"):
        known[f"{who}_id"], tokens[who] = api.user(who.title())
    before = {
        "work": api.work,
        "fail_job": lambda: api.sql(
            "UPDATE jobs SET status = 'failed' WHERE id = %s", (known["job_id"],)
        ),
        "send": lambda: run_connections(api.role_url("csx_sender")),
        "fail_delivery": lambda: api.sql("UPDATE connection_deliveries SET status = 'failed'"),
        "detect": lambda: detect(api.role_url("csx_worker")),
    }
    wrong = []
    for step in steps:
        for name in step.get("before", []):
            before[name]()
        missing = [n for n in re.findall(r"\$([a-z_]+)", json.dumps(step)) if n not in known]
        if missing:
            wrong.append((step["route"], f"not run, {missing} unknown", ""))
            continue
        method, path = step["route"].split(" ", 1)
        values = known | _filled(step.get("with", {}), known)
        path = re.sub(r"\{(\w+)\}", lambda m, v=values: str(v.get(m[1], "unknown")), path)
        if step.get("query"):
            path += "?" + _filled(step["query"], known)
        status, answer = api(
            tokens[step["as"]],
            method,
            path,
            _filled(step.get("body"), known),
            headers=step.get("headers"),
        )
        if status != step["status"] or not 200 <= status < 300:
            wrong.append((step["route"], status, str(answer)[:200]))
            continue
        for name, where in step.get("save", {}).items():
            try:
                known[name] = _picked(answer, where)
            except (KeyError, IndexError):
                wrong.append((step["route"], f"no {where} in the answer", str(answer)[:200]))
    assert wrong == [], json.dumps(wrong, indent=1)

    # The two documents are what the code says now, and CI asks for it.
    tool = str(ROOT / "tools" / "api_docs.py")
    assert _do([sys.executable, tool, "--check"], ROOT).strip().endswith("as the code says.")
    written = json.loads((ROOT / "docs" / "openapi.json").read_text(encoding="utf-8"))
    assert set(written["paths"]) == set(spec)
    assert written["paths"]["/v1/me"]["get"]["x-examples"][0]["status"] == 200
    text = (ROOT / "docs" / "API.md").read_text(encoding="utf-8")
    assert all(f"`{route}`" in text for route in routes)
    copy = tmp_path / "repo"
    (copy / "docs").mkdir(parents=True)
    for name in ("API.md", "openapi.json", "api_examples.json"):
        shutil.copyfile(ROOT / "docs" / name, copy / "docs" / name)
    stale = copy / "docs" / "openapi.json"
    stale.write_text(stale.read_text("utf-8").replace("/v1/me", "/v1/other", 1), "utf-8")
    done = subprocess.run(
        [sys.executable, tool, "--check", "--root", str(copy)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1 and "openapi.json" in done.stdout, done.stdout + done.stderr
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python tools/api_docs.py --check" in ci


def test_G_06_the_release_check_covers_both_days_in_under_five_minutes(csx):
    # The check starts by itself everything that it needs, also its own database.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "CSX_"))}
    started = time.monotonic()
    said = _do([sys.executable, str(ROOT / "tools" / "release_check.py")], ROOT, env, 600)
    took = time.monotonic() - started
    done = [x[5:] for x in said.splitlines() if x.startswith("ok   ")]
    assert "FAIL" not in said and "NOT RUN" not in said, said
    wanted = (
        "Sign in",
        "Teams",
        "Three clouds",
        "Chat",
        "Connections",
        "Money",
        "Reports",
        "Monitoring",
        "Restore",
    )
    for name in wanted:
        assert [x for x in done if x.startswith(name)], (name, done)
    # The nine steps of the first walk are still there.
    assert len(done) == 9 + len(wanted), done
    assert took < 300, took
    # A command that the walk uses is the real one.
    code, words = csx("guardian", "--checks")
    assert code == 0 and "Azure" in words, words


def _anchor(heading):
    return re.sub(r"[^a-z0-9 -]", "", heading.strip().lower()).replace(" ", "-")


def test_G_07_the_release_list_is_right_for_today(csx):
    page = ROOT / "docs" / "RELEASE_CHECK.md"
    text = page.read_text(encoding="utf-8")
    rows = [x.strip("|").split("|") for x in text.splitlines() if x.startswith("| ")]
    rows = [[c.strip() for c in row] for row in rows[1:] if not row[0].strip().startswith("---")]
    assert len(rows) >= 20, len(rows)
    for what, must, state, proof in rows:
        assert must.startswith(("Yes", "No")), what
        assert state.startswith(("Yes", "NOT RUN", "Open", "Not built")), (what, state)
        # A "Yes" names the file that shows it, and that file is there.
        if state.startswith("Yes"):
            files = re.findall(r"`((?:tools|tests|web|docs)/[\w./-]+)`", proof)
            assert files and all((ROOT / f).exists() for f in files), (what, proof)
    for words in (
        "Azure",
        "Google Cloud",
        "company",
        "Slack",
        "real AI model",
        "second repository",
    ):
        found = [r for r in rows if words in r[0]]
        assert found and any(r[2].startswith("NOT RUN") for r in found), (words, found)
    # What only the owner can do: in order, each with a time and a link to its steps.
    part = text.split("## What only you can do, in this order")[1].split("\n## ")[0]
    items = re.findall(r"(?ms)^(\d+)\. (.+?)(?=^\d+\. |\Z)", part)
    assert [int(n) for n, _ in items] == list(range(1, len(items) + 1)) and len(items) >= 6
    for number, words in items:
        assert re.search(r"about \d+ (minutes|hours?)", words), (number, words)
        links = re.findall(r"\]\(([^)]+)\)", words)
        assert links, (number, words)
        for link in links:
            if link.startswith("https://github.com/Ayushxsingh100/CloudSpartanX/pull/"):
                continue
            name, _, anchor = link.partition("#")
            target = page.parent / name if name else page
            assert target.is_file(), link
            if anchor:
                body = target.read_text(encoding="utf-8")
                heads = [_anchor(h) for h in re.findall(r"(?m)^#+ (.+)$", body)]
                assert anchor in heads, (link, heads)
    # The dates of the prices are the ones the product prints and holds.
    code, said = csx("cost", "--code", ROOT / "demo" / "terraform")
    dated = re.search(r"prices of (\d{4}-\d{2}-\d{2})", said)
    assert code == 0 and dated and dated[1] in text, said
    data = ROOT / "src" / "cloudspartanx" / "data"
    for name in ("azure_prices_eastus", "gcp_prices_us-central1"):
        held = json.loads((data / f"{name}.json").read_text(encoding="utf-8"))["price_date"]
        assert held in text, name


def _git(*words):
    return _do(["git", *words], ROOT)


def _test_names(text):
    return set(re.findall(r"(?m)^\s*(?:async )?def (test_\w+)", text))


def _top_names(code):
    """The names that a file makes at its top. A decorated function is used by its decorator."""
    names = []
    for node in ast.parse(code).body:
        if isinstance(node, ast.Assign):
            names += [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign):
            names.append(getattr(node.target, "id", ""))
        elif not getattr(node, "decorator_list", []):
            names.append(getattr(node, "name", ""))
    return [n for n in names if n and not n.startswith("__")]


def test_G_08_leftovers_are_gone_listed_and_no_test_is_lost(csx, tmp_path):
    listed = (ROOT / "docs" / "day2" / "LEFTOVERS.md").read_text(encoding="utf-8")
    removed = re.findall(r"(?m)^\| `(\.?\w+)` \| `([\w./]+)` \| (.+?) \|$", listed)
    assert len(removed) >= 10, removed
    for name, file, reason in removed:
        word = re.escape(name.lstrip("."))
        left = (ROOT / file).read_text(encoding="utf-8")
        assert not re.search(rf"(?m)^(?:def )?{word}\b|^\.{word}\b", left), (name, file)
        assert len(reason) > 20, (name, reason)
    # No top-level name in the code of the product that nothing else mentions.
    kinds = (".py", ".ts", ".tsx", ".yml", ".toml", ".json", ".sql", ".md")
    held = ("docs/day", "docs/night", "docs/day2", "docs/openapi", "engine/")
    tracked = [f for f in _git("ls-files").splitlines() if f.endswith(kinds)]
    texts = {
        f: (ROOT / f).read_text(encoding="utf-8", errors="replace")
        for f in tracked
        if not f.startswith(held) and (ROOT / f).is_file()
    }
    seen = re.findall(r"[A-Za-z_]\w+", "\n".join(texts.values()))
    counts = {}
    for word in seen:
        counts[word] = counts.get(word, 0) + 1
    alone = []
    for file, text in texts.items():
        if file.startswith("src/") and file.endswith(".py"):
            alone += [(file, n) for n in _top_names(text) if counts.get(n) == 1]
    assert alone == [], alone
    # Every link to a file of this repository leads somewhere. engine/ is not ours to change.
    broken = []
    for file in _git("ls-files", "*.md").splitlines():
        if file.startswith("engine/") or not (ROOT / file).is_file():
            continue
        body = (ROOT / file).read_text(encoding="utf-8", errors="replace")
        body = re.sub(r"(?s)```.*?```|`[^`\n]*`", "", body)
        for link in re.findall(r"\]\(([^)\s#]+)[^)\s]*\)", body):
            outside = re.match(r"(https?|mailto):", link)
            if not outside and not ((ROOT / file).parent / link).exists():
                broken.append((file, link))
    assert broken == [], broken
    # Every test that was there before the cleaning is still there.
    before = _git("grep", "-h", "-E", r"^\s*(async )?def test_", "a59dc78", "--", "tests")
    now = set()
    for file in (ROOT / "tests").rglob("test_*.py"):
        now |= _test_names(file.read_text(encoding="utf-8"))
    lost = _test_names(before) - now
    assert len(_test_names(before)) > 500 and not lost, lost
    # The command whose code lost a leftover still works.
    snap = tmp_path / "snap.json"
    csx("scan", "--fake", "--code", ROOT / "demo" / "terraform", "--snapshot-out", snap)
    code, said = csx("money", "emergency", "--snapshot", snap)
    assert code == 0 and "aws ec2 stop-instances" in said, said


def test_G_09_every_package_has_its_licence_and_every_known_problem_is_named(csx):
    text = (ROOT / "docs" / "PACKAGES.md").read_text(encoding="utf-8")
    rows = re.findall(r"(?m)^\| ([@\w./\[\]-]+) \| ([\w.]+) \| ([^|]+?) \|$", text)
    listed = {name.lower(): (version, licence) for name, version, licence in rows}
    assert all(licence and "UNKNOWN" not in licence for _v, licence in listed.values())
    lock = (ROOT / "requirements-api.lock").read_text(encoding="utf-8")
    locked = re.findall(r"(?m)^([A-Za-z0-9._-]+)==([\w.]+)", lock)
    wrong = [(n, v) for n, v in locked if listed.get(n.lower(), ("",))[0] != v]
    assert len(locked) > 20 and not wrong, wrong
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    pinned = [x for group in project["optional-dependencies"].values() for x in group]
    for spec in pinned:
        name, version = spec.split("==")
        name = name.split("[")[0].lower()
        assert listed.get(name, ("",))[0] == version, spec
    web = json.loads((ROOT / "web" / "package.json").read_text(encoding="utf-8"))
    held = json.loads((ROOT / "web" / "package-lock.json").read_text(encoding="utf-8"))
    for name in {**web["dependencies"], **web["devDependencies"]}:
        version = held["packages"][f"node_modules/{name}"]["version"]
        assert listed.get(name, ("",))[0] == version, (name, version)
    # What only the tests and the checks use is listed too.
    for name in ("pytest", "httpx", "playwright", "pixeltable-pgserver", "pip-audit"):
        assert name in listed, name
    known = text.split("## Known problems")[1].split("\n## ")[0]
    for words in ("pip-audit", "npm audit", "2 January 2027", "PYSEC-", "pip 25.0.1"):
        assert words in known, words
    # Ward is credited everywhere that its parts are, and the rules it helped with still work.
    ward = (ROOT / "third_party" / "ward" / "README.md").read_text(encoding="utf-8")
    files = re.findall(r"`(src/cloudspartanx/\w+\.py)`", ward)
    for name in ("NOTICE", "README.md", "docs/PACKAGES.md", *files):
        assert "Vanshdeep Srivastava" in (ROOT / name).read_text(encoding="utf-8"), name
    code, said = csx("guard", "explain", "--rule", "No database may be public")
    assert code == 0 and "It checks this" in said, said
