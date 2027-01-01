"""Helpers of the day run: real commands, a real API with PostgreSQL, a real browser."""

import functools
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def csx(capsys, monkeypatch, tmp_path):
    """Run a command like a user: ``code, text = csx("scan", "--fake")``."""
    from cloudspartanx.cli import main

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("CSX_ACCOUNT_HASH_KEY", "acceptance-tests")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.chdir(tmp_path)

    def call(*args):
        capsys.readouterr()
        code = main([str(a) for a in args])
        out = capsys.readouterr()
        return code, out.out + out.err

    return call


class Api:
    """The real API with the database role of the API, so row level security counts."""

    def __init__(self, owner_url):
        from fastapi.testclient import TestClient

        from cloudspartanx_api.app import create_app
        from cloudspartanx_api.config import Settings

        self.owner_url = owner_url
        self.passwords = {}
        self.app = create_app(Settings(database_url=self.role_url("csx_api")))
        self.client = TestClient(self.app, raise_server_exceptions=False)
        self.keep_limits = False  # True: the limits for too many requests stay on

    def role_url(self, role):
        """The address for one database role: csx_api, csx_worker, csx_sender."""
        password = self.passwords.setdefault(role, uuid.uuid4().hex)
        self.sql(f"ALTER ROLE {role} WITH LOGIN PASSWORD '{password}'")
        return f"postgresql://{role}:{password}@{self.owner_url.split('@', 1)[1]}"

    def sql(self, query, values=()):
        """Look into the database as its owner. Never use it to do what the API should do."""
        from cloudspartanx_api.db import connect

        with connect(self.owner_url, autocommit=True) as conn, conn.cursor() as cur:
            cur.execute(query, values)
            return cur.fetchall() if cur.description else []

    def user(self, name):
        """A new person. Returns (id, token)."""
        from cloudspartanx_api.admin import create_user

        user_id, token = create_user(self.owner_url, name)
        return str(user_id), token

    def __call__(self, token, method, path, body=None, headers=None):
        """One request. Returns (status, answer)."""
        if not self.keep_limits:
            self.sql("DELETE FROM rate_limits")
        sent = {**({"Authorization": f"Bearer {token}"} if token else {}), **(headers or {})}
        answer = self.client.request(method, path, json=body, headers=sent)
        try:
            return answer.status_code, answer.json()
        except ValueError:
            return answer.status_code, answer.text

    def project(self, token, name="p"):
        status, body = self(token, "POST", "/v1/projects", {"name": f"{name}-{uuid.uuid4().hex}"})
        assert status == 201, body
        return body["id"]

    def work(self):
        """Do all waiting jobs with the real worker code. Returns how many."""
        from cloudspartanx_api.worker import claim_next_job, process_job

        url, done = self.role_url("csx_worker"), 0
        while (job := claim_next_job(url)) is not None:
            process_job(url, job)
            done += 1
        return done


@pytest.fixture(scope="session")
def _migrated():
    url = os.environ.get("CSX_TEST_DATABASE_URL", "")
    if not url:
        pytest.fail("start tools/local_db.py and set CSX_TEST_DATABASE_URL")
    ini = ROOT / "src" / "cloudspartanx_api" / "migrations" / "alembic.ini"
    done = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ini), "upgrade", "head"],
        check=False,
        env={**os.environ, "CSX_MIGRATION_DATABASE_URL": url},
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return url


@pytest.fixture
def api(_migrated):
    return Api(_migrated)


class _Pages(http.server.SimpleHTTPRequestHandler):
    """Serve the built website. The address /findings is the file findings.html."""

    def translate_path(self, path):
        found = Path(super().translate_path(path))
        page = found.with_name(found.name + ".html")
        return str(page if not found.suffix and page.is_file() else found)

    def log_message(self, *_args):
        pass


class _Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128  # with 5, the server sometimes refused a file of the website


def _serve(folder):
    make = functools.partial(_Pages, directory=str(folder))
    server = _Server(("127.0.0.1", 0), make)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture(scope="session")
def _built(tmp_path_factory):
    """Build the website when it is needed the first time: one with an API, one with the example."""
    made = {}

    def build(api_url):
        if api_url not in made:
            out = subprocess.run(
                [shutil.which("npm"), "run", "build"],
                check=False,
                cwd=ROOT / "web",
                env={**os.environ, "NEXT_PUBLIC_API_URL": api_url, "NEXT_TELEMETRY_DISABLED": "1"},
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            assert out.returncode == 0, (out.stdout + out.stderr)[-3000:]
            made[api_url] = tmp_path_factory.mktemp("web") / "out"
            shutil.copytree(ROOT / "web" / "out", made[api_url])
        return made[api_url]

    return build


@pytest.fixture(scope="session")
def _browser():
    from playwright.sync_api import sync_playwright

    channel = os.environ.get("CSX_BROWSER") or ("msedge" if os.name == "nt" else "chrome")
    with sync_playwright() as play:
        browser = play.chromium.launch(channel=channel)
        yield browser
        browser.close()


@pytest.fixture
def site(_built, _browser, api):
    """Open the website: ``page = site()``, or ``site(example=True)``, or ``site(phone=True)``.

    The website talks to a real API on port 8765. ``page.base`` is the address of the website.
    ``page.problems`` holds every error of the browser. The test fails if it is not empty. A test
    that expects a refusal of the API checks the list and then empties it.
    """
    import uvicorn

    from cloudspartanx_api.app import create_app
    from cloudspartanx_api.config import Settings

    opened, servers, contexts = [], [], []

    def open_site(example=False, phone=False):
        server, base = _serve(_built("" if example else "http://127.0.0.1:8765"))
        servers.append(server.shutdown)
        if not example:
            settings = Settings(database_url=api.role_url("csx_api"), cors_origins=(base,))
            config = uvicorn.Config(
                create_app(settings), host="127.0.0.1", port=8765, log_level="error"
            )
            running = uvicorn.Server(config)
            thread = threading.Thread(target=running.run, daemon=True)
            thread.start()
            for _ in range(200):
                if running.started:
                    break
                time.sleep(0.05)
            assert running.started, "the API did not start on port 8765"

            def stop():
                running.should_exit = True
                thread.join(10)

            servers.append(stop)
        size = {"width": 390, "height": 844} if phone else {"width": 1280, "height": 900}
        context = _browser.new_context(viewport=size, has_touch=phone)
        contexts.append(context)
        page = context.new_page()
        page.problems = []
        page.on("pageerror", lambda error: page.problems.append(str(error)))
        page.on(
            "console",
            lambda line: (
                page.problems.append(f"{line.text} {line.location.get('url', '')}")
                if line.type == "error" and "favicon.ico" not in str(line.location)
                else None
            ),
        )
        page.base = base
        page.goto(base)
        opened.append(page)
        return page

    yield open_site
    problems = [p for page in opened for p in page.problems]
    for close in [c.close for c in contexts] + servers:
        close()
    assert problems == [], json.dumps(problems, indent=1)
