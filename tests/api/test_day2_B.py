"""Second day, phase B: ready to run on servers."""

import os
import subprocess
import sys
import uuid

from cloudspartanx_api.admin import main as admin

# Made in the test, so no key is written down anywhere.
PASSWORD = uuid.uuid4().hex
HOOK_KEY = uuid.uuid4().hex


def _database(role="csx_api", host="db.acme.io", password=PASSWORD, tail="?sslmode=require"):
    return f"postgresql://{role}:{password}@{host}:5432/csx{tail}"


GOOD = {
    "CSX_ENVIRONMENT": "production",
    "CSX_DATABASE_URL": _database(),
    "CSX_PUBLIC_URL": "https://api.acme.io",
    "CSX_CORS_ORIGINS": "https://app.acme.io",
}


def _settings(monkeypatch, values):
    for name in [n for n in os.environ if n.startswith("CSX_") and n != "CSX_TEST_DATABASE_URL"]:
        monkeypatch.delenv(name)
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def _found(capsys, *words):
    capsys.readouterr()
    code = admin(["check-config", *words])
    said = capsys.readouterr().out
    rows = [tuple(line.split(": ")[:3]) for line in said.splitlines() if line.count(": ") >= 3]
    return code, sorted(rows), said


def test_B_01_check_config_says_what_is_missing_wrong_or_dangerous(api, capsys, monkeypatch):
    _, token = api.user("Cora Config")
    _settings(monkeypatch, GOOD)
    code, rows, said = _found(capsys, "--program", "api")
    assert (code, rows) == (0, []), said

    bad = {
        "CSX_ENVIRONMENT": "production",
        "CSX_DATABASE_URL": _database("postgres", "127.0.0.1", "changeme", ""),
        "CSX_CORS_ORIGINS": "*,http://localhost:3000",
        "CSX_SENDER_ALLOW_LOCAL": "1",
        "CSX_APPROVAL_DAYS": "ninety",
    }
    _settings(monkeypatch, bad)
    code, rows, said = _found(capsys, "--program", "api")
    assert code == 1
    assert rows == sorted(
        [
            ("api", "dangerous", "CSX_DATABASE_URL"),  # on this computer
            ("api", "missing", "CSX_DATABASE_URL"),  # no TLS
            ("api", "dangerous", "CSX_DATABASE_URL"),  # the owner of the database
            ("api", "dangerous", "CSX_DATABASE_URL"),  # a password of a test
            ("api", "dangerous", "CSX_CORS_ORIGINS"),  # open to every website
            ("api", "dangerous", "CSX_CORS_ORIGINS"),  # without TLS
            ("api", "dangerous", "CSX_CORS_ORIGINS"),  # this computer
            ("api", "missing", "CSX_PUBLIC_URL"),
            ("api", "dangerous", "CSX_SENDER_ALLOW_LOCAL"),
            ("api", "wrong", "CSX_APPROVAL_DAYS"),
        ]
    ), said
    assert "changeme" not in said and "ninety" not in said, "a value is shown"

    # Without --program every program is looked at. The key of the webhook is a short one.
    _settings(
        monkeypatch,
        GOOD | {"CSX_WEBHOOK_URL": "https://hooks.acme.io/x", "CSX_WEBHOOK_SECRET": HOOK_KEY[:8]},
    )
    code, rows, said = _found(capsys)
    assert code == 1 and rows == [("sender", "wrong", "CSX_WEBHOOK_SECRET")], said
    assert HOOK_KEY[:8] not in said and PASSWORD not in said

    # Each program has its own database role.
    _settings(monkeypatch, GOOD)
    code, rows, said = _found(capsys, "--program", "worker")
    assert code == 1 and rows == [("worker", "wrong", "CSX_DATABASE_URL")], said

    # On a developer's computer the same local things are fine.
    _settings(monkeypatch, {"CSX_DATABASE_URL": _database("csx_api", "127.0.0.1", "x", "")})
    assert _found(capsys, "--program", "api")[:2] == (0, [])
    _settings(monkeypatch, GOOD | {"CSX_ENVIRONMENT": "prod"})
    code, rows, said = _found(capsys, "--program", "api")
    assert ("api", "wrong", "CSX_ENVIRONMENT") in rows and code == 1, said
    assert api(token, "GET", "/v1/me")[0] == 200


def test_B_01_each_program_checks_itself_at_the_start(api):
    _, token = api.user("Stan Start")
    modules = {
        "api": ["-c", "import cloudspartanx_api.app"],
        "worker": ["-m", "cloudspartanx_api.worker"],
        "sender": ["-m", "cloudspartanx_api.sender"],
        "ai_worker": ["-m", "cloudspartanx_api.ai_worker"],
    }
    roles = {
        "api": "csx_api",
        "worker": "csx_worker",
        "sender": "csx_sender",
        "ai_worker": "csx_ai",
    }
    clean = {k: v for k, v in os.environ.items() if not k.startswith("CSX_")}
    for program, words in modules.items():
        url = _database(roles[program], "127.0.0.1")
        env = clean | {"CSX_ENVIRONMENT": "production", "CSX_DATABASE_URL": url}
        done = subprocess.run(
            [sys.executable, *words],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        said = done.stdout + done.stderr
        assert done.returncode != 0 and f"{program} does not start" in said, (program, said[-800:])
        assert f"{program}: dangerous: CSX_DATABASE_URL: " in said, (program, said[-800:])
        assert PASSWORD not in said
    assert api(token, "GET", "/v1/me")[0] == 200
