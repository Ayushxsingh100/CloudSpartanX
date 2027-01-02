"""Start the whole product on this computer, to try it. Without Docker and without AWS.

    python tools/try_locally.py

It starts a PostgreSQL of its own (data in ``.venv``), the API on http://127.0.0.1:8000 and the
worker, each with its own database role. It makes one person and one project and shows the token.
Ctrl+C stops the API and the worker. Only for trying: the database asks for no password.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import local_db

ROOT = Path(__file__).resolve().parents[1]
PORT = 8000
URL = f"http://127.0.0.1:{PORT}"


def _stop(*_: Any) -> None:
    raise KeyboardInterrupt


def _database() -> tuple[str, dict[str, str]]:
    """Start the database and bring it up to date. Returns its owner address and one per role."""
    import psycopg

    owner = local_db.start("try")
    ini = ROOT / "src" / "cloudspartanx_api" / "migrations" / "alembic.ini"
    done = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(ini), "upgrade", "head"],
        check=False,
        env={**os.environ, "CSX_MIGRATION_DATABASE_URL": owner},
        capture_output=True,
        text=True,
    )
    if done.returncode:
        raise SystemExit(f"The database could not be prepared. Read this:\n{done.stderr[-2000:]}")
    roles = {}
    with psycopg.connect(owner, autocommit=True) as conn:
        for role in ("csx_api", "csx_worker"):
            password = uuid.uuid4().hex
            conn.execute(f"ALTER ROLE {role} WITH LOGIN PASSWORD '{password}'")
            roles[role] = f"postgresql://{role}:{password}@{owner.split('@', 1)[1]}"
    return owner, roles


def _wait_for_api(api: subprocess.Popen[bytes], log: Path) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(600):
        if api.poll() is not None:
            break
        try:
            with opener.open(f"{URL}/readyz", timeout=2):
                return
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    raise SystemExit(f"The API did not start. Read {log} and start again.")


def _project(token: str) -> str:
    request = urllib.request.Request(
        f"{URL}/v1/projects",
        data=json.dumps({"name": "My first project"}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=30) as answer:
        return str(json.load(answer)["id"])


def main() -> int:
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", PORT)) == 0:
            print(f"Port {PORT} is in use. Stop the program that uses it, then start again.")
            return 1
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGBREAK if os.name == "nt" else signal.SIGTERM, _stop)
    from cloudspartanx_api.admin import create_user

    print("Starting the database. The first start takes about a minute.")
    owner, roles = _database()
    log = local_db.DATA / "try-programs.log"
    started: list[subprocess.Popen[bytes]] = []
    try:
        with log.open("wb") as out:
            for role, command in (
                ("csx_api", ["-m", "uvicorn", "cloudspartanx_api.app:app", "--port", str(PORT)]),
                ("csx_worker", ["-m", "cloudspartanx_api.worker"]),
            ):
                env = {**os.environ, "CSX_DATABASE_URL": roles[role]}
                started.append(
                    subprocess.Popen(
                        [sys.executable, *command], env=env, stdout=out, stderr=subprocess.STDOUT
                    )
                )
            _wait_for_api(started[0], log)
            _user, token = create_user(owner, "You")
            print(f"API token: {token}")
            print(f"Project: {_project(token)}")
            print(f"The programs write to {log}")
            print("Ready. Leave this window open. Ctrl+C stops the product.", flush=True)
            while all(p.poll() is None for p in started):
                time.sleep(0.5)
        print(f"A program stopped by itself. Read {log} and start again.")
        return 1
    except KeyboardInterrupt:
        print("Stopped. The database keeps running: python tools/local_db.py stop")
        return 0
    finally:
        for program in started:
            program.terminate()
        for program in started:
            try:
                program.wait(timeout=20)
            except subprocess.TimeoutExpired:
                program.kill()


if __name__ == "__main__":
    sys.exit(main())
