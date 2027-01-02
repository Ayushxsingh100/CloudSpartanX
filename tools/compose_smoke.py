"""Try the running containers from start to end: a safe check, a dangerous one, and the limits.

Run it after ``docker compose -p csx-phase6 up --build -d --wait``. It prints no token.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Final

sys.path.insert(0, str(Path(__file__).resolve().parent))

from backup import restore, save, sql  # noqa: E402

API: Final = "http://127.0.0.1:8000"
PROJECT: Final = "csx-phase6"
COPY: Final = "csx-restore-test"  # its own containers and its own volume, removed at the end
COMPOSE: Final = ("docker", "compose", "-p", PROJECT)
FIXTURES: Final = (
    Path(__file__).resolve().parents[1] / "engine" / "fixtures" / "canonical_regression"
)
RULE: Final = """
resource "aws_security_group" "smoke" {
  name = "smoke"
}

resource "aws_security_group_rule" "smoke" {
  type              = "ingress"
  security_group_id = aws_security_group.smoke.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["%s"]
}
"""


def _run(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run([*COMPOSE, *args], capture_output=True, text=True, check=check)


def _call(token: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    request = urllib.request.Request(
        API + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return dict(json.load(response))


def _check(token: str, project: str, old: dict[str, str], new: dict[str, str]) -> str:
    files = {"old_files": old, "new_files": new}
    job = _call(token, f"/v1/projects/{project}/checks", files)
    for _ in range(90):
        job = _call(token, f"/v1/projects/{project}/jobs/{job['id']}")
        if job["status"] not in ("queued", "running"):
            break
        time.sleep(1)
    return str((job["result"] or {}).get("outcome", job["status"]))


def _new_user(name: str) -> str:
    made = _run(
        *("run", "--rm", "migrate", "python", "-m", "cloudspartanx_api.admin"),
        *("create-user", "--name", name),
    )
    return made.stdout.split("Token (shown once): ")[1].split()[0]


def _status(token: str, path: str) -> int:
    try:
        _call(token, path)
    except urllib.error.HTTPError as exc:
        return exc.code
    return 200


def _facts(compose_project: str) -> dict[str, str]:
    """What must be the same in a restored database: rows, row level security and the rest."""
    names = "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1"
    # The limits per minute change while the backup is made.
    tables = [t for t in sql(compose_project, names).split() if t != "rate_limits"]
    counts = " UNION ALL ".join(f"SELECT '{t}', count(*) FROM {t}" for t in tables)
    return {
        "rows": sql(compose_project, counts),
        "row level security": sql(
            compose_project,
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace ORDER BY 1",
        ),
        "policies": sql(
            compose_project,
            "SELECT tablename, policyname, roles, cmd, qual, with_check FROM pg_policies "
            "ORDER BY 1, 2",
        ),
        "rights": sql(
            compose_project,
            "SELECT relname, relacl FROM pg_class WHERE relnamespace = 'public'::regnamespace "
            "AND relkind IN ('r', 'S') ORDER BY 1",
        ),
        "triggers": sql(
            compose_project,
            # By name: the order of the table numbers changes when a database is restored.
            "SELECT tgrelid::regclass::text, tgname FROM pg_trigger WHERE NOT tgisinternal "
            "ORDER BY 1, 2",
        ),
    }


def _try_backup(project: str) -> dict[str, bool]:
    """Save the database, put it into new containers and compare. The first ones stay as is."""
    copy = ("docker", "compose", "-p", COPY)
    before = _facts(PROJECT)
    with tempfile.TemporaryDirectory(prefix="csx-backup-") as tmp:
        file = Path(tmp) / "all.dump"
        save(PROJECT, file)
        try:
            subprocess.run([*copy, "up", "-d", "--wait", "db"], check=True, capture_output=True)
            restore(COPY, file)
            refused = False
            try:
                restore(COPY, file)
            except RuntimeError as exc:
                refused = "not empty" in str(exc)
            subprocess.run([*copy, "run", "--rm", "migrate"], check=True, capture_output=True)
            after = _facts(COPY)
            audit = subprocess.run(
                [
                    *(*copy, "run", "--rm", "migrate", "python", "-m", "cloudspartanx_api.admin"),
                    "check-audit",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            reader = "SET ROLE csx_api; SELECT count(*) FROM projects"
            owner = sql(COPY, f"SELECT user_id FROM members WHERE project_id = '{project}'")
            with_owner = f"SET app.user_id = '{owner}'; {reader}"
            return {
                "restored database is the same": before == after,
                "restored audit chain is unbroken": audit.returncode == 0,
                "restored rows are still hidden": sql(COPY, reader) == "0"
                and sql(COPY, with_owner) == "1",
                "restore never writes over data": refused,
            }
        finally:
            subprocess.run([*copy, "down", "-v"], check=False, capture_output=True)


def main() -> int:
    token, stranger = _new_user("smoke-test"), _new_user("smoke-stranger")
    project = _call(token, "/v1/projects", {"name": "smoke"})["id"]

    def bundle(name: str) -> dict[str, str]:
        return {p.name: p.read_text("utf-8") for p in sorted((FIXTURES / name).glob("*.tf"))}

    private, public = ({"main.tf": RULE % cidr} for cidr in ("10.0.0.0/8", "0.0.0.0/0"))
    internet = "import socket; socket.create_connection(('1.1.1.1', 443), timeout=5)"
    results = {
        "safe change is a Pass": _check(token, project, bundle("baseline"), bundle("patch_safe"))
        == "PASS",
        "open SSH is a Block": _check(token, project, private, public) == "BLOCK",
        "not root": all(
            _run("exec", "-T", name, "id", "-u").stdout.strip() == "10001"
            for name in ("api", "worker")
        ),
        "worker has no internet": _run(
            "exec", "-T", "worker", "python", "-c", internet, check=False
        ).returncode
        != 0,
    }
    results["a stranger does not see the project"] = (
        _status(stranger, f"/v1/projects/{project}") == 404
        and _status(token, f"/v1/projects/{project}") == 200
    )
    results |= _try_backup(project)
    for name, good in results.items():
        print(f"{'ok  ' if good else 'FAIL'} {name}")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
