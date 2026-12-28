"""Try the running containers from start to end: a safe check, a dangerous one, and the limits.

Run it after ``docker compose -p csx-phase6 up --build -d --wait``. It prints no token.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any, Final

API: Final = "http://127.0.0.1:8000"
COMPOSE: Final = ("docker", "compose", "-p", "csx-phase6")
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


def main() -> int:
    made = _run(
        *("run", "--rm", "migrate", "python", "-m", "cloudspartanx_api.admin"),
        *("create-user", "--name", "smoke-test"),
    )
    token = made.stdout.split("Token (shown once): ")[1].split()[0]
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
    for name, good in results.items():
        print(f"{'ok  ' if good else 'FAIL'} {name}")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
