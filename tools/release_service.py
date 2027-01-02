"""The second half of ``tools/release_check.py``: the service, from sign-in to restore.

It starts its own PostgreSQL in a temporary folder, and the real API and the real worker as their
own programs. The three clouds are simulated. It touches no other database. The database comes
from the package ``pixeltable-pgserver``; without it every step here fails and says so.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

ROOT: Final = Path(__file__).resolve().parents[1]
_OPEN: Final = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

# One result of another scanner, in the SARIF form.
_RESULT: Final = {
    "ruleId": "X1",
    "level": "error",
    "message": {"text": "A made-up result of another scanner."},
    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "main.tf"}}}],
}
_SARIF: Final = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "other-scanner", "rules": []}}, "results": [_RESULT]}],
}

Step = tuple[str, bool, str]


def _http(url: str, token: str, method: str = "GET", body: Any = None) -> tuple[int, Any]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _OPEN(request, timeout=60) as answer:
            status, raw = answer.status, answer.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    text = raw.decode("utf-8", "replace")
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


@contextlib.contextmanager
def _simulated() -> Iterator[None]:
    """Made-up keys for the simulated AWS, and the environment as it was afterwards."""
    before = dict(os.environ)
    for name in [n for n in os.environ if n.startswith("AWS_")]:
        del os.environ[name]
    os.environ["AWS_ACCESS_KEY_ID"] = os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    os.environ["AWS_CONFIG_FILE"] = os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
    os.environ["CSX_ACCOUNT_HASH_KEY"] = "release-check"
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(before)


@contextlib.contextmanager
def _product(folder: Path) -> Iterator[dict[str, Any]]:
    """The database, the API and the worker. Everything is stopped at the end."""
    import drill
    import local_db
    import psycopg

    from cloudspartanx_api.admin import create_user

    local_db._without_pgcrypto()
    data = folder / "data"
    local_db._run("initdb", "-D", str(data), "-U", "postgres", "--auth=trust", "--encoding=UTF8")
    port, web, numbers = drill._free_port(), drill._free_port(), drill._free_port()
    drill._server("start", data, port)
    programs: list[subprocess.Popen[bytes]] = []
    try:
        with psycopg.connect(drill._url(port, database="postgres"), autocommit=True) as conn:
            conn.execute("CREATE DATABASE csx")
        owner = drill._url(port)
        ini = ROOT / "src" / "cloudspartanx_api" / "migrations" / "alembic.ini"
        subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ini), "upgrade", "head"],
            env={**os.environ, "CSX_MIGRATION_DATABASE_URL": owner},
            capture_output=True,
            check=True,
        )
        with psycopg.connect(owner, autocommit=True) as conn:
            for role in drill.ROLES:
                conn.execute(f"ALTER ROLE {role} WITH LOGIN PASSWORD 'local'")
        url = f"http://127.0.0.1:{web}"
        api = ["-m", "uvicorn", "cloudspartanx_api.app:app", "--port", str(web)]
        plain = {k: v for k, v in os.environ.items() if not k.startswith("CSX_")}
        with (folder / "programs.log").open("wb") as log:
            for role, command, more in (
                ("csx_api", api, {}),
                ("csx_worker", ["-m", "cloudspartanx_api.worker"], {"CSX_METRICS_PORT": numbers}),
            ):
                env = {**plain, "CSX_DATABASE_URL": drill._url(port, role)}
                env |= {name: str(value) for name, value in more.items()}
                command = [sys.executable, *command]
                programs.append(
                    subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT)
                )
            for _ in range(600):
                with contextlib.suppress(OSError):
                    if _http(f"{url}/readyz", "")[0] == 200:
                        break
                with contextlib.suppress(subprocess.TimeoutExpired):
                    programs[0].wait(0.1)
            else:
                raise RuntimeError("the API did not start")
            me, token = create_user(owner, "Release Owner")
            other, second = create_user(owner, "Release Colleague")
            yield {
                "url": url,
                "numbers": f"http://127.0.0.1:{numbers}/metrics",
                "owner": str(me),
                "token": token,
                "other": str(other),
                "second": second,
            }
    finally:
        for program in programs:
            program.kill()
            program.wait(20)
        drill._server("stop", data)


def _steps(made: dict[str, Any]) -> list[tuple[str, Callable[[], tuple[bool, str]]]]:
    from example_project import fill

    from cloudspartanx.api_client import ApiClient

    url, token, second = made["url"], made["token"], made["second"]
    project: dict[str, str] = {}

    def call(method: str, path: str, body: Any = None, who: str = token) -> tuple[int, Any]:
        return _http(f"{url}{path}", who, method, body)

    def base() -> str:
        return f"/v1/projects/{project['id']}"

    def read(path: str) -> Any:
        status, answer = call("GET", base() + path)
        if status != 200:
            raise RuntimeError(f"{path} answered {status}")
        return answer

    def sign_in() -> tuple[bool, str]:
        mine = call("GET", "/v1/me")[0]
        none = call("GET", "/v1/me", who="")[0]
        wrong = call("GET", "/v1/me", who="csx_" + "0" * 43)[0]
        new = call("POST", "/v1/tokens", {"label": "laptop", "days": 1})[1]
        before = call("GET", "/v1/me", who=new["token"])[0]
        call("DELETE", f"/v1/tokens/{new['id']}")
        after = call("GET", "/v1/me", who=new["token"])[0]
        seen = f"my token {mine}, none {none}, wrong {wrong}, removed {before} then {after}"
        return (mine, none, wrong, before, after) == (200, 401, 401, 200, 401), seen

    def teams() -> tuple[bool, str]:
        status, made_one = call("POST", "/v1/projects", {"name": "Release check"})
        project["id"] = made_one["id"]
        outside = call("GET", base(), who=second)[0]
        code = call("POST", f"{base()}/invitations", {"role": "viewer"})[1]["code"]
        call("POST", "/v1/invitations/accept", {"code": code}, who=second)
        organisation = call("GET", "/v1/projects")[1]["items"][0]["organisation_id"]
        teams_path = f"/v1/organisations/{organisation}/teams"
        team = call("POST", teams_path, {"name": "Operations"})[1]["id"]
        call("PUT", f"{teams_path}/{team}/members/{made['other']}")
        call("PUT", f"{base()}/teams/{team}", {"role": "viewer"})
        call("DELETE", f"{base()}/members/{made['other']}")
        by_team = call("GET", base(), who=second)[0]
        call("DELETE", f"{base()}/teams/{team}")
        gone = call("GET", base(), who=second)[0]
        seen = f"outside {outside}, through the team only {by_team}, team taken away {gone}"
        return (status, outside, by_team, gone) == (201, 404, 200, 404), seen

    def clouds() -> tuple[bool, str]:
        client = ApiClient(project["id"], url=url, token=token)
        with _simulated(), contextlib.redirect_stdout(io.StringIO()):
            fill(client)
        snaps = read("/snapshots?limit=100")["items"]
        found = read("/findings?limit=100")["items"]
        seen_clouds = sorted({s["cloud"] for s in snaps})
        trusted = [f for f in read("/fixes")["items"] if f["trusted"]]
        seen = f"{', '.join(seen_clouds)}; {len(found)} findings; {len(trusted)} fix Trusted"
        return seen_clouds == ["aws", "azure", "gcp"] and len(trusted) == 1, seen

    def chat() -> tuple[bool, str]:
        question = {"question": "how many high findings are there"}
        status, answer = call("POST", f"{base()}/chat", question)
        high = read("/findings?severity=High&state=open&limit=100")["items"]
        words = str(answer.get("answer", answer))
        return status == 200 and str(len(high)) in words and len(high) > 0, words.splitlines()[0]

    def connections() -> tuple[bool, str]:
        listed = read("/connections")["items"]
        one = next(c["id"] for c in listed if c["kind"] == "findings_import")
        path = f"{base()}/connections/{one}/findings"
        status = call("POST", path, {"document": _SARIF})[0]
        kept = read("/external-findings")["items"]
        seen = f"a file of another scanner: {status}, {len(kept)} result kept apart"
        return status == 200 and len(kept) == 1, seen

    def money() -> tuple[bool, str]:
        body = {"budget_usd": "100.00", "timezone": "UTC"}
        status = call("PUT", f"{base()}/money/settings", body)[0]
        answer = json.dumps(read("/money"))
        return status == 200 and '"100.00"' in answer, "a budget of 100.00 USD is kept and shown"

    def reports() -> tuple[bool, str]:
        month = datetime.now(UTC).strftime("%Y-%m")
        report = read(f"/reports/month?month={month}&timezone=UTC")
        plans = read("/reports")
        seen = f"the report of {month} has {len(report)} parts; a weekly plan is kept"
        return month in json.dumps(report) and "weekly" in json.dumps(plans), seen

    def monitoring() -> tuple[bool, str]:
        alive, ready = call("GET", "/healthz")[0], call("GET", "/readyz")[0]
        status = read("/status")
        numbers = str(_http(made["numbers"], "")[1])
        jobs = "csx_jobs_processed_total" in numbers
        seen = f"healthz {alive}, readyz {ready}, status {len(status)} parts, worker numbers {jobs}"
        return (alive, ready) == (200, 200) and bool(status) and jobs, seen

    return [
        ("Sign in, and a removed token stops working", sign_in),
        ("Teams: a person gets and loses a project through a team", teams),
        ("Three clouds: scan, fix, approve and prove (all simulated)", clouds),
        ("Chat answers from the data, with the right number", chat),
        ("Connections: take in the file of another scanner", connections),
        ("Money: a budget", money),
        ("Reports: the month and a plan", reports),
        ("Monitoring: health, status and the numbers of the worker", monitoring),
    ]


def service_walk(work: Path) -> list[Step]:
    """Every step as (name, is it as expected, what was seen)."""
    steps: list[Step] = []

    def step(name: str, try_it: Callable[[], tuple[bool, str]]) -> None:
        try:
            good, seen = try_it()
        except (Exception, SystemExit) as exc:  # one broken step must not hide the others
            good, seen = False, f"{type(exc).__name__}: {exc}"
        steps.append((name, good, seen))

    def restore() -> tuple[bool, str]:
        import drill

        result = drill.drill(work / "drill", minute=2.0)
        wrong = sorted(name for name, good in result["checks"].items() if not good)
        seen = f"recovered in {result['seconds_to_recover']} s, wrong: {wrong or 'nothing'}"
        return result["ok"], seen

    (work / "drill").mkdir()
    try:
        with _product(work) as made:
            for name, try_it in _steps(made):
                step(name, try_it)
    except (Exception, SystemExit) as exc:
        steps.append(("The product starts", False, f"{type(exc).__name__}: {exc}"))
    step("Restore: the database of a moment before the damage comes back", restore)
    return steps
