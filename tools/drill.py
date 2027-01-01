"""Recovery drill: make data, break it, and bring back the state of a minute before (Phase 27).

    python tools/drill.py

It starts its own PostgreSQL (the one of ``tools/local_db.py``) in a temporary folder, keeps its
write-ahead log, takes a base backup with ``tools/backup.py``, makes data through the real API,
damages the database, and recovers it to a minute before the damage. It then checks rows, row
level security, the rights of all roles and the audit chain. It touches no other database.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import backup
import local_db
import psycopg

from cloudspartanx_api.admin import broken_audit_chains, create_user

ROOT: Final = Path(__file__).resolve().parents[1]
ROLES: Final = ("csx_api", "csx_worker", "csx_sender", "csx_ai")
# The counters of requests change with every request and prove nothing.
NOT_COMPARED: Final = ("rate_limits",)
_RIGHTS: Final = {
    "row level security": "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
    "WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY 1",
    "policies": "SELECT tablename, policyname, cmd, roles::text, qual, with_check "
    "FROM pg_policies ORDER BY 1, 2",
    "table rights": "SELECT c.relname, coalesce(c.relacl::text, '') FROM pg_class c "
    "WHERE c.relnamespace = 'public'::regnamespace ORDER BY 1",
    "column rights": "SELECT c.relname, a.attname, a.attacl::text FROM pg_attribute a "
    "JOIN pg_class c ON c.oid = a.attrelid WHERE c.relnamespace = 'public'::regnamespace "
    "AND a.attacl IS NOT NULL ORDER BY 1, 2",
    "function rights": "SELECT p.oid::regprocedure::text, coalesce(p.proacl::text, '') "
    "FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace ORDER BY 1",
    "roles": "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles "
    "WHERE rolname LIKE 'csx\\_%' ORDER BY 1",
}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _server(action: str, data: Path, port: int = 0) -> None:
    if action == "stop":
        local_db._run("pg_ctl", "-D", str(data), "-m", "fast", "-w", "stop", check=False)
        return
    options = f"-p {port} -c listen_addresses=127.0.0.1"
    if os.name != "nt":
        options += " -c unix_socket_directories="
    log = str(data.parent / f"{data.name}.log")
    local_db._run("pg_ctl", "-D", str(data), "-l", log, "-o", options, "-w", "-t", "120", "start")


def _url(port: int, role: str = "postgres", database: str = "csx") -> str:
    return f"postgresql://{role}:local@127.0.0.1:{port}/{database}"


def state(owner: str) -> dict[str, Any]:
    """Rows of every table, and every right and rule of access."""
    with psycopg.connect(owner) as conn:
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1"
            ).fetchall()
            if r[0] not in NOT_COMPARED
        ]
        rows = {}
        for table in tables:
            every = "md5(coalesce(string_agg(x::text, chr(10) ORDER BY x::text), ''))"
            query = f"SELECT {every}, count(*) FROM {table} x"  # noqa: S608
            found = conn.execute(query).fetchone()
            assert found is not None
            rows[table] = {"count": found[1], "checksum": found[0]}
        out: dict[str, Any] = {"rows": rows}
        for name, query in _RIGHTS.items():
            out[name] = [list(r) for r in conn.execute(query).fetchall()]
    return out


def seen_by(port: int, user_id: str) -> int:
    """How many projects the API role sees for one person."""
    with psycopg.connect(_url(port, "csx_api")) as conn, conn.transaction():
        conn.execute("SELECT set_config('app.user_id', %s, true)", (user_id,))
        found = conn.execute("SELECT count(*) FROM projects").fetchone()
    assert found is not None
    return int(found[0])


class Api:
    """The real API as its own program, for making the data."""

    def __init__(self, port: int, folder: Path) -> None:
        web = _free_port()
        self.url = f"http://127.0.0.1:{web}"
        self.log = (folder / "api.log").open("w", encoding="utf-8")
        env = {**os.environ, "CSX_DATABASE_URL": _url(port, "csx_api")}
        env.pop("CSX_METRICS_PORT", None)
        command = [sys.executable, "-m", "uvicorn", "cloudspartanx_api.app:app", "--port", str(web)]
        self.process = subprocess.Popen(command, env=env, stdout=self.log, stderr=self.log)
        for _ in range(600):
            try:
                with urllib.request.urlopen(f"{self.url}/readyz", timeout=2):
                    return
            except OSError:
                time.sleep(0.1)
        self.stop()
        raise RuntimeError("the API did not start")

    def post(self, token: str, path: str, body: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(
            self.url + path,
            data=json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=60) as answer:
            return dict(json.load(answer))

    def stop(self) -> None:
        self.process.kill()
        self.process.wait(10)
        self.log.close()


def make_data(api: Api, token: str, name: str) -> str:
    """A project with a scan and a finding."""
    pid = str(api.post(token, "/v1/projects", {"name": name})["id"])
    key = f"aws:{'d' * 64}:us-east-1:ec2:security_group_rule:sgr-1"
    snapshot = {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": datetime.now(UTC).isoformat(),
        "account_hash": "d" * 64,
        "account_last4": "0000",
        "region": "us-east-1",
        "coverage": {"ec2:security_group_rules": "complete"},
        "resources": [],
        "not_checked": [],
        "findings": [
            {
                "resource_key": key,
                "rule": "SSH_OPEN_TO_INTERNET",
                "cause": "0.0.0.0/0",
                "severity": "High",
                "required_reads": ["ec2:security_group_rules"],
            }
        ],
    }
    api.post(token, f"/v1/projects/{pid}/snapshots", snapshot)
    return pid


def damage(owner: str) -> None:
    """What a bad script or a bad person could do as the owner of the database."""
    with psycopg.connect(owner, autocommit=True) as conn:
        for command in (
            "ALTER TABLE audit_events DISABLE TRIGGER USER",
            "UPDATE audit_events SET action = 'changed' WHERE project_id IS NOT NULL",
            "TRUNCATE resources, finding_events, findings, snapshots CASCADE",
            "UPDATE projects SET name = 'damaged'",
            "ALTER TABLE projects DISABLE ROW LEVEL SECURITY",
            "GRANT DELETE ON audit_events TO csx_api",
        ):
            conn.execute(command)


def archived(owner: str) -> None:
    """Close the part of the log that is being written, and wait until it is copied."""
    with psycopg.connect(owner, autocommit=True) as conn:
        found = conn.execute("SELECT pg_walfile_name(pg_switch_wal())").fetchone()
        assert found is not None
        for _ in range(600):
            done = conn.execute("SELECT last_archived_wal FROM pg_stat_archiver").fetchone()
            if done is not None and done[0] is not None and done[0] >= found[0]:
                return
            time.sleep(0.2)
    raise RuntimeError("the write-ahead log was not copied")


def drill(folder: Path, *, minute: float = 60.0) -> dict[str, Any]:
    local_db._without_pgcrypto()
    pg_bin = local_db._bin()
    data, archive, base = folder / "data", folder / "wal", folder / "base"
    local_db._run("initdb", "-D", str(data), "-U", "postgres", "--auth=trust", "--encoding=UTF8")
    backup.keep_wal(data, archive)
    port = _free_port()
    _server("start", data, port)
    api = None
    running = [data]
    try:
        with psycopg.connect(_url(port, database="postgres"), autocommit=True) as conn:
            conn.execute("CREATE DATABASE csx")
        owner = _url(port)
        ini = ROOT / "src" / "cloudspartanx_api" / "migrations" / "alembic.ini"
        subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ini), "upgrade", "head"],
            env={**os.environ, "CSX_MIGRATION_DATABASE_URL": owner},
            capture_output=True,
            check=True,
        )
        with psycopg.connect(owner, autocommit=True) as conn:
            for role in ROLES:
                conn.execute(f"ALTER ROLE {role} WITH LOGIN PASSWORD 'local'")
        api = Api(port, folder)
        user, token = create_user(owner, "Drill Owner")
        stranger, _ = create_user(owner, "Drill Stranger")
        make_data(api, token, "before the backup")
        backup.base_backup(pg_bin, port, base)
        make_data(api, token, "after the backup")
        wanted = state(owner)
        with psycopg.connect(owner) as conn:
            marked = conn.execute("SELECT clock_timestamp()").fetchone()[0]  # type: ignore[index]
        time.sleep(min(5.0, minute / 2))
        make_data(api, token, "in the last minute")
        api.stop()
        api = None
        time.sleep(max(0.0, minute + 0.5 - (datetime.now(UTC) - marked).total_seconds()))
        with psycopg.connect(owner) as conn:
            damaged_at = conn.execute("SELECT clock_timestamp()").fetchone()[0]  # type: ignore[index]
        damage(owner)
        broken = state(owner)
        archived(owner)
        _server("stop", data)
        running.clear()

        started = time.monotonic()
        moment = (damaged_at - timedelta(seconds=minute)).astimezone(UTC)
        again, new_port = folder / "recovered", _free_port()
        backup.prepare_recovery(base, archive, again, moment.strftime("%Y-%m-%d %H:%M:%S.%f+00"))
        _server("start", again, new_port)
        running.append(again)
        new_owner = _url(new_port)
        for _ in range(600):
            with psycopg.connect(new_owner) as conn:
                if not conn.execute("SELECT pg_is_in_recovery()").fetchone()[0]:  # type: ignore[index]
                    break
            time.sleep(0.2)
        took = time.monotonic() - started
        found = state(new_owner)
        with psycopg.connect(new_owner) as conn:
            names = sorted(r[0] for r in conn.execute("SELECT name FROM projects").fetchall())
        chains, bad = broken_audit_chains(new_owner)
        checks = {name: found[name] == wanted[name] for name in wanted}
        checks["audit chains"] = not bad and chains > 0
        checks["the owner sees their projects"] = seen_by(new_port, user) == 2
        checks["a stranger sees none"] = seen_by(new_port, stranger) == 0
        return {
            "recovered_to": moment.isoformat(),
            "seconds_to_recover": round(took, 1),
            "projects": names,
            "audit_chains": chains,
            "damage_was_real": sorted(n for n in wanted if broken[n] != wanted[n]),
            "checks": checks,
            "ok": all(checks.values()),
        }
    finally:
        if api is not None:
            api.stop()
        for one in running:
            _server("stop", one)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="csx-drill-", ignore_cleanup_errors=True) as folder:
        result = drill(Path(folder))
    print(json.dumps(result, indent=1))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
