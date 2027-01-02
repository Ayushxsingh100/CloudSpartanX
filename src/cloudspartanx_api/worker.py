"""Background worker polling PostgreSQL jobs via FOR UPDATE SKIP LOCKED."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import psycopg

from cloudspartanx.code_bundle import bundle_hash
from cloudspartanx_api import observe
from cloudspartanx_api.check_config import check_at_start
from cloudspartanx_api.config import (
    JOB_CLEANUP_INTERVAL_SECONDS,
    JOB_LEASE_SECONDS,
    JOB_MAX_ATTEMPTS,
    JOB_MAX_LOST,
    JOB_TIMEOUT_SECONDS,
)
from cloudspartanx_api.db import append_audit_event, connect
from cloudspartanx_api.reports import make_due_reports
from cloudspartanx_api.schemas import redact_and_scrub

HEARTBEAT_FILE: Final = Path(tempfile.gettempdir()) / "csx-worker-alive"
_STRIPPED_ENV_KEYS = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "PYTHONIOENCODING")

_CHECK_RUNNER_CODE = """
import json, sys
from pathlib import Path
from cloudspartanx.change_view import exact_changes
from cloudspartanx.checker import change_kinds, check_folders

old_dir = Path(sys.argv[1])
new_dir = Path(sys.argv[2])
report = check_folders(old_dir, new_dir)
out = {
    "outcome": report.outcome,
    "reasons": list(report.reasons),
    "not_checked": list(report.not_checked),
    "existing_problems": list(report.existing_problems),
    "cost": report.cost,
    "change_kinds": change_kinds(old_dir, new_dir),
    "changes": exact_changes(old_dir, new_dir),
    "rules": [
        {
            "rule": r.invariant_id,
            "outcome": r.outcome,
            "pair": r.pair,
            "reason": r.reason,
        }
        for r in report.rules
    ],
}
sys.stdout.write(json.dumps(out))
"""


def _write_bundle(base: Path, files: dict[str, str]) -> None:
    base.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = (base / rel).resolve()
        if not target.is_relative_to(base.resolve()):
            raise ValueError("unsafe file path in bundle")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _stripped_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _STRIPPED_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return env


def run_check_subprocess(
    old_files: dict[str, str],
    new_files: dict[str, str],
    *,
    timeout_seconds: int = JOB_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Run check_folders in a child process with stripped environment and strict timeout."""
    with tempfile.TemporaryDirectory(prefix="csx-job-") as tmp:
        root = Path(tmp)
        old_dir = root / "old"
        new_dir = root / "new"
        _write_bundle(old_dir, old_files)
        _write_bundle(new_dir, new_files)
        proc = subprocess.run(
            [sys.executable, "-c", _CHECK_RUNNER_CODE, str(old_dir), str(new_dir)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_seconds,
            env=_stripped_env(),
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError("check subprocess failed")
        data = json.loads(proc.stdout)
        return dict(redact_and_scrub(data))


def cleanup_expired_inputs(database_url: str) -> int:
    """Delete job files, idempotency keys and rate limit rows that are past their time."""
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("DELETE FROM job_inputs WHERE expires_at <= now()")
        deleted = int(cur.rowcount or 0)
        cur.execute("DELETE FROM idempotency_keys WHERE expires_at <= now()")
        cur.execute("DELETE FROM outbox_events WHERE created_at < now() - interval '7 days'")
        cur.execute(
            "DELETE FROM connection_deliveries WHERE status IN ('sent', 'skipped') "
            "AND created_at < now() - interval '7 days'"
        )
        cur.execute("DELETE FROM rate_limits WHERE window_start < now() - interval '1 hour'")
        cur.execute("DELETE FROM chat_talks WHERE expires_at <= now()")
        cur.execute("DELETE FROM ai_runs WHERE created_at < now() - interval '30 days'")
        return deleted


def claim_next_job(database_url: str) -> dict[str, Any] | None:
    """Atomically claim one queued or lease-expired running job using SKIP LOCKED."""
    lease_token = str(uuid.uuid4())
    lease_expires = datetime.now(UTC) + timedelta(seconds=JOB_LEASE_SECONDS)
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("""
            SELECT id, project_id, status, attempts, lost, max_attempts, request_id, trace_parent
            FROM jobs
            WHERE (status = 'queued')
               OR (status = 'running' AND lease_expires_at < now())
            ORDER BY created_at ASC
            FOR UPDATE SKIP LOCKED
            LIMIT 1
            """)
        row = cur.fetchone()
        if row is None:
            return None
        job_id = str(row["id"])
        # A job that is still "running" was taken by a worker that stopped. That is no failed
        # try of the job, but it is counted, so a job that always stops its worker ends too.
        stopped = row["status"] == "running"
        lost = int(row["lost"]) + int(stopped)
        attempts = max(1, int(row["attempts"]) + int(not stopped))
        max_attempts = int(row["max_attempts"])
        if attempts > max_attempts or lost > JOB_MAX_LOST:
            cur.execute(
                """
                UPDATE jobs
                SET status = 'failed',
                    error = 'max attempts exceeded',
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    updated_at = now()
                WHERE id = %s
                """,
                (job_id,),
            )
            cur.execute("DELETE FROM job_inputs WHERE job_id = %s", (job_id,))
            return None
        cur.execute(
            """
            UPDATE jobs
            SET status = 'running',
                attempts = %s,
                lost = %s,
                lease_token = %s,
                lease_expires_at = %s,
                updated_at = now()
            WHERE id = %s
            """,
            (attempts, lost, lease_token, lease_expires, job_id),
        )
        cur.execute(
            "SELECT old_files, new_files FROM job_inputs WHERE job_id = %s",
            (job_id,),
        )
        inp = cur.fetchone()
        if inp is None:
            cur.execute(
                """
                UPDATE jobs
                SET status = 'failed',
                    error = 'job input expired or missing',
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    updated_at = now()
                WHERE id = %s
                """,
                (job_id,),
            )
            return None
        return {
            "id": job_id,
            "project_id": str(row["project_id"]),
            "attempts": attempts,
            "max_attempts": max_attempts,
            "lease_token": lease_token,
            "request_id": row["request_id"],
            "trace_parent": row["trace_parent"],
            "old_files": dict(inp["old_files"]),
            "new_files": dict(inp["new_files"]),
        }


def _renew_lease_loop(
    database_url: str,
    job_id: str,
    lease_token: str,
    stop_event: threading.Event,
) -> None:
    interval = max(1.0, JOB_LEASE_SECONDS / 3.0)
    while not stop_event.wait(interval):
        try:
            lease_expires = datetime.now(UTC) + timedelta(seconds=JOB_LEASE_SECONDS)
            with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE jobs
                    SET lease_expires_at = %s, updated_at = now()
                    WHERE id = %s AND lease_token = %s AND status = 'running'
                    """,
                    (lease_expires, job_id, lease_token),
                )
                if cur.rowcount == 0:
                    return
        except Exception:
            return


def _map_outcome_status(outcome: str) -> str:
    low = outcome.lower()
    if low == "pass":
        return "pass"
    if low == "block":
        return "block"
    return "not_checked"


def process_job(
    database_url: str,
    job: dict[str, Any],
    *,
    timeout_seconds: int = JOB_TIMEOUT_SECONDS,
) -> bool:
    """Execute one claimed job and persist result using the fencing token."""
    job_id = job["id"]
    project_id = job["project_id"]
    lease_token = job["lease_token"]
    stop_event = threading.Event()
    renewer = threading.Thread(
        target=_renew_lease_loop,
        args=(database_url, job_id, lease_token, stop_event),
        daemon=True,
    )
    renewer.start()
    result: dict[str, Any] | None = None
    err_msg: str | None = None
    try:
        result = run_check_subprocess(
            job["old_files"], job["new_files"], timeout_seconds=timeout_seconds
        )
    except subprocess.TimeoutExpired:
        err_msg = "check timed out"
    except Exception:
        err_msg = "check execution failed"
    finally:
        stop_event.set()
        renewer.join(timeout=2.0)

    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        if result is not None:
            cur.execute(
                """
                UPDATE jobs
                SET status = 'done',
                    result = %s::jsonb,
                    error = NULL,
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    updated_at = now()
                WHERE id = %s AND lease_token = %s AND status = 'running'
                """,
                (json.dumps(result), job_id, lease_token),
            )
            if cur.rowcount == 0:
                return False
            run_status = _map_outcome_status(str(result.get("outcome", "")))
            cur.execute(
                """
                INSERT INTO runs (project_id, source, reported_status, status, severity, payload,
                                  job_id, old_hash, new_hash)
                VALUES (%s, 'server_check', NULL, %s, '', %s::jsonb, %s, %s, %s)
                """,
                (
                    project_id,
                    run_status,
                    json.dumps(result),
                    job_id,
                    bundle_hash(job["old_files"]),
                    bundle_hash(job["new_files"]),
                ),
            )
            cur.execute("DELETE FROM job_inputs WHERE job_id = %s", (job_id,))
            append_audit_event(
                cur,
                project_id=project_id,
                actor_id=None,
                action="job.done",
                target_id=job_id,
            )
            return True

        # Failed attempt: retry if attempts remain, otherwise mark failed and delete inputs
        if int(job["attempts"]) < min(int(job["max_attempts"]), JOB_MAX_ATTEMPTS):
            cur.execute(
                """
                UPDATE jobs
                SET status = 'queued',
                    error = %s,
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    updated_at = now()
                WHERE id = %s AND lease_token = %s AND status = 'running'
                """,
                (err_msg, job_id, lease_token),
            )
        else:
            cur.execute(
                """
                UPDATE jobs
                SET status = 'failed',
                    error = %s,
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    updated_at = now()
                WHERE id = %s AND lease_token = %s AND status = 'running'
                """,
                (err_msg, job_id, lease_token),
            )
            if cur.rowcount > 0:
                cur.execute("DELETE FROM job_inputs WHERE job_id = %s", (job_id,))
                append_audit_event(
                    cur,
                    project_id=project_id,
                    actor_id=None,
                    action="job.failed",
                    target_id=job_id,
                )
        return cur.rowcount > 0


def run_once(database_url: str, *, timeout_seconds: int = JOB_TIMEOUT_SECONDS) -> bool:
    """Claim and process a single job if available. Returns True if a job was processed."""
    job = claim_next_job(database_url)
    if job is None:
        return False
    with observe.following(job.get("request_id"), job.get("trace_parent")):
        with observe.span("worker", "check job") as attributes:
            started = time.monotonic()
            process_job(database_url, job, timeout_seconds=timeout_seconds)
            result = _result_of(database_url, job["id"])
            attributes["csx.result"] = result
        observe.NUMBERS.count("csx_jobs_processed_total", result=result)
        observe.log(
            "worker",
            "job_processed",
            level="INFO" if result == "done" else "WARN",
            status=result,
            resource_type="job",
            resource_id=job["id"],
            tenant_ref=observe.ref(job["project_id"]),
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    return True


def _result_of(database_url: str, job_id: str) -> str:
    with connect(database_url) as conn, conn.cursor() as cur:
        cur.execute("SELECT status FROM jobs WHERE id = %s", (job_id,))
        row = cur.fetchone()
    return str(row["status"]) if row else "gone"


def detect(database_url: str) -> int:
    """Look for misuse and open the incidents."""
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT csx_detect() AS n")
        row = cur.fetchone()
    return int(row["n"]) if row else 0


def main() -> int:
    check_at_start("worker")
    db_url = os.environ.get("CSX_DATABASE_URL", "").strip()
    if not db_url:
        print("Error: CSX_DATABASE_URL is required", file=sys.stderr)
        return 1
    last_cleanup: float | None = None
    last_look: float | None = None
    for result in ("done", "queued", "failed"):
        observe.NUMBERS.count("csx_jobs_processed_total", 0, result=result)
    observe.NUMBERS.count("csx_database_errors_total", 0)
    observe.serve_program(
        db_url,
        ("csx_jobs", "csx_checks", "csx_scan", "csx_audit_chain", "csx_incidents"),
    )
    while True:
        try:
            if last_cleanup is None or (
                time.monotonic() - last_cleanup >= JOB_CLEANUP_INTERVAL_SECONDS
            ):
                cleanup_expired_inputs(db_url)
                make_due_reports(db_url)
                last_cleanup = time.monotonic()
            if last_look is None or time.monotonic() - last_look >= 60:
                detect(db_url)
                last_look = time.monotonic()
            worked = run_once(db_url)
            HEARTBEAT_FILE.touch()
        except psycopg.Error as exc:
            # The database may restart. The lease gives an open job back after a minute.
            observe.NUMBERS.count("csx_database_errors_total")
            observe.log(
                "worker",
                "worker_error",
                level="ERROR",
                type=type(exc).__name__,
                error_code=type(exc).__name__,
                retryable=True,
            )
            worked = False
            time.sleep(4.0)
        if not worked:
            time.sleep(1.0)


if __name__ == "__main__":
    raise SystemExit(main())
