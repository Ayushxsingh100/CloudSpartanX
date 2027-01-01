"""A long run: many rounds of ``watch`` with a simulated clock, and many check jobs (Phase 27).

    python tools/soak.py --database <owner address> --worker <worker address> --project <id>

Memory, open files and database connections are measured after the start and then again and
again. They must stay flat. Use only a local database: the jobs stay in it.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import gc
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any, Final

import psycopg

from cloudspartanx import clock
from cloudspartanx.cli import _watch_scan
from cloudspartanx.watch_round import run_round
from cloudspartanx_api.worker import run_once

EVERY: Final = timedelta(minutes=15)
POINTS: Final = 10
THREADS: Final = 8
# How much more than after the start still counts as flat.
ALLOWED: Final = {"memory_bytes": 5_000_000, "open_files": 20, "connections": 2}
_JOBS: Final = """
WITH made AS (
  INSERT INTO jobs (project_id, kind, status)
  SELECT %(project)s, 'check', 'queued' FROM generate_series(1, %(number)s) RETURNING id)
INSERT INTO job_inputs (job_id, project_id, old_files, new_files, expires_at)
SELECT id, %(project)s, %(old)s::jsonb, %(new)s::jsonb, now() + interval '1 hour' FROM made
"""


def open_files() -> int:
    """Open handles of this program: on Windows all handles, else the file descriptors."""
    if os.name != "nt":
        return len(os.listdir("/proc/self/fd"))
    kernel = ctypes.WinDLL("kernel32")
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    count = ctypes.c_ulong()
    if not kernel.GetProcessHandleCount(kernel.GetCurrentProcess(), ctypes.byref(count)):
        raise OSError("the open handles cannot be counted")
    return int(count.value)


def measure(database: str) -> dict[str, int]:
    gc.collect()
    with psycopg.connect(database) as conn:
        row = conn.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND pid <> pg_backend_pid()"
        ).fetchone()
    assert row is not None
    return {
        "memory_bytes": tracemalloc.get_traced_memory()[0],
        "open_files": open_files(),
        "connections": int(row[0]),
    }


def grown(points: list[dict[str, int]]) -> list[str]:
    """Which of the numbers is not flat: compared with the point after the start."""
    first = points[0]
    return [
        f"{name}: {first[name]} after the start, {max(p[name] for p in points[1:])} later"
        for name, more in ALLOWED.items()
        if max(p[name] for p in points[1:]) > first[name] + more
    ]


def watch(rounds: int, database: str) -> list[dict[str, int]]:
    """Rounds of ``watch``, 15 simulated minutes apart. AWS is read once and then replayed."""
    args = argparse.Namespace(
        fake=True, connections=None, region=["us-east-1"], profile=None, rules=None
    )
    points: list[dict[str, int]] = []
    real = clock.utc_now
    now = real()
    with tempfile.TemporaryDirectory(prefix="csx-soak-") as home:
        read = Path(home, "read")
        read.mkdir()
        index = _watch_scan(args, with_rules=False)(read)

        def replay(folder: Path) -> Path:
            shutil.copytree(read, folder, dirs_exist_ok=True)
            return folder / Path(index).relative_to(read)

        clock.utc_now = lambda: now
        try:
            for number in range(1, rounds + 1):
                now += EVERY
                run_round(
                    scan=replay,
                    rules_path=None,
                    data_dir=Path(home, "data"),
                    channels=[],
                    include_names=False,
                    warn_at=0.8,
                    pause=EVERY,
                    where="us-east-1",
                )
                if number % (rounds // POINTS) == 0:
                    points.append(measure(database))
        finally:
            clock.utc_now = real
    return points


def jobs(number: int, database: str, worker: str, project: str) -> list[dict[str, int]]:
    old = {"main.tf": 'resource "aws_vpc" "a" {\n  cidr_block = "10.0.0.0/16"\n}\n'}
    new = {"main.tf": old["main.tf"] + "# a note\n"}
    points: list[dict[str, int]] = []
    stop = threading.Event()

    def drain() -> None:
        while not stop.is_set() and run_once(worker):
            pass

    with ThreadPoolExecutor(THREADS) as pool:
        for _ in range(POINTS):
            values = {
                "project": project,
                "number": number // POINTS,
                "old": json.dumps(old),
                "new": json.dumps(new),
            }
            with psycopg.connect(database) as conn:
                conn.execute(_JOBS, values)
            # The line of the log of each job is not what is looked at here.
            with contextlib.redirect_stdout(io.StringIO()):
                for done in [pool.submit(drain) for _ in range(THREADS)]:
                    done.result()
            points.append(measure(database))
    return points


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=str(__doc__).splitlines()[0])
    parser.add_argument("--database", required=True, help="address of the owner of the database")
    parser.add_argument("--worker", required=True, help="address of the database for the worker")
    parser.add_argument("--project", required=True)
    parser.add_argument("--rounds", type=int, default=2000)
    parser.add_argument("--jobs", type=int, default=2000)
    args = parser.parse_args(argv)
    tracemalloc.start()
    watched = watch(args.rounds, args.database)
    worked = jobs(args.jobs, args.database, args.worker, args.project)
    with psycopg.connect(args.database) as conn:
        states = dict(
            conn.execute(
                "SELECT status, count(*) FROM jobs WHERE project_id = %s GROUP BY status",
                (args.project,),
            ).fetchall()
        )
    wrong = [f"watch {w}" for w in grown(watched)] + [f"jobs {w}" for w in grown(worked)]
    if states.get("done", 0) != args.jobs:
        wrong.append(f"the jobs ended as {states}")
    result: dict[str, Any] = {
        "rounds": args.rounds,
        "jobs": args.jobs,
        "states": states,
        "watch": [watched[0], watched[-1]],
        "work": [worked[0], worked[-1]],
        "wrong": wrong,
    }
    print(json.dumps(result))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
