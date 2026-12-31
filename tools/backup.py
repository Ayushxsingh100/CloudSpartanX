"""Save the database of the Docker containers in one file, and put it back.

    python tools/backup.py save csx-2026-12-30.dump
    python tools/backup.py restore csx-2026-12-30.dump

The file holds everything in the database: names, findings and the hashes of tokens. Keep it as
private as a password. ``restore`` works only on an empty database and never writes over data.

A new start from a backup:

    docker compose -p csx-phase6 up -d --wait db
    python tools/backup.py restore csx-2026-12-30.dump
    docker compose -p csx-phase6 up -d --wait
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import IO, Any, Final

ROLES: Final = ("csx_api", "csx_worker", "csx_sender", "csx_ai")


def in_database(project: str, script: str, stdin: Any = None, stdout: Any = None) -> bytes:
    """Run a shell script in the database container. Raises RuntimeError when it fails."""
    done = subprocess.run(
        ["docker", "compose", "-p", project, "exec", "-T", "db", "sh", "-ec", script],
        stdin=stdin if stdin is not None else subprocess.DEVNULL,
        stdout=stdout if stdout is not None else subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if done.returncode:
        raise RuntimeError(done.stderr.decode(errors="replace").strip()[-500:])
    return done.stdout or b""


def sql(project: str, text: str) -> str:
    """Run SQL as the owner of the database and return the plain answer."""
    quoted = text.replace("'", "'\"'\"'")
    call = f"""psql -XAtq -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c '{quoted}'"""
    return in_database(project, call).decode().strip()


def save(project: str, file: Path) -> int:
    part = file.with_name(file.name + ".part")
    target: IO[bytes]
    try:
        with part.open("xb") as target:
            part.chmod(0o600)
            call = 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom'
            in_database(project, call, stdout=target)
        part.rename(file)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    return file.stat().st_size


def restore(project: str, file: Path) -> None:
    tables = "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"
    if sql(project, tables) != "0":
        raise RuntimeError("the database is not empty. A backup never writes over data.")
    for role in ROLES:
        # A backup of one database does not hold its roles. The migrate step sets the passwords.
        sql(
            project,
            f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN "
            f"CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; "
            "END IF; END $$",
        )
    call = (
        'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --exit-on-error --single-transaction '
        "--clean --if-exists"
    )
    with file.open("rb") as source:
        in_database(project, call, stdin=source)


def main() -> int:
    parser = argparse.ArgumentParser(description=str(__doc__).splitlines()[0])
    parser.add_argument("action", choices=("save", "restore"))
    parser.add_argument("file", type=Path)
    parser.add_argument("--project", default="csx-phase6", help="name of the compose project")
    args = parser.parse_args()
    try:
        if args.action == "save":
            if args.file.exists():
                raise RuntimeError(f"{args.file} exists already")
            print(f"Saved {save(args.project, args.file)} bytes in {args.file}. Keep it private.")
        else:
            restore(args.project, args.file)
            print("Restored. Now run: docker compose -p csx-phase6 up -d --wait")
    except (RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
