"""Save the database of the Docker containers in one file, and put it back.

    python tools/backup.py save csx-2026-12-30.dump
    python tools/backup.py restore csx-2026-12-30.dump

The file holds everything in the database: names, findings and the hashes of tokens. Keep it as
private as a password. ``restore`` works only on an empty database and never writes over data.

A new start from a backup:

    docker compose -p csx-phase6 up -d --wait db
    python tools/backup.py restore csx-2026-12-30.dump
    docker compose -p csx-phase6 up -d --wait

Recovery to a chosen minute, for a PostgreSQL whose folder you can reach (not the containers).
A backup of the whole server and the write-ahead log bring it back to any later time:

    python tools/backup.py wal-on <data folder> --archive <folder for the log>   # then restart it
    python tools/backup.py base <new folder> --port 5432 --pg-bin <folder of pg_basebackup>
    python tools/backup.py recover <that folder> --archive <folder> --data <new data folder> \\
        --to "2027-01-01 12:00:00+00"
"""

from __future__ import annotations

import argparse
import os
import shutil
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


def _quoted(value: str) -> str:
    """A text in a configuration file of PostgreSQL."""
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def _add(data: Path, settings: dict[str, str]) -> None:
    with (data / "postgresql.conf").open("a", encoding="utf-8") as conf:
        for name, value in settings.items():
            conf.write(f"\n{name} = {_quoted(value)}")
        conf.write("\n")


def keep_wal(data: Path, archive: Path) -> None:
    """Keep the write-ahead log: every full part is copied away. Restart the server after this."""
    archive.mkdir(parents=True, exist_ok=True)
    target = str(archive.resolve())
    if os.name == "nt":
        command = f'if not exist "{target}\\%f" copy "%p" "{target}\\%f"'
    else:
        command = f'test -f "{target}/%f" || cp "%p" "{target}/%f"'
    settings = {"wal_level": "replica", "archive_mode": "on", "archive_command": command}
    # A part is closed after a minute, so at most a minute is in no copy.
    _add(data, {**settings, "archive_timeout": "60s"})


def base_backup(pg_bin: Path, port: int, target: Path, *, user: str = "postgres") -> None:
    program = shutil.which("pg_basebackup", path=str(pg_bin))
    if program is None:
        raise RuntimeError(f"pg_basebackup is not in {pg_bin}")
    call = [program, "-D", str(target), "-h", "127.0.0.1", "-p", str(port), "-U", user]
    done = subprocess.run([*call, "-X", "stream", "-c", "fast"], capture_output=True, check=False)
    if done.returncode:
        raise RuntimeError(done.stderr.decode(errors="replace").strip()[-500:])


def prepare_recovery(base: Path, archive: Path, data: Path, moment: str) -> None:
    """A new data folder that, when started, goes back to ``moment``. Nothing is written over."""
    if data.exists():
        raise RuntimeError(f"{data} exists already")
    shutil.copytree(base, data)
    data.chmod(0o700)
    source = str(archive.resolve())
    command = f'copy "{source}\\%f" "%p"' if os.name == "nt" else f'cp "{source}/%f" "%p"'
    _add(
        data,
        {
            "restore_command": command,
            "recovery_target_time": moment,
            "recovery_target_action": "promote",
            # The recovered server must not write into the log of the damaged one.
            "archive_mode": "off",
        },
    )
    (data / "recovery.signal").touch()


def main() -> int:
    parser = argparse.ArgumentParser(description=str(__doc__).splitlines()[0])
    parser.add_argument("action", choices=("save", "restore", "wal-on", "base", "recover"))
    parser.add_argument("file", type=Path, help="the file, or the folder of the last three actions")
    parser.add_argument("--archive", type=Path, help="folder for the write-ahead log")
    parser.add_argument("--data", type=Path, help="new data folder for recover")
    parser.add_argument("--to", help="the time to go back to, with a time zone")
    parser.add_argument("--port", type=int, default=5432)
    parser.add_argument("--pg-bin", type=Path, help="folder with pg_basebackup")
    parser.add_argument("--project", default="csx-phase6", help="name of the compose project")
    args = parser.parse_args()
    needed = {"wal-on": ["archive"], "base": ["pg_bin"], "recover": ["archive", "data", "to"]}
    missing = [n for n in needed.get(args.action, []) if getattr(args, n) is None]
    if missing:
        parser.error(f"{args.action} needs --{', --'.join(missing).replace('_', '-')}")
    try:
        if args.action == "wal-on":
            keep_wal(args.file, args.archive)
            print("The log is kept from the next start of the server.")
        elif args.action == "base":
            base_backup(args.pg_bin, args.port, args.file)
            print(f"Saved the whole server in {args.file}. Keep it private.")
        elif args.action == "recover":
            prepare_recovery(args.file, args.archive, args.data, args.to)
            print(f"Now start the server with the data folder {args.data}.")
        elif args.action == "save":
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
