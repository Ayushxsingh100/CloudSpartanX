"""What an operator does to a running product, one command each (``admin``, second day B-09).

Each command says what it did and adds an event to the audit of the accounts. With ``trial`` it
says what it would do and changes nothing. No password and no key is ever printed: a new one is
written into the settings file that the person names, and nowhere else.
"""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import uuid
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

from psycopg import sql

from cloudspartanx_api.connectors import secret_name
from cloudspartanx_api.db import append_audit_event, connect

ROLES = ("api", "worker", "sender", "ai")
WEBHOOK_KEY = "CSX_WEBHOOK_SECRET"
# Kinds of connection that only check a signature of ours, or whose signature we check.
OUR_KEYS = ("webhook", "siem", "github_events")


class OpsError(Exception):
    """Why nothing was done. The message ends with what to do next."""


def _audit(cur, action: str, target: str = "") -> None:
    target = " ".join(target.split())[:120]
    append_audit_event(cur, project_id=None, actor_id=None, action=action, target_id=target)


# --- The settings file ----------------------------------------------------------------------


def read_settings(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise OpsError(f"There is no settings file {path}. Next: give the file with --env-file.")
    found = {}
    for line in _lines(path):
        name, mark, value = line.partition("=")
        if mark and not line.lstrip().startswith("#"):
            found[name.strip()] = value.strip()
    return found


def _lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8-sig").splitlines()
    except UnicodeDecodeError:
        raise OpsError(f"{path} is not a text file in UTF-8. Next: save it as UTF-8.") from None


def write_settings(path: Path, changes: dict[str, str | None]) -> None:
    """Change these lines, and keep every other line. ``None`` takes a line out."""
    written: set[str] = set()
    lines = []
    for line in _lines(path):
        name = line.partition("=")[0].strip()
        if name in changes and not line.lstrip().startswith("#"):
            # A name that stands twice becomes one line: the later one would win otherwise.
            if name not in written and changes[name] is not None:
                lines.append(f"{name}={changes[name]}")
            written.add(name)
        else:
            lines.append(line)
    lines += [f"{n}={v}" for n, v in changes.items() if n not in written and v is not None]
    part = path.with_name(path.name + ".part")
    part.unlink(missing_ok=True)
    with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as target:
        target.write(("\n".join(lines) + "\n").encode("utf-8"))
    os.replace(part, path)


# --- Backup and restore ---------------------------------------------------------------------


def _tool(name: str) -> str:
    folder = os.environ.get("CSX_PG_BIN", "").strip() or None
    program = shutil.which(name, path=folder)
    if program is None:
        raise OpsError(
            f"{name} is not here. Next: install the PostgreSQL client tools of the version of "
            "your server, or name their folder in CSX_PG_BIN."
        )
    return program


def _plain_address(url: str) -> None:
    """Only a form whose password can be taken out, so it never stands on a command line."""
    parts = urlsplit(url)
    if parts.scheme not in ("postgresql", "postgres") or "password=" in parts.query.lower():
        raise OpsError(
            "The password would stand on a command line. Next: write the address as "
            "postgresql://user:password@host:5432/database."
        )


def _run_tool(program: str, url: str, *args: str) -> None:
    """The password goes to the program in its environment, never on its command line."""
    parts = urlsplit(url)
    env = dict(os.environ)
    netloc = parts.netloc.rpartition("@")[2]
    if parts.username:
        netloc = f"{parts.username}@{netloc}"
    if parts.password:
        env["PGPASSWORD"] = unquote(parts.password)
    plain = urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))
    done = subprocess.run(
        [program, f"--dbname={plain}", *args],
        env=env,
        capture_output=True,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if done.returncode:
        raise OpsError(done.stderr.decode(errors="replace").strip()[-500:])


def backup(url: str, file: Path, *, trial: bool) -> str:
    program = _tool("pg_dump")
    _plain_address(url)
    if file.exists():
        raise OpsError(f"{file} exists already. Next: give a new name.")
    if not file.parent.is_dir():
        raise OpsError(f"There is no folder {file.parent}. Next: make it first.")
    with connect(url) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM pg_tables WHERE schemaname = 'public'")
        tables = cur.fetchone()["n"]
        if trial:
            return f"Trial: would save {tables} tables into {file}. Nothing was changed."
        with conn.transaction():
            _audit(cur, "backup.made", file.name)  # before, so that the backup holds it
    part = file.with_name(file.name + ".part")
    try:
        os.close(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        raise OpsError(
            f"{part} is there: another backup runs, or one was cut off. "
            "Next: wait, or delete that file."
        ) from None
    try:
        _run_tool(program, url, "--format=custom", f"--file={part}")
        os.replace(part, file)
    finally:
        part.unlink(missing_ok=True)
    return (
        f"Saved {tables} tables into {file} ({file.stat().st_size} bytes). It holds names, "
        "findings and the hashes of tokens: keep it as private as a password."
    )


def restore(url: str, file: Path, *, trial: bool) -> str:
    """Only into an empty database, so a backup never writes over data."""
    program = _tool("pg_restore")
    _plain_address(url)
    if not file.is_file():
        raise OpsError(f"There is no backup {file}. Next: give the file of a backup.")
    with connect(url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM pg_tables WHERE schemaname = 'public'")
        if cur.fetchone()["n"]:
            raise OpsError(
                "The database is not empty, and a backup never writes over data. "
                "Next: make an empty database and name it with --database-url."
            )
        if trial:
            return f"Trial: would put {file} into the empty database. Nothing was changed."
        for role in ROLES:  # a backup of one database does not hold its roles
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (f"csx_{role}",))
            if cur.fetchone() is None:
                cur.execute(
                    sql.SQL(
                        "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
                    ).format(sql.Identifier(f"csx_{role}"))
                )
    _run_tool(
        program, url, "--exit-on-error", "--single-transaction", "--clean", "--if-exists", str(file)
    )
    with connect(url) as conn, conn.transaction(), conn.cursor() as cur:
        _audit(cur, "backup.restored", file.name)
        cur.execute("SELECT count(*) AS n FROM pg_tables WHERE schemaname = 'public'")
        tables = cur.fetchone()["n"]
    return (
        f"Restored {tables} tables from {file}. Next: run `admin migrate`, which sets the "
        "passwords of the programs, then `admin check-audit`."
    )


# --- Passwords and keys ---------------------------------------------------------------------


def _one_at_a_time(cur) -> None:
    """Two commands at once would each read the file before the other has written it."""
    cur.execute("SELECT pg_advisory_xact_lock(hashtextextended('ops:settings', 0))")


def _connection_with_our_key(cur, connection: str) -> str:
    """The id of a connection whose key we may make. Other keys come from the other service."""
    try:
        cid = str(uuid.UUID(connection))
    except ValueError:
        raise OpsError("A connection is named by its id. Next: copy the id.") from None
    cur.execute("SELECT kind FROM connections WHERE id = %s AND removed_at IS NULL", (cid,))
    row = cur.fetchone()
    if row is None:
        raise OpsError("There is no connection with this id. Next: check the id.")
    if row["kind"] not in OUR_KEYS:
        raise OpsError(
            f"The secret of a {row['kind']} connection is given by the other service. "
            "Next: make a new one there and write it into the settings file."
        )
    return cid


def new_db_password(url: str, role: str, env_file: Path, *, trial: bool) -> str:
    name = f"CSX_DB_{role.upper()}_PASSWORD"
    read_settings(env_file)  # it is there, and it can be read
    if trial:
        return (
            f"Trial: would give the database role csx_{role} a new password and write it as "
            f"{name} into {env_file}. Nothing was changed."
        )
    password = secrets.token_hex(24)
    with connect(url) as conn, conn.transaction(), conn.cursor() as cur:
        _one_at_a_time(cur)
        change = sql.SQL("ALTER ROLE {} WITH PASSWORD {}")
        cur.execute(change.format(sql.Identifier(f"csx_{role}"), sql.Literal(password)))
        _audit(cur, "database_password.changed", f"csx_{role}")
        # Inside the change: if the file cannot be written, the old password stays.
        write_settings(env_file, {name: password})
    return (
        f"The database role csx_{role} has a new password, written as {name} into {env_file}. "
        f"Next: start the {role} program again. Until then its open connections go on."
    )


def new_keys(url: str, env_file: Path, *, connection: str | None, finish: bool, trial: bool) -> str:
    """A key is changed in two steps, so no message is lost on the way.

    First the new key is written beside the old one (``..._NEXT``): messages that go out carry a
    signature of each, and messages that come in may be signed with either. When the other side
    has the new key, ``--finish`` makes it the only one.
    """
    with connect(url) as conn, conn.transaction(), conn.cursor() as cur:
        _one_at_a_time(cur)
        if connection is None:
            name, what = WEBHOOK_KEY, "the webhook"
        else:
            cid = _connection_with_our_key(cur, connection)
            name, what = secret_name(cid), f"connection {cid}"
        now = read_settings(env_file)
        coming = f"{name}_NEXT"
        changes: dict[str, str | None]
        if finish:
            if not now.get(coming):
                raise OpsError(f"{env_file} has no {coming}. Next: run new-keys without --finish.")
            if trial:
                return f"Trial: would make {coming} the only key of {what}. Nothing was changed."
            changes = {name: now[coming], coming: None}
            action, said = "keys.finished", (
                f"The new key of {what} is now the only one, as {name} in {env_file}. "
                "Next: start the sender again."
            )
        else:
            if now.get(coming):
                raise OpsError(f"{env_file} has {coming} already. Next: run new-keys --finish.")
            if trial:
                return (
                    f"Trial: would write a new key of {what} as {coming} into {env_file}, beside "
                    "the old one. Nothing was changed."
                )
            changes = {coming: secrets.token_hex(32)}
            action, said = "keys.added", (
                f"A new key of {what} is written as {coming} into {env_file}. The old one still "
                "counts. Next: start the sender again, give the new key to the other side, and "
                "then run new-keys --finish."
            )
        _audit(cur, action, name)
        write_settings(env_file, changes)
    return said


# --- Sessions and messages ------------------------------------------------------------------


def end_sessions(url: str, user: str | None, *, trial: bool) -> str:
    who = None
    if user is not None:
        try:
            who = str(uuid.UUID(user))
        except ValueError:
            raise OpsError("A person is named by their id. Next: copy the id.") from None
    with connect(url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "SELECT (SELECT count(*) FROM users WHERE %(u)s::uuid IS NULL OR id = %(u)s::uuid) "
            "AS people, (SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL "
            "AND (%(u)s::uuid IS NULL OR user_id = %(u)s::uuid)) AS tokens",
            {"u": who},
        )
        counted = cur.fetchone()
        if who is not None and not counted["people"]:
            raise OpsError("There is no person with this id. Next: check the id.")
        told = f"{counted['people']} people and {counted['tokens']} tokens"
        if trial:
            return f"Trial: would end the sessions of {told}. Nothing was changed."
        cur.execute(
            "UPDATE users SET signed_out_at = clock_timestamp() "
            "WHERE %(u)s::uuid IS NULL OR id = %(u)s::uuid",
            {"u": who},
        )
        cur.execute(
            "UPDATE api_tokens SET revoked_at = now() WHERE revoked_at IS NULL "
            "AND (%(u)s::uuid IS NULL OR user_id = %(u)s::uuid)",
            {"u": who},
        )
        _audit(cur, "sessions.ended", who or "everyone")
    return (
        f"Ended the sessions of {told}, tokens of automations included. Next: people sign in "
        "again, or get a token with `admin create-user`."
    )


def stop_messages(url: str, *, start: bool, trial: bool) -> str:
    with connect(url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "SELECT (SELECT count(*) FROM outbox_events WHERE status = 'waiting') + "
            "(SELECT count(*) FROM connection_deliveries WHERE status = 'waiting') AS waiting, "
            "EXISTS (SELECT 1 FROM outgoing_stop) AS stopped"
        )
        now = cur.fetchone()
        waiting = f"{now['waiting']} messages wait"
        if trial:
            does = "start outgoing messages again" if start else "stop all outgoing messages"
            return f"Trial: would {does}. {waiting}. Nothing was changed."
        if start:
            cur.execute("DELETE FROM outgoing_stop")
            _audit(cur, "messages.started")
            return f"Outgoing messages run again. {waiting} and go out now."
        cur.execute("INSERT INTO outgoing_stop DEFAULT VALUES ON CONFLICT DO NOTHING")
        _audit(cur, "messages.stopped")
    return (
        f"All outgoing messages are stopped. {waiting} and none is lost. A message that was on "
        "its way at this moment may still arrive. Next: `admin stop-messages --start`."
    )
