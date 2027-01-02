"""Admin commands: create the first local user, and check the audit chains."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import psycopg

from cloudspartanx_api import ops
from cloudspartanx_api.auth import clamp_token_expiry, generate_api_token
from cloudspartanx_api.check_config import PROGRAMS, check, stage_of
from cloudspartanx_api.db import append_audit_event, connect, verify_audit_chain


def create_user(database_url: str, display_name: str, *, days: int = 30) -> tuple[str, str]:
    plain, digest = generate_api_token()
    expires = clamp_token_expiry(days)
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO users (provider, provider_subject, display_name)
            VALUES ('local', %s, %s)
            RETURNING id
            """,
            (digest[:32], display_name),
        )
        row = cur.fetchone()
        assert row is not None
        user_id = str(row["id"])
        cur.execute(
            """
            INSERT INTO api_tokens (user_id, token_hash, label, expires_at)
            VALUES (%s, %s, 'initial-admin', %s)
            """,
            (user_id, digest, expires),
        )
        append_audit_event(
            cur,
            project_id=None,
            actor_id=user_id,
            action="user.created",
            target_id=user_id,
        )
    return user_id, plain


def broken_audit_chains(database_url: str) -> tuple[int, list[str]]:
    """Compute every audit chain again. Returns how many there are and which ones are broken."""
    with connect(database_url) as conn, conn.cursor() as cur:
        cur.execute("SELECT DISTINCT project_id FROM audit_events")
        chains = [str(r["project_id"]) if r["project_id"] else None for r in cur.fetchall()]
        return len(chains), [c or "accounts" for c in chains if not verify_audit_chain(cur, c)]


def migrate(*, trial: bool = False) -> int:
    """The step before the programs start: the database tables, and a sign-in for each role."""
    from alembic import command
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from psycopg import sql

    url = os.environ.get("CSX_MIGRATION_DATABASE_URL", "").strip()
    passwords = {
        role: os.environ.get(f"CSX_DB_{name}_PASSWORD", "")
        for role, name in (
            ("csx_api", "API"),
            ("csx_worker", "WORKER"),
            ("csx_sender", "SENDER"),
            ("csx_ai", "AI"),
        )
    }
    if not url or not passwords["csx_api"] or not passwords["csx_worker"]:
        print("Error: set CSX_MIGRATION_DATABASE_URL, CSX_DB_API_PASSWORD and", file=sys.stderr)
        print("CSX_DB_WORKER_PASSWORD, then run it again", file=sys.stderr)
        return 1
    config = Config(str(Path(__file__).parent / "migrations" / "alembic.ini"))
    if trial:
        with connect(url) as conn, conn.cursor() as cur:
            cur.execute("SELECT to_regclass('alembic_version') IS NOT NULL AS known")
            at = []
            if cur.fetchone()["known"]:
                cur.execute("SELECT version_num FROM alembic_version")
                at = [row["version_num"] for row in cur.fetchall()]
        head = ScriptDirectory.from_config(config).get_current_head()
        roles = ", ".join(role for role, password in passwords.items() if password)
        print(
            f"Trial: would bring the database from {', '.join(at) or 'empty'} to {head} and let "
            f"{roles} sign in. Nothing was changed."
        )
        return 0
    command.upgrade(config, "head")
    with connect(url, autocommit=True) as conn, conn.cursor() as cur:
        for role, password in passwords.items():
            if password:  # the sender and the AI worker are off without one
                alter = sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}")
                cur.execute(alter.format(sql.Identifier(role), sql.Literal(password)))
    print("The database is up to date, and the programs can sign in.")
    return 0


def _check_config(program: str | None) -> int:
    """All programs share these settings here, so their roles are compared only for one."""
    asked = (program,) if program else PROGRAMS
    found = [p for name in asked for p in check(name, os.environ, strict_role=program is not None)]
    for problem in found:
        print(problem)
    stage = stage_of(os.environ)
    if not found:
        print(f"Nothing to report for the stage {stage}.")
        return 0
    print(f"{len(found)} to repair for the stage {stage}. Next: change them and run this again.")
    return 1


def _operate(args: argparse.Namespace) -> int:
    url, trial = args.database_url, args.trial
    try:
        if args.command == "backup":
            told = ops.backup(url, args.file, trial=trial)
        elif args.command == "restore":
            told = ops.restore(url, args.file, trial=trial)
        elif args.command == "new-db-password":
            told = ops.new_db_password(url, args.role, args.env_file, trial=trial)
        elif args.command == "new-keys":
            told = ops.new_keys(
                url, args.env_file, connection=args.connection, finish=args.finish, trial=trial
            )
        elif args.command == "end-sessions":
            told = ops.end_sessions(url, args.user, trial=trial)
        else:
            told = ops.stop_messages(url, start=args.start, trial=trial)
    except ops.OpsError as exc:
        print(f"Nothing was done. {exc}", file=sys.stderr)
        return 1
    except (psycopg.Error, OSError) as exc:
        # The type only: a message of the database can name the address with its password.
        print(f"Nothing was done: {type(exc).__name__}. Next: check the database address and "
              "the file, then run it again.", file=sys.stderr)  # fmt: skip
        return 1
    print(told)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cloudspartanx-api-admin")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("create-user", help="Create a local user and print one API token")
    p.add_argument("--name", required=True, help="Display name (no email)")
    p.add_argument("--days", type=int, default=30, help="Token lifetime (1-90 days)")
    audit = sub.add_parser("check-audit", help="Check that no audit event was changed or removed")
    up = sub.add_parser("migrate", help="Bring the database up to date, let the programs sign in")
    config = sub.add_parser("check-config", help="Say what is missing, wrong or dangerous")
    config.add_argument("--program", choices=PROGRAMS, help="Only this program (normally: all)")
    save = sub.add_parser("backup", help="Save the database into one new file")
    load = sub.add_parser("restore", help="Put a backup into an empty database")
    for command in (save, load):
        command.add_argument("file", type=Path)
    password = sub.add_parser("new-db-password", help="A new database password for one program")
    password.add_argument("--role", required=True, choices=ops.ROLES)
    keys = sub.add_parser("new-keys", help="A new signing key, in two steps that lose no message")
    keys.add_argument("--connection", help="id of a connection (without it: the webhook)")
    keys.add_argument("--finish", action="store_true", help="make the new key the only one")
    for command in (password, keys):
        command.add_argument("--env-file", required=True, type=Path)
    sessions = sub.add_parser("end-sessions", help="End all sessions and tokens")
    sessions.add_argument("--user", help="id of one person (without it: everyone)")
    messages = sub.add_parser("stop-messages", help="Hold all outgoing messages")
    messages.add_argument("--start", action="store_true", help="let them go out again")
    audit.add_argument("--trial", action="store_true", help="say it, check nothing")
    up.add_argument("--trial", action="store_true", help="say it, change nothing")
    p.add_argument("--trial", action="store_true", help="say it, change nothing")
    operations = (save, load, password, keys, sessions, messages)
    for command in operations:
        command.add_argument("--trial", action="store_true", help="say it, change nothing")
    for command in (p, audit, *operations):
        command.add_argument(
            "--database-url",
            default=os.environ.get("CSX_MIGRATION_DATABASE_URL")
            or os.environ.get("CSX_DATABASE_URL", ""),
        )
    args = parser.parse_args(argv)
    if args.command == "migrate":
        return migrate(trial=args.trial)
    if args.command == "check-config":
        return _check_config(args.program)
    if not args.database_url:
        print("Error: database URL required", file=sys.stderr)
        return 1
    if args.command not in ("create-user", "check-audit"):
        return _operate(args)
    if args.command == "check-audit":
        with connect(args.database_url) as conn, conn.cursor() as cur:
            cur.execute("SELECT to_regclass('audit_events') IS NOT NULL AS held")
            held = cur.fetchone()["held"]
        if args.trial:
            there = "the audit chains" if held else "no audit: this database holds no tables"
            print(f"Trial: would check this database. Found {there}. Nothing was checked.")
            return 0
        if not held:
            print("This database holds no audit, so nothing was checked.", file=sys.stderr)
            return 1
        total, broken = broken_audit_chains(args.database_url)
        print(f"{total} audit chains, {len(broken)} broken: {', '.join(broken) or 'none'}")
        return 1 if broken else 0
    if args.trial:
        print(f"Trial: would create the user {args.name} with one token. Nothing was changed.")
        return 0
    user_id, token = create_user(args.database_url, args.name, days=args.days)
    print(f"Created user {user_id}")
    print(f"Token (shown once): {token}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
