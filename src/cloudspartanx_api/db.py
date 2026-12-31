"""psycopg 3 helpers enforcing SET LOCAL app.user_id and hash-chained audit logging."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC
from typing import Any, Final

import psycopg
from psycopg.rows import dict_row

from cloudspartanx_api import observe

GENESIS_HASH: Final = "0" * 64


@contextmanager
def connect(database_url: str, *, autocommit: bool = False) -> Iterator[psycopg.Connection[Any]]:
    options = observe.connect_options()
    extra: dict[str, Any] = {"options": options} if options else {}
    with psycopg.connect(
        database_url, row_factory=dict_row, autocommit=autocommit, **extra
    ) as conn:
        yield conn


@contextmanager
def user_tx(conn: psycopg.Connection[Any], user_id: str) -> Iterator[psycopg.Cursor[Any]]:
    """Open a transaction with SET LOCAL app.user_id so reused connections never leak it."""
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT set_config('app.user_id', %s, true)", (str(user_id),))
        yield cur


def tx_lock(cur: psycopg.Cursor[Any], *parts: str) -> None:
    """Take a lock on a name until the transaction ends."""
    cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (":".join(parts),))


def append_audit_event(
    cur: psycopg.Cursor[Any],
    *,
    project_id: str | None,
    actor_id: str | None,
    action: str,
    target_id: str = "",
) -> None:
    """Add one event. The database function takes the lock and builds the hash chain."""
    try:
        cur.execute(
            "SELECT csx_append_audit(%s::uuid, %s::uuid, %s, %s)",
            (project_id, actor_id, action, target_id),
        )
    except psycopg.Error:
        observe.NUMBERS.count("csx_audit_write_failures_total")
        raise


def verify_audit_chain(cur: psycopg.Cursor[Any], project_id: str | None) -> bool:
    """Compute the hash chain of one project again. Without a project, the account events."""
    cur.execute(
        """
        SELECT project_id, actor_id, action, target_id, prev_hash, event_hash, created_at
        FROM audit_events
        WHERE project_id IS NOT DISTINCT FROM %s::uuid
        ORDER BY seq ASC
        """,
        (project_id,),
    )
    expected_prev = GENESIS_HASH
    for row in cur.fetchall():
        material = "\n".join(
            [
                str(row["project_id"] or ""),
                str(row["actor_id"] or ""),
                row["action"],
                row["target_id"],
                row["created_at"].astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f"),
                expected_prev,
            ]
        )
        computed = hashlib.sha256(material.encode("utf-8")).hexdigest()
        if row["prev_hash"] != expected_prev or row["event_hash"] != computed:
            return False
        expected_prev = computed
    return True
