"""psycopg 3 helpers enforcing SET LOCAL app.user_id and hash-chained audit logging."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Final

import psycopg
from psycopg.rows import dict_row

GENESIS_HASH: Final = "0" * 64


@contextmanager
def connect(database_url: str, *, autocommit: bool = False) -> Iterator[psycopg.Connection[Any]]:
    with psycopg.connect(database_url, row_factory=dict_row, autocommit=autocommit) as conn:
        yield conn


@contextmanager
def user_tx(conn: psycopg.Connection[Any], user_id: str) -> Iterator[psycopg.Cursor[Any]]:
    """Open a transaction with SET LOCAL app.user_id so reused connections never leak it."""
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("SELECT set_config('app.user_id', %s, true)", (str(user_id),))
        yield cur


def _chain_lock_key(project_id: str | None) -> int:
    raw = (project_id or "__global__").encode("utf-8")
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big", signed=True)


def append_audit_event(
    cur: psycopg.Cursor[Any],
    *,
    project_id: str | None,
    actor_id: str | None,
    action: str,
    target_id: str = "",
) -> dict[str, Any]:
    """Append one hash-chained event to audit_events under a per-project advisory lock."""
    cur.execute("SELECT pg_advisory_xact_lock(%s)", (_chain_lock_key(project_id),))
    if project_id is None:
        cur.execute(
            "SELECT event_hash FROM audit_events WHERE project_id IS NULL ORDER BY seq DESC LIMIT 1"
        )
    else:
        cur.execute(
            "SELECT event_hash FROM audit_events WHERE project_id = %s ORDER BY seq DESC LIMIT 1",
            (project_id,),
        )
    prev_row = cur.fetchone()
    prev_hash = str(prev_row["event_hash"]) if prev_row else GENESIS_HASH

    material = json.dumps(
        {
            "project_id": project_id,
            "actor_id": actor_id,
            "action": action,
            "target_id": target_id,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    event_hash = hashlib.sha256(material).hexdigest()

    cur.execute(
        """
        INSERT INTO audit_events (project_id, actor_id, action, target_id, prev_hash, event_hash)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (project_id, actor_id, action, target_id, prev_hash, event_hash),
    )
    return {
        "project_id": project_id,
        "actor_id": actor_id,
        "action": action,
        "target_id": target_id,
        "prev_hash": prev_hash,
        "event_hash": event_hash,
    }


def verify_audit_chain(cur: psycopg.Cursor[Any], project_id: str) -> bool:
    """Verify the SHA-256 hash chain for a single project's audit events."""
    cur.execute(
        """
        SELECT project_id, actor_id, action, target_id, prev_hash, event_hash
        FROM audit_events
        WHERE project_id = %s
        ORDER BY seq ASC
        """,
        (project_id,),
    )
    expected_prev = GENESIS_HASH
    for row in cur.fetchall():
        if row["prev_hash"] != expected_prev:
            return False
        material = json.dumps(
            {
                "project_id": str(row["project_id"]) if row["project_id"] else None,
                "actor_id": str(row["actor_id"]) if row["actor_id"] else None,
                "action": row["action"],
                "target_id": row["target_id"],
                "prev_hash": row["prev_hash"],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        computed = hashlib.sha256(material).hexdigest()
        if computed != row["event_hash"]:
            return False
        expected_prev = computed
    return True
