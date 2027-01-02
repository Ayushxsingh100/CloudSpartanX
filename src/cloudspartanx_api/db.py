"""psycopg 3 helpers enforcing SET LOCAL app.user_id and hash-chained audit logging."""

from __future__ import annotations

import atexit
import hashlib
import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC
from typing import Any, Final

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from cloudspartanx_api import observe

GENESIS_HASH: Final = "0" * 64

# Only the API keeps connections open. The other programs open one for each step.
_POOLS: dict[str, ConnectionPool[Any]] = {}
_HOLDING: ContextVar[bool] = ContextVar("csx_holding", default=False)


def use_pool(database_url: str) -> None:
    """From now on ``connect`` borrows from a small pool for this address.

    A process serves one database, so a new address closes the pool of the one before. Without
    this every new app in one process kept its idle connections open.
    """
    if not database_url or database_url in _POOLS:
        return
    _close_pools()
    _POOLS[database_url] = ConnectionPool(
        database_url,
        # No statement is prepared on the server: a changed table never breaks an old connection.
        kwargs={"row_factory": dict_row, "prepare_threshold": None},
        min_size=0,
        max_size=int(os.environ.get("CSX_DB_POOL_SIZE", "10")),
        timeout=float(os.environ.get("CSX_DB_POOL_WAIT", "5")),
        max_idle=300,
        reconnect_timeout=5,
        # A connection is tried before it is given out, so a restarted database is no problem.
        check=ConnectionPool.check_connection,
        open=True,
    )


@atexit.register
def _close_pools() -> None:
    while _POOLS:
        _POOLS.popitem()[1].close(timeout=1)


@contextmanager
def connect(database_url: str, *, autocommit: bool = False) -> Iterator[psycopg.Connection[Any]]:
    pool = _POOLS.get(database_url)
    # Who already holds a connection gets an own one: waiting for a second one of a full pool
    # would block for ever.
    if pool is not None and not _HOLDING.get():
        held = _HOLDING.set(True)
        try:
            with pool.connection() as conn:
                conn.autocommit = True
                # Set for each borrower, so nothing of the request before is left.
                conn.execute(
                    "SELECT set_config('csx.request_id', %s, false), "
                    "set_config('csx.trace_parent', %s, false)",
                    observe.request_values(),
                )
                conn.autocommit = autocommit
                yield conn
        finally:
            _HOLDING.reset(held)
        return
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
