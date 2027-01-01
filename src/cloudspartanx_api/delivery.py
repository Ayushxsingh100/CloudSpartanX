"""One round of the sender for the connections of projects (Phase 24).

It runs with the database role ``csx_sender``. Nothing is lost: a delivery stays ``waiting`` until
it was sent. Only an answer that says it can never work ends it as ``failed``, and a person can
send that one again.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, Final

from cloudspartanx.clock import utc_now
from cloudspartanx_api import connectors, observe
from cloudspartanx_api.db import connect

BACKOFF_SECONDS: Final = (5, 15, 60, 300, 900, 3600)
SIEM_BATCH: Final = 200
SENDS: Final = ("slack", "jira", "github_issues", "webhook", "siem")
# How long the search of another tool may be behind before a second try to make a ticket.
TICKET_GRACE: Final = timedelta(minutes=10)


class _NotShownYet(Exception):
    """A ticket may exist and the tool does not show it yet. ``wait`` is in seconds."""

    def __init__(self, wait: float) -> None:
        super().__init__("waiting for the tool to show the ticket")
        self.wait = wait


def _log(**fields: Any) -> None:
    # IDs and our own words only: never an address, a secret or a text of another server.
    observe.log("sender", "connection", resource_type="connection", **fields)


def _set(cur: Any, cid: Any, **values: Any) -> None:
    names = ", ".join(f"{name} = %s" for name in values)
    cur.execute(f"UPDATE connections SET {names} WHERE id = %s", (*values.values(), cid))


def _failed(cur: Any, connection: Mapping[str, Any], error: connectors.SendError) -> None:
    now = utc_now()
    values: dict[str, Any] = {"status": "broken", "reason": error.reason, "last_failure_at": now}
    if error.what == "sign_in":
        values["paused"] = True
        values["reason"] = f"{error.reason}. Paused: set the secret right, then go on."[:200]
    if error.wait is not None:
        values["not_before"] = now + timedelta(seconds=error.wait)
    _set(cur, connection["id"], **values)


def _secret_state(cur: Any, connection: Mapping[str, Any]) -> bool:
    """Only the sender can see whether the secret is there."""
    there = bool(connectors.secret_of(str(connection["id"])))
    if connection["kind"] == "findings_import":
        there = True
    if not there and connection["status"] != "needs_secret":
        _set(cur, connection["id"], status="needs_secret", reason="")
    if there and connection["status"] == "needs_secret":
        _set(cur, connection["id"], status="not_tested", reason="")
    return there


def _test(cur: Any, connection: Mapping[str, Any], there: bool) -> None:
    now = utc_now()
    if not there:
        _set(cur, connection["id"], test_wanted_at=None, tested_at=now, test_passed=False)
        return
    try:
        connectors.test(connection)
    except (connectors.SendError, KeyError, TypeError, ValueError) as error:
        # A secret or an answer of the wrong form. Only our own words are kept.
        reason = (
            error.reason
            if isinstance(error, connectors.SendError)
            else f"the test did not work ({type(error).__name__})"
        )
        _set(cur, connection["id"], test_wanted_at=None, tested_at=now, test_passed=False,
             status="broken", reason=reason, last_failure_at=now)  # fmt: skip
    else:
        _set(cur, connection["id"], test_wanted_at=None, tested_at=now, test_passed=True,
             status="works", reason="", last_success_at=now)  # fmt: skip


def _make(
    database_url: str,
    cur: Any,
    connection: Mapping[str, Any],
    finding: str,
    tool: connectors.Jira | connectors.GitHubIssues,
    label: str,
    lines: list[str],
) -> connectors.Ticket:
    """Make the ticket, and first write down in an own transaction that one is being made."""
    key = (connection["id"], finding)
    cur.execute(
        "SELECT started_at FROM connection_ticket_tries "
        "WHERE connection_id = %s AND finding_id = %s",
        key,
    )
    row = cur.fetchone()
    if row and utc_now() < row["started_at"] + TICKET_GRACE:
        raise _NotShownYet((row["started_at"] + TICKET_GRACE - utc_now()).total_seconds())
    with connect(database_url) as other, other.transaction():
        other.execute(
            "INSERT INTO connection_ticket_tries "
            "(connection_id, finding_id, project_id, started_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (connection_id, finding_id) "
            "DO UPDATE SET started_at = EXCLUDED.started_at",
            (*key, connection["project_id"], utc_now()),
        )
    try:
        return tool.create(label, lines)
    except connectors.SendError as error:
        if error.refused:  # nothing was made, so the next try need not wait
            with connect(database_url) as other, other.transaction():
                other.execute(
                    "DELETE FROM connection_ticket_tries "
                    "WHERE connection_id = %s AND finding_id = %s",
                    key,
                )
        raise


def _ticket(
    database_url: str, cur: Any, connection: Mapping[str, Any], delivery: Mapping[str, Any]
) -> str:
    """One ticket for one problem, also after a crash between making it and saving it."""
    finding = str(delivery["payload"]["finding_id"])
    tool = connectors.tracker(connection, connectors.secret_of(str(connection["id"])))
    cur.execute(
        "SELECT external_id FROM connection_tickets "
        "WHERE connection_id = %s AND finding_id = %s",
        (connection["id"], finding),
    )
    row = cur.fetchone()
    external = row["external_id"] if row else None
    news = delivery["news"]
    if external is None:
        label = "csx-" + finding.replace("-", "")
        found = tool.find(label)  # it may be there from a run that could not save it
        if found is None:
            if news == "problem.solved":
                return "skipped"
            lines = connectors.lines_of(delivery, connection["send_names"])
            found = _make(database_url, cur, connection, finding, tool, label, lines)
        cur.execute(
            "INSERT INTO connection_tickets "
            "(connection_id, project_id, finding_id, external_id, url) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
            (connection["id"], connection["project_id"], finding, found.external_id, found.url),
        )
        cur.execute(
            "DELETE FROM connection_ticket_tries WHERE connection_id = %s AND finding_id = %s",
            (connection["id"], finding),
        )
        external = found.external_id
    if news != "problem.new":
        words = (
            "CloudSpartanX: a later scan no longer finds this problem."
            if news == "problem.solved"
            else "CloudSpartanX: this problem is back."
        )
        tool.comment(external, f"csx-event-{delivery['seq']}", words)
    return "sent"


def _wait_behind(cur: Any, connection: Mapping[str, Any], seq: int, wait: float) -> None:
    """What is queued behind a message that waits cannot go out earlier, and says so."""
    until = utc_now() + timedelta(seconds=wait)
    cur.execute(
        "UPDATE connection_deliveries SET next_try_at = %s WHERE connection_id = %s "
        "AND status = 'waiting' AND seq > %s AND next_try_at < %s",
        (until, connection["id"], seq, until),
    )


def _take(cur: Any, connection: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The oldest waiting news of one connection, in order. A later one never passes it."""
    cur.execute(
        "SELECT * FROM connection_deliveries WHERE connection_id = %s AND status = 'waiting' "
        "ORDER BY seq LIMIT %s FOR UPDATE SKIP LOCKED",
        (connection["id"], SIEM_BATCH if connection["kind"] == "siem" else 1),
    )
    rows = [dict(r) for r in cur.fetchall()]
    return rows if rows and rows[0]["next_try_at"] <= utc_now() else []


def _finish(cur: Any, deliveries: list[dict[str, Any]], status: str, error: str = "") -> None:
    cur.execute(
        "UPDATE connection_deliveries SET status = %s, error = %s, attempts = attempts + 1, "
        "sent_at = CASE WHEN %s = 'sent' THEN now() END WHERE seq = ANY (%s)",
        (status, error, status, [d["seq"] for d in deliveries]),
    )


def _deliver(database_url: str, cur: Any, connection: Mapping[str, Any]) -> bool:
    deliveries = _take(cur, connection)
    if not deliveries:
        return False
    first = deliveries[0]
    with (
        observe.following(first.get("request_id"), first.get("trace_parent")),
        observe.span("sender", "send message", **{"csx.kind": connection["kind"]}),
    ):
        return _send(database_url, cur, connection, deliveries)


def _send(
    database_url: str,
    cur: Any,
    connection: Mapping[str, Any],
    deliveries: list[dict[str, Any]],
) -> bool:
    cid = str(connection["id"])
    try:
        if connection["kind"] in ("jira", "github_issues"):
            status = _ticket(database_url, cur, connection, deliveries[0])
        else:
            connectors.send(connection, deliveries)
            status = "sent"
    except _NotShownYet as pending:  # not a fault of the connection
        cur.execute(
            "UPDATE connection_deliveries SET error = %s, next_try_at = %s WHERE seq = %s",
            (str(pending), utc_now() + timedelta(seconds=pending.wait), deliveries[0]["seq"]),
        )
        _wait_behind(cur, connection, deliveries[0]["seq"], pending.wait)
        _log(id=cid, result="not sent", reason=str(pending))
        return True
    except connectors.SendError as error:
        _failed(cur, connection, error)
        if error.what == "never":
            _finish(cur, deliveries, "failed", error.reason)
        else:
            number = deliveries[0]["attempts"]
            wait = error.wait or BACKOFF_SECONDS[min(number, len(BACKOFF_SECONDS) - 1)]
            cur.execute(
                "UPDATE connection_deliveries SET attempts = attempts + 1, error = %s, "
                "next_try_at = %s WHERE seq = %s",
                (error.reason, utc_now() + timedelta(seconds=wait), deliveries[0]["seq"]),
            )
            _wait_behind(cur, connection, deliveries[0]["seq"], wait)
        observe.NUMBERS.count("csx_messages_processed_total", result="waiting")
        _log(id=cid, result="not sent", reason=error.reason)
        return True
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        # An answer of an unknown shape. It stays and is tried again.
        _failed(cur, connection, connectors.SendError(f"unknown answer ({type(exc).__name__})"))
        cur.execute(
            "UPDATE connection_deliveries SET attempts = attempts + 1, next_try_at = %s "
            "WHERE seq = %s",
            (utc_now() + timedelta(seconds=BACKOFF_SECONDS[-1]), deliveries[0]["seq"]),
        )
        return True
    _finish(cur, deliveries, status)
    if status == "sent":
        _set(cur, connection["id"], status="works", reason="", last_success_at=utc_now())
    observe.NUMBERS.count("csx_messages_processed_total", result=status)
    _log(id=cid, result=status, count=len(deliveries))
    return True


def signature_is_right(secret: str, body: bytes, signature: str) -> bool:
    """GitHub signs the raw bytes. Nothing of the body is read before this says yes."""
    if not secret:
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode("ascii"), signature.encode("utf-8", "replace"))


def _github_effect(cur: Any, connection: Mapping[str, Any], event: str, data: Any) -> None:
    repository = str(connection["config"].get("repository", "")).lower()
    named = data.get("repository") if isinstance(data, dict) else None
    if not isinstance(named, dict) or str(named.get("full_name", "")).lower() != repository:
        return
    if event == "pull_request" and data.get("action") == "closed":
        pull = data.get("pull_request")
        if isinstance(pull, dict) and pull.get("merged") is True:
            cur.execute(
                "SELECT csx_hook_merged(%s, %s)", (connection["id"], str(pull.get("html_url", "")))
            )
    elif event == "push" and data.get("ref") == f"refs/heads/{named.get('default_branch')}":
        cur.execute("SELECT csx_hook_push(%s)", (connection["id"],))


def _inbox(cur: Any, connection: Mapping[str, Any]) -> int:
    # Taking a row removes it, in the same transaction as what it does.
    cur.execute(
        "DELETE FROM github_inbox WHERE connection_id = %s RETURNING *", (connection["id"],)
    )
    rows = sorted(cur.fetchall(), key=lambda r: r["seq"])
    for row in rows:
        body = bytes(row["body"])
        cid = str(connection["id"])
        keys = (connectors.secret_of(cid), connectors.next_secret_of(cid))
        if not any(signature_is_right(key, body, row["signature"]) for key in keys):
            _log(id=str(connection["id"]), result="refused", reason="wrong signature")
            continue
        cur.execute(
            "INSERT INTO github_deliveries (connection_id, delivery_id, body_hash) "
            "VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (connection["id"], row["delivery_id"], hashlib.sha256(body).hexdigest()),
        )
        if cur.rowcount != 1:
            continue  # the same delivery a second time
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            continue
        _github_effect(cur, connection, row["event"], data)
    return len(rows)


def run_connections(database_url: str, *, limit: int = 1000) -> int:
    """One round: look at secrets, run wished tests, read GitHub, send what waits."""
    done = 0
    with connect(database_url) as conn:
        with conn.transaction(), conn.cursor() as cur:
            cur.execute("SELECT id FROM connections WHERE removed_at IS NULL ORDER BY created_at")
            ids = [r["id"] for r in cur.fetchall()]
        for cid in ids:
            try:
                while done < limit:
                    # One transaction for one step, so a crash loses no more than that step.
                    with conn.transaction(), conn.cursor() as cur:
                        # One sender at a time for one connection: the order holds, and two
                        # of them never make two tickets.
                        cur.execute(
                            "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) AS mine",
                            (f"connection:{cid}",),
                        )
                        if not cur.fetchone()["mine"]:
                            break
                        cur.execute(
                            "SELECT * FROM connections WHERE id = %s AND removed_at IS NULL", (cid,)
                        )
                        connection = cur.fetchone()
                        if connection is None:
                            break
                        there = _secret_state(cur, connection)
                        # Stopped by the operator: nothing goes out. What comes in is read.
                        cur.execute("SELECT EXISTS (SELECT 1 FROM outgoing_stop) AS stopped")
                        stopped = cur.fetchone()["stopped"]
                        if connection["test_wanted_at"] is not None and not stopped:
                            _test(cur, connection, there)
                            done += 1
                            continue
                        waiting = connection["not_before"]
                        if connection["paused"] or not there or (waiting and waiting > utc_now()):
                            break
                        if connection["kind"] == "github_events":
                            done += _inbox(cur, connection)
                            break
                        if stopped or connection["kind"] not in SENDS:
                            break
                        if not _deliver(database_url, cur, connection):
                            break
                        done += 1
            except Exception as exc:  # one broken connection does not hold up the others
                _log(id=str(cid), result="error", reason=type(exc).__name__)
    return done
