"""Send waiting messages (Phase 12F and 24). A separate process, off by default.

It serves the connections of the projects, and one webhook for the whole server if it is set.
Settings, only from the environment: ``CSX_WEBHOOK_URL`` (https), ``CSX_WEBHOOK_SECRET`` (at least
32 letters), ``CSX_WEBHOOK_NAMES=true`` to put resource names into the messages.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from cloudspartanx.webhook import (
    BACKOFF_SECONDS,
    MAX_ATTEMPTS,
    WebhookRefusedError,
    sign_webhook_payload,
    validate_webhook_url,
)
from cloudspartanx_api import observe
from cloudspartanx_api.check_config import check_at_start
from cloudspartanx_api.db import connect
from cloudspartanx_api.delivery import run_connections

TIMEOUT_SECONDS: Final = 10
POLL_SECONDS: Final = 5
MIN_SECRET: Final = 32


@dataclass(frozen=True)
class SenderSettings:
    database_url: str = field(repr=False)
    url: str = field(repr=False)
    secret: bytes = field(repr=False)
    names: bool = False
    next_secret: bytes = field(default=b"", repr=False)  # while the key is being changed

    @classmethod
    def from_env(cls) -> SenderSettings:
        secret = os.environ.get("CSX_WEBHOOK_SECRET", "").strip()
        url = os.environ.get("CSX_WEBHOOK_URL", "").strip()
        if len(secret) < MIN_SECRET:
            raise ValueError(f"CSX_WEBHOOK_SECRET needs at least {MIN_SECRET} letters")
        coming = os.environ.get("CSX_WEBHOOK_SECRET_NEXT", "").strip()
        if coming and len(coming) < MIN_SECRET:
            raise ValueError(f"CSX_WEBHOOK_SECRET_NEXT needs at least {MIN_SECRET} letters")
        if urllib.parse.urlparse(url).scheme != "https":
            raise ValueError("CSX_WEBHOOK_URL must use https://")
        return cls(
            database_url=os.environ.get("CSX_DATABASE_URL", "").strip(),
            url=url,
            secret=secret.encode("utf-8"),
            next_secret=coming.encode("utf-8"),
            names=os.environ.get("CSX_WEBHOOK_NAMES", "").strip().lower() == "true",
        )


class _FixedAddress(http.client.HTTPSConnection):
    """Connect to the address that was checked. The name can point elsewhere a moment later."""

    def __init__(self, host: str, address: str, port: int, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=TIMEOUT_SECONDS, context=context)
        self._address = address
        self._tls = context

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def post_message(
    url: str, body: bytes, headers: dict[str, str], *, context: ssl.SSLContext | None = None
) -> int:
    """POST once. A redirect is not followed, it is an answer like any other."""
    address = validate_webhook_url(url)[0]
    parsed = urllib.parse.urlparse(url)
    path = urllib.parse.urlunparse(("", "", parsed.path or "/", "", parsed.query, ""))
    conn = _FixedAddress(
        str(parsed.hostname), address, parsed.port or 443, context or ssl.create_default_context()
    )
    try:
        conn.request("POST", path, body=body, headers=headers)
        return conn.getresponse().status
    finally:
        conn.close()


def _claim(database_url: str) -> dict[str, Any] | None:
    """Take one message. The next try is planned before sending, so a crash repeats nothing fast."""
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("""
            SELECT id, project_id, kind, payload, names, attempts, created_at, request_id,
              trace_parent FROM outbox_events
            WHERE status = 'waiting' AND next_try_at <= now()
              AND NOT EXISTS (SELECT 1 FROM outgoing_stop)
            ORDER BY next_try_at LIMIT 1 FOR UPDATE SKIP LOCKED
            """)
        row = cur.fetchone()
        if row is None:
            return None
        # A sender that stopped on the last try leaves the message waiting. It is tried once more,
        # and the count stays at the most.
        number = min(int(row["attempts"]) + 1, MAX_ATTEMPTS)
        cur.execute(
            """
            UPDATE outbox_events SET attempts = %s, next_try_at = now() + make_interval(secs => %s)
            WHERE id = %s
            """,
            (number, BACKOFF_SECONDS[number - 1] + 2 * TIMEOUT_SECONDS, row["id"]),
        )
        return {**row, "attempts": number}


def _finish(database_url: str, event_id: Any, status: str) -> None:
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("UPDATE outbox_events SET status = %s WHERE id = %s", (status, event_id))


def send_next(settings: SenderSettings, *, post: Callable[..., int] = post_message) -> str | None:
    """Send one message. Returns sent, waiting or failed, or None when nothing waits."""
    row = _claim(settings.database_url)
    if row is None:
        return None
    event_id, stamp = str(row["id"]), str(int(datetime.now(UTC).timestamp()))
    message = {
        "id": event_id,
        "event": row["kind"],
        "project_id": str(row["project_id"]),
        "created_at": row["created_at"].isoformat(),
        "data": row["payload"],
    }
    if settings.names:
        message["names"] = row["names"]
    body = json.dumps(message, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "CloudSpartanX-Webhook",
        "X-CSX-Timestamp": stamp,
        "X-CSX-Event-Id": event_id,
        "X-CSX-Signature": "sha256=" + sign_webhook_payload(settings.secret, stamp, event_id, body),
    }
    if settings.next_secret:
        signed = sign_webhook_payload(settings.next_secret, stamp, event_id, body)
        headers["X-CSX-Signature-Next"] = "sha256=" + signed
    with observe.following(row.get("request_id"), row.get("trace_parent")):
        with observe.span("sender", "send message") as attributes:
            try:
                code = post(settings.url, body, headers)
                good, why = 200 <= code < 300, f"answer {code}"
            except WebhookRefusedError:
                good, why = False, "address refused"
            except (OSError, http.client.HTTPException) as exc:
                good, why = False, type(exc).__name__
            result = "sent" if good else "failed" if row["attempts"] >= MAX_ATTEMPTS else "waiting"
            attributes["csx.result"] = result
        if result != "waiting":
            _finish(settings.database_url, row["id"], result)
        observe.NUMBERS.count("csx_messages_processed_total", result=result)
        # Never the URL or the secret: a URL can hold a key.
        observe.log(
            "sender",
            "webhook",
            level="INFO" if good else "WARN",
            id=event_id,
            result=result,
            status=result,
            resource_type="message",
            resource_id=event_id,
            **{"try": row["attempts"]},
            **({} if good else {"reason": why}),
        )
    return result


def main() -> int:
    check_at_start("sender")
    database_url = os.environ.get("CSX_DATABASE_URL", "").strip()
    try:
        settings = SenderSettings.from_env()
    except ValueError as exc:
        # Without the old settings the connections of the projects are still served.
        print(f"Webhook sender is off: {exc}", file=sys.stderr)
        if not database_url:
            return 2
        settings = None
    for result in ("sent", "waiting", "failed"):
        observe.NUMBERS.count("csx_messages_processed_total", 0, result=result)
    observe.serve_program(database_url, ("csx_message",))
    alive = Path(tempfile.gettempdir()) / "csx-sender-alive"  # a health check looks at its time
    while True:
        try:
            alive.touch()
            sent = send_next(settings) if settings else None
            if not run_connections(database_url) and sent is None:
                time.sleep(POLL_SECONDS)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            observe.log(
                "sender", "webhook_error", level="ERROR", type=type(exc).__name__, retryable=True
            )
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    raise SystemExit(main())
