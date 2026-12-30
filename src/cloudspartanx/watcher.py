"""Always-awake guard watcher with SQLite state, outbox delivery, snooze, and lock.

State machine per ``(rule_id, resource_key)``:
- ``watched``: clean and monitored
- ``warning``: approaching a numeric hour limit (default 75%)
- ``alert``: rule violated
- ``snoozed``: alert muted until ``snooze_until`` (<= 30 days, same rule only)
- ``resolved``: previously alert/warning/snoozed, now clean on a **complete** read
- ``not_checked``: separate flag when the underlying read was partial or failed

Unknown/incomplete reads NEVER resolve an alert and NEVER raise a new one.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from cloudspartanx.notifier import (
    MAX_SEND_TRIES,
    AlertMessage,
    NotifierChannel,
    format_resource_ref,
    make_message_id,
)

WATCH_STATES: Final[frozenset[str]] = frozenset(
    {"watched", "warning", "alert", "snoozed", "resolved"}
)
DEFAULT_RETENTION_DAYS: Final = 90
DEFAULT_WARNING_RATIO: Final = 0.75
MAX_SNOOZE_DAYS: Final = 30
BLIND_ROUNDS_THRESHOLD: Final = 3


class WatchLockError(RuntimeError):
    """Raised when another active watcher holds the lock on the data folder."""


@dataclass(frozen=True)
class WatchObservation:
    rule_id: str
    resource_key: str
    resource_type: str
    status: str  # "clean" | "warning" | "alert" | "unknown"
    read_complete: bool
    resource_name: str = ""
    detail: str = ""


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def next_watch_state(
    prev_state: str,
    obs_status: str,
    *,
    read_complete: bool,
    snooze_until: datetime | None,
    now: datetime,
) -> tuple[str, bool, bool]:
    """Pure transition function.

    Returns ``(new_state, not_checked_flag, should_notify)``.
    """
    now_utc = now.astimezone(UTC)
    if not read_complete or obs_status == "unknown":
        # Unknown changes nothing: keep previous state and mark not_checked.
        return prev_state, True, False

    is_snoozed = snooze_until is not None and snooze_until.astimezone(UTC) > now_utc

    if obs_status == "alert":
        if is_snoozed:
            return "snoozed", False, False
        notify = prev_state != "alert"
        return "alert", False, notify

    if obs_status == "warning":
        if is_snoozed:
            return "snoozed", False, False
        notify = prev_state != "warning"
        return "warning", False, notify

    # obs_status == "clean" and read_complete is True
    if prev_state in ("alert", "warning", "snoozed"):
        return "resolved", False, True
    if prev_state == "resolved":
        return "resolved", False, False
    return "watched", False, False


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


class WatchLock:
    """Crash-safe per-data-dir lock file using PID check."""

    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "watch.lock"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._acquired = False

    def __enter__(self) -> WatchLock:
        if self.path.exists():
            try:
                old_pid = int(self.path.read_text(encoding="utf-8").strip())
            except ValueError:
                old_pid = -1
            if _pid_alive(old_pid) and old_pid != os.getpid():
                raise WatchLockError(f"watcher already running in {self.path.parent}")
        try:
            fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            # Stale lock was present; replace once.
            self.path.unlink(missing_ok=True)
            fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(str(os.getpid()))
        self._acquired = True
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._acquired:
            self.path.unlink(missing_ok=True)
            self._acquired = False


class WatchStore:
    """SQLite state + transactional outbox + snoozes + history for rule scoring."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "watcher.db"
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS states (
                rule_id TEXT NOT NULL,
                resource_key TEXT NOT NULL,
                state TEXT NOT NULL,
                not_checked INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (rule_id, resource_key)
            );
            CREATE TABLE IF NOT EXISTS snoozes (
                rule_id TEXT NOT NULL,
                resource_key TEXT NOT NULL,
                snooze_until TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (rule_id, resource_key)
            );
            CREATE TABLE IF NOT EXISTS outbox (
                message_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                sent INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL,
                PRIMARY KEY (message_id, channel)
            );
            CREATE TABLE IF NOT EXISTS transitions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                resource_key TEXT NOT NULL,
                old_state TEXT NOT NULL,
                new_state TEXT NOT NULL,
                at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                captured_at TEXT NOT NULL,
                account_hash TEXT NOT NULL,
                region TEXT NOT NULL,
                complete INTEGER NOT NULL,
                snapshot_json TEXT NOT NULL
            );
            """)
        self.conn.commit()

    def set_snooze(
        self,
        *,
        rule_id: str,
        resource_key: str,
        until: datetime,
        reason: str,
        now: datetime,
    ) -> None:
        now_utc = now.astimezone(UTC)
        until_utc = until.astimezone(UTC)
        if until_utc <= now_utc:
            raise ValueError("snooze end time must be in the future")
        if until_utc - now_utc > timedelta(days=MAX_SNOOZE_DAYS):
            raise ValueError(f"snooze cannot exceed {MAX_SNOOZE_DAYS} days")
        self.conn.execute(
            """
            INSERT INTO snoozes(rule_id, resource_key, snooze_until, reason, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(rule_id, resource_key) DO UPDATE SET
                snooze_until = excluded.snooze_until,
                reason = excluded.reason,
                created_at = excluded.created_at
            """,
            (rule_id, resource_key, until_utc.isoformat(), reason[:200], now_utc.isoformat()),
        )
        self.conn.commit()

    def save_snapshot(
        self,
        snapshot: dict[str, Any],
        *,
        now: datetime,
        retention_days: int = DEFAULT_RETENTION_DAYS,
    ) -> None:
        cov = snapshot.get("coverage") or {}
        complete = 1 if cov and all(v == "complete" for v in cov.values()) else 0
        self.conn.execute(
            """
            INSERT INTO snapshots(captured_at, account_hash, region, complete, snapshot_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                str(snapshot.get("captured_at") or now.astimezone(UTC).isoformat()),
                str(snapshot.get("account_hash") or ""),
                str(snapshot.get("region") or ""),
                complete,
                json.dumps(snapshot, sort_keys=True),
            ),
        )
        cutoff = (now.astimezone(UTC) - timedelta(days=retention_days)).isoformat()
        self.conn.execute("DELETE FROM snapshots WHERE captured_at < ?", (cutoff,))
        self.conn.commit()

    def _get_meta(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def _set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def _enqueue(self, msg: AlertMessage, channels: Sequence[NotifierChannel], now: str) -> None:
        channel_names = [c.name for c in channels] or ["log"]
        for ch in channel_names:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO outbox(
                    message_id, channel, subject, body, payload_json, sent, attempts, created_at
                ) VALUES (?, ?, ?, ?, ?, 0, 0, ?)
                """,
                (
                    msg.message_id,
                    ch,
                    msg.subject,
                    msg.body,
                    json.dumps(msg.channel_payload, sort_keys=True),
                    now,
                ),
            )

    def process_round(
        self,
        observations: Sequence[WatchObservation],
        *,
        round_complete: bool,
        now: datetime,
        channels: Sequence[NotifierChannel] = (),
        include_names: bool = False,
    ) -> list[AlertMessage]:
        """Apply one round of observations and enqueue state-change messages."""
        now_utc = now.astimezone(UTC)
        now_iso = now_utc.isoformat()
        queued: list[AlertMessage] = []

        # Track consecutive blind rounds across the whole watcher.
        blind_count = int(self._get_meta("blind_rounds", "0"))
        blind_alerted = self._get_meta("blind_alerted", "0") == "1"
        if not round_complete:
            blind_count += 1
            if blind_count >= BLIND_ROUNDS_THRESHOLD and not blind_alerted:
                mid = make_message_id("watcher", "visibility", "blind", now_iso)
                msg = AlertMessage(
                    message_id=mid,
                    subject="CloudSpartanX: guard cannot see",
                    body=(
                        f"The guard had {blind_count} incomplete rounds in a row "
                        "and cannot see all resources."
                    ),
                    channel_payload={"event": "blind", "timestamp": now_iso},
                )
                self._enqueue(msg, channels, now_iso)
                queued.append(msg)
                blind_alerted = True
        else:
            if blind_alerted:
                mid = make_message_id("watcher", "visibility", "recovered", now_iso)
                msg = AlertMessage(
                    message_id=mid,
                    subject="CloudSpartanX: guard can see again",
                    body="A complete scan finished; the guard has visibility again.",
                    channel_payload={"event": "recovered", "timestamp": now_iso},
                )
                self._enqueue(msg, channels, now_iso)
                queued.append(msg)
            blind_count = 0
            blind_alerted = False
        self._set_meta("blind_rounds", str(blind_count))
        self._set_meta("blind_alerted", "1" if blind_alerted else "0")

        for obs in observations:
            row = self.conn.execute(
                "SELECT state FROM states WHERE rule_id = ? AND resource_key = ?",
                (obs.rule_id, obs.resource_key),
            ).fetchone()
            prev = str(row["state"]) if row else "watched"

            snooze_row = self.conn.execute(
                "SELECT snooze_until FROM snoozes WHERE rule_id = ? AND resource_key = ?",
                (obs.rule_id, obs.resource_key),
            ).fetchone()
            snooze_until = _parse_iso(str(snooze_row["snooze_until"])) if snooze_row else None

            new_state, nc, notify = next_watch_state(
                prev,
                obs.status,
                read_complete=obs.read_complete,
                snooze_until=snooze_until,
                now=now_utc,
            )

            self.conn.execute(
                """
                INSERT INTO states(rule_id, resource_key, state, not_checked, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(rule_id, resource_key) DO UPDATE SET
                    state = excluded.state,
                    not_checked = excluded.not_checked,
                    updated_at = excluded.updated_at
                """,
                (obs.rule_id, obs.resource_key, new_state, 1 if nc else 0, now_iso),
            )
            if new_state != prev:
                self.conn.execute(
                    """
                    INSERT INTO transitions(rule_id, resource_key, old_state, new_state, at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (obs.rule_id, obs.resource_key, prev, new_state, now_iso),
                )
            if notify:
                label = format_resource_ref(
                    obs.resource_type,
                    obs.resource_key,
                    name=obs.resource_name,
                    include_names=include_names,
                )
                mid = make_message_id(obs.rule_id, obs.resource_key, new_state, now_iso)
                msg = AlertMessage(
                    message_id=mid,
                    subject=f"CloudSpartanX {new_state}: {obs.rule_id}",
                    body=f"{label} is now {new_state}. {obs.detail}".strip(),
                    channel_payload={
                        "rule_id": obs.rule_id,
                        "state": new_state,
                        "timestamp": now_iso,
                    },
                )
                self._enqueue(msg, channels, now_iso)
                queued.append(msg)

        self.conn.commit()
        return queued

    def flush_outbox(self, channels: Sequence[NotifierChannel]) -> tuple[int, int]:
        """Deliver unsent outbox rows (up to MAX_SEND_TRIES per row)."""
        by_name = {c.name: c for c in channels}
        rows = self.conn.execute(
            """
            SELECT message_id, channel, subject, body, payload_json, attempts
            FROM outbox
            WHERE sent = 0 AND attempts < ?
            ORDER BY created_at ASC, message_id ASC
            """,
            (MAX_SEND_TRIES,),
        ).fetchall()
        sent_ok = 0
        failed = 0
        for row in rows:
            ch = by_name.get(str(row["channel"]))
            if ch is None:
                continue
            msg = AlertMessage(
                message_id=str(row["message_id"]),
                subject=str(row["subject"]),
                body=str(row["body"]),
                channel_payload=json.loads(str(row["payload_json"])),
            )
            try:
                ch.send(msg)
            except Exception as exc:
                self.conn.execute(
                    "UPDATE outbox SET attempts = attempts + 1, last_error = ? "
                    "WHERE message_id = ? AND channel = ?",
                    (str(exc)[:200], msg.message_id, ch.name),
                )
                failed += 1
            else:
                self.conn.execute(
                    "UPDATE outbox SET sent = 1, attempts = attempts + 1 "
                    "WHERE message_id = ? AND channel = ?",
                    (msg.message_id, ch.name),
                )
                sent_ok += 1
        self.conn.commit()
        return sent_ok, failed

    def score_rules(self, *, now: datetime) -> list[dict[str, Any]]:
        """Score rule usefulness from transition history (needs >= 14 days)."""
        rows = self.conn.execute(
            "SELECT rule_id, resource_key, old_state, new_state, at "
            "FROM transitions ORDER BY at ASC"
        ).fetchall()
        if not rows:
            return []
        earliest = _parse_iso(str(rows[0]["at"]))
        now_utc = now.astimezone(UTC)
        days = max(0.0, (now_utc - (earliest or now_utc)).total_seconds() / 86400.0)
        too_early = days < 14.0

        by_rule: dict[str, list[sqlite3.Row]] = {}
        for r in rows:
            by_rule.setdefault(str(r["rule_id"]), []).append(r)

        out: list[dict[str, Any]] = []
        for rule_id, events in sorted(by_rule.items()):
            alerts = [e for e in events if e["new_state"] == "alert"]
            resolved_fast = 0
            for idx, ev in enumerate(alerts):
                t_alert = _parse_iso(str(ev["at"]))
                if t_alert is None:
                    continue
                for later in events[idx + 1 :]:
                    if (
                        later["resource_key"] == ev["resource_key"]
                        and later["new_state"] == "resolved"
                    ):
                        t_res = _parse_iso(str(later["at"]))
                        if t_res and t_res - t_alert <= timedelta(hours=24):
                            resolved_fast += 1
                        break
            avg_per_day = len(alerts) / max(days, 1.0)
            hint = "too early" if too_early else ("likely too noisy" if avg_per_day > 1.0 else "ok")
            out.append(
                {
                    "rule_id": rule_id,
                    "history_days": round(days, 2),
                    "fired": len(alerts),
                    "resolved_within_24h": resolved_fast,
                    "avg_alerts_per_day": round(avg_per_day, 2),
                    "hint": hint,
                }
            )
        return out
