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
import sys
import zlib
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
    part: str = ""  # which account and region it was seen in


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
    """Is there a program with this number? Used only for a lock file of an older watcher."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        # os.kill(pid, 0) is not a test on Windows: it can send Ctrl+C to the program.
        import ctypes

        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)  # ask only
        if not handle:
            return False
        code = ctypes.c_ulong()
        ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(handle)
        return bool(ok) and code.value == 259  # still running
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


_LOCK_BYTE: Final = 2**30  # far after the text, so that the text can still be read


def _lock_file(handle: Any) -> None:
    """Lock an open file, or raise OSError. The system ends the lock when the program ends."""
    if sys.platform == "win32":
        import msvcrt

        handle.seek(_LOCK_BYTE)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


class WatchLock:
    """One watcher for each data folder. A watcher that was ended hard holds no lock."""

    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "watch.lock"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle: Any = None

    def __enter__(self) -> WatchLock:
        handle = self.path.open("a+", encoding="utf-8")
        refused = WatchLockError(f"watcher already running in {self.path.parent}")
        try:
            _lock_file(handle)
        except OSError:
            handle.close()
            raise refused from None
        handle.seek(0)
        # A plain number is the lock of an older watcher, which did not lock the file.
        written = handle.read(40).strip()
        if written.isdigit() and int(written) != os.getpid() and _pid_alive(int(written)):
            handle.close()
            raise refused
        handle.seek(0)
        handle.truncate()
        handle.write(f"locked by {os.getpid()}")
        handle.flush()
        self._handle = handle
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._handle is not None:
            self._handle.seek(0)
            self._handle.truncate()
            self._handle.close()  # closing ends the lock
            self._handle = None


class WatchStore:
    """SQLite state + transactional outbox + snoozes + history for rule scoring."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "watcher.db"
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()
        self.shown: list[AlertMessage] = []  # messages with no channel, shown by the caller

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
            CREATE TABLE IF NOT EXISTS forecasts (
                month TEXT PRIMARY KEY,
                result_json TEXT NOT NULL
            );
            """)
        # Folders of an older watcher get the new columns.
        for table, column in (
            ("states", "part TEXT NOT NULL DEFAULT ''"),
            ("states", "resource_type TEXT NOT NULL DEFAULT ''"),
            ("states", "resource_name TEXT NOT NULL DEFAULT ''"),
            ("outbox", "next_try_at TEXT"),
            ("snapshots", "cost_json TEXT NOT NULL DEFAULT ''"),
        ):
            have = {r["name"] for r in self.conn.execute(f"PRAGMA table_info({table})")}
            if column.split()[0] not in have:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
        self.conn.commit()

    @staticmethod
    def _packed(snapshot: dict[str, Any]) -> bytes:
        return zlib.compress(json.dumps(snapshot, sort_keys=True).encode("utf-8"))

    @staticmethod
    def _unpacked(value: str | bytes) -> str:
        """The snapshot text. Folders of an older watcher hold it as plain text."""
        return zlib.decompress(value).decode("utf-8") if isinstance(value, bytes) else value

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
        from cloudspartanx.money import cost_record

        cov = snapshot.get("coverage") or {}
        complete = 1 if cov and all(v == "complete" for v in cov.values()) else 0
        self.conn.execute(
            """
            INSERT INTO snapshots
            (captured_at, account_hash, region, complete, snapshot_json, cost_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                str(snapshot.get("captured_at") or now.astimezone(UTC).isoformat()),
                str(snapshot.get("account_hash") or ""),
                str(snapshot.get("region") or ""),
                complete,
                self._packed(snapshot),
                json.dumps(cost_record(snapshot), sort_keys=True),
            ),
        )
        cutoff = (now.astimezone(UTC) - timedelta(days=retention_days)).isoformat()
        self.conn.execute("DELETE FROM snapshots WHERE captured_at < ?", (cutoff,))
        self.conn.commit()

    def shown_counts(self) -> dict[str, int]:
        """How often each point was in the weekly list."""
        return json.loads(self._get_meta("weekly_shown", "{}"))

    def count_shown(self, points: Sequence[str]) -> None:
        counts = self.shown_counts()
        for point in points:
            counts[point] = counts.get(point, 0) + 1
        self._set_meta("weekly_shown", json.dumps(counts, sort_keys=True))
        self.conn.commit()

    def latest_snapshot(self, account_hash: str, region: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT snapshot_json FROM snapshots WHERE account_hash = ? AND region = ? "
            "ORDER BY captured_at DESC, id DESC LIMIT 1",
            (account_hash, region),
        ).fetchone()
        return json.loads(self._unpacked(row["snapshot_json"])) if row else None

    def money_rows(self, *, only_cost: bool = False) -> list[tuple[str, str, str, str, str]]:
        """The saved rounds. ``only_cost`` leaves out the snapshots, which are large."""
        wanted = "CASE WHEN cost_json = '' THEN snapshot_json ELSE '{}' END"
        rows = self.conn.execute(
            f"SELECT captured_at, account_hash, region, "
            f"{wanted if only_cost else 'snapshot_json'}, cost_json "
            "FROM snapshots ORDER BY captured_at ASC, id ASC"
        )
        return [(at, acc, reg, self._unpacked(snap), cost) for at, acc, reg, snap, cost in rows]

    def save_forecast(self, month: str, result: dict[str, Any]) -> None:
        """The newest forecast of a month replaces the one before."""
        self.conn.execute(
            "INSERT OR REPLACE INTO forecasts(month, result_json) VALUES (?, ?)",
            (month, json.dumps(result, sort_keys=True)),
        )
        self.conn.commit()

    def forecast_of(self, month: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT result_json FROM forecasts WHERE month = ?", (month,)
        ).fetchone()
        return json.loads(str(row["result_json"])) if row else None

    def once(
        self,
        key: str,
        period: str,
        subject: str,
        body: str,
        *,
        now: datetime,
        channels: Sequence[NotifierChannel],
    ) -> int:
        """Queue one message, and no second one for the same ``key`` in the same ``period``."""
        if self._get_meta(f"said:{key}") == period:
            return 0
        stamp = now.astimezone(UTC).isoformat()
        message = AlertMessage(
            message_id=make_message_id("money", key, "said", period),
            subject=subject,
            body=body,
            channel_payload={"event": key, "period": period, "timestamp": stamp},
        )
        self._enqueue(message, channels, stamp)
        self._set_meta(f"said:{key}", period)
        self.conn.commit()
        return 1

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
        track_visibility: bool = True,
    ) -> list[AlertMessage]:
        """Apply one round of observations and enqueue state-change messages."""
        now_utc = now.astimezone(UTC)
        now_iso = now_utc.isoformat()
        queued: list[AlertMessage] = []

        if track_visibility:
            queued += self.note_visibility(
                "",
                "",
                seen=round_complete,
                now=now_utc,
                channels=channels,
            )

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
            ended = snooze_until is not None and snooze_until <= now_utc
            if ended and obs.read_complete and obs.status in ("alert", "warning"):
                # The snooze is over and the problem is still there: say it once more.
                prev = "snoozed"
                self.conn.execute(
                    "DELETE FROM snoozes WHERE rule_id = ? AND resource_key = ?",
                    (obs.rule_id, obs.resource_key),
                )

            new_state, nc, notify = next_watch_state(
                prev,
                obs.status,
                read_complete=obs.read_complete,
                snooze_until=snooze_until,
                now=now_utc,
            )

            self.conn.execute(
                """
                INSERT INTO states(
                    rule_id, resource_key, state, not_checked, updated_at,
                    part, resource_type, resource_name
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_id, resource_key) DO UPDATE SET
                    state = excluded.state,
                    not_checked = excluded.not_checked,
                    updated_at = excluded.updated_at,
                    part = excluded.part
                """,
                (
                    obs.rule_id,
                    obs.resource_key,
                    new_state,
                    1 if nc else 0,
                    now_iso,
                    obs.part,
                    obs.resource_type,
                    obs.resource_name,
                ),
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
                word = "solved" if new_state == "resolved" else new_state
                msg = AlertMessage(
                    message_id=mid,
                    subject=f"CloudSpartanX {word}: {obs.rule_id}",
                    body=f"{label} is now {word}. {obs.detail}".strip(),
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

    def note_visibility(
        self,
        key: str,
        label: str,
        *,
        seen: bool,
        now: datetime,
        channels: Sequence[NotifierChannel] = (),
    ) -> list[AlertMessage]:
        """One message after 3 rounds in a row without a complete read, and one after them."""
        suffix = f":{key}" if key else ""
        where = f": {label}" if label else ""
        now_iso = now.astimezone(UTC).isoformat()
        count = 0 if seen else int(self._get_meta(f"blind_rounds{suffix}", "0")) + 1
        alerted = self._get_meta(f"blind_alerted{suffix}", "0") == "1"
        msg = None
        if not seen and count >= BLIND_ROUNDS_THRESHOLD and not alerted:
            alerted = True
            msg = AlertMessage(
                message_id=make_message_id("watcher", key or "visibility", "blind", now_iso),
                subject=f"CloudSpartanX: guard cannot see{where}",
                body=f"The guard had {count} rounds in a row without a complete read.",
                channel_payload={"event": "blind", "timestamp": now_iso},
            )
        elif seen and alerted:
            alerted = False
            msg = AlertMessage(
                message_id=make_message_id("watcher", key or "visibility", "recovered", now_iso),
                subject=f"CloudSpartanX: guard sees again{where}",
                body="A complete scan finished; the guard can see again.",
                channel_payload={"event": "recovered", "timestamp": now_iso},
            )
        self._set_meta(f"blind_rounds{suffix}", str(count))
        self._set_meta(f"blind_alerted{suffix}", "1" if alerted else "0")
        if msg is not None:
            self._enqueue(msg, channels, now_iso)
        self.conn.commit()
        return [msg] if msg is not None else []

    def open_states(self, part: str) -> list[dict[str, Any]]:
        """Problems of one account and region that are not solved."""
        rows = self.conn.execute(
            "SELECT rule_id, resource_key, state, resource_type, resource_name, part "
            "FROM states WHERE state IN ('alert', 'warning', 'snoozed') AND (part = ? OR ? = '*') "
            "ORDER BY rule_id, resource_key",
            (part, part),
        ).fetchall()
        return [dict(row) for row in rows]

    def flush_outbox(
        self,
        channels: Sequence[NotifierChannel],
        *,
        now: datetime | None = None,
        pause: timedelta = timedelta(minutes=15),
    ) -> tuple[int, int]:
        """Deliver unsent messages, at most MAX_SEND_TRIES times each.

        With ``now`` a failed message waits longer after each try. A message for which no
        channel is set up is put into ``shown`` and is finished.
        """
        by_name = {c.name: c for c in channels}
        due = now.astimezone(UTC).isoformat() if now else "9999"
        rows = self.conn.execute(
            """
            SELECT message_id, channel, subject, body, payload_json, attempts
            FROM outbox
            WHERE sent = 0 AND attempts < ? AND (next_try_at IS NULL OR next_try_at <= ?)
            ORDER BY created_at ASC, message_id ASC
            """,
            (MAX_SEND_TRIES, due),
        ).fetchall()
        sent_ok = 0
        failed = 0
        self.shown = []
        done = (
            "UPDATE outbox SET sent = 1, attempts = attempts + 1 "
            "WHERE message_id = ? AND channel = ?"
        )
        for row in rows:
            ch = by_name.get(str(row["channel"]))
            msg = AlertMessage(
                message_id=str(row["message_id"]),
                subject=str(row["subject"]),
                body=str(row["body"]),
                channel_payload=json.loads(str(row["payload_json"])),
            )
            if ch is None:
                if msg.message_id not in {m.message_id for m in self.shown}:
                    self.shown.append(msg)
                self.conn.execute(done, (msg.message_id, str(row["channel"])))
                self.conn.commit()
                continue
            try:
                ch.send(msg)
            except Exception as exc:
                wait = pause * 2 ** int(row["attempts"])
                later = (now.astimezone(UTC) + wait).isoformat() if now else None
                self.conn.execute(
                    "UPDATE outbox SET attempts = attempts + 1, last_error = ?, next_try_at = ? "
                    "WHERE message_id = ? AND channel = ?",
                    (str(exc)[:200], later, msg.message_id, ch.name),
                )
                failed += 1
            else:
                self.conn.execute(done, (msg.message_id, ch.name))
                sent_ok += 1
            # Marked one by one: after a crash only the message in the air is sent again.
            self.conn.commit()
        return sent_ok, failed

    def note_rules(self, names: Sequence[str]) -> None:
        """Remember which rules are watched, so that a quiet rule has a score too."""
        known = set(json.loads(self._get_meta("rules", "[]")))
        self._set_meta("rules", json.dumps(sorted(known | set(names))))
        self.conn.commit()

    def _replay(self, rules: list[dict[str, Any]]) -> list[dict[str, str]]:
        """When each rule would have started to alert, in the saved snapshots."""
        from cloudspartanx.guard_rules import run_rule

        rows = self.conn.execute(
            "SELECT snapshot_json FROM snapshots ORDER BY captured_at ASC, id ASC"
        ).fetchall()
        open_now: dict[tuple[str, str, str], set[str]] = {}
        events: list[dict[str, str]] = []
        for row in rows:
            snap = json.loads(self._unpacked(row["snapshot_json"]))
            taken = _parse_iso(str(snap.get("captured_at")))
            if taken is None:
                continue
            part = (str(snap.get("account_hash")), str(snap.get("region")))
            for rule in rules:
                name = str(rule["policy"]["name"])
                short, breaches, unjudged = run_rule(rule["policy"], snap, now=taken)
                before = open_now.get((name, *part), set())
                found = {str(b.get("ResourceKey")) for b in breaches}
                events += [
                    {"rule_id": name, "resource_key": key, "new_state": "alert", "at": str(taken)}
                    for key in sorted(found - before)
                ]
                complete = short["snapshot_state"] == "fresh"
                kept = before - found if not complete else before & set(unjudged)
                events += [
                    {
                        "rule_id": name,
                        "resource_key": key,
                        "new_state": "resolved",
                        "at": str(taken),
                    }
                    for key in sorted(before - found - kept)
                ]
                open_now[name, *part] = found | kept
        return events

    def score_rules(
        self, *, now: datetime, rules: list[dict[str, Any]] | None = None
    ) -> list[dict[str, Any]]:
        """How useful each rule is, from the saved snapshots (needs 14 days of them).

        With ``rules`` it says what those rules would have done in the saved snapshots.
        """
        if rules is None:
            events = [
                dict(row)
                for row in self.conn.execute(
                    "SELECT rule_id, resource_key, new_state, at FROM transitions "
                    "ORDER BY at ASC, id ASC"
                )
            ]
            names = set(json.loads(self._get_meta("rules", "[]")))
        else:
            events = self._replay(rules)
            names = {str(r["policy"]["name"]) for r in rules}
        names |= {str(e["rule_id"]) for e in events}
        first = self.conn.execute("SELECT MIN(captured_at) AS at FROM snapshots").fetchone()["at"]
        start = _parse_iso(str(first)) if first else None
        if start is None and events:
            start = _parse_iso(str(events[0]["at"]))
        if start is None:
            return []
        now_utc = now.astimezone(UTC)
        days = max(0.0, (now_utc - start).total_seconds() / 86400.0)

        out: list[dict[str, Any]] = []
        for rule_id in sorted(names):
            mine = [e for e in events if e["rule_id"] == rule_id]
            alerts = [(i, e) for i, e in enumerate(mine) if e["new_state"] == "alert"]
            resolved_fast = 0
            for idx, ev in alerts:
                t_alert = _parse_iso(str(ev["at"]))
                later = next(
                    (
                        e
                        for e in mine[idx + 1 :]
                        if e["resource_key"] == ev["resource_key"] and e["new_state"] == "resolved"
                    ),
                    None,
                )
                t_res = _parse_iso(str(later["at"])) if later else None
                if t_alert and t_res and t_res - t_alert <= timedelta(hours=24):
                    resolved_fast += 1
            per_day = len(alerts) / max(days, 1.0)
            noisy = "likely too noisy" if per_day > 1.0 else "ok"
            out.append(
                {
                    "rule_id": rule_id,
                    "history_days": round(days, 2),
                    "fired": len(alerts),
                    "resolved_within_24h": resolved_fast,
                    "avg_alerts_per_day": round(per_day, 2),
                    "hint": "too early" if days < 14.0 else noisy,
                }
            )
        return out
