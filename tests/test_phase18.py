"""Tests for Phase 18: watcher, outbox, snooze, lock, secret safety, DST rules, score."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cloudspartanx.cli import main
from cloudspartanx.guard_extra import (
    STARTER_RULES,
    check_expiry_tag,
    evaluate_hour_limit,
    free_tier_question,
    is_night_or_weekend,
)
from cloudspartanx.notifier import (
    AlertMessage,
    NotifierChannel,
    TelegramChannel,
    escape_markdown,
    format_resource_ref,
    sanitize_header_text,
)
from cloudspartanx.watcher import (
    WatchLock,
    WatchLockError,
    WatchObservation,
    WatchStore,
)


class _RecordingChannel(NotifierChannel):
    name = "rec"

    def __init__(self, fail_times: int = 0) -> None:
        self.sent: list[AlertMessage] = []
        self.fail_times = fail_times

    def send(self, message: AlertMessage) -> None:
        if self.fail_times > 0:
            self.fail_times -= 1
            raise RuntimeError("transient network error")
        self.sent.append(message)


def test_96_rounds_day_matches_hand_written_messages(tmp_path: Path) -> None:
    """One day of 15-minute rounds: warn at round 12, alert at 20, snooze? no, resolve at 40."""
    store = WatchStore(tmp_path)
    ch = _RecordingChannel()
    start = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    expected: list[tuple[int, str]] = [
        (12, "warning"),
        (20, "alert"),
        (40, "resolved"),
        (60, "alert"),
    ]
    got: list[tuple[int, str]] = []
    try:
        for i in range(96):
            now = start + timedelta(minutes=15 * i)
            if 12 <= i < 20:
                status = "warning"
            elif 20 <= i < 40 or i >= 60:
                status = "alert"
            else:
                status = "clean"
            obs = [
                WatchObservation(
                    rule_id="idle-ec2",
                    resource_key="aws:abc:us-east-1:ec2:instance:i-1234",
                    resource_type="ec2:instance",
                    status=status,
                    read_complete=True,
                )
            ]
            msgs = store.process_round(obs, round_complete=True, now=now, channels=[ch])
            for m in msgs:
                got.append((i, m.channel_payload["state"]))
        store.flush_outbox([ch])
        assert got == expected
        assert len(ch.sent) == 4
    finally:
        store.close()


def test_half_read_changes_nothing_and_blind_recovery(tmp_path: Path) -> None:
    store = WatchStore(tmp_path)
    ch = _RecordingChannel()
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    try:
        # Round 0: alert opens
        store.process_round(
            [WatchObservation("ssh-open", "k1", "sg", "alert", read_complete=True, detail="open")],
            round_complete=True,
            now=t0,
            channels=[ch],
        )
        # Rounds 1, 2, 3: incomplete read claiming "clean" must NOT resolve the alert.
        for step in (1, 2, 3):
            store.process_round(
                [WatchObservation("ssh-open", "k1", "sg", "clean", read_complete=False)],
                round_complete=False,
                now=t0 + timedelta(minutes=15 * step),
                channels=[ch],
            )
        # Round 4: complete read again -> guard can see again, alert still open
        store.process_round(
            [WatchObservation("ssh-open", "k1", "sg", "alert", read_complete=True)],
            round_complete=True,
            now=t0 + timedelta(minutes=60),
            channels=[ch],
        )
        sent_ok, failed = store.flush_outbox([ch])
        assert failed == 0 and sent_ok == 3  # alert, blind, recovered
        events = [m.channel_payload.get("event") or m.channel_payload.get("state") for m in ch.sent]
        assert events == ["alert", "blind", "recovered"]
        row = store.conn.execute(
            "SELECT state FROM states WHERE rule_id = 'ssh-open' AND resource_key = 'k1'"
        ).fetchone()
        assert row["state"] == "alert"
    finally:
        store.close()


def test_outbox_crash_retry_reuses_same_message_id(tmp_path: Path) -> None:
    store = WatchStore(tmp_path)
    ch = _RecordingChannel(fail_times=1)
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    try:
        queued = store.process_round(
            [WatchObservation("r1", "k1", "sg", "alert", read_complete=True)],
            round_complete=True,
            now=t0,
            channels=[ch],
        )
        mid = queued[0].message_id
        ok1, fail1 = store.flush_outbox([ch])
        assert (ok1, fail1) == (0, 1)
        ok2, fail2 = store.flush_outbox([ch])
        assert (ok2, fail2) == (1, 0)
        assert ch.sent[0].message_id == mid
    finally:
        store.close()


def test_snooze_limits_and_scope(tmp_path: Path) -> None:
    store = WatchStore(tmp_path)
    ch = _RecordingChannel()
    now = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    try:
        with pytest.raises(ValueError, match="future"):
            store.set_snooze(
                rule_id="r1", resource_key="k1", until=now - timedelta(hours=1), reason="x", now=now
            )
        with pytest.raises(ValueError, match="30 days"):
            store.set_snooze(
                rule_id="r1", resource_key="k1", until=now + timedelta(days=31), reason="x", now=now
            )
        store.set_snooze(
            rule_id="r1", resource_key="k1", until=now + timedelta(hours=2), reason="maint", now=now
        )
        # Same rule is snoozed; different rule (r2) still alerts!
        msgs = store.process_round(
            [
                WatchObservation("r1", "k1", "ec2", "alert", read_complete=True),
                WatchObservation("r2", "k1", "ec2", "alert", read_complete=True),
            ],
            round_complete=True,
            now=now + timedelta(minutes=30),
            channels=[ch],
        )
        assert [m.channel_payload["rule_id"] for m in msgs] == ["r2"]
        # After snooze expires, r1 alerts once.
        msgs2 = store.process_round(
            [WatchObservation("r1", "k1", "ec2", "alert", read_complete=True)],
            round_complete=True,
            now=now + timedelta(hours=3),
            channels=[ch],
        )
        assert [m.channel_payload["rule_id"] for m in msgs2] == ["r1"]
    finally:
        store.close()


def test_watch_lock_refuses_second_watcher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock_file = tmp_path / "watch.lock"
    lock_file.write_text("999999", encoding="utf-8")
    monkeypatch.setattr("cloudspartanx.watcher._pid_alive", lambda pid: pid == 999999)
    with pytest.raises(WatchLockError), WatchLock(tmp_path):
        pass


def test_planted_telegram_secret_never_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "123456:SECRET_TELEGRAM_TOKEN_XYZ"
    monkeypatch.setenv("CSX_TELEGRAM_BOT_TOKEN", secret)
    monkeypatch.setenv("CSX_TELEGRAM_CHAT_ID", "42")

    class _BoomOpener:
        def open(self, req: Any, timeout: float = 10.0) -> Any:
            del req, timeout
            raise RuntimeError(f"boom {secret}")

    ch = TelegramChannel(opener=_BoomOpener())
    store = WatchStore(tmp_path)
    try:
        store.process_round(
            [WatchObservation("r1", "k1", "ec2", "alert", read_complete=True)],
            round_complete=True,
            now=datetime(2026, 12, 1, 10, 0, tzinfo=UTC),
            channels=[ch],
        )
        store.flush_outbox([ch])
    finally:
        store.close()

    # Check raw SQLite bytes never contain the secret token.
    raw = (tmp_path / "watcher.db").read_bytes()
    assert secret.encode("utf-8") not in raw
    conn = sqlite3.connect(str(tmp_path / "watcher.db"))
    err = conn.execute("SELECT last_error FROM outbox").fetchone()[0]
    conn.close()
    assert secret not in str(err)


def test_dst_night_weekend_and_escaping() -> None:
    # Missing timezone asks for timezone
    assert (
        is_night_or_weekend(datetime(2026, 11, 1, 5, 0, tzinfo=UTC), tz_name=None, kind="night")
        == "needs_timezone"
    )
    # US DST fall-back day: 2026-11-01 05:30 UTC is 01:30 EDT (night + weekend)
    ts_dst = datetime(2026, 11, 1, 5, 30, tzinfo=UTC)
    assert is_night_or_weekend(ts_dst, tz_name="America/New_York", kind="night") == "alert"
    assert is_night_or_weekend(ts_dst, tz_name="America/New_York", kind="weekend") == "alert"
    # Monday 15:00 UTC is 10:00 EST (clean)
    ts_day = datetime(2026, 11, 2, 15, 0, tzinfo=UTC)
    assert is_night_or_weekend(ts_day, tz_name="America/New_York", kind="night") == "clean"
    assert is_night_or_weekend(ts_day, tz_name="America/New_York", kind="weekend") == "clean"

    assert evaluate_hour_limit(9.0, 12.0) == "warning"
    assert evaluate_hour_limit(12.0, 12.0) == "alert"
    assert evaluate_hour_limit(None, 12.0) == "unknown"
    assert check_expiry_tag("not-a-date", now=ts_day) == "alert"
    assert "account" in free_tier_question().lower()

    assert "\r" not in sanitize_header_text("web\r\nBcc: evil@example.com")
    assert "\\*" in escape_markdown("*bold*")
    assert "secret-name" not in format_resource_ref("ec2", "i-12345678", name="secret-name")


def test_cli_watch_fake_once_twice_and_guard_starter_score(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    assert main(["guard", "starter"]) == 0
    assert len(STARTER_RULES) == 6
    capsys.readouterr()

    data_dir = tmp_path / "watchdata"
    assert main(["watch", "--fake", "--once", "--data", str(data_dir)]) == 0
    first = capsys.readouterr().out
    assert "0 queued" in first

    assert main(["watch", "--fake", "--once", "--data", str(data_dir)]) == 0
    second = capsys.readouterr().out
    assert "0 queued" in second

    # Score with <14 days reports "too early"
    store = WatchStore(data_dir)
    store.process_round(
        [WatchObservation("r-noisy", "k1", "ec2", "alert", read_complete=True)],
        round_complete=True,
        now=datetime.now(UTC) - timedelta(days=2),
    )
    store.close()
    assert main(["guard", "score", "--data", str(data_dir)]) == 0
    score_out = capsys.readouterr().out
    assert "too early" in score_out


def test_saved_snapshots_are_small_and_old_ones_stay_readable(tmp_path: Path) -> None:
    now = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)
    snap = {"captured_at": now.isoformat(), "account_hash": "a", "region": "us-east-1"}
    snap["resources"] = [{"key": f"disk-{n}", "resource_type": "volume"} for n in range(200)]
    store = WatchStore(tmp_path)
    store.save_snapshot(snap, now=now)
    size = store.conn.execute("SELECT length(snapshot_json) FROM snapshots").fetchone()[0]
    assert size * 5 < len(json.dumps(snap))
    assert store.latest_snapshot("a", "us-east-1") == snap
    assert json.loads(store.money_rows()[0][3]) == snap
    assert store.money_rows(only_cost=True)[0][3] == "{}"
    # A row of an older watcher: plain text, and no cost beside it.
    store.conn.execute(
        "UPDATE snapshots SET snapshot_json = ?, cost_json = ''", (json.dumps(snap),)
    )
    assert store.latest_snapshot("a", "us-east-1") == snap
    assert json.loads(store.money_rows(only_cost=True)[0][3]) == snap
