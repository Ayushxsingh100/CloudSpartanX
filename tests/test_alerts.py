"""Tests for alerts, webhook guards, and structured logging (Part D)."""

from __future__ import annotations

import io
import json
import urllib.request
from typing import Any

import pytest

from cloudspartanx.alerts import (
    WebhookRefusedError,
    _NoRedirect,
    format_alert_body,
    open_or_update_alert_issue,
    send_webhook,
)
from cloudspartanx.slog import log_step


def test_no_second_issue_when_one_is_open(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    class _Proc:
        def __init__(self, stdout: str) -> None:
            self.returncode = 0
            self.stdout = stdout

    def fake_run(cmd: list[str], **_kw: Any) -> _Proc:
        calls.append(cmd)
        if cmd[1:3] == ["issue", "list"]:
            return _Proc('[{"number": 7}]')
        return _Proc("")

    monkeypatch.setattr("subprocess.run", fake_run)
    status = open_or_update_alert_issue("gh", "org/repo", "alert body")
    assert status == "updated #7"
    assert any(c[1:3] == ["issue", "comment"] for c in calls)
    assert not any(c[1:3] == ["issue", "create"] for c in calls)


def test_webhook_refuses_http_and_redirects() -> None:
    with pytest.raises(WebhookRefusedError):
        send_webhook(
            "http://example.test/hook",
            {"repo": "org/repo", "status": "alert", "counts": {}, "run_url": "https://x"},
        )

    handler = _NoRedirect()
    req = urllib.request.Request("https://example.test/hook")
    with pytest.raises(WebhookRefusedError):
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.test/steal")


def test_public_repo_alert_gives_counts_only() -> None:
    body = format_alert_body(
        repo="org/repo",
        status="findings",
        findings_count=2,
        not_checked_count=1,
        run_url="https://github.com/org/repo/actions/runs/1",
        is_private=False,
        addresses=["aws_security_group_rule.secret_internal_rule"],
    )
    assert "Findings: 2" in body
    assert "Not checked items: 1" in body
    assert "secret_internal_rule" not in body
    assert "counts only" in body


def test_structured_log_contains_no_secret_or_address() -> None:
    buf = io.StringIO()
    line = log_step(
        run_id="run-123",
        step="scan",
        result="ok",
        duration_ms=42.5,
        enabled=True,
        stream=buf,
    )
    assert line is not None
    parsed = json.loads(line)
    assert set(parsed.keys()) == {"time", "run_id", "step", "result", "duration_ms"}
    assert "aws_" not in line
    assert "secret" not in line
