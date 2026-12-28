"""Tests for safe update-in-place PR comments (Phase 6 Part F)."""

from __future__ import annotations

import urllib.error
from typing import Any

from cloudspartanx.pr_comment import (
    MAX_COMMENT_CHARS,
    build_comment_body,
    upsert_pr_comment,
)


def _fake_github(
    existing: list[dict[str, Any]], head: str, *, login: str = "github-actions[bot]"
) -> tuple[Any, list[tuple[str, str, Any]]]:
    calls: list[tuple[str, str, Any]] = []

    def requester(url: str, *, token: str, method: str = "GET", payload: Any = None) -> Any:
        del token
        calls.append((method, url, payload))
        if method == "GET" and url.endswith("/user"):
            if login == "github-actions[bot]":  # GitHub refuses this to the workflow's token
                raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)  # type: ignore
            return {"login": login}
        if method == "GET" and "/pulls/" in url:
            return {"head": {"sha": head}}
        if method == "GET" and "/issues/" in url and "/comments" in url:
            page = int(url.rsplit("page=", 1)[1])
            return existing[(page - 1) * 100 : page * 100]
        return {"id": 99}

    return requester, calls


def test_pr_comment_creates_updates_and_ignores_other_accounts() -> None:
    body1 = build_comment_body(
        code_path="infra/prod",
        commit_sha="aaaa111",
        headline="PASS",
        reasons=[],
    )
    # Other user's comment with the same marker must NOT be updated
    other_comment = {"id": 10, "user": {"login": "attacker"}, "body": body1}
    req, calls = _fake_github([other_comment], "aaaa111")
    result = upsert_pr_comment(
        api_url="https://api.github.com",
        repo="o/r",
        pr_number=1,
        token="tok",
        code_path="infra/prod",
        commit_sha="aaaa111",
        body=body1,
        requester=req,
    )
    assert result == "created"
    assert any(m == "POST" and u.endswith("/issues/1/comments") for m, u, _ in calls)
    assert not any(m == "PATCH" for m, _, _ in calls)

    # Own bot comment with matching marker IS updated in place
    own_comment = {"id": 42, "user": {"login": "github-actions[bot]"}, "body": body1}
    req2, calls2 = _fake_github([other_comment] * 150 + [own_comment], "bbbb222")
    result2 = upsert_pr_comment(
        api_url="https://api.github.com",
        repo="o/r",
        pr_number=1,
        token="tok",
        code_path="infra/prod",
        commit_sha="bbbb222",
        body=body1.replace("aaaa111", "bbbb222"),
        requester=req2,
    )
    assert result2 == "updated"
    assert any(m == "PATCH" and u.endswith("/issues/comments/42") for m, u, _ in calls2)


def test_pr_comment_escapes_mentions_html_and_skips_stale_commit() -> None:
    evil = "@admin <script>alert(1)</script> [link](https://evil.test)\n# h"
    body = build_comment_body(
        code_path=evil,
        commit_sha="aaaa111",
        headline="BLOCK",
        reasons=[evil],
    )
    assert "\\@admin" in body
    assert "<script>" not in body
    assert "[link]" not in body
    assert "https:" not in body
    assert "\n# h" not in body

    newer = build_comment_body(
        code_path="infra",
        commit_sha="bbbb222",
        headline="PASS",
        reasons=[],
    )
    req, calls = _fake_github(
        [{"id": 7, "user": {"login": "github-actions[bot]"}, "body": newer}], "bbbb222"
    )
    res = upsert_pr_comment(
        api_url="https://api.github.com",
        repo="o/r",
        pr_number=1,
        token="tok",
        code_path="infra",
        commit_sha="aaaa111",
        body=body,
        requester=req,
    )
    assert res == "skipped_stale"
    assert not any(m in ("POST", "PATCH") for m, _, _ in calls)


def test_pr_comment_truncates_at_60000_chars() -> None:
    body = build_comment_body(
        code_path="infra",
        commit_sha="1234567",
        headline="NOT CHECKED",
        reasons=["x" * 70_000],
    )
    assert len(body) <= MAX_COMMENT_CHARS
    assert "truncated" in body
