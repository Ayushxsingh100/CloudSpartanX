"""Safe update-in-place pull request comment helper for CloudSpartanX Action.

Never modifies the check verdict: failures only print a warning.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import urllib.error
import urllib.request
from typing import Any, Final

MAX_COMMENT_CHARS: Final = 60_000
_ACTIONS_LOGIN: Final = "github-actions[bot]"
_MAX_COMMENT_PAGES: Final = 20
_MD_SPECIAL: Final = re.compile(r"([\\`*_{}\[\]()#+\-.!|>@])")
_MARKER_RE: Final = re.compile(
    r"<!--\s*cloudspartanx:folder=([a-f0-9]{16})\s+sha=([a-f0-9]{7,40})\s*-->"
)


def folder_marker_id(code_path: str) -> str:
    return hashlib.sha256(code_path.encode("utf-8")).hexdigest()[:16]


def escape_comment_text(text: str) -> str:
    """Escape HTML, Markdown control chars, and @mentions so PR code cannot ping or inject."""
    single_line = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    escaped = _MD_SPECIAL.sub(r"\\\1", html.escape(single_line, quote=True))
    return escaped.replace(":", "&#58;")  # no automatic links


def build_comment_body(
    *,
    code_path: str,
    commit_sha: str,
    headline: str,
    reasons: list[str],
    rules: list[tuple[str, str, str, str]] = (),
    not_checked: list[str] = (),
    note: str = "",
    cost: str = "",
    warnings: list[str] = (),
) -> str:
    """Build a bounded, escaped Markdown PR comment with hidden marker and commit SHA."""
    marker_id = folder_marker_id(code_path)
    safe_sha = re.sub(r"[^a-fA-F0-9]", "", commit_sha)[:40] or "0000000"
    lines = [
        f"<!-- cloudspartanx:folder={marker_id} sha={safe_sha.lower()} -->",
        f"### CloudSpartanX Check: {escape_comment_text(headline)}",
        "",
        f"- **Folder:** {escape_comment_text(code_path)}",
        f"- **Commit:** `{safe_sha[:7].lower()}`",
    ]
    if cost:
        lines.append(f"- **Cost:** {escape_comment_text(cost)}")
    for warning in warnings:
        lines.append(f"- **Warning:** {escape_comment_text(warning)}")
    if note:
        lines.append(f"- **Note:** {escape_comment_text(note)}")
    if reasons:
        lines.extend(["", "**Reasons**"])
        for reason in reasons:
            lines.append(f"- {escape_comment_text(reason)}")
    if rules:
        lines.extend(["", "**Rules**"])
        for inv, pair, outcome, reason in rules:
            p = f" ({escape_comment_text(pair)})" if pair else ""
            lines.append(
                f"- **{escape_comment_text(inv)}**{p}: "
                f"{escape_comment_text(outcome)} — {escape_comment_text(reason)}"
            )
    if not_checked:
        lines.extend(["", "**Not checked**"])
        for item in not_checked:
            lines.append(f"- {escape_comment_text(item)}")

    body = "\n".join(lines)
    if len(body) > MAX_COMMENT_CHARS:
        suffix = "\n\n_(Output truncated to stay within the 60,000-character limit.)_"
        body = body[: MAX_COMMENT_CHARS - len(suffix)] + suffix
    return body


def _github_request(
    url: str,
    *,
    token: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> Any:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "CloudSpartanX-Action",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else None


def _own_login(call: Any, base: str, token: str) -> str:
    """The account of the token. The workflow's own token may not ask GitHub who it is."""
    try:
        login = str((call(f"{base}/user", token=token, method="GET") or {}).get("login", ""))
    except urllib.error.HTTPError as exc:
        if exc.code not in (401, 403):
            raise
        return _ACTIONS_LOGIN
    if not login:
        raise RuntimeError("could not determine token account login")
    return login


def upsert_pr_comment(
    *,
    api_url: str,
    repo: str,
    pr_number: int,
    token: str,
    code_path: str,
    commit_sha: str,
    body: str,
    requester: Any | None = None,
) -> str:
    """Create or update the bot's own PR comment for ``code_path``.

    Returns one of: ``"created"``, ``"updated"``, ``"skipped_stale"``.
    Only updates comments authored by the authenticated token's own account.
    """
    call = requester or _github_request
    base = api_url.rstrip("/")
    pull = call(f"{base}/repos/{repo}/pulls/{pr_number}", token=token, method="GET") or {}
    head = str((pull.get("head") or {}).get("sha", "")).lower()
    if head and head != commit_sha.lower():
        return "skipped_stale"  # a newer commit has its own run

    own_login = _own_login(call, base, token)
    marker_id = folder_marker_id(code_path)
    existing: dict[str, Any] | None = None
    for page in range(1, _MAX_COMMENT_PAGES + 1):
        comments = (
            call(
                f"{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100&page={page}",
                token=token,
                method="GET",
            )
            or []
        )
        for comment in comments:
            if str((comment.get("user") or {}).get("login", "")) != own_login:
                continue
            m = _MARKER_RE.search(str(comment.get("body", "")))
            if m and m.group(1) == marker_id:
                existing = comment
                break
        if existing is not None or len(comments) < 100:
            break

    if existing is not None:
        cid = existing["id"]
        call(
            f"{base}/repos/{repo}/issues/comments/{cid}",
            token=token,
            method="PATCH",
            payload={"body": body},
        )
        return "updated"

    call(
        f"{base}/repos/{repo}/issues/{pr_number}/comments",
        token=token,
        method="POST",
        payload={"body": body},
    )
    return "created"
