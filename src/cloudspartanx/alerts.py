"""Alerts for scheduled scans: one GitHub issue and an optional HTTPS webhook (Part D).

- Works even when no findings file exists ("the scan did not finish").
- Creates the ``cloudspartanx-alert`` label if missing.
- Keeps one open issue and edits its single status comment instead of spamming comments.
- Closes the open issue only when a complete scan reports 0 findings and 0 not-checked items.
- Public or unknown-visibility repositories expose counts only.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Final

WEBHOOK_TIMEOUT_SECONDS: Final = 10.0
ALERT_LABEL: Final = "cloudspartanx-alert"
ALERT_TITLE: Final = "CloudSpartanX scan alert"
STATUS_MARKER: Final = "<!-- cloudspartanx-alert-status -->"


class WebhookRefusedError(ValueError):
    """Raised when a webhook URL uses a forbidden scheme or attempts a redirect."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        del req, fp, code, msg, headers, newurl
        raise WebhookRefusedError("webhook redirects are not allowed")


def send_webhook(
    url: str,
    payload: dict[str, Any],
    *,
    timeout: float = WEBHOOK_TIMEOUT_SECONDS,
    opener: Any | None = None,
) -> bool:
    """POST minimal alert metadata to an HTTPS webhook with no redirects and 1 retry.

    Never logs or includes the webhook URL in error messages.
    """
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise WebhookRefusedError("webhook URL must use https://")

    safe_payload = {
        "repo": str(payload.get("repo", "")),
        "status": str(payload.get("status", "")),
        "counts": dict(payload.get("counts", {})),
        "run_url": str(payload.get("run_url", "")),
    }
    data = json.dumps(safe_payload).encode("utf-8")
    req = urllib.request.Request(
        url.strip(),
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    client = opener if opener is not None else urllib.request.build_opener(_NoRedirect())
    for _attempt in range(2):
        try:
            with client.open(req, timeout=timeout) as resp:
                return 200 <= int(getattr(resp, "status", 200)) < 300
        except WebhookRefusedError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return False


def format_alert_body(
    *,
    repo: str,
    status: str,
    findings_count: int,
    not_checked_count: int,
    run_url: str,
    is_private: bool | None,
    addresses: list[str] | None = None,
) -> str:
    """Build issue/comment body. Public or unknown-visibility repos show counts only."""
    lines = [
        STATUS_MARKER,
        f"CloudSpartanX scan status for **{repo}**: `{status}`",
        "",
    ]
    if status == "scan_incomplete":
        lines.append("The scan did not finish. There is no complete result.")
    else:
        lines.append(f"- Findings: {findings_count}")
        lines.append(f"- Not checked items: {not_checked_count}")
    lines.append(f"- Workflow run: {run_url}")
    if is_private is True and addresses:
        lines.extend(["", "Affected resources:"])
        for addr in addresses[:20]:
            lines.append(f"- `{addr}`")
    elif is_private is not True:
        lines.extend(
            [
                "",
                "Public repository (or unknown visibility): showing counts only.",
            ]
        )
    return "\n".join(lines) + "\n"


def _ensure_label(gh_bin: str, repo: str, label: str) -> None:
    subprocess.run(
        [
            gh_bin,
            "label",
            "create",
            label,
            "--repo",
            repo,
            "--color",
            "d93f0b",
            "--description",
            "CloudSpartanX automated scan alerts",
            "--force",
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _find_open_alert_issue(gh_bin: str, repo: str, label: str) -> str | None:
    listed = subprocess.run(
        [
            gh_bin,
            "issue",
            "list",
            "--repo",
            repo,
            "--label",
            label,
            "--state",
            "open",
            "--json",
            "number",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if listed.returncode != 0:
        raise RuntimeError("could not list the open issues")  # never risk a second issue
    open_issues = json.loads(listed.stdout)
    if isinstance(open_issues, list) and open_issues:
        return str(open_issues[0]["number"])
    return None


def _upsert_status_comment(gh_bin: str, repo: str, issue_num: str, body: str) -> str:
    resp = subprocess.run(
        [gh_bin, "api", f"repos/{repo}/issues/{issue_num}/comments?per_page=100"],
        capture_output=True,
        text=True,
        check=False,
    )
    comment_id: str | None = None
    if resp.returncode == 0:
        try:
            comments = json.loads(resp.stdout)
        except ValueError:
            comments = []
        if isinstance(comments, list):
            for c in comments:
                if STATUS_MARKER in str(c.get("body", "")):
                    comment_id = str(c["id"])
                    break
    if comment_id is not None:
        subprocess.run(
            [
                gh_bin,
                "api",
                "--method",
                "PATCH",
                f"repos/{repo}/issues/comments/{comment_id}",
                "-f",
                f"body={body}",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return f"updated #{issue_num}"
    subprocess.run(
        [gh_bin, "issue", "comment", issue_num, "--repo", repo, "--body", body],
        capture_output=True,
        text=True,
        check=True,
    )
    return f"updated #{issue_num}"


def open_or_update_alert_issue(
    gh_bin: str,
    repo: str,
    body: str,
    *,
    title: str = ALERT_TITLE,
    label: str = ALERT_LABEL,
) -> str:
    """Create label if missing, keep one open alert issue, and edit its single status comment."""
    _ensure_label(gh_bin, repo, label)
    existing = _find_open_alert_issue(gh_bin, repo, label)
    if existing is not None:
        return _upsert_status_comment(gh_bin, repo, existing, body)

    created = subprocess.run(
        [
            gh_bin,
            "issue",
            "create",
            "--repo",
            repo,
            "--title",
            title,
            "--body",
            body,
            "--label",
            label,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return created.stdout.strip() or "created"


def close_alert_issue_if_open(
    gh_bin: str,
    repo: str,
    *,
    label: str = ALERT_LABEL,
    comment: str = "Latest complete scan reported 0 findings and 0 not-checked items. Closing.",
) -> str:
    """Close an open alert issue after a clean, complete scan."""
    existing = _find_open_alert_issue(gh_bin, repo, label)
    if existing is None:
        return "none_open"
    _upsert_status_comment(gh_bin, repo, existing, f"{STATUS_MARKER}\n{comment}\n")
    subprocess.run(
        [gh_bin, "issue", "close", existing, "--repo", repo],
        capture_output=True,
        text=True,
        check=True,
    )
    return f"closed #{existing}"


def main(argv: list[str] | None = None) -> int:
    import argparse
    import os
    from pathlib import Path

    from cloudspartanx.scan_action import (
        FindingsValidationError,
        detect_repo_private,
        load_and_validate_findings_file,
    )

    parser = argparse.ArgumentParser(prog="cloudspartanx-alerts")
    parser.add_argument("--findings", default="")
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--scan-outcome", default="success")
    args = parser.parse_args(argv)

    token = os.environ.get("GH_TOKEN", "") or os.environ.get("GITHUB_TOKEN", "")
    is_private = (
        detect_repo_private(args.repo, token)
        if token and args.repo
        else os.environ.get("CSX_REPO_PRIVATE", "").lower() == "true"
    )
    gh_bin = "gh"

    findings_path = Path(args.findings) if args.findings else None
    fdoc: dict[str, Any] | None = None
    if args.scan_outcome in ("success", "not_checked") and findings_path is not None:
        with contextlib.suppress(OSError, FindingsValidationError):
            fdoc = load_and_validate_findings_file(findings_path)
    if fdoc is None:
        status = "scan_incomplete"
        findings_count = 0
        not_checked_count = 0
        addresses: list[str] | None = None
    else:
        findings = fdoc.get("findings", [])
        findings_count = len(findings)
        not_checked_count = int(fdoc.get("not_checked_count", 0))
        if not findings and not_checked_count == 0 and args.scan_outcome == "success":
            if args.repo:
                close_alert_issue_if_open(gh_bin, args.repo)
            return 0
        status = "findings" if findings else "not_checked"
        addresses = [str(f["address"]) for f in findings] if is_private else None

    body = format_alert_body(
        repo=args.repo,
        status=status,
        findings_count=findings_count,
        not_checked_count=not_checked_count,
        run_url=args.run_url,
        is_private=is_private,
        addresses=addresses,
    )
    code = 0
    if args.repo:
        try:
            open_or_update_alert_issue(gh_bin, args.repo, body)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            print(f"Error: the alert issue failed ({type(exc).__name__})", file=sys.stderr)
            code = 3  # the webhook below still goes out
    webhook = os.environ.get("CSX_ALERT_WEBHOOK", "").strip()
    if webhook:
        sent = send_webhook(
            webhook,
            {
                "repo": args.repo,
                "status": status,
                "counts": {"findings": findings_count, "not_checked": not_checked_count},
                "run_url": args.run_url,
            },
        )
        if not sent:
            print("Error: the webhook did not accept the alert", file=sys.stderr)
            code = 3
    return code


if __name__ == "__main__":
    raise SystemExit(main())
