"""Alerts for scheduled scans: one GitHub issue and an optional HTTPS webhook (Part D)."""

from __future__ import annotations

import json
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Final

WEBHOOK_TIMEOUT_SECONDS: Final = 10.0
ALERT_LABEL: Final = "cloudspartanx-alert"
ALERT_TITLE: Final = "CloudSpartanX scan alert"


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
    """Build issue body. Public or unknown-visibility repositories show counts only."""
    lines = [
        f"CloudSpartanX scan status for **{repo}**: `{status}`",
        "",
        f"- Findings: {findings_count}",
        f"- Not checked items: {not_checked_count}",
        f"- Workflow run: {run_url}",
    ]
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


def open_or_update_alert_issue(
    gh_bin: str,
    repo: str,
    body: str,
    *,
    title: str = ALERT_TITLE,
    label: str = ALERT_LABEL,
) -> str:
    """Open one alert issue or comment on the existing open one. Never opens a second."""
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
    if listed.returncode == 0:
        try:
            open_issues = json.loads(listed.stdout)
        except ValueError:
            open_issues = []
        if isinstance(open_issues, list) and open_issues:
            num = str(open_issues[0]["number"])
            subprocess.run(
                [gh_bin, "issue", "comment", num, "--repo", repo, "--body", body],
                capture_output=True,
                text=True,
                check=True,
            )
            return f"updated #{num}"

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


def main(argv: list[str] | None = None) -> int:
    import argparse
    import os
    from pathlib import Path

    from cloudspartanx.scan_action import load_and_validate_findings_file

    parser = argparse.ArgumentParser(prog="cloudspartanx-alerts")
    parser.add_argument("--findings", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    args = parser.parse_args(argv)

    fdoc = load_and_validate_findings_file(Path(args.findings))
    findings = fdoc.get("findings", [])
    not_checked_count = int(fdoc.get("not_checked_count", 0))
    if not findings and not_checked_count == 0:
        return 0
    is_private = os.environ.get("CSX_REPO_PRIVATE", "").lower() == "true"
    status = "findings" if findings else "not_checked"
    body = format_alert_body(
        repo=args.repo,
        status=status,
        findings_count=len(findings),
        not_checked_count=not_checked_count,
        run_url=args.run_url,
        is_private=is_private,
        addresses=[str(f["address"]) for f in findings] if is_private else None,
    )
    gh_bin = "gh"
    if args.repo:
        open_or_update_alert_issue(gh_bin, args.repo, body)
    webhook = os.environ.get("CSX_ALERT_WEBHOOK", "").strip()
    if webhook:
        send_webhook(
            webhook,
            {
                "repo": args.repo,
                "status": status,
                "counts": {"findings": len(findings), "not_checked": not_checked_count},
                "run_url": args.run_url,
            },
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
