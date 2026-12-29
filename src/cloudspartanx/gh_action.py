"""GitHub Actions entry point for running ``cloudspartanx check`` safely.

All inputs arrive through environment variables so pull request values are treated
purely as data. Job summary output escapes Markdown and HTML characters so PR code
cannot inject formatting or links.
"""

from __future__ import annotations

import html
import os
import re
import tempfile
from collections.abc import Sequence
from pathlib import Path

from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS, CheckReport, check_folders

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|>])")


def escape_md(text: str) -> str:
    """Escape HTML and Markdown control characters and collapse newlines."""
    single_line = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    return _MD_SPECIAL.sub(r"\\\1", html.escape(single_line, quote=True))


def format_job_summary(
    report: CheckReport,
    *,
    code_path: str,
    not_checked_mode: str,
) -> str:
    """Build an escaped Markdown summary for GITHUB_STEP_SUMMARY."""
    if report.outcome == PASS:
        headline = "PASS"
    elif report.outcome == BLOCK:
        headline = "BLOCK"
    else:
        suffix = "warning" if not_checked_mode == "warn" else "failed"
        headline = f"NOT CHECKED ({suffix})"

    lines = [
        f"## CloudSpartanX Check: {headline}",
        "",
        f"- **Folder:** `{escape_md(code_path)}`",
        f"- **Result:** {headline}",
    ]

    if report.outcome == NOT_CHECKED and not_checked_mode == "warn":
        lines.append("- **Note:** Not checked is a warning only; it is **not** a Pass.")

    if report.cost:
        lines.append(f"- **Cost:** {escape_md(report.cost['label'])}")
    for warning in report.warnings:
        lines.append(f"- **Warning:** {escape_md(warning)}")

    if report.reasons:
        lines.extend(["", "### Reasons"])
        for reason in report.reasons:
            lines.append(f"- {escape_md(reason)}")

    if report.rules:
        lines.extend(["", "### Rules"])
        for rule in report.rules:
            pair = f" ({escape_md(rule.pair)})" if rule.pair else ""
            lines.append(
                f"- **{escape_md(rule.invariant_id)}**{pair}: "
                f"{escape_md(rule.outcome)} — {escape_md(rule.reason)}"
            )

    if report.not_checked:
        lines.extend(["", "### What was not checked"])
        for item in report.not_checked:
            lines.append(f"- {escape_md(item)}")

    if report.existing_problems:
        lines.extend(["", "### Existing problems"])
        for item in report.existing_problems:
            lines.append(f"- {escape_md(item)}")

    lines.append("")
    return "\n".join(lines)


def run_action_check(
    old_dir: Path | None,
    new_dir: Path | None,
    *,
    not_checked_mode: str = "fail",
    code_path: str = ".",
    summary_path: Path | None = None,
    download_modules_flag: bool = False,
) -> int:
    """Compare old_dir against new_dir, write summary if requested, and return exit code."""
    mode = not_checked_mode.strip().lower()
    if mode not in ("fail", "warn"):
        raise ValueError(f"invalid not-checked mode {not_checked_mode!r}; use 'fail' or 'warn'")

    if download_modules_flag and new_dir is not None and Path(new_dir).is_dir():
        try:
            from cloudspartanx.modules_dl import download_modules

            new_dir = download_modules(Path(new_dir))
            if old_dir is not None and Path(old_dir).is_dir():
                old_dir = download_modules(Path(old_dir))
        except Exception as exc:
            report = CheckReport(
                outcome=NOT_CHECKED,
                old_dir=str(old_dir or ""),
                new_dir=str(new_dir or ""),
                old_hash="",
                new_hash="",
                rules=[],
                not_checked=[f"module download refused or failed: {exc}"],
                reasons=[f"module download refused or failed: {exc}"],
            )
            summary = format_job_summary(report, code_path=code_path, not_checked_mode=mode)
            if summary_path is not None:
                with Path(summary_path).open("a", encoding="utf-8") as fh:
                    fh.write(summary)
            print(summary)
            return 0 if mode == "warn" else 1

    if new_dir is None or not Path(new_dir).is_dir():
        report = CheckReport(
            outcome=NOT_CHECKED,
            old_dir=str(old_dir or ""),
            new_dir=str(new_dir or ""),
            old_hash="",
            new_hash="",
            rules=[],
            not_checked=[f"target folder does not exist in head: {code_path}"],
            reasons=[f"target folder does not exist in head: {code_path}"],
        )
    elif old_dir is None or not Path(old_dir).is_dir():
        with tempfile.TemporaryDirectory(prefix="cloudspartanx-empty-") as empty:
            try:
                report = check_folders(Path(empty), Path(new_dir))
            except Exception as exc:
                report = CheckReport(
                    outcome=NOT_CHECKED,
                    old_dir=str(empty),
                    new_dir=str(new_dir),
                    old_hash="",
                    new_hash="",
                    rules=[],
                    not_checked=[f"check could not compare new folder: {exc}"],
                    reasons=[f"check could not compare new folder: {exc}"],
                )
    else:
        report = check_folders(Path(old_dir), Path(new_dir))

    summary = format_job_summary(report, code_path=code_path, not_checked_mode=mode)
    if summary_path is not None:
        with Path(summary_path).open("a", encoding="utf-8") as fh:
            fh.write(summary)
    print(summary)

    # Optional PR comment (warn-only on failure; never changes the check verdict).
    if os.environ.get("CSX_COMMENT", "").strip().lower() == "true":
        _maybe_post_pr_comment(report, code_path=code_path, not_checked_mode=mode)

    if report.outcome == PASS:
        return 0
    if report.outcome == BLOCK:
        return 1
    return 0 if mode == "warn" else 1


def _maybe_post_pr_comment(
    report: CheckReport,
    *,
    code_path: str,
    not_checked_mode: str,
) -> None:
    token = os.environ.get("CSX_GITHUB_TOKEN", "").strip()
    repo = os.environ.get("CSX_GITHUB_REPOSITORY", "").strip()
    pr_raw = os.environ.get("CSX_PR_NUMBER", "").strip()
    api_url = os.environ.get("CSX_GITHUB_API_URL", "https://api.github.com").strip()
    commit_sha = os.environ.get("CSX_COMMIT_SHA", "").strip()
    if not (token and repo and pr_raw.isdigit()):
        print("::warning::Skipping PR comment: missing token, repository, or pull request number.")
        return
    try:
        from cloudspartanx.pr_comment import build_comment_body, upsert_pr_comment

        if report.outcome == PASS:
            headline = "PASS"
            note = ""
        elif report.outcome == BLOCK:
            headline = "BLOCK"
            note = ""
        else:
            suffix = "warning" if not_checked_mode == "warn" else "failed"
            headline = f"NOT CHECKED ({suffix})"
            note = "Not checked is not a Pass." if not_checked_mode == "warn" else ""

        body = build_comment_body(
            code_path=code_path,
            commit_sha=commit_sha,
            headline=headline,
            reasons=list(report.reasons),
            rules=[(r.invariant_id, r.pair, r.outcome, r.reason) for r in report.rules],
            not_checked=list(report.not_checked),
            note=note,
            cost=str((report.cost or {}).get("label", "")),
            warnings=list(report.warnings),
        )
        upsert_pr_comment(
            api_url=api_url,
            repo=repo,
            pr_number=int(pr_raw),
            token=token,
            code_path=code_path,
            commit_sha=commit_sha,
            body=body,
        )
    except Exception as exc:
        print(f"::warning::Failed to update PR comment: {type(exc).__name__}")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point driven by environment variables from action.yml."""
    del argv
    old_raw = os.environ.get("CSX_OLD_DIR", "")
    new_raw = os.environ.get("CSX_NEW_DIR", "")
    code_path = os.environ.get("CSX_CODE", ".")
    not_checked_mode = os.environ.get("CSX_NOT_CHECKED", "fail")
    summary_raw = os.environ.get("GITHUB_STEP_SUMMARY", "")
    dl_mods = os.environ.get("CSX_DOWNLOAD_MODULES", "").strip().lower() == "true"

    old_dir = Path(old_raw) if old_raw else None
    new_dir = Path(new_raw) if new_raw else None
    summary_path = Path(summary_raw) if summary_raw else None
    return run_action_check(
        old_dir,
        new_dir,
        not_checked_mode=not_checked_mode,
        code_path=code_path,
        summary_path=summary_path,
        download_modules_flag=dl_mods,
    )


if __name__ == "__main__":
    raise SystemExit(main())
