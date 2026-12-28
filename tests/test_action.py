"""Tests for the GitHub composite action runner (Part A)."""

from __future__ import annotations

import shutil
from pathlib import Path

from cloudspartanx.checker import BLOCK, CheckReport
from cloudspartanx.gh_action import escape_md, format_job_summary, run_action_check

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "engine" / "fixtures" / "canonical_regression"


def test_block_always_fails_even_with_warn(tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    code = run_action_check(
        FIXTURES / "baseline",
        FIXTURES / "patch_regression",
        not_checked_mode="warn",
        code_path="infra",
        summary_path=summary,
    )
    assert code == 1
    text = summary.read_text(encoding="utf-8")
    assert "BLOCK" in text


def test_not_checked_fails_by_default_and_warns_when_configured(tmp_path: Path) -> None:
    old = tmp_path / "old"
    new = tmp_path / "new"
    shutil.copytree(FIXTURES / "patch_safe", old)
    shutil.copytree(FIXTURES / "patch_safe", new)
    (new / "provider.tf").write_text('provider "aws" {\n  region = "eu-west-1"\n}\n', "utf-8")

    s_fail = tmp_path / "fail.md"
    assert run_action_check(old, new, not_checked_mode="fail", summary_path=s_fail) == 1
    assert "NOT CHECKED (failed)" in s_fail.read_text(encoding="utf-8")

    s_warn = tmp_path / "warn.md"
    assert run_action_check(old, new, not_checked_mode="warn", summary_path=s_warn) == 0
    warn_text = s_warn.read_text(encoding="utf-8")
    assert "NOT CHECKED (warning)" in warn_text
    assert "**not** a Pass" in warn_text


def test_folder_name_with_spaces_and_shell_chars_is_data(tmp_path: Path) -> None:
    weird = "a folder $(echo pwn) & b"
    old = tmp_path / weird / "old"
    new = tmp_path / weird / "new"
    shutil.copytree(FIXTURES / "baseline", old)
    shutil.copytree(FIXTURES / "patch_safe", new)
    for folder in (old, new):
        meta = folder / "expected.json"
        if meta.exists():
            meta.unlink()
    summary = tmp_path / "summary.md"

    code = run_action_check(old, new, code_path=weird, summary_path=summary)
    assert code == 0
    assert "PASS" in summary.read_text(encoding="utf-8")


def test_summary_escapes_markdown_and_html() -> None:
    evil = "<script>alert(1)</script> [click](https://evil.test) **bold**\n# injected"
    report = CheckReport(
        outcome=BLOCK,
        old_dir="old",
        new_dir="new",
        old_hash="",
        new_hash="",
        rules=[],
        not_checked=[evil],
        reasons=[evil],
    )
    text = format_job_summary(report, code_path=evil, not_checked_mode="fail")
    assert "<script>" not in text
    assert "[click]" not in text
    assert "**bold**" not in text
    assert "\n# injected" not in text
    assert "&lt;script&gt;" in escape_md(evil)


def test_action_never_loads_python_files_from_the_pull_request() -> None:
    lines = (REPO_ROOT / "action.yml").read_text(encoding="utf-8").splitlines()
    calls = [line.strip() for line in lines if line.strip().startswith("python ")]
    assert len(calls) == 3
    assert all(call.startswith("python -I -m ") for call in calls)
