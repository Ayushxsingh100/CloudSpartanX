"""Review fixes test for Part D: isolated worktree propose --github (1 case)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from cloudspartanx.checker import PASS, folder_hash
from cloudspartanx.fixer import FixResult, TryRecord
from cloudspartanx.propose import propose_fix

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_TF = REPO_ROOT / "demo" / "terraform"


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _make_fixed_dir(dst: Path) -> Path:
    shutil.copytree(DEMO_TF, dst)
    text = (dst / "main.tf").read_text(encoding="utf-8")
    start = text.index('resource "aws_security_group_rule" "app_ssh_public"')
    end = text.index("}\n", start) + 2
    text = text[:start] + text[end:]
    text = text.replace(
        'resource "aws_security_group" "app" {\n'
        '  name        = "app"\n'
        '  description = "Application security group"\n'
        "  vpc_id      = aws_vpc.main.id",
        'resource "aws_security_group" "app" {\n'
        '  name        = "app"\n'
        '  description = "Application security group"\n'
        "  vpc_id      = aws_vpc.main.id\n"
        "  ingress     = []",
    )
    (dst / "main.tf").write_text(text, encoding="utf-8")
    return dst


def test_propose_github_uses_worktree_and_excludes_unrelated_file(
    tmp_path: Path, monkeypatch
) -> None:
    bare = tmp_path / "remote.git"
    repo = tmp_path / "repo"
    gh_bin = tmp_path / "gh_bin"
    gh_log = tmp_path / "gh_args.json"
    gh_bin.mkdir()

    # Cross-platform stand-in for gh CLI
    if os.name == "nt":
        gh_script = gh_bin / "gh.bat"
        gh_script.write_text(
            f'@echo off\npython -c "import json, sys; '
            f"open(r'{gh_log}', 'w', encoding='utf-8').write(json.dumps(sys.argv[1:]))"
            f'" %*\necho https://example.test/pr/1\n',
            encoding="utf-8",
        )
    else:
        gh_script = gh_bin / "gh"
        gh_script.write_text(
            f'#!/bin/sh\npython3 -c "import json, sys; '
            f"open(r'{gh_log}', 'w', encoding='utf-8').write(json.dumps(sys.argv[1:]))"
            f'" "$@"\necho https://example.test/pr/1\n',
            encoding="utf-8",
        )
        gh_script.chmod(0o755)

    monkeypatch.setenv("PATH", f"{gh_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    # Set up bare remote + local clone with demo/terraform on demo-live
    _git(tmp_path, "init", "--bare", "-b", "demo-live", str(bare))
    _git(tmp_path, "clone", str(bare), str(repo))
    _git(repo, "config", "user.email", "test@example.test")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "checkout", "-b", "demo-live")
    tf_dir = repo / "demo" / "terraform"
    shutil.copytree(DEMO_TF, tf_dir)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Initial demo")
    _git(repo, "push", "-u", "origin", "demo-live")

    # User is on another branch with an unrelated uncommitted public-DB .tf file
    _git(repo, "checkout", "-b", "user-work")
    unrelated = tf_dir / "unrelated_public_db.tf"
    unrelated_content = (
        'resource "aws_db_instance" "rogue" {\n'
        '  identifier          = "rogue"\n'
        "  publicly_accessible = true\n"
        "}\n"
    )
    unrelated.write_text(unrelated_content, encoding="utf-8")

    fixed_dir = _make_fixed_dir(tmp_path / "fixed")
    fix_result = FixResult(
        outcome=PASS,
        model="scripted",
        model_notice="scripted model, not a real AI",
        target_sg_address="aws_security_group.app",
        allowed_scope=("aws_security_group.app", "aws_security_group_rule.app_ssh_public"),
        tries=[
            TryRecord(
                attempt=1,
                model="scripted",
                prompt_version="dail-repair-prompt-3",
                patch="bad",
                result="BLOCK",
                reason="INV-FUNC-001: lost db connection",
            ),
            TryRecord(
                attempt=2,
                model="scripted",
                prompt_version="dail-repair-prompt-3",
                patch="good",
                result="PASS",
                reason="all rules passed",
            ),
        ],
    )

    proposal = propose_fix(
        DEMO_TF,
        fixed_dir,
        fix_result,
        problem_summary="Open SSH on app SG",
        github=True,
        repo_root=repo,
        target_subdir="demo/terraform",
        base_branch="demo-live",
        is_demo=True,
    )

    # 1. User's branch and uncommitted file are untouched
    assert _git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "user-work"
    assert unrelated.is_file()
    assert unrelated.read_text(encoding="utf-8") == unrelated_content

    # 2. The pushed commit contains ONLY the changed demo/terraform/main.tf
    gh_args = json.loads(gh_log.read_text(encoding="utf-8"))
    head_idx = gh_args.index("--head") + 1
    pr_branch = gh_args[head_idx]
    _git(repo, "fetch", "origin", pr_branch)
    changed_files = _git(
        repo, "diff-tree", "--no-commit-id", "--name-only", "-r", f"origin/{pr_branch}"
    ).splitlines()
    assert changed_files == ["demo/terraform/main.tf"], changed_files

    # 3. Pull request text shows the real tries
    assert "Tries: 2" in proposal.body
    assert "Try 1: **BLOCK**" in proposal.body
    assert "Try 2: **PASS**" in proposal.body
    assert folder_hash(DEMO_TF) != folder_hash(fixed_dir)
