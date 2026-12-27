"""Last Phase 2 fixes: policy conditions, private files, and the real fix + propose commands."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from llm.validation.patch import TerraformCheck

from cloudspartanx import fixer
from cloudspartanx.checker import NOT_CHECKED, check_folders
from cloudspartanx.cli import main

DEMO = Path(__file__).resolve().parents[1] / "demo" / "terraform-modules"
ADDRESS = "module.sec.aws_security_group_rule.app_ssh_public"
POLICY = """
resource "aws_s3_bucket" "k" {
  bucket = "example-bucket"
}
data "aws_iam_policy_document" "d" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-bucket/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = ["10.0.0.0/8"]
    }
  }
}
resource "aws_s3_bucket_policy" "p" {
  bucket = aws_s3_bucket.k.id
  policy = data.aws_iam_policy_document.d.json
}
"""


def test_changed_policy_document_condition_is_not_a_pass(tmp_path: Path) -> None:
    for name, cidr in (("old", "10.0.0.0/8"), ("new", "0.0.0.0/0")):
        shutil.copytree(DEMO, tmp_path / name)
        module = tmp_path / name / "modules" / "sec" / "main.tf"
        source = module.read_text(encoding="utf-8").replace("0.0.0.0/0", "10.0.0.0/8")
        module.write_text(source, encoding="utf-8")
        text = POLICY.replace("10.0.0.0/8", cidr)
        (tmp_path / name / "s3.tf").write_text(text, encoding="utf-8")
    assert check_folders(tmp_path / "old", tmp_path / "new").outcome == NOT_CHECKED


@pytest.mark.parametrize("prefix", [".", "infra"])
def test_fix_and_propose_commands_with_modules_above_the_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
) -> None:
    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=repo, check=True, capture_output=True, text=True
        ).stdout.strip()

    repo, gh_bin = tmp_path / "repo", tmp_path / "bin"
    repo.mkdir()
    gh_bin.mkdir()
    gh = gh_bin / ("gh.bat" if os.name == "nt" else "gh")
    gh.write_text(
        ("@echo off\n" if os.name == "nt" else "#!/bin/sh\n") + "echo https://example.test/pr/3\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{gh_bin}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(
        fixer,
        "default_terraform_validate",
        lambda *_a: lambda _d: TerraformCheck(ok=True, versions={}, error=""),
    )
    monkeypatch.chdir(repo)

    code = repo / prefix / "envs" / "prod"
    shutil.copytree(DEMO, code)
    shutil.move(code / "modules", repo / prefix / "modules")
    text = (code / "main.tf").read_text(encoding="utf-8")
    text = text.replace("./modules/sec", "../../modules/sec")
    (code / "main.tf").write_text(text, encoding="utf-8")
    (repo / prefix / "other").mkdir()
    (repo / prefix / "other" / "main.tf").write_text("locals {}\n", encoding="utf-8")
    (repo / ".gitignore").write_text(".env\n*.tfstate\n.cloudspartanx/\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(tmp_path / "o")], check=True)
    git("init", "-q", "-b", "main")
    git("config", "user.email", "test@example.test")
    git("config", "user.name", "Test User")
    git("remote", "add", "origin", str(tmp_path / "o"))
    git("add", ".")
    git("commit", "-q", "-m", "base")
    git("push", "-q", "origin", "main")
    (repo / ".env").write_text("KEY=private", encoding="utf-8")
    (code / ".env").write_text("KEY=private", encoding="utf-8")
    (code / "terraform.tfstate").write_text("{}", encoding="utf-8")

    rel = code.relative_to(repo).as_posix()
    assert main(["fix", "--fake", "--code", rel, "--address", ADDRESS]) == 0
    saved = next((repo / ".cloudspartanx" / "fixes").iterdir())
    names = {p.name for p in saved.rglob("*")}
    assert not names & {".env", ".git", "terraform.tfstate", "other"}

    args = ["propose", "--old", rel, "--fix", str(saved), "--github", "--non-demo"]
    assert main([*args, "--target-subdir", rel]) == 0
    branch = git("for-each-ref", "--format=%(refname:short)", "refs/heads/cloudspartanx")
    changed = git("diff", "--name-only", "origin/main", branch)
    assert changed == (Path(prefix) / "modules" / "sec" / "main.tf").as_posix()
