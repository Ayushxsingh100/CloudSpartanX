"""Tests for Phase 5 fixes (Section 7): actions chain, module downloader, S3, and explainer."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from cloudspartanx.alerts import format_alert_body
from cloudspartanx.checker import check_folders
from cloudspartanx.cli import build_parser
from cloudspartanx.explain import AI_LABEL, generate_explanation, validate_ai_explanation
from cloudspartanx.modules_dl import (
    ModuleSourceRefusedError,
    check_module_source,
    download_modules,
)
from cloudspartanx.s3_fix import fix_s3_public_access, verify_s3_bucket_protected
from cloudspartanx.scan_action import (
    build_findings_file,
    fixed_branch_name,
    format_scan_summary,
    has_open_pr_for_branch,
    load_and_validate_findings_file,
    run_fix_findings,
    write_findings_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_TF = REPO_ROOT / "demo" / "terraform"


def _make_fake_gh(tmp_path: Path, mode: str, branch: str = "") -> Path:
    """Create a tiny cross-platform Python-backed fake ``gh`` script."""
    if sys.platform == "win32":
        py_script = tmp_path / "fake_gh.py"
        bat = tmp_path / "fake_gh.bat"
        py_script.write_text(
            f"""import json, sys
mode = {mode!r}
branch = {branch!r}
args = sys.argv[1:]
if mode == "error":
    sys.stderr.write("boom\\n")
    raise SystemExit(1)
if args[:2] == ["pr", "list"]:
    if mode == "open":
        print(json.dumps([{{"headRefName": branch, "isCrossRepository": False}}]))
    else:
        print("[]")
    raise SystemExit(0)
raise SystemExit(0)
""",
            encoding="utf-8",
        )
        bat.write_text(f'@"{sys.executable}" "{py_script}" %*\r\n', encoding="utf-8")
        return bat
    script = tmp_path / "fake_gh"
    script.write_text(
        f"""#!/usr/bin/env python3
import json, sys
mode = {mode!r}
branch = {branch!r}
args = sys.argv[1:]
if mode == "error":
    sys.stderr.write("boom\\n")
    raise SystemExit(1)
if args[:2] == ["pr", "list"]:
    if mode == "open":
        print(json.dumps([{{"headRefName": branch, "isCrossRepository": False}}]))
    else:
        print("[]")
    raise SystemExit(0)
raise SystemExit(0)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def test_actions_chain_fake_aws_scripted_model_and_fake_gh(tmp_path: Path) -> None:
    from moto import mock_aws

    from cloudspartanx.fake_aws import simulated_deploy
    from cloudspartanx.scan import match_findings, scan_aws
    from cloudspartanx.state_map import load_state_map

    code_dir = tmp_path / "code"
    shutil.copytree(DEMO_TF, code_dir)

    with mock_aws():
        deployed = simulated_deploy(code_dir)
        scan = scan_aws(deployed.session)
        smap = load_state_map(deployed.state_path)
        matched, _ = match_findings(scan, smap, code_dir)

    fdoc = build_findings_file(matched, ["unjudged item"], is_private=False)
    fpath = write_findings_file(fdoc, tmp_path / "findings.json")
    loaded = load_and_validate_findings_file(fpath)
    assert loaded["not_checked_count"] == 1

    # Public summary and alert contain counts only (no addresses, IDs, or paths)
    public_summary = format_scan_summary(loaded, is_private=False)
    public_alert = format_alert_body(
        repo="owner/repo",
        status="not_checked",
        findings_count=len(loaded["findings"]),
        not_checked_count=1,
        run_url="https://github.com/owner/repo/actions/runs/1",
        is_private=False,
        addresses=[f["address"] for f in loaded["findings"]],
    )
    for text in (public_summary, public_alert):
        assert "aws_security_group" not in text
        assert "sg-" not in text
        assert "main.tf" not in text

    # Running fix-findings with dry-run (no GitHub PR) produces a PASS fix
    from llm.validation.patch import TerraformCheck

    dry = run_fix_findings(
        fpath,
        code_dir,
        model_spec="scripted",
        open_github_pr=False,
        limit=1,
        terraform_validate=lambda _: TerraformCheck(ok=True, versions={}, error=""),
    )
    assert dry.attempted == 1
    assert len(dry.opened_prs) == 1

    # Running with fake gh reporting an open PR skips (no second PR)
    addr = loaded["findings"][0]["address"]
    gh_open = _make_fake_gh(tmp_path, "open", fixed_branch_name(addr) + "-1234abcd")
    assert has_open_pr_for_branch(str(gh_open), fixed_branch_name(addr), code_dir) is True
    skipped_open = run_fix_findings(
        fpath,
        code_dir,
        model_spec="scripted",
        open_github_pr=True,
        gh_bin=str(gh_open),
        limit=1,
    )
    assert len(skipped_open.opened_prs) == 0
    assert len(skipped_open.skipped) == 1

    # Running with fake gh returning an error skips (does NOT assume no PR)
    gh_err = _make_fake_gh(tmp_path, "error")
    assert has_open_pr_for_branch(str(gh_err), fixed_branch_name(addr), code_dir) is None
    skipped_err = run_fix_findings(
        fpath,
        code_dir,
        model_spec="scripted",
        open_github_pr=True,
        gh_bin=str(gh_err),
        limit=1,
    )
    assert len(skipped_err.opened_prs) == 0
    assert len(skipped_err.skipped) == 1


def test_actions_and_example_workflow_commands_and_install_paths() -> None:
    parser = build_parser()
    sub_actions: dict[str, set[str]] = {}
    for action in parser._actions:
        if hasattr(action, "choices") and isinstance(action.choices, dict):
            for cmd, sp in action.choices.items():
                opts: set[str] = set()
                for sa in sp._actions:
                    opts.update(sa.option_strings)
                sub_actions[cmd] = opts

    for rel in (
        "actions/scan/action.yml",
        "actions/fix/action.yml",
        "actions/alert/action.yml",
        "examples/workflows/cloudspartanx-scan.yml",
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "$ACTION_PATH/engine" not in text
        assert "hashFiles" not in text  # it cannot see files outside the repository
        assert "-e ./engine" not in text  # the user's repository has no engine
        if rel.startswith("actions/"):
            action_dir = (REPO_ROOT / rel).parent
            root_from_action = (action_dir / ".." / "..").resolve()
            assert (root_from_action / "engine").is_dir()
            assert (root_from_action / "pyproject.toml").is_file()
        for m in re.finditer(r"cloudspartanx\.cli\s+([a-z-]+)((?:\s+\\\n|\s+[^\n\\])+)", text):
            cmd = m.group(1)
            assert cmd in sub_actions, f"unknown CLI command {cmd!r} in {rel}"
            args_chunk = m.group(2)
            for flag in re.findall(r"--[a-z-]+", args_chunk):
                assert flag in sub_actions[cmd], f"unknown flag {flag!r} for {cmd!r} in {rel}"


@pytest.mark.parametrize(
    ("source", "version", "allowed"),
    [
        ("./modules/sec", None, True),
        ("terraform-aws-modules/vpc/aws", "6.9.0", True),
        ("terraform-aws-modules/vpc/aws", ">= 6.0.0", False),
        ("terraform-aws-modules/vpc/aws", "~> 6.9", False),
        ("https://github.com/org/repo?ref=v1.2.3", None, True),
        (
            "https://github.com/org/repo//sub?ref=" + "a" * 40,
            None,
            True,
        ),
        ("https://github.com/org/repo?ref=main", None, False),
        ("https://github.com/org/repo:8443?ref=v1.2.3", None, False),
        ("https://github.com/org/repo?ref=v1.2.3&sshkey=x", None, False),
        ("https://github.com/org/repo?ref=v1.2.3&archive=zip", None, False),
        ("https://github.com/org/repo?ref=-bad", None, False),
        ("http://evil.test/mod.zip", None, False),
        ("git::ssh://git@github.com/org/repo.git", None, False),
    ],
)
def test_module_downloader_allowlist(source: str, version: str | None, allowed: bool) -> None:
    if allowed:
        check_module_source(source, version)
    else:
        with pytest.raises(ModuleSourceRefusedError):
            check_module_source(source, version)


def test_module_downloader_never_contacts_nested_forbidden_address(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    code = repo / "app"
    local_mod = code / "local_mod"
    local_mod.mkdir(parents=True)
    (code / "main.tf").write_text('module "m" {\n  source = "./local_mod"\n}\n', encoding="utf-8")
    (local_mod / "main.tf").write_text(
        'module "bad" {\n  source = "http://forbidden.example/mod.zip"\n}\n',
        encoding="utf-8",
    )

    called: list[str] = []

    def fake_fetch(src: str, ver: str | None, dest: Path) -> Path:
        del ver
        called.append(src)
        dest.mkdir(parents=True, exist_ok=True)
        return dest

    out = download_modules(code, repo_root=repo, fetcher=fake_fetch)
    assert called == []
    assert check_folders(out, out).outcome == "NOT_CHECKED"


def test_downloaded_modules_are_judged_with_their_own_local_modules(tmp_path: Path) -> None:
    rule = """variable "c" {}
resource "aws_security_group" "a" {
  name = "a"
}
resource "aws_security_group_rule" "r" {
  type              = "ingress"
  security_group_id = aws_security_group.a.id
  cidr_blocks       = [var.c]
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
}
"""

    def fake_fetch(_src: str, _ver: str | None, dest: Path) -> Path:
        (dest / "inner").mkdir(parents=True)
        (dest / "main.tf").write_text(
            'variable "c" {}\nmodule "in" {\n  source = "./inner"\n  c      = var.c\n}\n'
        )
        (dest / "inner" / "main.tf").write_text(rule)
        return dest

    def side(name: str, cidr: str) -> Path:
        repo = tmp_path / name
        (repo / ".git").mkdir(parents=True)
        (repo / "env").mkdir()
        (repo / "shared").mkdir()
        (repo / "shared" / "main.tf").write_text(rule)
        (repo / "env" / "main.tf").write_text(
            'module "far" {\n  source  = "a/b/aws"\n  version = "1.0.0"\n'
            f'  c       = "{cidr}"\n}}\n'
            'module "near" {\n  source = "../shared"\n  c      = "10.0.0.0/8"\n}\n'
        )
        return download_modules(repo / "env", fetcher=fake_fetch)

    old = side("old", "10.0.0.0/8")
    assert check_folders(old, side("private", "10.1.0.0/16")).outcome == "PASS"
    assert check_folders(old, side("open", "0.0.0.0/0")).outcome == "BLOCK"


def test_scheduled_fix_opens_one_real_pull_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real git remote without a git name, and a fake gh that remembers its pull requests."""
    from llm.validation.patch import TerraformCheck

    home = tmp_path / "home"
    home.mkdir()
    for name in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL", "EMAIL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / "none"))
    monkeypatch.setenv("CSX_TEST_PRS", str(tmp_path / "prs.json"))

    def git(*args: str, cwd: Path) -> None:
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)

    repo = tmp_path / "repo"
    code = repo / "infra"
    shutil.copytree(DEMO_TF, code)
    store = repo / "store"  # apart, because a folder with open SSH blocks every other fix
    store.mkdir()
    (store / "main.tf").write_text('resource "aws_s3_bucket" "data" {\n  bucket = "csx-data"\n}\n')
    git("init", "-q", "-b", "main", cwd=repo)
    git("add", ".", cwd=repo)
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x", cwd=repo)
    git("init", "-q", "--bare", str(tmp_path / "remote.git"), cwd=tmp_path)
    git("remote", "add", "origin", str(tmp_path / "remote.git"), cwd=repo)
    git("push", "-q", "origin", "main", cwd=repo)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "gh.py"
    script.write_text("""import json, os, pathlib, sys
store = pathlib.Path(os.environ["CSX_TEST_PRS"])
prs = json.loads(store.read_text()) if store.exists() else []
args = sys.argv[1:]
if args[:2] == ["pr", "list"]:
    if "--head" in args:
        prs = [p for p in prs if p["headRefName"] == args[args.index("--head") + 1]]
    print(json.dumps(prs))
elif args[:2] == ["pr", "create"]:
    head = args[args.index("--head") + 1]
    prs.append({"headRefName": head, "isCrossRepository": False})
    store.write_text(json.dumps(prs))
    print(f"https://github.test/pull/{len(prs)}")
""")
    if sys.platform == "win32":
        gh = bin_dir / "gh.bat"
        gh.write_text(f'@"{sys.executable}" "{script}" %*\r\n')
    else:
        gh = bin_dir / "gh"
        gh.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        gh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    base = {"severity": "High", "file": "main.tf", "line": 1}
    ssh = {"address": "aws_security_group_rule.app_ssh_public", "type": "SSH_OPEN_TO_INTERNET"}
    s3 = {"address": "aws_s3_bucket.data", "type": "S3_PUBLIC_ACCESS_NOT_BLOCKED"}
    monkeypatch.chdir(repo)

    def run(folder: Path, finding: dict[str, str]) -> Any:
        doc = {
            "schema": "cloudspartanx-findings-1",
            "is_private": True,
            "not_checked_count": 0,
            "findings": [base | finding],
        }
        return run_fix_findings(
            write_findings_file(doc, tmp_path / "findings.json"),
            folder,
            model_spec="scripted",
            repo_root=repo,
            terraform_validate=lambda _: TerraformCheck(ok=True, versions={}, error=""),
        )

    for folder, finding in ((code, ssh), (store, s3)):
        first = run(folder, finding)
        assert (len(first.opened_prs), first.failed) == (1, [])
        second = run(folder, finding)
        assert (len(second.opened_prs), len(second.skipped)) == (0, 1)
    assert len(json.loads((tmp_path / "prs.json").read_text())) == 2


def test_broken_findings_file_still_gives_an_alert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cloudspartanx import alerts

    bodies: list[str] = []
    monkeypatch.setattr(
        alerts, "open_or_update_alert_issue", lambda _gh, _repo, body: bodies.append(body)
    )
    broken = tmp_path / "f.json"
    broken.write_text("{")
    for outcome in ("success", "error"):
        args = ["--findings", str(broken), "--run-url", "u", "--repo", "o/r"]
        assert alerts.main([*args, "--scan-outcome", outcome]) == 0
    assert len(bodies) == 2 and all("did not finish" in b for b in bodies)


@pytest.mark.parametrize(
    ("extra_tf", "expect_needs_person"),
    [
        (
            'resource "aws_s3_bucket_website_configuration" "w" {\n'
            "  bucket = aws_s3_bucket.b.bucket\n"
            '  index_document { suffix = "index.html" }\n'
            "}\n",
            True,
        ),
        (
            'resource "aws_s3_bucket_website_configuration" "w" {\n'
            "  bucket = aws_s3_bucket.b.arn\n"
            '  index_document { suffix = "index.html" }\n'
            "}\n",
            True,
        ),
        (
            'resource "aws_s3_bucket_website_configuration" "w" {\n'
            '  bucket = "my-demo-bucket"\n'
            '  index_document { suffix = "index.html" }\n'
            "}\n",
            True,
        ),
        (
            'resource "aws_s3_bucket_acl" "a" {\n'
            "  bucket = aws_s3_bucket.b.id\n"
            '  acl    = "public-read"\n'
            "}\n",
            True,
        ),
        (
            'variable "acl_val" {}\n'
            'resource "aws_s3_bucket_acl" "a" {\n'
            "  bucket = aws_s3_bucket.b.id\n"
            "  acl    = var.acl_val\n"
            "}\n",
            True,
        ),
        (
            'variable "other" {}\n'
            'resource "aws_s3_bucket_policy" "p" {\n'
            "  bucket = var.other\n"
            '  policy = "{}"\n'
            "}\n",
            True,
        ),
        (
            'resource "aws_s3_bucket_public_access_block" "p" {\n'
            '  bucket                  = "my-demo-bucket"\n'
            "  block_public_acls       = false\n"
            "  block_public_policy     = false\n"
            "  ignore_public_acls      = false\n"
            "  restrict_public_buckets = false\n"
            "}\n",
            False,
        ),
    ],
)
def test_s3_fix_refuses_public_or_ambiguous_buckets(
    tmp_path: Path, extra_tf: str, expect_needs_person: bool
) -> None:
    folder = tmp_path / "s3"
    folder.mkdir()
    (folder / "main.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n  bucket = "my-demo-bucket"\n}\n' + extra_tf,
        encoding="utf-8",
    )
    res = fix_s3_public_access(folder, "aws_s3_bucket.b")
    if expect_needs_person:
        assert res.outcome == "NEEDS_PERSON", res.reasons
    else:
        assert res.outcome == "PASS", res.reasons
        # Must edit the existing PAB rather than creating a second file
        assert res.fixed_dir is not None
        assert not (res.fixed_dir / "s3_public_access_block.tf").exists()

    # verify_s3_bucket_protected must refuse outside mock_aws without read-only guard
    import boto3

    with pytest.raises(RuntimeError):
        verify_s3_bucket_protected(boto3.Session(), tmp_path / "none.tfstate", "aws_s3_bucket.b")


@pytest.mark.parametrize(
    "bad_sentence",
    [
        "This fix was verified and there is no remaining risk.",
        "The change is fully protected and can be merged.",
        "The database port five four three two is open",
        "The problem is solved in AWS.",
        "SAFELY merge this",
        "@octocat please merge",
        "Visit evil.com now",
        "google_compute_instance.x is open",
        "Certified and compliant.",
        "\u0421afe change",  # Cyrillic homoglyph
    ],
)
def test_ai_explanation_rejects_all_forbidden_sentences(bad_sentence: str) -> None:
    facts: dict[str, Any] = {
        "status": "waiting_for_second_scan",
        "finding": {
            "address": "aws_security_group_rule.ssh",
            "description": "SSH open",
        },
        "check": {"outcome": "PASS", "rules": [], "not_checked": []},
        "tries": [],
    }
    raw = json.dumps({"problem": bad_sentence, "change": "Updated rule.", "proof": "See report."})
    cleaned, err = validate_ai_explanation(raw, facts)
    assert cleaned is None, f"should have rejected: {bad_sentence!r}"
    assert err

    res = generate_explanation(facts, None)
    assert res.ai_label == AI_LABEL
    assert "Status: waiting_for_second_scan." in res.facts_text
