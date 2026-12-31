"""Pull request proposal generator for a passed fix.

Re-runs the Step 2 check and the all-group extra guard on the exact files to be committed
before writing anything. With --github, works inside a temporary git worktree created from
origin/<base> so the user's working folder and branch are never touched.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from cloudspartanx.checker import PASS, CheckReport, check_folders
from cloudspartanx.fixer import FixResult, check_ssh_extra_guard
from cloudspartanx.source_copy import copy_source, source_dirs, source_files

DEMO_TARGET_BRANCH: Final = "demo-live"


class ProposalRefusedError(Exception):
    """Raised when the exact files to commit do not pass re-verification."""


@dataclass(frozen=True)
class ProposalResult:
    title: str
    body: str
    diff: str
    output_dir: Path | None
    pr_url: str = ""
    branch_name: str = ""


def _unified_diff(old_dir: Path, new_dir: Path, dirs: tuple[str, ...]) -> str:
    old_files = source_files(old_dir, dirs)
    new_files = source_files(new_dir, dirs)
    chunks: list[str] = []
    for rel in sorted(set(old_files) | set(new_files)):
        old_lines = (
            old_files[rel].read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            if rel in old_files
            else []
        )
        new_lines = (
            new_files[rel].read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            if rel in new_files
            else []
        )
        if old_lines == new_lines:
            continue
        diff = difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        )
        chunks.extend(diff)
    return "".join(chunks)


def _format_pr_body(
    *,
    problem_summary: str,
    fix_result: FixResult,
    recheck: CheckReport,
    diff_text: str,
    ai_explanation: dict[str, str] | None = None,
    impact: dict[str, Any] | None = None,
) -> str:
    tries_count = len(fix_result.tries)
    proven_lines = [
        f"- `{r.invariant_id}`: {r.outcome}" + (f" ({r.pair})" if r.pair else "")
        for r in recheck.rules
    ]
    proven_block = "\n".join(proven_lines) if proven_lines else "- (no rules recorded)"
    not_checked_block = (
        "\n".join(f"- {item}" for item in recheck.not_checked)
        if recheck.not_checked
        else "- Nothing was left unjudged."
    )
    model_line = fix_result.model
    if fix_result.model_notice:
        model_line += f" ({fix_result.model_notice})"

    try_history = "\n".join(
        f"- Try {t.attempt}: **{t.result}** — {t.reason}" for t in fix_result.tries
    )
    ai_section = ""
    if ai_explanation:
        ai_section = (
            "\n## Explanation (Written by AI, not part of the proof)\n\n"
            f"- Problem: {ai_explanation.get('problem', '')}\n"
            f"- Change: {ai_explanation.get('change', '')}\n"
            f"- Proof: {ai_explanation.get('proof', '')}\n"
        )
    impact_section = ""
    if impact:
        from cloudspartanx.dep_graph import format_what_this_touches

        impact_section = "\n" + format_what_this_touches(impact) + "\n"
    return (
        f"## What was wrong\n\n{problem_summary}\n\n"
        f"## What changes\n\n```diff\n{diff_text.strip()}\n```\n\n"
        f"## What was proven\n\n"
        f"Engine result: **{recheck.outcome}** (plus SSH extra guard: **PASS**)\n\n"
        f"{proven_block}\n\n"
        f"## What was not checked\n\n{not_checked_block}\n\n"
        f"## How this fix was produced\n\n"
        f"- Model: {model_line}\n"
        f"- Tries: {tries_count}\n"
        f"{try_history}\n"
        f"{ai_section}"
        f"{impact_section}\n"
        f"> A person must review, merge, and deploy this pull request. "
        f"The fix becomes **trusted** only after a second AWS scan confirms the problem is gone.\n"
    )


def _normalized_folder_hash(folder: Path, dirs: tuple[str, ...]) -> str:
    """Line-ending-insensitive SHA-256 so Windows Git autocrlf does not cause false mismatches."""
    h = hashlib.sha256()
    for rel, path in source_files(folder, dirs).items():
        data = path.read_bytes().replace(b"\r\n", b"\n")
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(data)
        h.update(b"\0")
    return h.hexdigest()


def _changed_tf_files(
    old_dir: Path, new_dir: Path, dirs: tuple[str, ...]
) -> tuple[list[str], list[str]]:
    """Return (added_or_modified_rel_paths, deleted_rel_paths) including local module folders."""

    def _collect(root: Path) -> dict[str, bytes]:
        return {
            rel: p.read_bytes()
            for rel, p in source_files(root, dirs).items()
            if p.name.endswith(".tf") or p.name == ".terraform.lock.hcl"
        }

    old_files = _collect(old_dir)
    new_files = _collect(new_dir)
    modified = [name for name in sorted(new_files) if old_files.get(name) != new_files[name]]
    deleted = [name for name in sorted(old_files) if name not in new_files]
    return modified, deleted


def _commit_identity(repo: Path) -> list[str]:
    """Git needs a name for a commit. GitHub's runners have none, so use the Actions account."""
    known = subprocess.run(
        ["git", "config", "user.email"], cwd=repo, capture_output=True, check=False
    )
    if known.returncode == 0 or os.environ.get("GIT_AUTHOR_EMAIL"):
        return []
    email = "41898282+github-actions[bot]@users.noreply.github.com"
    return ["-c", "user.name=github-actions[bot]", "-c", f"user.email={email}"]


def propose_fix(
    old_dir: Path,
    new_dir: Path,
    fix_result: FixResult | None,
    *,
    problem_summary: str,
    change_text: tuple[str, str] | None = None,
    output_dir: Path | None = None,
    github: bool = False,
    repo_root: Path | None = None,
    target_subdir: str | None = None,
    branch_name: str = "cloudspartanx/fix-ssh",
    base_branch: str | None = None,
    is_demo: bool = True,
    dl_modules_dir: Path | None = None,
    code_subdir: str = ".",
    ai_explanation: dict[str, str] | None = None,
) -> ProposalResult:
    """Re-verify the exact files and either write a dry-run folder or open a GitHub PR.

    A change that a person asked for has no fix result. Then ``change_text`` is (title, body).
    """
    if (fix_result is None) == (change_text is None):
        raise ValueError("give either a fix result or the text of a change")
    old_path = Path(old_dir)
    new_path = Path(new_dir)
    old_check_dir = old_path / code_subdir if code_subdir != "." else old_path
    new_check_dir = new_path / code_subdir if code_subdir != "." else new_path

    recheck = check_folders(old_check_dir, new_check_dir)
    if recheck.outcome != PASS:
        raise ProposalRefusedError(
            f"re-check did not pass ({recheck.outcome}): {'; '.join(recheck.reasons)}"
        )

    is_s3 = fix_result is not None and (
        fix_result.target_sg_address.startswith("aws_s3_bucket.")
        or ".aws_s3_bucket." in fix_result.target_sg_address
    )
    ssh_guard = fix_result is not None and not is_s3
    if ssh_guard:
        guard_ok, guard_violations = check_ssh_extra_guard(
            new_check_dir, fix_result.target_sg_address, old_dir=old_check_dir
        )
        if not guard_ok:
            raise ProposalRefusedError(
                "SSH extra guard failed on re-check: " + "; ".join(guard_violations)
            )

    dirs = source_dirs(old_path, old_check_dir)
    diff_text = _unified_diff(old_path, new_path, dirs)
    if change_text is not None:
        title, body = change_text
    else:
        problem = "public access" if is_s3 else "open SSH"
        title = f"Fix {problem} on {fix_result.target_sg_address}"
        body = _format_pr_body(
            problem_summary=problem_summary,
            fix_result=fix_result,
            recheck=recheck,
            diff_text=diff_text,
            ai_explanation=ai_explanation,
        )

    if output_dir is not None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "patch.diff").write_text(diff_text, encoding="utf-8")
        (out / "pr_body.md").write_text(body, encoding="utf-8")

    pr_url = ""
    created_branch = ""
    if github:
        gh = shutil.which("gh")
        if not gh:
            raise ProposalRefusedError("gh CLI not found on PATH")
        base = base_branch or (DEMO_TARGET_BRANCH if is_demo else "main")
        if is_demo and base == "main":
            raise ProposalRefusedError("demo pull requests must target demo-live, never main")
        if repo_root is None or target_subdir is None:
            raise ProposalRefusedError("repo_root and target_subdir are required for --github")
        root = Path(repo_root)
        short_id = uuid.uuid4().hex[:8]
        created_branch = f"{branch_name}-{short_id}"

        subprocess.run(["git", "fetch", "origin", base], cwd=root, check=True)
        with tempfile.TemporaryDirectory(prefix="cloudspartanx-wt-") as wt_tmp:
            wt_dir = Path(wt_tmp) / "worktree"
            base_snap = Path(wt_tmp) / "base_snapshot"
            subprocess.run(
                ["git", "worktree", "add", "-b", created_branch, str(wt_dir), f"origin/{base}"],
                cwd=root,
                check=True,
            )
            try:
                dest = wt_dir / target_subdir
                if not dest.is_dir():
                    raise ProposalRefusedError(
                        f"target folder {target_subdir} does not exist on origin/{base}"
                    )
                if _normalized_folder_hash(dest, dirs) != _normalized_folder_hash(old_path, dirs):
                    raise ProposalRefusedError(
                        f"{target_subdir} on origin/{base} is not identical "
                        "to the checked old folder"
                    )
                copy_source(dest, base_snap, code_subdir, dirs)

                modified, deleted = _changed_tf_files(old_path, new_path, dirs)
                if not modified and not deleted:
                    raise ProposalRefusedError("fix contains no changed Terraform files")
                for name in modified:
                    dst_file = dest / name
                    dst_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(new_path / name, dst_file)
                for name in deleted:
                    target_file = dest / name
                    if target_file.exists():
                        target_file.unlink()

                # B4: copy .terraform/modules for check only when downloaded modules are used
                src_dl_mods = (
                    Path(dl_modules_dir)
                    if dl_modules_dir is not None
                    else old_check_dir / ".terraform" / "modules"
                )
                wt_base_check = base_snap / code_subdir if code_subdir != "." else base_snap
                wt_new_check = dest / code_subdir if code_subdir != "." else dest
                copied_mods: list[Path] = []
                if src_dl_mods.is_dir():
                    for side in (wt_base_check, wt_new_check):
                        mod_dst = side / ".terraform" / "modules"
                        if not mod_dst.exists():
                            mod_dst.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copytree(src_dl_mods, mod_dst)
                            copied_mods.append(side / ".terraform")

                try:
                    # Re-verify the exact files inside the worktree against origin/<base>
                    wt_check = check_folders(wt_base_check, wt_new_check)
                    if wt_check.outcome != PASS:
                        raise ProposalRefusedError(
                            f"worktree re-check did not pass ({wt_check.outcome}): "
                            f"{'; '.join(wt_check.reasons)}"
                        )
                    if ssh_guard:
                        wt_guard_ok, wt_guard_violations = check_ssh_extra_guard(
                            wt_new_check, fix_result.target_sg_address, old_dir=wt_base_check
                        )
                        if not wt_guard_ok:
                            raise ProposalRefusedError(
                                "worktree extra guard failed: " + "; ".join(wt_guard_violations)
                            )
                finally:
                    for tf_dir in copied_mods:
                        if tf_dir.exists():
                            shutil.rmtree(tf_dir)

                if modified:
                    rel_mod = [
                        f"{target_subdir}/{name}" if target_subdir != "." else name
                        for name in modified
                    ]
                    subprocess.run(["git", "add", "--", *rel_mod], cwd=wt_dir, check=True)
                if deleted:
                    rel_del = [
                        f"{target_subdir}/{name}" if target_subdir != "." else name
                        for name in deleted
                    ]
                    subprocess.run(["git", "rm", "--", *rel_del], cwd=wt_dir, check=True)

                subprocess.run(
                    ["git", *_commit_identity(wt_dir), "commit", "-q", "-m", title],
                    cwd=wt_dir,
                    check=True,
                )
                subprocess.run(
                    ["git", "push", "-u", "origin", created_branch], cwd=wt_dir, check=True
                )
                # A file: a text of several lines does not get through every gh shim.
                body_file = Path(wt_tmp) / "pr_body.md"
                body_file.write_text(body, encoding="utf-8", newline="\n")
                proc = subprocess.run(
                    [
                        gh,
                        "pr",
                        "create",
                        "--base",
                        base,
                        "--head",
                        created_branch,
                        "--title",
                        title,
                        "--body-file",
                        str(body_file),
                    ],
                    cwd=wt_dir,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                pr_url = proc.stdout.strip()
            finally:
                subprocess.run(
                    ["git", "worktree", "remove", "--force", str(wt_dir)],
                    cwd=root,
                    check=False,
                )

    return ProposalResult(
        title=title,
        body=body,
        diff=diff_text,
        output_dir=Path(output_dir) if output_dir else None,
        pr_url=pr_url,
        branch_name=created_branch,
    )
