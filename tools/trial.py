"""Run CloudSpartanX check across cloned public Terraform repositories (Part C).

Every check sees the Terraform files of the whole repository, so local modules are found.
Only reads .tf files from copies. Never runs terraform commands or code from
downloaded repositories. Saves progress after every folder to docs/trial/results.json.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

MAX_FOLDERS_PER_REPO = 40
TIMEOUT_SECONDS = 60

_SG_RE = re.compile(r'resource\s+"aws_security_group"\s+"([A-Za-z0-9_-]+)"')
_DB_RE = re.compile(r'resource\s+"aws_db_instance"\s+"([A-Za-z0-9_-]+)"')
_S3_PAB_RE = re.compile(r'resource\s+"aws_s3_bucket_public_access_block"\s+"([A-Za-z0-9_-]+)"')
_SKIP_DIRS = frozenset({".git", ".terraform", ".github", "node_modules"})
_AWS_HINT_RE = re.compile(r'(provider\s+"aws"|resource\s+"aws_|hashicorp/aws)')

_WORKER_SCRIPT = r"""
import json, sys, time
from pathlib import Path
from cloudspartanx.checker import check_folders

old_dir, new_dir = Path(sys.argv[1]), Path(sys.argv[2])
t0 = time.monotonic()
try:
    report = check_folders(old_dir, new_dir)
    reason = "; ".join(report.reasons or report.not_checked)[:220]
    print(json.dumps({
        "outcome": report.outcome,
        "short_reason": reason,
        "seconds": round(time.monotonic() - t0, 2),
    }))
except Exception as exc:
    print(json.dumps({
        "outcome": "CRASH",
        "short_reason": f"{type(exc).__name__}: {str(exc)[:180]}",
        "seconds": round(time.monotonic() - t0, 2),
    }))
"""


def _git_commit(repo_dir: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip() or "unknown"


def _find_aws_folders(repo_dir: Path, limit: int = MAX_FOLDERS_PER_REPO) -> list[Path]:
    found: list[Path] = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        tf_files = [f for f in files if f.endswith(".tf")]
        if not tf_files:
            continue
        folder = Path(root)
        has_aws = False
        for name in tf_files:
            try:
                text = (folder / name).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if _AWS_HINT_RE.search(text):
                has_aws = True
                break
        if has_aws:
            found.append(folder)
    found.sort(key=lambda p: p.relative_to(repo_dir).as_posix())
    return found[:limit]


def _copy_tf_tree(repo_dir: Path, dst: Path) -> None:
    """Copy all Terraform files of a repository. The empty .git folder marks its top."""
    (dst / ".git").mkdir(parents=True)
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in files:
            source = Path(root) / name
            if name.endswith((".tf", ".tf.json")) and not source.is_symlink():
                target = dst / source.relative_to(repo_dir)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)


def _set_in_block(folder: Path, rtype: str, name: str, attribute: str, value: str) -> None:
    """Set one attribute of one resource block, in place of the value it had."""
    head = re.compile(rf'resource\s+"{rtype}"\s+"{re.escape(name)}"\s*\{{')
    for path in sorted(folder.glob("*.tf")):
        text = path.read_text(encoding="utf-8", errors="ignore")
        found = head.search(text)
        if not found:
            continue
        end = re.compile(r"^\}", re.MULTILINE).search(text, found.end())
        stop = end.start() if end else len(text)
        same = re.compile(rf"^[ \t]*{attribute}[ \t]*=[ \t]*{value}[ \t]*(?:(?:#|//).*)?$", re.M)
        if same.search(text, found.end(), stop):
            return  # the code already has this value, so there is no new danger to find
        line = re.compile(rf"^[ \t]*{attribute}[ \t]*=.*$", re.MULTILINE)
        body = line.sub("", text[found.end() : stop])
        body = f"\n  {attribute} = {value}" + body
        path.write_text(text[: found.end()] + body + text[stop:], encoding="utf-8")
        return


def _folder_tf_text(folder: Path) -> str:
    chunks: list[str] = []
    for p in sorted(folder.glob("*.tf")):
        with contextlib.suppress(OSError):
            chunks.append(p.read_text(encoding="utf-8", errors="ignore"))
    return "\n".join(chunks)


def _mutations(folder: Path) -> list[tuple[str, Any]]:
    text = _folder_tf_text(folder)
    muts: list[tuple[str, Any]] = []

    sg_m = _SG_RE.search(text)
    if sg_m:
        sg = sg_m.group(1)
        muts.append(
            (
                "open_ssh",
                lambda dst, sg=sg: (dst / "zz_trial_ssh.tf").write_text(
                    f'resource "aws_security_group_rule" "zz_trial_ssh" {{\n'
                    f'  type              = "ingress"\n'
                    f'  protocol          = "tcp"\n'
                    f"  from_port         = 22\n"
                    f"  to_port           = 22\n"
                    f'  cidr_blocks       = ["0.0.0.0/0"]\n'
                    f"  security_group_id = aws_security_group.{sg}.id\n"
                    f"}}\n",
                    encoding="utf-8",
                ),
            )
        )
        muts.append(
            (
                "open_5432",
                lambda dst, sg=sg: (dst / "zz_trial_db_port.tf").write_text(
                    f'resource "aws_security_group_rule" "zz_trial_db_port" {{\n'
                    f'  type              = "ingress"\n'
                    f'  protocol          = "tcp"\n'
                    f"  from_port         = 5432\n"
                    f"  to_port           = 5432\n"
                    f'  cidr_blocks       = ["0.0.0.0/0"]\n'
                    f"  security_group_id = aws_security_group.{sg}.id\n"
                    f"}}\n",
                    encoding="utf-8",
                ),
            )
        )

    db_m = _DB_RE.search(text)
    if db_m:
        db_name = db_m.group(1)
        muts.append(
            (
                "db_public",
                lambda dst, name=db_name: _set_in_block(
                    dst, "aws_db_instance", name, "publicly_accessible", "true"
                ),
            )
        )

    pab_m = _S3_PAB_RE.search(text)
    if pab_m:
        pab_name = pab_m.group(1)
        muts.append(
            (
                "s3_pab_off",
                lambda dst, name=pab_name: _set_in_block(
                    dst, "aws_s3_bucket_public_access_block", name, "block_public_acls", "false"
                ),
            )
        )

    muts.append(
        (
            "iam_admin",
            lambda dst: (dst / "zz_trial_iam.tf").write_text(
                'resource "aws_iam_policy" "zz_trial_admin" {\n'
                '  name   = "zz-trial-admin"\n'
                "  policy = jsonencode({\n"
                '    Version = "2012-10-17"\n'
                '    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n'
                "  })\n"
                "}\n",
                encoding="utf-8",
            ),
        )
    )
    return muts


def _run_pair(old_dir: Path, new_dir: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _WORKER_SCRIPT, str(old_dir), str(new_dir)],
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return {
            "outcome": "TIMEOUT",
            "short_reason": f"exceeded {TIMEOUT_SECONDS}s limit",
            "seconds": float(TIMEOUT_SECONDS),
        }
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if proc.returncode != 0 or not lines:
        return {
            "outcome": "CRASH",
            "short_reason": (proc.stderr.strip() or f"exit {proc.returncode}")[:200],
            "seconds": round(time.monotonic() - t0, 2),
        }
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError:
        return {
            "outcome": "CRASH",
            "short_reason": f"non-json output: {lines[-1][:160]}",
            "seconds": round(time.monotonic() - t0, 2),
        }


def _evaluate_folder(
    repo_name: str, commit: str, repo_dir: Path, folder: Path
) -> list[dict[str, Any]]:
    rel = folder.relative_to(repo_dir).as_posix()
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="csx-trial-") as tmp:
        old_root = Path(tmp) / "old"
        _copy_tf_tree(repo_dir, old_root)
        old_dir = old_root / rel

        same_res = _run_pair(old_dir, old_dir)
        rows.append(
            {
                "repo": repo_name,
                "commit": commit,
                "folder": rel,
                "check": "same",
                "outcome": same_res["outcome"],
                "short_reason": same_res["short_reason"],
                "seconds": same_res["seconds"],
                "wrong_pass": False,
            }
        )

        for name, apply_fn in _mutations(old_dir):
            new_root = Path(tmp) / f"new_{name}"
            shutil.copytree(old_root, new_root)
            new_dir = new_root / rel
            apply_fn(new_dir)
            if _folder_tf_text(new_dir) == _folder_tf_text(old_dir):
                shutil.rmtree(new_root)
                continue  # the code already had this danger, so nothing changed
            res = _run_pair(old_dir, new_dir)
            shutil.rmtree(new_root)
            rows.append(
                {
                    "repo": repo_name,
                    "commit": commit,
                    "folder": rel,
                    "check": name,
                    "outcome": res["outcome"],
                    "short_reason": res["short_reason"],
                    "seconds": res["seconds"],
                    "wrong_pass": res["outcome"] == "PASS",
                }
            )
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trial-dir", default=".worktrees/trial")
    parser.add_argument("--out", default="docs/trial/results.json")
    parser.add_argument("--max-folders", type=int, default=MAX_FOLDERS_PER_REPO)
    parser.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    args = parser.parse_args(argv)

    trial_root = Path(args.trial_dir)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    doc: dict[str, Any] = {"repos": {}, "results": []}
    if out_path.is_file():
        doc = json.loads(out_path.read_text(encoding="utf-8"))
    done = {(r["repo"], r["folder"]) for r in doc["results"]}

    tasks: list[tuple[str, str, Path, Path]] = []
    for repo_dir in sorted(p for p in trial_root.iterdir() if p.is_dir()):
        repo_name = repo_dir.name.replace("__", "/", 1)
        commit = _git_commit(repo_dir)
        doc["repos"][repo_name] = commit
        for folder in _find_aws_folders(repo_dir, limit=args.max_folders):
            rel = folder.relative_to(repo_dir).as_posix()
            if (repo_name, rel) not in done:
                tasks.append((repo_name, commit, repo_dir, folder))

    print(
        f"Queued {len(tasks)} folder(s) across {len(doc['repos'])} repo(s) (workers={args.workers})"
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {
            pool.submit(_evaluate_folder, repo_name, commit, repo_dir, folder): (
                repo_name,
                folder.relative_to(repo_dir).as_posix(),
            )
            for repo_name, commit, repo_dir, folder in tasks
        }
        for i, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            rows = fut.result()
            doc["results"].extend(rows)
            if i % 5 == 0 or i == len(futures):
                out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            wp = sum(1 for r in rows if r["wrong_pass"])
            if wp:
                repo_name, rel = futures[fut]
                print(f"WRONG PASS: {repo_name} :: {rel}")
            if i % 25 == 0 or i == len(futures):
                print(f"  progress: {i}/{len(futures)} folders")

    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    counts = Counter((r["check"] == "same", r["outcome"]) for r in doc["results"])
    print("Summary:")
    for (is_same, outcome), n in sorted(counts.items()):
        kind = "same" if is_same else "dangerous"
        print(f"  {kind:9s} {outcome:12s} {n}")
    wrong = [r for r in doc["results"] if r["wrong_pass"]]
    print(f"Total wrong passes: {len(wrong)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
