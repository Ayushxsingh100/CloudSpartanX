"""Walk through the whole product once, like a new user, and print what really happened (Phase 14).

It uses simulated AWS and a scripted model: no real AWS account and no AI model. It works on a
copy of ``demo/terraform`` in a temporary folder and calls the real commands.

    python tools/release_check.py
    python tools/release_check.py --mirror <folder with the hashicorp/aws provider>

The first steps are the commands on your computer. The steps after them are the service (see
``tools/release_service.py``): it needs the package ``pixeltable-pgserver`` for its database.

Without ``--mirror`` the step ``terraform validate`` is replaced by a stand-in, and it says so.
Sign-in with a company login and Docker are not in here. ``tests/api`` and
``tools/compose_smoke.py`` try them.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from llm.validation.patch import TerraformCheck

from cloudspartanx.cli import main as command
from cloudspartanx.demo import run_demo
from cloudspartanx.history import verify_history

ROOT: Final = Path(__file__).resolve().parents[1]
FIXTURES: Final = ROOT / "engine" / "fixtures" / "canonical_regression"

OPEN_SSH: Final = """
resource "aws_security_group_rule" "more" {
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.app.id
}
"""


def _run(*args: object) -> tuple[int, str]:
    """Run one real command. Returns its exit code and everything it printed."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = command([str(a) for a in args])
    return code, out.getvalue()


def _line(text: str, start: str) -> str:
    return next((ln.strip() for ln in text.splitlines() if ln.strip().startswith(start)), "")


def _stand_in(_folder: Path) -> TerraformCheck:
    return TerraformCheck(ok=True, versions={"terraform": "stand-in"}, error="")


def walk(work: Path, mirror: Path | None = None) -> list[tuple[str, bool, str]]:
    """Every step as (name, is it as expected, what was seen)."""
    steps: list[tuple[str, bool, str]] = []

    def step(name: str, try_it: Callable[[], tuple[bool, str]]) -> None:
        try:
            good, seen = try_it()
        except Exception as exc:  # one broken step must not hide the others
            good, seen = False, f"{type(exc).__name__}: {exc}"
        steps.append((name, good, seen))

    code, snap, rules = work / "code", work / "snap.json", work / "rules.json"
    shutil.copytree(ROOT / "demo" / "terraform", code)

    def check() -> tuple[bool, str]:
        old, new, opened = work / "old", work / "new", work / "opened"
        for folder, name in ((old, "baseline"), (new, "patch_safe"), (opened, "patch_safe")):
            folder.mkdir()
            for file in (FIXTURES / name).glob("*.tf"):
                shutil.copy(file, folder)
        (opened / "more.tf").write_text(OPEN_SSH, encoding="utf-8")
        safe, one = _run("check", "--old", old, "--new", new)
        bad, two = _run("check", "--old", new, "--new", opened)
        return (safe, bad) == (0, 1), f"{_line(one, 'Result')} / {_line(two, 'Result')}"

    def rule() -> tuple[bool, str]:
        words = "No server may be open to the internet on port 22"
        done, text = _run("guard", "explain", "--rule", words, "--severity", "High", "--out", rules)
        unclear, _ = _run("guard", "explain", "--rule", "Servers must not run too long")
        return (done, unclear) == (0, 2), _line(text, "It checks this")

    def scan() -> tuple[bool, str]:
        out = work / "scan.json"
        args = ("--fake", "--snapshot-out", snap, "--guard-rules", rules, "--json", out)
        done, text = _run("scan", "--code", code, *args)
        found = json.loads(out.read_text(encoding="utf-8"))["findings"]
        ssh = [f for f in found if "SSH" in json.dumps(f).upper()]
        broken = _line(text, "1. No server")
        return done == 0 and bool(ssh) and "breach" in broken, f"{len(found)} findings; {broken}"

    def impact() -> tuple[bool, str]:
        data = json.loads(snap.read_text(encoding="utf-8"))
        groups = [r["key"] for r in data["resources"] if ":security_group:" in r["key"]]
        texts = [_run("impact", "--snapshot", snap, "--resource", key) for key in groups]
        hits = [t for c, t in texts if c == 0 and _line(t, "- Impact") != "- Impact: **unknown**"]
        seen = f"{len(groups)} security groups, for one of them: {_line(hits[0], '- Directly')[2:]}"
        return len(hits) == len(groups) > 0, seen

    def ask() -> tuple[bool, str]:
        done, text = _run("ask", "how many high findings are there", "--snapshot", snap)
        return done == 0 and "High" in text, text.splitlines()[0]

    def blocked_change() -> tuple[bool, str]:
        done, text = _run("change", "--code", code, "--request", "double my EC2 instances")
        return done == 1 and "already broken" in text, _line(text, "Result")

    def fix() -> tuple[bool, str]:
        history = work / "history.jsonl"
        result = run_demo(
            terraform_validate=None if mirror else _stand_in,
            mirror_dir=mirror,
            history_path=history,
        )
        tries = ", ".join(t.result for t in result.fix_result.tries)
        chain, _ = verify_history(history)
        said = "Trusted" if result.verify_result.trusted else "not trusted"
        how = "real terraform validate" if mirror else "stand-in for terraform validate"
        good = result.verify_result.trusted and chain and tries == "BLOCK, PASS"
        return good, f"tries: {tries}; after the second scan: {said} ({how})"

    def not_deployed() -> tuple[bool, str]:
        result = run_demo(terraform_validate=_stand_in, simulate_deploy_after_merge=False)
        return not result.verify_result.trusted, "a fix that is not deployed is not trusted"

    def good_change() -> tuple[bool, str]:
        fixed = FIXTURES / "patch_safe"
        done, text = _run("change", "--code", fixed, "--request", "double my EC2 instances")
        return done == 0, f"{_line(text, 'Result')}; {_line(text, 'Cost').split('. ')[0]}"

    for name, try_it in (
        ("Check a safe and a dangerous change", check),
        ("Write a guard rule in plain English", rule),
        ("Scan, save a snapshot, run the guard rule", scan),
        ("Show what depends on a resource", impact),
        ("Ask a question", ask),
        ("Refuse a change while SSH is open", blocked_change),
        ("Fix it, check it, scan again", fix),
        ("Do not trust a fix that is not deployed", not_deployed),
        ("Allow the same change on the fixed code", good_change),
    ):
        step(name, try_it)
    return steps


def main() -> int:
    parser = argparse.ArgumentParser(description=str(__doc__).splitlines()[0])
    parser.add_argument("--mirror", type=Path, help="folder with the hashicorp/aws provider")
    args = parser.parse_args()
    from release_service import service_walk

    print("Simulated clouds and a scripted model. No real cloud and no AI model.", flush=True)
    steps: list[tuple[str, bool, Any]] = []
    for part in (lambda folder: walk(folder, args.mirror), service_walk):
        with tempfile.TemporaryDirectory(prefix="csx-release-", ignore_cleanup_errors=True) as tmp:
            done = part(Path(tmp))
        for name, good, seen in done:
            print(f"{'ok  ' if good else 'FAIL'} {name}\n       {seen}", flush=True)
        steps += done
    return 0 if all(good for _, good, _ in steps) else 1


if __name__ == "__main__":
    raise SystemExit(main())
