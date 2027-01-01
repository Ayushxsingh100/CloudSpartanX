"""Run every command of ``docs/RUNBOOK.md`` in a trial mode.

    python tools/runbook.py                 our own commands (needs a database to look at)
    python tools/runbook.py --kubectl       the kubectl commands, against a cluster

The names in the commands (``$BACKUP``) are read from the environment. A command with no known
trial mode is a failure, and so is a name that is not set: nothing is guessed and nothing skipped.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "docs" / "RUNBOOK.md"
ADMIN = ["python", "-m", "cloudspartanx_api.admin"]
WITH_TRIAL = (  # admin commands that take --trial
    "create-user",
    "migrate",
    "check-audit",
    "backup",
    "restore",
    "new-db-password",
    "new-keys",
    "end-sessions",
    "stop-messages",
)
ONLY_READING = ("check-config",)


def commands(text: str) -> list[tuple[str, str]]:
    """Each command of each ``sh`` block, with the heading it stands under."""
    found, heading, inside = [], "", False
    for line in text.splitlines():
        if line.startswith("## "):
            heading = line[3:].strip()
        elif line.startswith("```"):
            inside = line == "```sh"
        elif inside and line.strip():
            found.append((heading, line.strip()))
    return found


def trial(command: str, values: Mapping[str, str]) -> tuple[str, list[str]]:
    """``("ours" | "kubectl", the arguments of the trial)``. ValueError: there is none."""

    def value(match: re.Match[str]) -> str:
        if not values.get(match.group(1)):
            raise ValueError(f"{match.group(1)} is not set")
        return values[match.group(1)]

    words = [re.sub(r"\$([A-Z_]+)", value, word) for word in shlex.split(command)]
    if words[:3] == ADMIN and len(words) > 3:
        what = words[3]
        if what in WITH_TRIAL:
            return "ours", [sys.executable, *words[1:], "--trial"]
        if what in ONLY_READING:
            return "ours", [sys.executable, *words[1:]]
    if words[:2] == ["cloudspartanx", "stages"]:
        return "ours", [sys.executable, "-m", "cloudspartanx.cli", *words[1:]]
    if words[0] == "kubectl":
        rest = [w for w in words[1:] if w not in ("-n", "cloudspartanx")]
        verb = " ".join(rest[:2]) if rest[0] == "rollout" else rest[0]
        if verb == "create":
            return "kubectl", [*words, "--dry-run=client", "-o", "name"]
        if verb == "rollout restart":  # it has no dry run: this is the change it makes
            change = '{"spec":{"template":{"metadata":{"annotations":{"restartedAt":"trial"}}}}}'
            return "kubectl", [
                "kubectl", "-n", "cloudspartanx", "patch", words[-1], "-p", change,
                "--dry-run=server",
            ]  # fmt: skip
        if verb in ("apply", "scale", "rollout undo"):
            return "kubectl", [*words, "--dry-run=server"]
        if verb in ("get", "logs", "wait", "rollout status"):  # they only read
            return "kubectl", words
    raise ValueError("no trial mode is known for this command")


def run(text: str, values: Mapping[str, str], kind: str) -> list[str]:
    """Run the commands of one kind. Returns what failed."""
    wrong = []
    for heading, command in commands(text):
        theirs = "kubectl" if command.startswith("kubectl ") else "ours"
        # A command of the other kind does not run here: its form is looked at, not its names.
        named = re.findall(r"\$([A-Z_]+)", command)
        names = values if theirs == kind else dict.fromkeys(named, "x")
        try:
            of, args = trial(command, names)
        except ValueError as exc:
            wrong.append(f"{heading}: {command}: {exc}")
            continue
        if of != kind:
            continue
        print(f"$ {command}", flush=True)
        done = subprocess.run(args, cwd=ROOT, env=dict(values), capture_output=True, text=True)
        told = (done.stdout + done.stderr).strip()
        print("\n".join(told.splitlines()[:4]), flush=True)
        if done.returncode:
            wrong.append(f"{heading}: {command}: ended with {done.returncode}: {told[-300:]}")
    return wrong


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubectl", action="store_true", help="the kubectl commands")
    kind = "kubectl" if parser.parse_args(argv).kubectl else "ours"
    wrong = run(RUNBOOK.read_text(encoding="utf-8"), os.environ, kind)
    for line in wrong:
        print(f"FAILED {line}")
    print("Every command has run in trial mode." if not wrong else f"{len(wrong)} failed.")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
