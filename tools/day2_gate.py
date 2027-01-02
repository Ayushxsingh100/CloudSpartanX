"""Phase gate for the second day run. Do not change this file after the first commit.

python tools/day2_gate.py status     which phase is next
python tools/day2_gate.py quick A    only the tests of phase A
python tools/day2_gate.py close A    everything; writes docs/day2/PHASE_A_DONE.json
"""

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import local_db

POINTS = {"A": 12, "B": 10, "C": 12, "D": 11, "E": 10, "F": 8, "G": 10}
ORDER = list(POINTS)
ROOT = Path(__file__).resolve().parents[1]
DAY = ROOT / "docs" / "day2"
MAX_SKIPPED = 1  # the test that needs the mcp package
FORBIDDEN = re.compile(r"\bskip|xfail|importorskip|NotImplemented|TODO")
REAL = re.compile(r"\b(csx|api|site)\(")
# The work of others and the tests of the closed phases. The day run must not touch them.
FROZEN = [
    "engine",
    "docs/SCOPE.md",
    "docs/night",
    "docs/day",
    "evals/PASS_MARKS.md",
    "third_party",
    "NOTICE",
    "tools/night_gate.py",
    "tools/day_gate.py",
    "tests/acceptance",
]


def base() -> str:
    """The commit of the first day on which this run was started."""
    code, out = run("git", "merge-base", "HEAD", "origin/feature/day-1")
    if code:
        raise SystemExit("origin/feature/day-1 was not found. Run git fetch origin")
    return out.strip()


def run(*cmd: str, cwd: Path = ROOT, **env: str) -> tuple[int, str]:
    done = subprocess.run(
        cmd,
        check=False,
        cwd=cwd,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return done.returncode, done.stdout + done.stderr


def test_file(phase: str) -> Path:
    return ROOT / "tests" / "api" / f"test_day2_{phase}.py"


def check_source(phase: str) -> list[str]:
    path = test_file(phase)
    if not path.is_file():
        return [f"{path.relative_to(ROOT).as_posix()} is missing"]
    text = path.read_text(encoding="utf-8")
    bad = [f"forbidden word in the tests: {m}" for m in sorted(set(FORBIDDEN.findall(text)))]
    found: set[str] = set()
    for node in ast.parse(text).body:
        match = re.match(rf"test_{phase}_(\d\d)_", getattr(node, "name", ""))
        if not match or not isinstance(node, ast.FunctionDef):
            continue
        found.add(match.group(1))
        if not REAL.search(ast.unparse(node)):
            bad.append(f"{node.name} does not use csx(...), api(...) or site(...)")
        if sum(isinstance(n, ast.Assert) for n in ast.walk(node)) < 2:
            bad.append(f"{node.name} has fewer than 2 asserts")
    wanted = [f"{n:02d}" for n in range(1, POINTS[phase] + 1)]
    return bad + [f"no test for point {phase}-{n}" for n in wanted if n not in found]


def run_tests(what: list[str], database: str = "") -> tuple[dict[str, int], list[str]]:
    env = {"CSX_TEST_DATABASE_URL": local_db.start(database)} if database else {}
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.xml"
        code, out = run(
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-rf",
            "-p",
            "no:cacheprovider",
            *what,
            f"--junitxml={report}",
            **env,
        )
        if not report.is_file():
            return {}, [f"pytest did not run: {out[-1500:]}"]
        root = ET.parse(report).getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    counts = {k: int(suite.get(k, 0)) for k in ("tests", "failures", "errors", "skipped")}
    return counts, [] if code == 0 else [f"pytest failed: {out[-2500:]}"]


def close(phase: str) -> list[str]:
    before = ORDER[: ORDER.index(phase)]
    bad = [
        f"phase {p} is not closed" for p in before if not (DAY / f"PHASE_{p}_DONE.json").is_file()
    ]
    if bad:
        return bad
    if run("git", "status", "--porcelain")[1].strip():
        return ["there are changes that are not committed"]
    start = base()
    touched = run("git", "diff", "--name-only", start, "--", *FROZEN)[1].split()
    bad += [f"must not be changed: {name}" for name in touched]
    removed = run("git", "diff", "--name-only", "--diff-filter=D", start, "--", "tests")[1]
    bad += [f"a test file was removed: {name}" for name in removed.split()]
    for p in [*before, phase]:
        bad += check_source(p)
    messages = run("git", "log", "--format=%s", f"{start}..HEAD")[1].splitlines()
    for n in range(1, POINTS[phase] + 1):
        if not any(m.startswith(f"{phase}-{n:02d}:") for m in messages):
            bad.append(f"no own commit for point {phase}-{n:02d}")
    if bad:
        return bad
    older = sorted(str(p) for p in (ROOT / "tests").glob("test_*.py"))
    old_api = sorted(
        str(p) for p in (ROOT / "tests" / "api").glob("test_*.py") if "test_day" not in p.name
    )
    day = [test_file(p) for p in [*before, phase]]
    day += sorted((ROOT / "tests" / "api").glob("test_day_*.py"))
    # Tests with the website share one build, so they stay together. Every job has its own database.
    web = [str(p) for p in day if "site(" in p.read_text(encoding="utf-8")]
    alone = [([str(p)], p.stem) for p in day if str(p) not in web]
    day_jobs = ([(web, "day")] if web else []) + alone
    accepted = sorted((ROOT / "tests" / "acceptance").glob("test_*.py"), reverse=True)
    jobs = [
        *day_jobs,
        (old_api, "old"),
        *[([str(p)], "") for p in accepted],
        (older[0::2], ""),
        (older[1::2], ""),
    ]
    checks = [
        (sys.executable, "-m", "ruff", "check", "src", "tests"),
        (sys.executable, "-m", "black", "--check", "-q", "src", "tests"),
        (sys.executable, "tools/release_check.py"),
    ]
    npm = shutil.which("npm")
    # Four programs at a time: faster, and the computer stays usable.
    with ThreadPoolExecutor(4) as pool:
        tests = [pool.submit(run_tests, *job) for job in jobs]
        tools = [pool.submit(run, *cmd) for cmd in checks]
        if npm:
            tools.append(pool.submit(run, npm, "test", cwd=ROOT / "web"))
        results = [f.result() for f in tests]
        outputs = [f.result() for f in tools]
    for _, problems in results:
        bad += problems
    if not npm:
        bad.append("npm was not found")
    of_day = [counts for counts, _ in results[: len(day_jobs)]]
    if any(counts.get("skipped") for counts in of_day):
        bad.append("a test of the day run was skipped")
    total = {k: sum(c.get(k, 0) for c, _ in results) for k in ("tests", "skipped")}
    if total["skipped"] > MAX_SKIPPED:
        bad.append(f"{total['skipped']} tests were skipped, {MAX_SKIPPED} is allowed")
    for code, out in outputs:
        if code:
            bad.append(f"a check failed: {out[-1200:]}")
    if bad:
        return bad
    changed = run("git", "diff", "--name-only", "--diff-filter=M", start, "--", "tests")[1]
    result = {
        "phase": phase,
        "commit": run("git", "rev-parse", "HEAD")[1].strip(),
        "day_tests": sum(counts.get("tests", 0) for counts in of_day),
        "all": total,
        "older_tests_changed": changed.split(),
    }
    DAY.mkdir(parents=True, exist_ok=True)
    done = DAY / f"PHASE_{phase}_DONE.json"
    done.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    return []


def main() -> int:
    action, phase = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
    if action == "status":
        left = [p for p in ORDER if not (DAY / f"PHASE_{p}_DONE.json").is_file()]
        print(f"NEXT: phase {left[0]}" if left else "ALL PHASES CLOSED")
        return 0
    if action == "quick":
        bad = check_source(phase)
        bad += run_tests([str(test_file(phase))], "day")[1] if test_file(phase).is_file() else []
    else:
        bad = close(phase)
    print("\n".join(f"- {b}" for b in bad) if bad else f"OK: {action} {phase}")
    print("NOT CLOSED. Keep working on this phase." if bad else "")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
