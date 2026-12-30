"""Phase gate for the night run. Do not change this file after the first commit.

python tools/night_gate.py status      which phase is next
python tools/night_gate.py quick 15    only the acceptance tests of phase 15
python tools/night_gate.py close 15    everything; writes docs/night/PHASE_15_DONE.json
"""

import ast
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

POINTS = {"15": 16, "18": 14, "19": 13, "20": 10, "17": 11, "16": 8}
ORDER = list(POINTS)
ROOT = Path(__file__).resolve().parents[1]
NIGHT = ROOT / "docs" / "night"
MAX_SKIPPED = 29  # 28 tests that need PostgreSQL and 1 that needs the mcp package
FORBIDDEN = re.compile(r"\bskip|xfail|importorskip|NotImplemented|TODO")


def run(*cmd: str) -> tuple[int, str]:
    done = subprocess.run(
        cmd,
        check=False,
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return done.returncode, done.stdout + done.stderr


def test_file(phase: str) -> Path:
    return ROOT / "tests" / "acceptance" / f"test_phase_{phase}.py"


def check_source(phase: str) -> list[str]:
    path = test_file(phase)
    if not path.is_file():
        return [f"{path.relative_to(ROOT).as_posix()} is missing"]
    text = path.read_text(encoding="utf-8")
    bad = [f"forbidden word in the tests: {m}" for m in sorted(set(FORBIDDEN.findall(text)))]
    found: dict[str, int] = {}
    for node in ast.parse(text).body:
        match = re.match(rf"test_{phase}_(\d\d)_", getattr(node, "name", ""))
        if not match or not isinstance(node, ast.FunctionDef):
            continue
        number = match.group(1)
        found[number] = found.get(number, 0) + 1
        code = ast.unparse(node)
        if "csx(" not in code:
            bad.append(f"{node.name} does not run a real command with csx(...)")
        if sum(isinstance(n, ast.Assert) for n in ast.walk(node)) < 2:
            bad.append(f"{node.name} has fewer than 2 asserts")
    wanted = [f"{n:02d}" for n in range(1, POINTS[phase] + 1)]
    bad += [f"no test for point {phase}-{n}" for n in wanted if n not in found]
    return bad


def run_tests(*what: str) -> tuple[dict[str, int], list[str]]:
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
        )
        if not report.is_file():
            return {}, [f"pytest did not run: {out[-600:]}"]
        root = ET.parse(report).getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    counts = {k: int(suite.get(k, 0)) for k in ("tests", "failures", "errors", "skipped")}
    bad = [] if code == 0 else [f"pytest failed: {out[-1200:]}"]
    return counts, bad


def close(phase: str) -> list[str]:
    before = ORDER[: ORDER.index(phase)]
    bad = [
        f"phase {p} is not closed" for p in before if not (NIGHT / f"PHASE_{p}_DONE.json").is_file()
    ]
    if bad:
        return bad
    _, dirty = run("git", "status", "--porcelain")
    if dirty.strip():
        return ["there are changes that are not committed"]
    _, touched = run("git", "diff", "--stat", "origin/main", "--", "engine", "docs/SCOPE.md", "web")
    if touched.strip():
        bad.append("engine, docs/SCOPE.md or web was changed")
    for p in [*before, phase]:
        bad += check_source(p)
    if bad:
        return bad
    files = sorted(str(p) for p in (ROOT / "tests").glob("test_*.py"))
    parts = [files[n::3] for n in range(3)] + [["tests/api"]]
    checks = (
        ["-m", "ruff", "check", "src", "tests"],
        ["-m", "black", "--check", "-q", "src", "tests"],
        ["tools/release_check.py"],
    )
    # Three programs at a time: faster, and the computer stays usable.
    with ThreadPoolExecutor(3) as pool:
        accepted = pool.submit(run_tests, *[str(test_file(p)) for p in [*before, phase]])
        others = [pool.submit(run_tests, *part) for part in parts]
        tools = [pool.submit(run, sys.executable, *cmd) for cmd in checks]
        counts, bad = accepted.result()
        results = [f.result() for f in others]
        outputs = [f.result() for f in tools]
    if counts.get("skipped"):
        bad.append("an acceptance test was skipped")
    all_counts = {k: sum(c.get(k, 0) for c, _ in results) for k in ("tests", "skipped")}
    for _, problems in results:
        bad += problems
    if all_counts["skipped"] > MAX_SKIPPED:
        bad.append(f"{all_counts['skipped']} tests were skipped, {MAX_SKIPPED} are allowed")
    for cmd, (code, out) in zip(checks, outputs, strict=True):
        if code:
            bad.append(f"{' '.join(cmd)} failed: {out[-800:]}")
    if bad:
        return bad
    _, head = run("git", "rev-parse", "HEAD")
    NIGHT.mkdir(parents=True, exist_ok=True)
    result = {"phase": phase, "commit": head.strip(), "acceptance": counts, "all": all_counts}
    done = NIGHT / f"PHASE_{phase}_DONE.json"
    done.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    return []


def main() -> int:
    action, phase = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
    if action == "status":
        left = [p for p in ORDER if not (NIGHT / f"PHASE_{p}_DONE.json").is_file()]
        print(f"NEXT: phase {left[0]}" if left else "ALL PHASES CLOSED")
        return 0
    if action == "quick":
        bad = check_source(phase)
        bad += run_tests(str(test_file(phase)))[1] if test_file(phase).is_file() else []
    else:
        bad = close(phase)
    print("\n".join(f"- {b}" for b in bad) if bad else f"OK: {action} {phase}")
    print("NOT CLOSED. Keep working on this phase." if bad else "")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
