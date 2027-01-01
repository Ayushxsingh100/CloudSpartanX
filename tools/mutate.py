"""Put one mistake into a copy of the product and see that a test notices it (second day, A-07).

The mistakes are listed in docs/day2/MUTATIONS.md. Nothing in this folder is changed: the files
are copied to a temporary folder, and each run has its own new database on the test server.

python tools/mutate.py            all mistakes, and write the table of results
python tools/mutate.py M03 M11    only these
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parents[1]
LIST = ROOT / "docs" / "day2" / "MUTATIONS.md"
START, END = "<!-- results -->", "<!-- end of results -->"


def mutations() -> list[dict]:
    block = re.search(r"```json\n(.*?)\n```", LIST.read_text(encoding="utf-8"), re.S)
    return json.loads(block.group(1))


def _copy(target: Path) -> None:
    names = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")
    for name in filter(None, names.split("\0")):
        source = ROOT / name
        if source.is_file():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target / name)


def _run(copy: Path, tests: list[str]) -> tuple[int, str]:
    """The tests of the copy, with a database that nothing else used."""
    base = os.environ["CSX_TEST_DATABASE_URL"]
    server, name = base.rsplit("/", 1)[0], f"csx_mutation_{uuid.uuid4().hex[:12]}_test"
    with psycopg.connect(f"{server}/postgres", autocommit=True) as conn:
        conn.execute(f"CREATE DATABASE {name}")
    try:
        env = {**os.environ, "CSX_TEST_DATABASE_URL": f"{server}/{name}"}
        env["PYTHONPATH"] = str(copy / "src")
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "-x", *tests],
            cwd=copy,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
        )
        return done.returncode, done.stdout + done.stderr
    finally:
        with psycopg.connect(f"{server}/postgres", autocommit=True) as conn:
            conn.execute(f"DROP DATABASE {name} WITH (FORCE)")


def check(chosen: list[str]) -> dict[str, str]:
    """For each mistake: "caught by <test>", "NOT CAUGHT" or why it could not be tried."""
    wanted = [m for m in mutations() if not chosen or m["id"] in chosen]
    results: dict[str, str] = {}
    clean: dict[tuple[str, ...], bool] = {}
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder)
        _copy(copy)
        for m in wanted:
            tests = tuple(m["tests"])
            if tests not in clean:  # a test that fails without the mistake proves nothing
                clean[tests] = _run(copy, list(tests))[0] == 0
            if not clean[tests]:
                results[m["id"]] = "not tried: its tests fail without the mistake"
                continue
            path = copy / m["file"]
            whole = path.read_text(encoding="utf-8")
            if whole.count(m["before"]) != 1:
                results[m["id"]] = f"not tried: the line is there {whole.count(m['before'])} times"
                continue
            path.write_text(whole.replace(m["before"], m["after"]), encoding="utf-8")
            try:
                code, said = _run(copy, list(tests))
            finally:
                path.write_text(whole, encoding="utf-8")
            failed = re.search(r"^FAILED \S+::(\w+)", said, re.M)
            if code == 1 and failed:
                results[m["id"]] = f"caught by {failed.group(1)}"
            elif code == 0:
                results[m["id"]] = "NOT CAUGHT"
            else:
                results[m["id"]] = f"not tried: pytest ended with {code}"
            print(m["id"], results[m["id"]], flush=True)
    return results


def main() -> int:
    chosen = sys.argv[1:]
    results = check(chosen)
    if not chosen:
        rows = [
            f"| {m['id']} | {m['area']} | {m['what']} | {results[m['id']]} |" for m in mutations()
        ]
        table = "\n".join(
            [START, "| Id | Area | The mistake | Result |", "| --- " * 4 + "|", *rows]
        )
        text = LIST.read_text(encoding="utf-8")
        head, rest = text.split(START, 1)
        text = head + table + "\n" + END + rest.split(END, 1)[1]
        LIST.write_text(text, encoding="utf-8", newline="\n")
    for name, result in sorted(results.items()):
        print(name, result)
    return 0 if all(r.startswith("caught") for r in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
