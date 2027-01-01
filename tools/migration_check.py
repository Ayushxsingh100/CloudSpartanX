"""Refuse a migration that the program version before could not live with.

During an update the old and the new version run together on the new database. So a migration may
add, and may not take away or rename what the old version uses. ``python tools/migration_check.py``
looks at what every migration does on the way up. It exits 1 and names each such statement.
A case that is harmless for a reason stands in ALLOWED, with the reason.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "src" / "cloudspartanx_api" / "migrations" / "versions"

RULES = {
    "takes away a table": r"\bDROP\s+TABLE\b",
    "takes away a column": r"\bDROP\s+COLUMN\b",
    "takes away a function": r"\bDROP\s+FUNCTION\b",
    "takes away a view": r"\bDROP\s+(MATERIALIZED\s+)?VIEW\b",
    "gives something a new name": r"\bRENAME\b",
    "changes the type of a column": r"\bALTER\s+COLUMN\s+\S+\s+(SET\s+DATA\s+)?TYPE\b",
    "makes a column required": r"\bSET\s+NOT\s+NULL\b",
    "adds a required column without a default": (
        r"\bADD\s+COLUMN\b(?:(?!DEFAULT|,\s*ADD|;).)*?\bNOT\s+NULL\b(?:(?!DEFAULT|,\s*ADD).)*?(?=;|,\s*ADD|\Z)"
    ),
    "adds a rule that old writes may break": r"\bADD\s+(CONSTRAINT|UNIQUE|CHECK|FOREIGN\s+KEY)\b",
    "adds a unique index": r"\bCREATE\s+UNIQUE\s+INDEX\b",
    "takes away a default": r"\bDROP\s+DEFAULT\b",
    "takes a right from a program": r"\bREVOKE\b[^;]*\bFROM\b[^;]*\bcsx_(api|worker|sender|ai)\b",
    "empties a table": r"\bTRUNCATE\s+(TABLE\s+)?\w",
}
OPS = {"drop_table", "drop_column", "rename_table", "alter_column", "drop_view"}

# (migration file, what it does): why the version before still works.
ALLOWED = {
    ("0008_teams_and_approvals.py", "makes a column required"): (
        "projects.organisation_id is filled by the trigger projects_organisation, "
        "so a version that does not know the column can still create a project."
    ),
    ("0004_guard_rules.py", "adds a rule that old writes may break"): (
        "The list of states of a finding only gets longer."
    ),
    ("0005_fixes_and_outbox.py", "adds a rule that old writes may break"): (
        "The rule is about new columns, which the version before leaves empty."
    ),
    ("0005_fixes_and_outbox.py", "adds a unique index"): (
        "The index covers a new column, and only where it is filled."
    ),
    ("0006_finding_repair_states.py", "adds a rule that old writes may break"): (
        "The list of states of a finding only gets longer."
    ),
    ("0008_teams_and_approvals.py", "adds a rule that old writes may break"): (
        "The lists of roles and of message kinds get longer; the other rule is on new columns."
    ),
    ("0008_teams_and_approvals.py", "adds a unique index"): (
        "The index is on the new table fix_approvals."
    ),
    ("0011_watching.py", "adds a unique index"): ("The index is on the new table incidents."),
}


def upward(source: str) -> tuple[str, list[str]]:
    """The SQL text a migration can run on the way up, and the ``op`` calls it makes."""
    tree = ast.parse(source)
    texts: list[str] = []
    ops: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "downgrade":
            continue
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id.startswith("DOWN") for t in node.targets
        ):
            continue
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue  # the text at the top of the file
        for part in ast.walk(node):
            if isinstance(part, ast.JoinedStr):
                texts.append(
                    "".join(v.value if isinstance(v, ast.Constant) else " x " for v in part.values)
                )
            elif isinstance(part, ast.Constant) and isinstance(part.value, str):
                texts.append(part.value)
            elif isinstance(part, ast.Attribute) and part.attr in OPS:
                ops.append(part.attr)
    sql = ";\n".join(texts)
    sql = re.sub(r"--[^\n]*", "", sql)
    # What stands in the body of a database function runs later, not during the update.
    sql = re.sub(r"\$(\w*)\$.*?\$\1\$", "''", sql, flags=re.S)
    return sql, ops


def problems(folder: Path) -> list[str]:
    found = []
    files = sorted(folder.glob("[0-9]*.py"))
    if not files:
        return [f"{folder}: no migration found, so nothing was checked"]
    for path in files:
        sql, ops = upward(path.read_text(encoding="utf-8"))
        for what, pattern in RULES.items():
            hit = re.search(pattern, sql, flags=re.I | re.S)
            if hit and (path.name, what) not in ALLOWED:
                shown = " ".join(hit.group(0).split())[:80]
                found.append(f"{path.name}: {what}: {shown}")
        found += [f"{path.name}: calls op.{name}" for name in sorted(set(ops))]
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=VERSIONS)
    found = problems(parser.parse_args(argv).dir)
    for line in found:
        print(line)
    if found:
        print(
            "Next: add now and remove in a later release, or write the reason in ALLOWED "
            "in tools/migration_check.py."
        )
        return 1
    print("Every migration leaves the version before working, as far as this check can see.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
