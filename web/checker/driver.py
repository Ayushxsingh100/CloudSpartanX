"""Runs in the visitor's browser: compares two Terraform texts with the real checker."""

import json
import tempfile
from pathlib import Path

from cloudspartanx.checker import check_folders

MAX_BYTES = 100_000


def check_texts(old: str, new: str) -> str:
    """Return {"outcome", "reasons", "rules", "not_checked"} as JSON."""
    if max(len(old.encode("utf-8")), len(new.encode("utf-8"))) > MAX_BYTES:
        return json.dumps({"outcome": "NOT_CHECKED", "reasons": ["the code is too long"]})
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in (("old", old), ("new", new)):
            folder = Path(tmp) / name
            folder.mkdir()
            (folder / "main.tf").write_text(text, encoding="utf-8")
        report = check_folders(Path(tmp) / "old", Path(tmp) / "new")
    return json.dumps(
        {
            "outcome": report.outcome,
            "reasons": report.reasons,
            "rules": [
                {"rule": r.invariant_id, "outcome": r.outcome, "reason": r.reason}
                for r in report.rules
            ],
            "not_checked": report.not_checked,
        }
    )
