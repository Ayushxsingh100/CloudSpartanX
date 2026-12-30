"""Phase 14 tests: the whole story with the real commands, speed, and the documents."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _tool(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_whole_story_with_the_real_commands(tmp_path: Path) -> None:
    steps = _tool("release_check").walk(tmp_path)
    assert len(steps) == 9
    assert all(good for _, good, _ in steps), [s for s in steps if not s[1]]


def test_1000_resources_take_no_more_than_seconds() -> None:
    # The real time is a few milliseconds. The large limit is for a busy test computer.
    assert sum(_tool("speed").local(1000).values()) < 5


def test_restore_never_writes_over_data(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    backup = _tool("backup")
    sent: list[str] = []

    def fake(_project: str, script: str, **_: Any) -> bytes:
        sent.append(script)
        return b"17\n"

    monkeypatch.setattr(backup, "in_database", fake)
    with pytest.raises(RuntimeError, match="not empty"):
        backup.restore("any", tmp_path / "x.dump")
    assert len(sent) == 1 and "pg_restore" not in sent[0]


def test_reused_parts_keep_their_credit() -> None:
    credit = "Vanshdeep Srivastava"
    listed = (ROOT / "third_party" / "ward" / "README.md").read_text(encoding="utf-8")
    files = set(re.findall(r"`(src/cloudspartanx/\w+\.py)`", listed))
    assert len(files) == 3
    for name in ("NOTICE", "README.md", *files):
        assert credit in (ROOT / name).read_text(encoding="utf-8"), name


def test_every_file_that_the_readme_links_exists() -> None:
    for page in ("README.md", "docs/USER_GUIDE.md", "docs/RELEASE_CHECK.md"):
        text = (ROOT / page).read_text(encoding="utf-8")
        for link in re.findall(r"\]\((?!https?:|#)([^)#]+)", text):
            assert ((ROOT / page).parent / link).exists(), f"{page}: {link}"
