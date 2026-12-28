"""Pick, compare, and copy only the files that belong to the checked Terraform code."""

from __future__ import annotations

import fnmatch
import shutil
from collections.abc import Iterable
from pathlib import Path
from typing import Final

from cloudspartanx.expand import SOURCE_ROOT_MARKER, expand_folder

# Never copied, saved, or compared: Git data, our own output, state files, and secrets.
_SKIPPED_NAMES: Final = (
    ".git",
    ".cloudspartanx",
    SOURCE_ROOT_MARKER,
    "*.tfstate",
    "*.tfstate.*",
    ".env",
    ".env.*",
)


def is_private_or_generated(parts: tuple[str, ...]) -> bool:
    if ".terraform" in parts:
        return True
    return any(fnmatch.fnmatch(part, pattern) for part in parts for pattern in _SKIPPED_NAMES)


def ignore_private(_folder: str, names: list[str]) -> set[str]:
    """``shutil.copytree`` filter that keeps downloaded modules but no secrets or state."""
    return {
        n
        for n in names
        if n != SOURCE_ROOT_MARKER and n != ".terraform" and is_private_or_generated((n,))
    }


def source_dirs(root: Path, code_dir: Path) -> tuple[str, ...]:
    """The code folder and its local module folders, relative to ``root``."""
    base = Path(root).resolve()
    dirs = {Path(code_dir).resolve(), *expand_folder(Path(code_dir)).local_module_dirs}
    return tuple(sorted(d.resolve().relative_to(base).as_posix() for d in dirs))


def source_files(root: Path, dirs: Iterable[str]) -> dict[str, Path]:
    """Files below ``dirs``, keyed by their path relative to ``root``."""
    base = Path(root)
    found: dict[str, Path] = {}
    for name in dirs:
        for path in (base / name).rglob("*"):
            rel = path.relative_to(base)
            if path.is_file() and not is_private_or_generated(rel.parts):
                found[rel.as_posix()] = path
    return dict(sorted(found.items()))


def copy_source(root: Path, dst: Path, code_subdir: str, dirs: Iterable[str]) -> None:
    """Copy the checked code to ``dst``; the marker keeps ``../../modules`` readable there."""
    base, target = Path(root), Path(dst)
    target.mkdir(parents=True, exist_ok=True)
    for rel, path in source_files(base, dirs).items():
        if path.is_symlink():
            continue
        out = target / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, out)
    downloaded = base / code_subdir / ".terraform" / "modules"
    if downloaded.is_dir():
        shutil.copytree(
            downloaded,
            target / code_subdir / ".terraform" / "modules",
            ignore=shutil.ignore_patterns(".git"),
            dirs_exist_ok=True,
        )
    if code_subdir != ".":
        (target / SOURCE_ROOT_MARKER).write_text("", encoding="utf-8")
