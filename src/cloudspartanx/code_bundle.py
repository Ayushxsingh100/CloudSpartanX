"""The files of a Terraform folder that a server check sees, and their hash (Phase 12A).

An approval counts for exact content. The same function makes the hash on a computer and on the
server. Line endings do not count, every other byte does. Standard library only.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

_SKIP_DIRS: Final = frozenset({".git", ".terraform", ".venv", "__pycache__", ".cloudspartanx"})
_READS_FILES: Final = re.compile(
    r"\b(?:file\w*|templatefile|abspath|pathexpand)\s*\(", re.IGNORECASE
)
_OUTSIDE_SOURCE: Final = re.compile(r'\bsource\s*=\s*"(\.\.?/[^"]*)"')
_REMOTE_SOURCE: Final = re.compile(r'\bmodule\s+"[^"]+"\s*\{[^}]*?\bsource\s*=\s*"(?!\.\.?/)', re.S)
MAX_OTHER_BYTES: Final = 50_000_000


class CodeRefusedError(ValueError):
    """The server cannot see everything that decides about this folder."""


@dataclass(frozen=True)
class CodeFolder:
    files: dict[str, str]  # the .tf files, as they are sent to the server
    code_hash: str
    other_hash: str  # files that the code may read, like a script; the server never sees them


def _text(raw: str) -> str:
    return raw.replace("\r\n", "\n")


def bundle_hash(files: Mapping[str, str]) -> str:
    """Hash of names and contents. Windows and Linux line endings give the same hash."""
    digest = hashlib.sha256(b"cloudspartanx-code-1\0")
    for name in sorted(files):
        digest.update(name.encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(_text(files[name]).encode("utf-8")).digest())
    return digest.hexdigest()


def read_code(folder: Path) -> CodeFolder:
    """Read a folder for a server check. Refuses a folder that the server would see only partly."""
    root = Path(folder).resolve()
    if not root.is_dir():
        raise CodeRefusedError("this folder does not exist")
    if (root / ".terraform" / "modules").is_dir():
        raise CodeRefusedError("the code uses downloaded modules, which a server check cannot see")
    files: dict[str, str] = {}
    others: list[tuple[str, Path]] = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        if path.is_symlink():
            raise CodeRefusedError(f"{rel.as_posix()} is a link")
        name = path.name.lower()
        if not path.is_file() or ".tfstate" in name or name.endswith(".tfplan"):
            continue
        if name.endswith((".tfvars", ".tfvars.json", ".tf.json")):
            raise CodeRefusedError(
                f"{rel.as_posix()} can change the result, and a server check cannot see it"
            )
        if name.endswith(".tf"):
            try:
                files[rel.as_posix()] = _text(path.read_bytes().decode("utf-8"))
            except UnicodeDecodeError:
                raise CodeRefusedError(f"{rel.as_posix()} is not UTF-8 text") from None
        else:
            others.append((rel.as_posix(), path))
    if not files:
        raise CodeRefusedError("there is no .tf file in this folder")
    for name, text in files.items():
        if _REMOTE_SOURCE.search(text):
            raise CodeRefusedError(f"{name} uses a module from the internet")
        for source in _OUTSIDE_SOURCE.findall(text):
            if not ((root / name).parent / source).resolve().is_relative_to(root):
                raise CodeRefusedError(f"{name} uses a module outside this folder")
    other_hash = ""
    if any(_READS_FILES.search(text) for text in files.values()):
        digest = hashlib.sha256(b"cloudspartanx-other-1\0")
        if sum(path.stat().st_size for _, path in others) > MAX_OTHER_BYTES:
            raise CodeRefusedError("the code reads files, and this folder holds too much")
        for other, path in others:
            digest.update(other.encode("utf-8") + b"\0")
            raw = path.read_bytes().replace(b"\r\n", b"\n")
            digest.update(hashlib.sha256(raw).digest())
        other_hash = digest.hexdigest()
    return CodeFolder(files, bundle_hash(files), other_hash)
