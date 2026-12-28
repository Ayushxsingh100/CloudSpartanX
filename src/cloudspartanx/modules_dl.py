"""Strict allowlist check and isolated download for Terraform modules (Part C).

Allows only:
- local paths (``./`` and ``../``),
- public registry modules with a pinned literal ``version``,
- ``https://github.com/...`` sources with a fixed ``ref=`` query parameter and no credentials.

Refuses everything else (``git::ssh``, ``file:``, ``ext::``, plain ``http://``,
URLs with user/token, unversioned registry modules, GitHub URLs without ``ref=``).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from typing import Final

from core.terraform_model.hcl.ast import Attribute, Block, Literal
from core.terraform_model.hcl.errors import HclLimitError, HclSyntaxError
from core.terraform_model.hcl.parser import parse_file

_REGISTRY_RE: Final = re.compile(
    r"^(?:registry\.terraform\.io/)?[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+(?://[A-Za-z0-9_./-]+)?$"
)
_BLOCKED_ENV_PREFIXES: Final = ("AWS_", "GH_", "GITHUB_", "GIT_", "TF_TOKEN_")


class ModuleSourceRefusedError(ValueError):
    """Raised when a Terraform module source is not on the safe allowlist."""


def _literal_str(expr: object) -> str | None:
    if isinstance(expr, Literal) and isinstance(expr.value, str):
        return expr.value
    return None


def check_module_source(source: str, version: str | None = None) -> None:
    """Validate one module ``source`` (and optional ``version``) against the allowlist."""
    src = source.strip()
    if not src:
        raise ModuleSourceRefusedError("module source is empty")

    if src.startswith(("./", "../")):
        return

    lower = src.lower()
    if lower.startswith(("git::ssh", "ssh://", "file:", "ext::", "http://", "s3::", "gcs::")):
        raise ModuleSourceRefusedError(f"forbidden module source scheme: {src}")
    if lower.startswith("git::"):
        raise ModuleSourceRefusedError(f"forbidden git:: module source: {src}")

    if lower.startswith("https://"):
        parsed = urllib.parse.urlsplit(src)
        if parsed.username or parsed.password or "@" in parsed.netloc:
            raise ModuleSourceRefusedError(f"module source must not contain credentials: {src}")
        if parsed.hostname != "github.com":
            raise ModuleSourceRefusedError(
                f"only https://github.com/ sources are allowed, got: {src}"
            )
        query = urllib.parse.parse_qs(parsed.query)
        refs = [r for r in query.get("ref", []) if r.strip()]
        if not refs:
            raise ModuleSourceRefusedError(f"GitHub module source must pin a ref= value: {src}")
        return

    if _REGISTRY_RE.match(src):
        if not version or not version.strip():
            raise ModuleSourceRefusedError(f"registry module source must pin a version: {src}")
        return

    raise ModuleSourceRefusedError(f"module source is not allowed: {src}")


def check_folder_module_sources(folder: Path) -> list[tuple[str, str, str | None]]:
    """Parse all *.tf files directly in ``folder`` and validate every module source."""
    found: list[tuple[str, str, str | None]] = []
    for path in sorted(Path(folder).glob("*.tf")):
        if not path.is_file() or path.is_symlink():
            continue
        raw = path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8", errors="replace")
        try:
            body = parse_file(raw, path.name)
        except (HclSyntaxError, HclLimitError) as exc:
            raise ModuleSourceRefusedError(f"cannot parse {path.name}: {exc}") from exc
        for item in body.items:
            if not isinstance(item, Block) or item.type != "module" or len(item.labels) != 1:
                continue
            attrs = {a.name: a for a in item.body.items if isinstance(a, Attribute)}
            src = _literal_str(attrs["source"].expr) if "source" in attrs else None
            ver = _literal_str(attrs["version"].expr) if "version" in attrs else None
            if src is None:
                raise ModuleSourceRefusedError(
                    f"module {item.labels[0].value!r} has non-literal or missing source"
                )
            check_module_source(src, ver)
            found.append((item.labels[0].value, src, ver))
    return found


def _isolated_env(home_dir: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(_BLOCKED_ENV_PREFIXES)}
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["CHECKPOINT_DISABLE"] = "1"
    env["TF_IN_AUTOMATION"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def download_modules(code_dir: Path, *, max_levels: int = 3) -> Path:
    """Validate sources and run ``terraform get`` in an isolated copy (up to ``max_levels``)."""
    src = Path(code_dir).resolve()
    if not src.is_dir():
        raise ModuleSourceRefusedError(f"folder does not exist: {src}")
    tf = shutil.which("terraform")
    if not tf:
        raise RuntimeError("terraform CLI not found on PATH")

    work = Path(tempfile.mkdtemp(prefix="cloudspartanx-moddl-"))
    copy_dir = work / "code"
    empty_home = work / "home"
    empty_home.mkdir()
    shutil.copytree(src, copy_dir, symlinks=False, ignore=shutil.ignore_patterns(".git"))

    env = _isolated_env(empty_home)
    checked_dirs: set[Path] = set()

    for _level in range(max_levels):
        to_check = [copy_dir]
        mod_root = copy_dir / ".terraform" / "modules"
        if mod_root.is_dir():
            for child in sorted(mod_root.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    to_check.append(child)
        new_dirs = [d.resolve() for d in to_check if d.resolve() not in checked_dirs]
        if not new_dirs:
            break
        for d in new_dirs:
            check_folder_module_sources(d)
            checked_dirs.add(d)
        proc = subprocess.run(
            [tf, f"-chdir={copy_dir}", "get"],
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"terraform get failed: {(proc.stderr or proc.stdout).strip()[:400]}"
            )

    return copy_dir
