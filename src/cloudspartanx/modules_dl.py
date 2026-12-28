"""One-level-at-a-time allowlisted Terraform module downloader (Phase 5 Section 4).

Replaces ``terraform get`` so nested module addresses are checked BEFORE anything
is contacted or fetched. Allows only:
- relative local paths (``./`` and ``../``) that stay inside the repository root;
- public registry modules (``namespace/name/provider``) with one exact ``X.Y.Z`` version;
- ``https://github.com/OWNER/REPO`` (optional ``//subdir``) with ``ref=`` pinned to a
  full 40-char commit SHA or a version tag such as ``v1.2.3`` (no other query params).

Writes ``.terraform/modules/modules.json`` into a temporary copy of ``code_dir``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Final

from core.terraform_model.hcl.ast import Attribute, Block, Literal
from core.terraform_model.hcl.errors import HclLimitError, HclSyntaxError
from core.terraform_model.hcl.parser import parse_file

MAX_DEPTH: Final = 5
MAX_MODULES: Final = 50
MAX_TOTAL_BYTES: Final = 200 * 1024 * 1024  # 200 MB

_EXACT_VERSION_RE: Final = re.compile(r"^\d+\.\d+\.\d+$")
_EXACT_REF_RE: Final = re.compile(r"^(?:[0-9a-fA-F]{40}|v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$")
_REGISTRY_RE: Final = re.compile(
    r"^(?:registry\.terraform\.io/)?"
    r"([a-zA-Z0-9_-]+)/([a-zA-Z0-9_-]+)/([a-zA-Z0-9_-]+)"
    r"(?://([A-Za-z0-9_./-]+))?$"
)
_GH_PATH_RE: Final = re.compile(r"^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$")
_BLOCKED_ENV_PREFIXES: Final = ("AWS_", "GH_", "GITHUB_", "GIT_", "TF_TOKEN_")

FetchFn = Callable[[str, str | None, Path], Path]


class ModuleSourceRefusedError(ValueError):
    """Raised when a Terraform module source is not on the safe allowlist."""


def _literal_str(expr: object) -> str | None:
    if isinstance(expr, Literal) and isinstance(expr.value, str):
        return expr.value
    return None


def _find_repo_root(folder: Path) -> Path:
    resolved = folder.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return candidate
    return resolved


def _split_source_subdir(src: str) -> tuple[str, str]:
    """Split optional ``//subdir`` suffix while leaving ``://`` and ``?query`` intact."""
    if "?" in src:
        no_query, query = src.split("?", 1)
    else:
        no_query, query = src, ""
    scheme_end = no_query.find("://")
    search_from = scheme_end + 3 if scheme_end != -1 else 0
    idx = no_query.find("//", search_from)
    if idx == -1:
        return src, ""
    base = no_query[:idx] + (f"?{query}" if query else "")
    subdir = no_query[idx + 2 :]
    if not subdir or subdir.startswith("/") or ".." in Path(subdir).parts or "\\" in subdir:
        raise ModuleSourceRefusedError(f"unsafe module subdirectory in source: {src}")
    return base, subdir


def check_module_source(
    source: str,
    version: str | None = None,
    *,
    base_dir: Path | None = None,
    repo_root: Path | None = None,
) -> tuple[str, str, str]:
    """Validate one module source and return ``(kind, normalized_source, subdir)``.

    ``kind`` is one of ``"local"``, ``"github"``, or ``"registry"``.
    """
    src = source.strip()
    if not src:
        raise ModuleSourceRefusedError("module source is empty")

    if src.startswith(("./", "../")):
        if "?" in src or "//" in src:
            raise ModuleSourceRefusedError(f"local module source must be a plain path: {src}")
        if base_dir is not None:
            root = (repo_root or _find_repo_root(base_dir)).resolve()
            resolved = (base_dir / src).resolve()
            if not resolved.is_relative_to(root):
                raise ModuleSourceRefusedError(
                    f"local module source escapes repository root: {src}"
                )
        return "local", src, ""

    lower = src.lower()
    if lower.startswith(("git::ssh", "ssh://", "file:", "ext::", "http://", "s3::", "gcs::")):
        raise ModuleSourceRefusedError(f"forbidden module source scheme: {src}")
    if lower.startswith("git::"):
        raise ModuleSourceRefusedError(f"forbidden git:: module source: {src}")

    if lower.startswith("https://"):
        base_url, subdir = _split_source_subdir(src)
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.username or parsed.password or "@" in parsed.netloc:
            raise ModuleSourceRefusedError(f"module source must not contain credentials: {src}")
        if parsed.port is not None:
            raise ModuleSourceRefusedError(f"module source must not specify a port: {src}")
        if parsed.hostname != "github.com":
            raise ModuleSourceRefusedError(
                f"only https://github.com/ sources are allowed, got: {src}"
            )
        if not _GH_PATH_RE.match(parsed.path):
            raise ModuleSourceRefusedError(f"invalid GitHub module repository path: {src}")
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        extra_keys = set(query.keys()) - {"ref"}
        if extra_keys:
            raise ModuleSourceRefusedError(
                f"disallowed query parameter(s) in module source ({', '.join(sorted(extra_keys))})"
            )
        refs = query.get("ref", [])
        if len(refs) != 1:
            raise ModuleSourceRefusedError(f"GitHub module source must pin one ref= value: {src}")
        ref = refs[0].strip()
        if not ref or ref.startswith("-") or not _EXACT_REF_RE.match(ref):
            raise ModuleSourceRefusedError(
                f"GitHub ref must be a full commit hash or exact version tag, got: {ref!r}"
            )
        return "github", base_url, subdir

    m = _REGISTRY_RE.match(src)
    if m:
        ver = (version or "").strip()
        if not ver or not _EXACT_VERSION_RE.match(ver):
            raise ModuleSourceRefusedError(
                f"registry module must pin one exact X.Y.Z version, got: {version!r}"
            )
        subdir = m.group(4) or ""
        if subdir and (".." in Path(subdir).parts or subdir.startswith("/")):
            raise ModuleSourceRefusedError(f"unsafe module subdirectory in source: {src}")
        return "registry", f"{m.group(1)}/{m.group(2)}/{m.group(3)}", subdir

    raise ModuleSourceRefusedError(f"module source is not allowed: {src}")


def check_folder_module_sources(
    folder: Path, *, repo_root: Path | None = None
) -> list[tuple[str, str, str | None]]:
    """Parse all *.tf files directly in ``folder`` and validate every module source."""
    found: list[tuple[str, str, str | None]] = []
    for path in sorted(Path(folder).glob("*.tf")):
        if path.is_symlink():
            raise ModuleSourceRefusedError(f"refusing symbolic link: {path.name}")
        if not path.is_file():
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
            check_module_source(src, ver, base_dir=Path(folder), repo_root=repo_root)
            found.append((item.labels[0].value, src, ver))
    return found


def _isolated_env(home_dir: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(_BLOCKED_ENV_PREFIXES)}
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_ALLOW_PROTOCOL"] = "https"
    return env


def _reject_symlinks(root: Path) -> None:
    for entry in root.rglob("*"):
        if entry.is_symlink():
            raise ModuleSourceRefusedError(f"refusing symbolic link in module files: {entry.name}")


def _dir_size_bytes(root: Path) -> int:
    total = 0
    for entry in root.rglob("*"):
        if entry.is_file() and not entry.is_symlink():
            total += entry.stat().st_size
    return total


def _resolve_registry_source(registry_id: str, version: str) -> str:
    """Query registry.terraform.io for a module's source URL and validate it as GitHub."""
    url = f"https://registry.terraform.io/v1/modules/{registry_id}/{version}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
        data = json.loads(resp.read().decode("utf-8"))
    source = str(data.get("source", "")).strip()
    if not source:
        raise ModuleSourceRefusedError(f"registry returned no source for {registry_id}@{version}")
    if source.startswith("https://github.com/") and "?ref=" not in source:
        tag = f"v{version}" if not version.startswith("v") else version
        source = f"{source}?ref={tag}"
    kind, _, _ = check_module_source(source)
    if kind != "github":
        raise ModuleSourceRefusedError(
            f"registry source for {registry_id}@{version} is not an allowed GitHub ref: {source}"
        )
    return source


def _git_fetch_github(source_url: str, dest: Path, env: dict[str, str]) -> Path:
    parsed = urllib.parse.urlsplit(source_url)
    ref = urllib.parse.parse_qs(parsed.query)["ref"][0].strip()
    repo_url = urllib.parse.urlunsplit(("https", parsed.netloc, parsed.path, "", ""))
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("git CLI not found on PATH")
    dest.mkdir(parents=True, exist_ok=True)
    common = [
        git_bin,
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "submodule.recurse=false",
    ]
    subprocess.run([*common, "init", "-q", str(dest)], env=env, check=True, timeout=30)
    subprocess.run(
        [*common, "-C", str(dest), "remote", "add", "origin", repo_url],
        env=env,
        check=True,
        timeout=30,
    )
    subprocess.run(
        [*common, "-C", str(dest), "fetch", "--depth=1", "--no-tags", "origin", ref],
        env=env,
        check=True,
        timeout=120,
    )
    subprocess.run(
        [*common, "-C", str(dest), "checkout", "--detach", "FETCH_HEAD"],
        env=env,
        check=True,
        timeout=30,
    )
    git_dir = dest / ".git"
    if git_dir.exists():
        shutil.rmtree(git_dir)
    _reject_symlinks(dest)
    return dest


def _default_fetcher(source: str, version: str | None, dest: Path) -> Path:
    kind, base, subdir = check_module_source(source, version)
    work_home = dest.parent / "_home"
    work_home.mkdir(parents=True, exist_ok=True)
    env = _isolated_env(work_home)
    if kind == "registry":
        gh_source = _resolve_registry_source(base, str(version))
        _, base, _ = check_module_source(gh_source)
    cloned = _git_fetch_github(base, dest, env)
    if subdir:
        sub = (cloned / subdir).resolve()
        if not sub.is_relative_to(cloned.resolve()) or not sub.is_dir():
            raise ModuleSourceRefusedError(f"module subdir not found: {subdir}")
        return sub
    return cloned


def _copy_no_symlinks_no_terraform(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src, followlinks=False):
        root_p = Path(root)
        dirs[:] = [d for d in dirs if d not in (".git", ".terraform")]
        for d in list(dirs):
            full_d = root_p / d
            if full_d.is_symlink():
                raise ModuleSourceRefusedError(f"refusing symbolic link directory: {full_d}")
        rel = root_p.relative_to(src)
        (dst / rel).mkdir(parents=True, exist_ok=True)
        for f in files:
            full_f = root_p / f
            if full_f.is_symlink():
                raise ModuleSourceRefusedError(f"refusing symbolic link file: {full_f}")
            shutil.copyfile(full_f, dst / rel / f)


def download_modules(
    code_dir: Path,
    *,
    max_levels: int = MAX_DEPTH,
    repo_root: Path | None = None,
    fetcher: FetchFn | None = None,
) -> Path:
    """Validate and download modules one level at a time into an isolated copy."""
    src = Path(code_dir).resolve()
    if not src.is_dir():
        raise ModuleSourceRefusedError(f"folder does not exist: {src}")
    boundary = (repo_root or _find_repo_root(src)).resolve()
    fetch = fetcher or _default_fetcher

    work = Path(tempfile.mkdtemp(prefix="cloudspartanx-moddl-"))
    copy_dir = work / "code"
    _copy_no_symlinks_no_terraform(src, copy_dir)

    mod_root = copy_dir / ".terraform" / "modules"
    mod_root.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, str]] = []
    downloaded_count = 0
    total_bytes = 0
    queue: list[tuple[Path, str, int, Path]] = [(copy_dir, "", 0, src)]
    seen_dirs: set[Path] = set()

    while queue:
        cur_dir, prefix, depth, orig_dir = queue.pop(0)
        cur_resolved = cur_dir.resolve()
        if cur_resolved in seen_dirs:
            continue
        seen_dirs.add(cur_resolved)
        if depth >= max_levels:
            continue

        found = check_folder_module_sources(orig_dir, repo_root=boundary)
        for mod_name, mod_src, mod_ver in found:
            kind, norm_src, _subdir = check_module_source(
                mod_src, mod_ver, base_dir=orig_dir, repo_root=boundary
            )
            key = f"{prefix}.{mod_name}" if prefix else mod_name
            if kind == "local":
                target_orig = (orig_dir / mod_src).resolve()
                if not target_orig.is_relative_to(boundary):
                    raise ModuleSourceRefusedError(
                        f"local module source escapes repository root: {mod_src}"
                    )
                if not target_orig.is_dir():
                    raise ModuleSourceRefusedError(f"local module folder missing: {mod_src}")
                queue.append((target_orig, key, depth + 1, target_orig))
                continue

            downloaded_count += 1
            if downloaded_count > MAX_MODULES:
                raise ModuleSourceRefusedError(f"module count limit exceeded ({MAX_MODULES})")
            slug = hashlib.sha256(f"{key}:{norm_src}:{mod_ver}".encode()).hexdigest()[:16]
            dest = mod_root / slug
            mod_dir = fetch(mod_src, mod_ver, dest)
            _reject_symlinks(mod_dir)
            total_bytes += _dir_size_bytes(mod_dir)
            if total_bytes > MAX_TOTAL_BYTES:
                raise ModuleSourceRefusedError("downloaded module size limit exceeded (200 MB)")
            rel_dir = Path(mod_dir).resolve().relative_to(copy_dir.resolve()).as_posix()
            entries.append({"Key": key, "Source": mod_src, "Dir": rel_dir})
            queue.append((mod_dir, key, depth + 1, mod_dir))

    (mod_root / "modules.json").write_text(
        json.dumps({"Modules": entries}, indent=2) + "\n",
        encoding="utf-8",
    )
    return copy_dir
