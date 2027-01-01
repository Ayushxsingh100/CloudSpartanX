"""Build the image of a release and its lists of parts. It publishes nothing.

    python tools/release.py build --version 1.2.3 --out dist

A pull request runs this in CI. The workflow ``release.yml``, which is started by hand, runs it
too and then publishes, signs and states where the image came from.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "cloudspartanx"
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9a-z]+(\.[0-9a-z]+)*)?")


def _run(*command: str) -> str:
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def write_manifest(out: Path, version: str, commit: str, image: str) -> Path:
    """``release.json``: what was built, from which commit, and the digest of every list."""
    files = sorted(out.glob("*.cdx.json"))
    if not files:
        raise ValueError("no list of parts was written, so this is not a release")
    told = {
        "version": version,
        "commit": commit,
        "image": image,
        "lists_of_parts": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
    }
    made = out / "release.json"
    made.write_text(json.dumps(told, indent=2) + "\n", encoding="utf-8", newline="\n")
    return made


def build(version: str, out: Path) -> None:
    commit = _run("git", "rev-parse", "HEAD").strip()
    image = f"{IMAGE}:{version}"
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "docker", "build", "--pull", "--tag", image,
            "--label", f"org.opencontainers.image.version={version}",
            "--label", f"org.opencontainers.image.revision={commit}",
            ".",
        ],
        cwd=ROOT,
        check=True,
    )  # fmt: skip
    # The image starts, does not run as the administrator, and holds the program.
    inside = "import os, cloudspartanx_api.app; print(os.getuid())"
    if _run("docker", "run", "--rm", image, "python", "-c", inside).strip() == "0":
        raise ValueError("the image runs as the administrator")
    _run(sys.executable, "tools/sbom.py", "check")
    _run(sys.executable, "tools/sbom.py", "write", "--folder", str(out))
    print(write_manifest(out, version, commit, image).read_text(encoding="utf-8"), end="")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "manifest"))
    parser.add_argument("--version", required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args(argv)
    if not VERSION.fullmatch(args.version):
        print("The version looks like 1.2.3 or 1.2.3-rc.1. Next: give such a version.")
        return 2
    try:
        if args.action == "build":
            build(args.version, args.out)
        else:
            commit = _run("git", "rev-parse", "HEAD").strip()
            write_manifest(args.out, args.version, commit, f"{IMAGE}:{args.version}")
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"The release was not built: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
