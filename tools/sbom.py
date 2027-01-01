"""A list of all parts (CycloneDX) for Python and for the website, from the lock files (Phase 27).

    python tools/sbom.py write          # writes docs/sbom/python.cdx.json and web.cdx.json
    python tools/sbom.py check          # fails when a lock file and its list differ

The Python list holds what ``requirements-api.lock`` names: the parts of the server. A licence that
is not known is written as ``UNKNOWN``. The licences of the Python parts are read from the
installed packages, so write the list where the same versions are installed.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
from importlib import metadata
from pathlib import Path
from typing import Any, Final

ROOT: Final = Path(__file__).resolve().parents[1]
FOLDER: Final = ROOT / "docs" / "sbom"
UNKNOWN: Final = "UNKNOWN"


def licence_of(name: str, version: str) -> str:
    """The licence the installed package names, or ``UNKNOWN``. Never a guess."""
    try:
        package = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return UNKNOWN
    if package.version != version:
        return UNKNOWN
    said = package.metadata
    short = (said.get("License-Expression") or said.get("License") or "").strip()
    if short and "\n" not in short and len(short) <= 80 and short.upper() != UNKNOWN:
        return short
    named = [c.split(" :: ")[-1] for c in said.get_all("Classifier") or [] if "License ::" in c]
    named = [n for n in named if n != "OSI Approved"]
    return " AND ".join(sorted(named)) or UNKNOWN


def python_parts(lock: str) -> list[dict[str, Any]]:
    parts = []
    for block in re.split(r"\n(?=[A-Za-z0-9])", lock):
        found = re.match(r"([A-Za-z0-9._-]+)==([^\s\\;]+)", block)
        if not found:
            continue
        name, version = found.group(1).lower(), found.group(2)
        parts.append(
            {
                "name": name,
                "version": version,
                "purl": f"pkg:pypi/{name}@{version}",
                "hashes": [
                    {"alg": "SHA-256", "content": digest}
                    for digest in sorted(re.findall(r"--hash=sha256:([0-9a-f]+)", block))
                ],
            }
        )
    return parts


def web_parts(lock: str) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for path, item in json.loads(lock)["packages"].items():
        if not path or item.get("link"):
            continue
        name = item.get("name") or path.split("node_modules/")[-1]
        version = item["version"]
        hashes = []
        for entry in str(item.get("integrity", "")).split():
            kind, _, value = entry.partition("-")
            try:
                digest = binascii.hexlify(base64.b64decode(value, validate=True)).decode()
            except binascii.Error:
                continue
            hashes.append({"alg": f"SHA-{kind.removeprefix('sha')}", "content": digest})
        purl = f"pkg:npm/{name.replace('@', '%40')}@{version}"
        licence = item.get("license")
        seen[purl] = {
            "name": name,
            "version": version,
            "purl": purl,
            "hashes": hashes,
            "licence": licence if isinstance(licence, str) and licence else UNKNOWN,
        }
    return list(seen.values())


def parts_of() -> dict[str, list[dict[str, Any]]]:
    """What the lock files name now."""
    return {
        "python": python_parts((ROOT / "requirements-api.lock").read_text(encoding="utf-8")),
        "web": web_parts((ROOT / "web" / "package-lock.json").read_text(encoding="utf-8")),
    }


def document(parts: list[dict[str, Any]]) -> dict[str, Any]:
    components = []
    for part in sorted(parts, key=lambda p: p["purl"]):
        licence = part.get("licence") or licence_of(part["name"], part["version"])
        components.append(
            {
                "type": "library",
                "name": part["name"],
                "version": part["version"],
                "purl": part["purl"],
                "bom-ref": part["purl"],
                "hashes": part["hashes"],
                "licenses": [{"license": {"name": licence}}],
            }
        )
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}


def differences(folder: Path = FOLDER) -> list[str]:
    """Where a written list and its lock file differ. Licences are not in the lock files."""
    wrong = []
    for name, parts in parts_of().items():
        file = folder / f"{name}.cdx.json"
        if not file.is_file():
            wrong.append(f"{file.name} is not there")
            continue
        written = {
            c["purl"]: sorted(h["content"] for h in c["hashes"])
            for c in json.loads(file.read_text(encoding="utf-8"))["components"]
        }
        locked = {p["purl"]: sorted(h["content"] for h in p["hashes"]) for p in parts}
        for purl in sorted(set(written) | set(locked)):
            if written.get(purl) != locked.get(purl):
                wrong.append(f"{file.name}: {purl} differs from the lock file")
    return wrong


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=str(__doc__).splitlines()[0])
    parser.add_argument("action", choices=("write", "check"))
    parser.add_argument("--folder", type=Path, default=FOLDER)
    args = parser.parse_args(argv)
    if args.action == "write":
        args.folder.mkdir(parents=True, exist_ok=True)
        for name, parts in parts_of().items():
            made = document(parts)
            file = args.folder / f"{name}.cdx.json"
            with file.open("w", encoding="utf-8", newline="\n") as target:
                json.dump(made, target, indent=1)
                target.write("\n")
            unknown = [
                c["name"]
                for c in made["components"]
                if c["licenses"][0]["license"]["name"] == UNKNOWN
            ]
            print(f"{file.name}: {len(made['components'])} parts, {len(unknown)} licences unknown")
        return 0
    wrong = differences(args.folder)
    for line in wrong:
        print(line)
    print("The lists and the lock files agree." if not wrong else f"{len(wrong)} differences.")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
