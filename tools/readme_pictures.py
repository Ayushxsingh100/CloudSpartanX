"""Make the pictures of the README from what the program really prints.

    python tools/readme_pictures.py

Each picture is a small SVG drawing of a terminal: the command, and its output, word for word.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
WIDE = 96  # letters in one line of a picture
RUN = "import sys; from cloudspartanx.cli import main; sys.exit(main(sys.argv[1:]))"

PICTURES = {
    # name: (the words of the command, what a person types at its questions)
    "check": (["check", "--old", "demo/terraform", "--new", "demo/terraform-repaired"], ""),
    "start": (["start"], "aws\nno\n\nterminal\n"),
}


def said(words: list[str], typed: str) -> list[str]:
    path = os.pathsep.join((str(ROOT / "src"), str(ROOT / "engine")))
    done = subprocess.run(
        [sys.executable, "-c", RUN, *words],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": path, "PYTHONIOENCODING": "utf-8"},
        input=typed,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    text = done.stdout
    # A terminal shows what a person types after each question.
    parts = text.split("> ")
    answers = typed.splitlines()
    if len(parts) == len(answers) + 1:
        text = parts[0] + "".join(f"> {a}\n{p}" for a, p in zip(answers, parts[1:], strict=True))
    return text.rstrip().splitlines()


def drawing(command: str, lines: list[str]) -> str:
    rows = [f"$ {command}"]
    for line in lines:
        indent = " " * (len(line) - len(line.lstrip()) + 4)
        rows += textwrap.wrap(line, WIDE, subsequent_indent=indent) or [""]
    height = 20 * len(rows) + 24
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="860" height="{height}" role="img" '
        f'aria-label="{escape(command)} and what it prints">',
        f'<rect width="860" height="{height}" rx="8" fill="#101418"/>',
        '<g font-family="Consolas, Menlo, monospace" font-size="14" fill="#e6e6e6">',
    ]
    for number, row in enumerate(rows):
        colour = ' fill="#7fd1ff"' if number == 0 else ""
        out.append(
            f'<text x="16" y="{28 + 20 * number}" xml:space="preserve"{colour}>'
            f"{escape(row)}</text>"
        )
    return "\n".join([*out, "</g>", "</svg>", ""])


def main() -> int:
    folder = ROOT / "docs" / "images"
    folder.mkdir(parents=True, exist_ok=True)
    for name, (words, typed) in PICTURES.items():
        command = "cloudspartanx " + " ".join(words)
        target = folder / f"{name}.svg"
        target.write_text(drawing(command, said(words, typed)), encoding="utf-8", newline="\n")
        print(f"Made {target.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
