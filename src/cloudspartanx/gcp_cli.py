"""``cloudspartanx gcp``: what the product reads of Google Cloud, and how to allow it."""

from __future__ import annotations

import argparse
from typing import Any

from cloudspartanx.gcp_client import READS


def add_parser(sub: Any) -> None:
    gcp = sub.add_parser("gcp", help="Read access to Google Cloud")
    what = gcp.add_subparsers(dest="gcp_command", required=True)
    what.add_parser("reads", help="Every request the product may send to Google Cloud")
    gcp.set_defaults(func=run_gcp)


def reads_text() -> str:
    lines = ["Only GET, only to these addresses and paths of your project:"]
    for name, read in READS.items():
        lines.append(f"  {name:28} https://{read.host}{read.path}")
    return "\n".join(lines)


def run_gcp(_args: argparse.Namespace) -> int:
    print(reads_text())
    return 0
