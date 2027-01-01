"""``cloudspartanx azure``: what the product reads of Azure, and how to allow it."""

from __future__ import annotations

import argparse
from typing import Any

from cloudspartanx.azure_client import HOST, READS


def add_parser(sub: Any) -> None:
    azure = sub.add_parser("azure", help="Read access to Azure")
    what = azure.add_subparsers(dest="azure_command", required=True)
    what.add_parser("reads", help="Every request the product may send to Azure")
    azure.set_defaults(func=run_azure)


def reads_text() -> str:
    lines = [f"Only GET, only to https://{HOST}, and only these paths of your subscription:"]
    for name, read in READS.items():
        lines.append(f"  {name:32} {read.path}  (version {read.version})")
    return "\n".join(lines)


def run_azure(_args: argparse.Namespace) -> int:
    print(reads_text())
    return 0
