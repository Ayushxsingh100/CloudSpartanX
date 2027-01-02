"""What a snapshot of each cloud cannot call solved (second day, C-10 and D-09)."""

from __future__ import annotations

from typing import Any

from cloudspartanx import azure_checks, gcp_checks
from cloudspartanx.snapshot import cloud_of


def unjudged(snapshot: dict[str, Any]) -> frozenset[tuple[str, str]]:
    """(resource, rule) pairs that keep their state. For AWS the reads alone say it."""
    of = {"azure": azure_checks.judge, "gcp": gcp_checks.judge}.get(cloud_of(snapshot))
    return of(snapshot)[2] if of else frozenset()
