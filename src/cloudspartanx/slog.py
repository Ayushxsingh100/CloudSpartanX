"""Minimal structured JSON logger for CLI steps (no addresses, no secrets)."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from typing import TextIO


def log_step(
    *,
    run_id: str,
    step: str,
    result: str,
    duration_ms: float = 0.0,
    enabled: bool = False,
    stream: TextIO | None = None,
) -> str | None:
    """Emit one short JSON log line to stderr with no addresses or secrets."""
    if not enabled:
        return None
    record = {
        "time": datetime.now(UTC).isoformat(),
        "run_id": str(run_id),
        "step": str(step),
        "result": str(result),
        "duration_ms": round(float(duration_ms), 2),
    }
    line = json.dumps(record, ensure_ascii=False)
    target = stream if stream is not None else sys.stderr
    target.write(line + "\n")
    target.flush()
    return line
