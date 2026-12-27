"""Append-only, hash-chained history log (.cloudspartanx/history.jsonl).

Each line contains ``prev_hash`` (the SHA-256 hex digest of the previous line's canonical
JSON payload without ``hash``) and its own ``hash``. Changing, removing, or reordering any
line breaks the chain and is detected by ``verify_history``.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

GENESIS_HASH: Final = "0" * 64
DEFAULT_HISTORY_PATH: Final = Path(".cloudspartanx") / "history.jsonl"


def _compute_hash(record_without_hash: dict[str, Any]) -> str:
    canonical = json.dumps(record_without_hash, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _last_hash(path: Path) -> str:
    if not path.is_file():
        return GENESIS_HASH
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return GENESIS_HASH
    last = json.loads(lines[-1])
    return str(last.get("hash", GENESIS_HASH))


def append_event(
    event_type: str,
    data: dict[str, Any],
    *,
    path: Path = DEFAULT_HISTORY_PATH,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Append a hash-chained event to the history JSONL file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    prev = _last_hash(target)
    record: dict[str, Any] = {
        "event_type": event_type,
        "timestamp": timestamp or datetime.now(UTC).isoformat(),
        "prev_hash": prev,
        "data": data,
    }
    record["hash"] = _compute_hash(record)
    line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
    with target.open("a", encoding="utf-8") as fh:
        fh.write(line)
    return record


def verify_history(path: Path = DEFAULT_HISTORY_PATH) -> tuple[bool, list[str]]:
    """Verify every line's hash and prev_hash chain. Returns (ok, errors)."""
    target = Path(path)
    if not target.is_file():
        return True, []

    errors: list[str] = []
    expected_prev = GENESIS_HASH
    for line_no, raw in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            errors.append(f"line {line_no}: invalid JSON")
            break
        if not isinstance(doc, dict):
            errors.append(f"line {line_no}: expected JSON object")
            break
        recorded_prev = doc.get("prev_hash")
        recorded_hash = doc.get("hash")
        if recorded_prev != expected_prev:
            errors.append(
                f"line {line_no}: prev_hash mismatch (expected {expected_prev[:12]}..., "
                f"got {str(recorded_prev)[:12]}...)"
            )
            break
        without_hash = {k: v for k, v in doc.items() if k != "hash"}
        recomputed = _compute_hash(without_hash)
        if recorded_hash != recomputed:
            errors.append(
                f"line {line_no}: hash mismatch (expected {recomputed[:12]}..., "
                f"got {str(recorded_hash)[:12]}...)"
            )
            break
        expected_prev = recomputed

    return not errors, errors
