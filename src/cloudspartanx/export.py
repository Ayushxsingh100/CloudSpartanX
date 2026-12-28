"""Turn one finished run into a small JSON file for the dashboard.

Only the fields listed here leave the machine. Secrets are redacted and local paths removed.
A run is "trusted" only if the history log is unbroken and a later second scan proved it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Final

from core.domain.redaction import Redactor

from cloudspartanx.checker import CheckReport
from cloudspartanx.fixer import FixResult
from cloudspartanx.history import verify_history

EXPORT_SCHEMA: Final = "cloudspartanx-run-1"
TRUSTED: Final = "trusted"
WAITING: Final = "waiting_for_second_scan"
NEEDS_PERSON: Final = "needs_person"
_LOCAL_PATH: Final = re.compile(
    r"(?<![A-Za-z])[A-Za-z]:[\\/][^\s'\",;)]*(?: [^\s'\",;)\\]*\\[^\s'\",;)]*)*"
    r"|(?<![\w.:/\\])/(?:home|Users|tmp|private|var|root|mnt)/[^\s'\",;)]*"
)


def _clean(value: Any) -> Any:
    if isinstance(value, str):
        return _LOCAL_PATH.sub("<path>", value)
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


def read_events(path: Path) -> list[dict[str, Any]]:
    """Read the history log, or raise if its hash chain is broken."""
    ok, errors = verify_history(path)
    if not ok:
        raise ValueError(f"history log is damaged: {'; '.join(errors)}")
    if not Path(path).is_file():
        return []
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def second_scan_for(
    events: list[dict[str, Any]], fix_id: str, address: str, group: str
) -> dict[str, Any] | None:
    """The last second scan of ``group`` after this fix, if no newer fix replaced it."""
    saved = [
        (i, e["data"])
        for i, e in enumerate(events)
        if e["event_type"] == "fix_saved" and e["data"].get("address") == address
    ]
    if not saved or saved[-1][1].get("fix_id") != fix_id:
        return None
    scans = [
        e
        for e in events[saved[-1][0] + 1 :]
        if e["event_type"] == "second_scan" and e["data"].get("target_sg_address") == group
    ]
    return scans[-1] if scans else None


def build_export(
    *,
    fix_result: FixResult,
    address: str,
    report: CheckReport | None,
    diff_text: str,
    second_scan: dict[str, Any] | None,
    created_at: str,
    finding: dict[str, Any] | None = None,
    ai_explanation: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build the export. ``finding`` may add type, severity, file, line and description."""
    scan = second_scan["data"] if second_scan else None
    if fix_result.outcome != "PASS" or report is None or report.outcome != "PASS":
        status = NEEDS_PERSON
    elif scan is not None and scan.get("trusted") is True:
        status = TRUSTED
    else:
        status = WAITING
    found = finding or {}
    doc = {
        "schema": EXPORT_SCHEMA,
        "created_at": created_at,
        "simulated_aws": True,
        "status": status,
        "model": fix_result.model,
        "model_notice": fix_result.model_notice,
        "finding": {
            "address": address,
            "group": fix_result.target_sg_address,
            "type": found.get("type", ""),
            "severity": found.get("severity", ""),
            "file": found.get("file", ""),
            "line": found.get("line", 0),
            "description": found.get("description", ""),
        },
        "tries": [
            {
                "number": t.attempt,
                "result": t.result,
                "reason": t.reason,
                "documents": list(t.documents),
            }
            for t in fix_result.tries
        ],
        "check": {
            "outcome": report.outcome if report else "",
            "rules": [
                {"rule": r.invariant_id, "outcome": r.outcome, "pair": r.pair, "reason": r.reason}
                for r in (report.rules if report else [])
            ],
            "not_checked": list(report.not_checked) if report else [],
            "existing_problems": list(report.existing_problems) if report else [],
        },
        "diff": diff_text,
        "second_scan": (
            {"trusted": bool(scan.get("trusted")), "reasons": list(scan.get("reasons", []))}
            if scan
            else None
        ),
    }
    if ai_explanation is not None:
        doc["ai_explanation"] = dict(ai_explanation)
    return _clean(Redactor().redact(doc).payload)


def add_second_scan(run: dict[str, Any], fix_id: str, events: list[dict[str, Any]]) -> None:
    """Update a saved run with its second scan. Only a waiting run can become trusted."""
    found = run["finding"]
    event = second_scan_for(events, fix_id, found["address"], found["group"])
    if event is None or run["status"] != WAITING:
        return
    trusted = event["data"].get("trusted") is True
    run["second_scan"] = {
        "trusted": trusted,
        "reasons": _clean(list(event["data"].get("reasons", []))),
    }
    run["status"] = TRUSTED if trusted else WAITING


def write_export(doc: dict[str, Any], path: Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    target.write_text(text, encoding="utf-8", newline="\n")
    return target
