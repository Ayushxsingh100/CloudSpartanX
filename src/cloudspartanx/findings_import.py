"""Findings of other tools: SARIF 2.1.0 and AWS Security Hub (ASFF).

They keep the name of the other tool, are never mixed with our own checks and never make a Pass.
The files are data: nothing in them is followed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from core.domain.redaction import Redactor

MAX_FILE_BYTES: Final = 8 * 1024 * 1024
MAX_RESULTS: Final = 10_000
_ACCOUNT: Final = re.compile(r"(?<!\d)\d{12}(?!\d)")
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f]+")


@dataclass(frozen=True)
class External:
    key: str
    rule: str
    title: str
    severity: str  # Critical, High, Medium, Low or Unknown
    location: str
    solved: bool = False  # the other tool says it is over


@dataclass(frozen=True)
class Report:
    tool: str
    findings: tuple[External, ...]
    whole: bool  # False: this file may not solve anything


def _text(value: Any, limit: int = 300) -> str:
    cleaned = _CONTROL.sub(" ", str(value or ""))[: limit * 4]
    cleaned = str(Redactor().redact(cleaned).payload)
    return _ACCOUNT.sub("<account>", cleaned)[:limit].strip()


def _key(*parts: Any) -> str:
    return hashlib.sha256("\n".join(str(p) for p in parts).encode("utf-8", "replace")).hexdigest()


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _first(value: Any) -> Mapping[str, Any]:
    return _map(value[0]) if isinstance(value, list) and value else {}


def _list(value: Any, what: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{what} must be a list")
    if len(value) > MAX_RESULTS:
        raise ValueError(f"more than {MAX_RESULTS} findings in one file")
    return value


def _sarif_severity(result: Mapping[str, Any], rule: Mapping[str, Any]) -> str:
    score = _map(rule.get("properties")).get("security-severity")
    if score is not None:
        try:
            number = float(score)
        except (TypeError, ValueError):
            return "Unknown"
        return (
            "Critical"
            if number >= 9
            else "High" if number >= 7 else ("Medium" if number >= 4 else "Low")
        )
    level = result.get("level") or _map(rule.get("defaultConfiguration")).get("level")
    return {"error": "High", "warning": "Medium", "note": "Low"}.get(str(level), "Unknown")


def _sarif(document: Mapping[str, Any]) -> list[Report]:
    reports = []
    total = 0
    for run in _list(document.get("runs"), "runs"):
        driver = _map(_map(_map(run).get("tool")).get("driver"))
        tool = _text(driver.get("name"), 100)
        if not tool:
            raise ValueError("a run does not name its tool")
        rules = {str(r.get("id")): r for r in driver.get("rules") or [] if isinstance(r, Mapping)}
        results = run.get("results")
        whole = isinstance(results, list) and all(
            _map(i).get("executionSuccessful") is not False for i in run.get("invocations") or []
        )
        found = []
        for result in _list(results if results is not None else [], "results"):
            result = _map(result)
            if result.get("kind") in ("pass", "notApplicable"):
                continue
            rule_id = str(result.get("ruleId") or _map(result.get("rule")).get("id") or "unnamed")
            place = _map(_first(result.get("locations")).get("physicalLocation"))
            uri = _map(place.get("artifactLocation")).get("uri") or ""
            line = _map(place.get("region")).get("startLine")
            message = _map(result.get("message")).get("text") or rule_id
            prints = _map(result.get("partialFingerprints"))
            same = json.dumps(prints, sort_keys=True) if prints else message
            found.append(
                External(
                    key=_key(rule_id, uri, same),
                    rule=_text(rule_id, 200),
                    title=_text(message),
                    severity=_sarif_severity(result, _map(rules.get(rule_id))),
                    location=_text(f"{uri}:{line}" if line else uri),
                )
            )
        total += len(found)
        if total > MAX_RESULTS:
            raise ValueError(f"more than {MAX_RESULTS} findings in one file")
        reports.append(Report(tool, tuple(found), whole))
    return reports


def _asff(items: list[Any]) -> list[Report]:
    by_tool: dict[str, list[External]] = {}
    for item in _list(items, "Findings"):
        item = _map(item)
        if not item.get("Id") or not item.get("Title"):
            raise ValueError("a Security Hub finding needs Id and Title")
        product = item.get("ProductName") or str(item.get("ProductArn", "")).rsplit("/", 1)[-1]
        tool = _text(f"AWS Security Hub: {product or 'unknown product'}", 100)
        label = str(_map(item.get("Severity")).get("Label") or "").capitalize()
        solved = item.get("RecordState") == "ARCHIVED" or (
            _map(item.get("Workflow")).get("Status") == "RESOLVED"
        )
        by_tool.setdefault(tool, []).append(
            External(
                key=_key(item["Id"]),
                rule=_text(item.get("GeneratorId") or "unnamed", 200),
                title=_text(item["Title"]),
                severity=label if label in ("Critical", "High", "Medium", "Low") else "Unknown",
                location=_text(_first(item.get("Resources")).get("Id")),
                solved=solved,
            )
        )
    return [Report(tool, tuple(found), True) for tool, found in sorted(by_tool.items())]


def _one_per_tool(reports: list[Report]) -> list[Report]:
    """Two runs of one tool are one report: otherwise the second would solve the first."""
    found: dict[str, list[Report]] = {}
    for report in reports:
        found.setdefault(report.tool, []).append(report)
    return [
        Report(
            tool,
            tuple(item for part in parts for item in part.findings),
            all(part.whole for part in parts),
        )
        for tool, parts in found.items()
    ]


def read_document(document: Any) -> list[Report]:
    """The findings of one file. Raises ``ValueError`` for a file that is not understood."""
    try:
        if isinstance(document, Mapping) and "runs" in document:
            if document.get("version") != "2.1.0":
                raise ValueError("only SARIF 2.1.0 is read")
            return _one_per_tool(_sarif(document))
        if isinstance(document, Mapping) and "Findings" in document:
            return _asff(document["Findings"])
    except (TypeError, AttributeError, KeyError, RecursionError) as exc:
        raise ValueError("the file does not have the expected form") from exc
    raise ValueError("this is neither SARIF 2.1.0 nor the AWS Security Hub format")


def read_file(path: Path) -> list[Report]:
    with path.open("rb") as handle:
        raw = handle.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"the file is larger than {MAX_FILE_BYTES} bytes")
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("the file is not complete JSON") from exc
    return read_document(document)


def merge(
    old: Mapping[str, Mapping[str, Any]], report: Report, *, complete: bool
) -> tuple[dict[str, dict[str, Any]], dict[str, int]]:
    """The findings of one tool after a new file. ``old`` and the result are by key.

    Nothing doubles. Only a file that the person calls complete, and that the tool finished,
    solves what it no longer holds.
    """
    out = {key: dict(value) for key, value in old.items()}
    counts = {"new": 0, "seen": 0, "solved": 0}
    may_solve = complete and report.whole
    present = set()
    for item in report.findings:
        present.add(item.key)
        if item.solved and (item.key not in out or not may_solve):
            continue
        state = "solved" if item.solved else "open"
        if item.key not in out:
            counts["new"] += 1
        elif out[item.key]["state"] == "open" and state == "solved":
            counts["solved"] += 1
        else:
            counts["seen"] += 1
        out[item.key] = {
            "rule": item.rule,
            "title": item.title,
            "severity": item.severity,
            "location": item.location,
            "state": state,
        }
    if may_solve:
        for key, value in out.items():
            if key not in present and value["state"] == "open":
                value["state"] = "solved"
                counts["solved"] += 1
    return out, counts
