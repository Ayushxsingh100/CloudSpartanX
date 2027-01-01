"""The states of findings on this computer (Phase 17): open, acknowledged, in_repair, fixed.

Only a later scan that read everything a finding needs can make it fixed. An acknowledged finding
stays in the list. A finding is in repair only while a fix for it is registered and alive.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Final

from cloudspartanx import clock
from cloudspartanx.azure_checks import judge
from cloudspartanx.findings_lifecycle import FindingRecord, apply_scan_to_findings
from cloudspartanx.history import append_event
from cloudspartanx.snapshot import cloud_of

SCHEMA: Final = "cloudspartanx-finding-states-1"
FILE_NAME: Final = "finding-states.json"
HISTORY_NAME: Final = "finding-history.jsonl"
FIX_DAYS: Final = 14
ID_LENGTH: Final = 12
_ACTIVE: Final = ("open", "reopened", "acknowledged", "in_repair")
_TIMES: Final = ("first_seen_at", "last_seen_at", "last_scan_at")
_PLAIN: Final = ("resource_key", "rule", "cause", "severity", "state")


class Store:
    """The finding states of one data folder."""

    def __init__(self, data_dir: Path) -> None:
        self.folder = Path(data_dir)
        self.path = self.folder / FILE_NAME
        self.findings: dict[str, dict[str, Any]] = {}
        if self.path.is_file():
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
                raise ValueError(f"{self.path} is not a finding states file")
            self.findings = dict(doc.get("findings") or {})
        self.expire()

    def save(self) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        doc = {"schema": SCHEMA, "findings": dict(sorted(self.findings.items()))}
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
        temp.replace(self.path)

    def _event(
        self, fingerprint: str, event: str, before: str | None, after: str, why: str
    ) -> None:
        append_event(
            "finding_state",
            {
                "finding": fingerprint[:ID_LENGTH],
                "event": event,
                "from": before,
                "to": after,
                "reason": why,
            },
            path=self.folder / HISTORY_NAME,
            timestamp=clock.utc_now().isoformat(),
        )

    def _move(self, fingerprint: str, state: str, event: str, why: str) -> None:
        item = self.findings[fingerprint]
        if item["state"] != state:
            self._event(fingerprint, event, item["state"], state, why)
            item["state"] = state

    def expire(self) -> None:
        """A fix that nobody used in time is over, and its finding is open again."""
        now = clock.utc_now()
        ended = [
            fp
            for fp, item in self.findings.items()
            if item["state"] == "in_repair"
            and datetime.fromisoformat(item["fix"]["expires_at"]) <= now
        ]
        for fp in ended:
            self._move(fp, "open", "fix_expired", "the fix was not used in time")
            self.findings[fp]["fix"] = None
        if ended:
            self.save()

    def apply_scan(
        self,
        snapshot: Mapping[str, Any],
        addresses: Mapping[tuple[str, str], str] | None = None,
    ) -> None:
        """Take in one scan: new findings, and fixed ones when the scan read all they need."""
        needed = ("resource_key", "rule", "cause", "severity")
        if not snapshot.get("captured_at") or not all(
            isinstance(f, Mapping) and all(k in f for k in needed)
            for f in snapshot.get("findings") or []
        ):
            raise ValueError("this is not a complete snapshot: its time or a finding is missing")
        records = {
            fp: FindingRecord(
                fingerprint=fp,
                required_reads=tuple(item["required_reads"]),
                **{k: item[k] for k in _PLAIN},
                **{k: datetime.fromisoformat(item[k]) for k in _TIMES},
            )
            for fp, item in self.findings.items()
        }
        observed = list(snapshot.get("findings") or [])
        cloud = cloud_of(dict(snapshot))
        unjudged = judge(dict(snapshot))[2] if cloud == "azure" else frozenset()
        updated, events = apply_scan_to_findings(
            records,
            observed,
            coverage=dict(snapshot.get("coverage") or {}),
            scan_time=datetime.fromisoformat(str(snapshot["captured_at"]).replace("Z", "+00:00")),
            now=clock.utc_now(),
            account_hash=snapshot.get("account_hash"),
            region=snapshot.get("region"),
            cloud=cloud,
            not_judged=unjudged,
        )
        for fp, record in updated.items():
            item = self.findings.setdefault(fp, {"address": "", "fix": None})
            item.update({k: getattr(record, k) for k in _PLAIN})
            item["required_reads"] = list(record.required_reads)
            item.update({k: getattr(record, k).isoformat() for k in _TIMES})
            if record.state in ("fixed", "reopened"):
                item["fix"] = None
            aws_id = record.resource_key.split(":", 5)[-1]
            address = (addresses or {}).get((record.rule, aws_id))
            if address:
                item["address"] = address
        for event in events:
            if event.from_state != event.to_state:
                self._event(
                    event.fingerprint,
                    event.event_type,
                    event.from_state,
                    event.to_state,
                    event.reason,
                )

    def find(self, short_id: str) -> str:
        found = [fp for fp in self.findings if fp.startswith(short_id.strip().lower())]
        if len(short_id.strip()) < 6 or len(found) != 1:
            raise ValueError(f"there is no single finding with the id {short_id[:40]!r}")
        return found[0]

    def acknowledge(self, short_id: str) -> str:
        fp = self.find(short_id)
        if self.findings[fp]["state"] not in ("open", "reopened", "acknowledged"):
            raise ValueError(
                f"a finding that is {self.findings[fp]['state']} cannot be acknowledged"
            )
        self._move(fp, "acknowledged", "acknowledged", "a person has seen it")
        return fp

    def register_fix(self, rule: str, address: str, fix_id: str) -> list[str]:
        """Put the findings of this resource into repair. A new fix ends the old approval."""
        done = []
        for fp, item in sorted(self.findings.items()):
            if item["rule"] != rule or item["address"] != address or item["state"] not in _ACTIVE:
                continue
            done.append(fp)
            old = item.get("fix")
            if old and old["id"] == fix_id:
                continue
            if old:
                self._event(fp, "fix_replaced", "in_repair", "in_repair", "a newer fix")
            item["fix"] = {
                "id": fix_id,
                "expires_at": (clock.utc_now() + timedelta(days=FIX_DAYS)).isoformat(),
                "approved_by": "",
            }
            self._move(fp, "in_repair", "fix_registered", f"fix {fix_id}")
        return done

    def _with_fix(self, short_id: str) -> str:
        fp = self.find(short_id)
        if self.findings[fp]["state"] != "in_repair":
            raise ValueError("this finding has no fix in work")
        return fp

    def approve_fix(self, short_id: str, person: str) -> str:
        fp = self._with_fix(short_id)
        if not person.strip():
            raise ValueError("say who approves with --by")
        self.findings[fp]["fix"]["approved_by"] = person.strip()[:80]
        self._event(fp, "fix_approved", "in_repair", "in_repair", person.strip()[:80])
        return fp

    def refuse_fix(self, short_id: str) -> str:
        fp = self._with_fix(short_id)
        self._move(fp, "open", "fix_refused", "a person refused the fix")
        self.findings[fp]["fix"] = None
        return fp

    def lines(self) -> list[str]:
        """One line per finding, always in the same order."""
        out = []
        for fp, item in sorted(
            self.findings.items(), key=lambda kv: (kv[1]["rule"], kv[1]["resource_key"], kv[0])
        ):
            where = item["address"] or item["resource_key"].split(":", 3)[-1]
            text = f"  - {fp[:ID_LENGTH]} [{item['severity']}] {item['rule']} {where}: "
            text += item["state"]
            fix = item.get("fix")
            if fix:
                approved = fix["approved_by"]
                text += f" (fix {fix['id']}, "
                text += f"approved by {approved})" if approved else "not approved)"
            out.append(text)
        return out
