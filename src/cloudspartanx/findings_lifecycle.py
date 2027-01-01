"""Deterministic finding lifecycle state machine with append-only events.

Rules:
- Fingerprint = SHA-256(resource_key, rule, cause).
- States: open, fixed, reopened, suppressed, closed (its guard rule was switched off),
  acknowledged (seen by a person, still a problem) and in_repair (a fix is registered).
- Suppressions require a non-empty reason and expire in <= 180 days; expired
  suppressions automatically reopen.
- A finding is marked ``fixed`` ONLY on a newer scan where ALL required reads
  for that finding have coverage ``complete``.
- Partial/failed scans never change state to fixed, and older scans never
  overwrite newer state.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Final

MAX_SUPPRESSION_DAYS: Final = 180
VALID_STATES: Final[frozenset[str]] = frozenset(
    {"open", "fixed", "reopened", "suppressed", "closed", "acknowledged", "in_repair"}
)


def finding_fingerprint(resource_key: str, rule: str, cause: str) -> str:
    """Return a deterministic SHA-256 fingerprint for a finding."""
    material = "\n".join(
        [
            str(resource_key).strip(),
            str(rule).strip().upper(),
            str(cause).strip(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Suppression:
    reason: str
    expires_at: datetime
    created_at: datetime
    actor_id: str | None = None

    def is_expired(self, now: datetime) -> bool:
        return now.astimezone(UTC) >= self.expires_at.astimezone(UTC)


def validate_suppression(
    *,
    reason: str,
    expires_at: datetime,
    now: datetime,
    actor_id: str | None = None,
) -> Suppression:
    cleaned = str(reason or "").strip()
    if not cleaned:
        raise ValueError("suppression reason is required")
    now_utc = now.astimezone(UTC)
    exp_utc = expires_at.astimezone(UTC)
    if exp_utc <= now_utc:
        raise ValueError("suppression expiry must be in the future")
    if exp_utc > now_utc + timedelta(days=MAX_SUPPRESSION_DAYS):
        raise ValueError(f"suppression expiry must be at most {MAX_SUPPRESSION_DAYS} days")
    return Suppression(reason=cleaned, expires_at=exp_utc, created_at=now_utc, actor_id=actor_id)


@dataclass(frozen=True)
class FindingRecord:
    fingerprint: str
    resource_key: str
    rule: str
    cause: str
    severity: str
    state: str
    required_reads: tuple[str, ...]
    first_seen_at: datetime
    last_seen_at: datetime
    last_scan_at: datetime
    suppression: Suppression | None = None


@dataclass(frozen=True)
class LifecycleEvent:
    fingerprint: str
    event_type: str  # opened | fixed | reopened | suppressed | suppression_expired | ...
    from_state: str | None
    to_state: str
    at: datetime
    reason: str = ""
    actor_id: str | None = None


def apply_scan_to_findings(
    existing: dict[str, FindingRecord],
    observed: list[dict[str, Any]],
    *,
    coverage: dict[str, str],
    scan_time: datetime,
    now: datetime,
    account_hash: str | None = None,
    region: str | None = None,
    newer_complete_reads: frozenset[str] = frozenset(),
    not_judged: frozenset[tuple[str, str]] = frozenset(),
    cloud: str = "aws",
) -> tuple[dict[str, FindingRecord], list[LifecycleEvent]]:
    """Apply a scan result to existing findings.

    Each item in ``observed`` must provide:
    - ``resource_key``, ``rule``, ``cause``, ``severity``, ``required_reads``
    Optional: ``fingerprint`` (computed if omitted).

    With ``account_hash`` and ``region``, a scan can only fix findings of its own
    account and region. ``newer_complete_reads`` names the reads that a newer scan
    already did completely: an older scan cannot open a finding there.

    ``not_judged`` holds pairs of (resource_key, rule) that this scan saw but could not
    judge. Such a finding keeps its state.
    """
    own_prefixes = (
        None
        if account_hash is None or region is None
        else (
            f"{cloud}:{account_hash.lower()}:{region.lower()}:",
            f"{cloud}:{account_hash.lower()}:global:",
        )
    )
    scan_utc = scan_time.astimezone(UTC)
    now_utc = now.astimezone(UTC)
    updated: dict[str, FindingRecord] = dict(existing)
    events: list[LifecycleEvent] = []

    seen_fps: set[str] = set()
    for obs in observed:
        fp = str(
            obs.get("fingerprint")
            or finding_fingerprint(obs["resource_key"], obs["rule"], obs["cause"])
        )
        seen_fps.add(fp)
        req_reads = tuple(str(r) for r in (obs.get("required_reads") or ()))
        prev = updated.get(fp)

        if prev is None and req_reads and newer_complete_reads.issuperset(req_reads):
            continue

        if prev is None:
            updated[fp] = FindingRecord(
                fingerprint=fp,
                resource_key=str(obs["resource_key"]),
                rule=str(obs["rule"]),
                cause=str(obs["cause"]),
                severity=str(obs["severity"]),
                state="open",
                required_reads=req_reads,
                first_seen_at=scan_utc,
                last_seen_at=scan_utc,
                last_scan_at=scan_utc,
            )
            events.append(
                LifecycleEvent(
                    fingerprint=fp,
                    event_type="opened",
                    from_state=None,
                    to_state="open",
                    at=scan_utc,
                    reason="finding detected",
                )
            )
            continue

        # Older scan never overwrites newer state.
        if scan_utc < prev.last_scan_at.astimezone(UTC):
            events.append(
                LifecycleEvent(
                    fingerprint=fp,
                    event_type="ignored_older_scan",
                    from_state=prev.state,
                    to_state=prev.state,
                    at=now_utc,
                    reason="scan is older than last recorded scan",
                )
            )
            continue

        if prev.state in ("fixed", "closed"):
            updated[fp] = replace(
                prev,
                severity=str(obs["severity"]),
                state="reopened",
                last_seen_at=scan_utc,
                last_scan_at=scan_utc,
            )
            events.append(
                LifecycleEvent(
                    fingerprint=fp,
                    event_type="reopened",
                    from_state=prev.state,
                    to_state="reopened",
                    at=scan_utc,
                    reason="finding returned on newer scan",
                )
            )
        elif prev.state == "suppressed":
            if prev.suppression is not None and prev.suppression.is_expired(now_utc):
                updated[fp] = replace(
                    prev,
                    severity=str(obs["severity"]),
                    state="reopened",
                    last_seen_at=scan_utc,
                    last_scan_at=scan_utc,
                    suppression=None,
                )
                events.append(
                    LifecycleEvent(
                        fingerprint=fp,
                        event_type="suppression_expired",
                        from_state="suppressed",
                        to_state="reopened",
                        at=now_utc,
                        reason="suppression expired",
                    )
                )
            else:
                updated[fp] = replace(
                    prev,
                    severity=str(obs["severity"]),
                    last_seen_at=scan_utc,
                    last_scan_at=scan_utc,
                )
        else:
            updated[fp] = replace(
                prev,
                severity=str(obs["severity"]),
                last_seen_at=scan_utc,
                last_scan_at=scan_utc,
            )

    # Check existing findings that were NOT observed in this scan.
    for fp, prev in list(updated.items()):
        if fp in seen_fps:
            continue
        if (
            prev.state == "suppressed"
            and prev.suppression is not None
            and prev.suppression.is_expired(now_utc)
        ):
            updated[fp] = replace(prev, state="reopened", suppression=None)
            events.append(
                LifecycleEvent(
                    fingerprint=fp,
                    event_type="suppression_expired",
                    from_state="suppressed",
                    to_state="reopened",
                    at=now_utc,
                    reason="suppression expired",
                )
            )
            prev = updated[fp]
        if scan_utc <= prev.last_scan_at.astimezone(UTC):
            continue
        if prev.state not in ("open", "reopened", "acknowledged", "in_repair"):
            continue
        if own_prefixes is not None and not prev.resource_key.startswith(own_prefixes):
            continue
        if (prev.resource_key, prev.rule) in not_judged:
            continue
        all_complete = bool(prev.required_reads) and all(
            coverage.get(r) == "complete" for r in prev.required_reads
        )
        if all_complete:
            updated[fp] = replace(prev, state="fixed", last_scan_at=scan_utc)
            events.append(
                LifecycleEvent(
                    fingerprint=fp,
                    event_type="fixed",
                    from_state=prev.state,
                    to_state="fixed",
                    at=scan_utc,
                    reason="not present in newer complete scan",
                )
            )

    return updated, events


def expire_suppressions(
    findings: dict[str, FindingRecord], *, now: datetime
) -> tuple[dict[str, FindingRecord], list[LifecycleEvent]]:
    """Auto-reopen any suppressed finding whose expiry has passed."""
    now_utc = now.astimezone(UTC)
    updated = dict(findings)
    events: list[LifecycleEvent] = []
    for fp, rec in list(updated.items()):
        if (
            rec.state == "suppressed"
            and rec.suppression is not None
            and rec.suppression.is_expired(now_utc)
        ):
            updated[fp] = replace(rec, state="reopened", suppression=None)
            events.append(
                LifecycleEvent(
                    fingerprint=fp,
                    event_type="suppression_expired",
                    from_state="suppressed",
                    to_state="reopened",
                    at=now_utc,
                    reason="suppression expired",
                )
            )
    return updated, events
