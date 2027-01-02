"""One round of the guard: read AWS, run the rules of the file, say what changed."""

from __future__ import annotations

import hashlib
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from botocore.exceptions import BotoCoreError, ClientError

from cloudspartanx import azure_checks, clock, cloud_judges, gcp_checks
from cloudspartanx.aws_session import error_code
from cloudspartanx.guard_clouds import NAMES
from cloudspartanx.guard_rules import load_rules_file, reads_of, run_rule
from cloudspartanx.guardian_checks import BY_ID, PUBLIC_DATA
from cloudspartanx.identity import GLOBAL_SERVICES
from cloudspartanx.money import ESTIMATE_NOTE
from cloudspartanx.money_history import (
    Settings,
    days_of,
    forecast,
    load_settings,
    make_history,
    q2,
)
from cloudspartanx.notifier import NotifierChannel
from cloudspartanx.problems import title as problem_title
from cloudspartanx.scan_set import load_scan_set
from cloudspartanx.snapshot import cloud_of, states_that_count
from cloudspartanx.watcher import WatchObservation, WatchStore

_HOUR_RULES = ("max_hours", "gpu_max_hours")


# What a record of Azure or Google is called in a message. AWS keeps its own words.
_KIND_WORDS: Final = {
    "network:security_group": "security group",
    "network:security_rule": "security rule",
    "network:interface": "network card",
    "compute:firewall": "firewall rule",
    "compute:instance": "server",
    "compute:virtual_machine": "server",
    "compute:disk": "disk",
    "storage:account": "storage account",
    "storage:bucket": "bucket",
    "sql:server": "database",
    "sql:instance": "database",
    "postgresql:server": "database",
}
# Data that everyone can reach, in the other clouds: the rule and what to do about it.
_PUBLIC_OTHER: Final = {
    "STORAGE_PUBLIC_ACCESS_ALLOWED": "Turn public access of the storage account off.",
    "BUCKET_OPEN_TO_EVERYBODY": "Turn public access prevention on.",
    "DATABASE_OPEN_TO_INTERNET": "Allow only your own addresses.",
}


def _kind_of(key: str, otherwise: str) -> str:
    """The words for the resource of a key of Azure or Google."""
    parts = key.split(":")
    if parts[0] not in ("azure", "gcp") or len(parts) < 6:
        return otherwise
    return _KIND_WORDS.get(f"{parts[3]}:{parts[4]}", "resource")


@dataclass
class Rule:
    rule_id: str
    template: str
    params: dict[str, Any]
    policy: dict[str, Any]
    early: dict[str, Any] | None = None  # the same rule with a lower limit, for the warning


def load_rules(path: Path, *, warn_at: float) -> list[Rule]:
    """The rules of a file, each with a name of its own. ``warn_at`` is a percent."""
    from cloudspartanx.guard_templates import build_from_template

    if not 0 < warn_at <= 100:
        raise ValueError("--warn-at is a percent from 1 to 100")
    loaded = load_rules_file(path)
    names = [r["policy"]["name"] for r in loaded]
    out = []
    for rule in loaded:
        name = rule["policy"]["name"]
        if names.count(name) > 1:
            name = f"{name}#{rule['policy_hash'][:6]}"
        early = None
        if rule["template"] in _HOUR_RULES and warn_at < 100:
            lower = {**rule["params"], "hours": float(rule["params"]["hours"]) * warn_at / 100}
            early = build_from_template(rule["template"], lower).policy
        out.append(Rule(name, rule["template"], rule["params"], rule["policy"], early))
    return out


@dataclass
class Part:
    key: str  # stays the same from round to round
    label: str
    seen: bool  # every read that is needed here worked
    observations: list[WatchObservation] = field(default_factory=list)


def _resource_type(policy: dict[str, Any]) -> str:
    kinds = {
        "aws.ec2": "ec2 instance",
        "aws.security-group": "security group",
        "aws.rds": "db instance",
        "aws.ebs": "disk",
        "aws.s3": "bucket",
    }
    return kinds[str(policy["resource"])]


def _rule_part(
    rule: Rule, snap: dict[str, Any], part: str, where: str, now: datetime, store: WatchStore
) -> tuple[list[WatchObservation], bool | None]:
    """What one rule says in one account and region. None: the rule is not asked here."""
    coverage = snap.get("coverage") or {}
    reads = reads_of(rule.policy)
    if all(coverage.get(r) == "not_asked" and r.split(":")[0] in GLOBAL_SERVICES for r in reads):
        return [], None
    short, breaches, unjudged = run_rule(rule.policy, snap, now=now)
    complete = short["snapshot_state"] == "fresh"
    names = {str(r.get("key")): str(r.get("name") or "") for r in snap.get("resources") or []}
    ids = {str(r.get("key")): str(r.get("aws_id") or "") for r in snap.get("resources") or []}

    def seen_as(key: str, status: str, *, read: bool, detail: str) -> WatchObservation:
        return WatchObservation(
            rule_id=rule.rule_id,
            resource_key=key,
            resource_type=_kind_of(key, _resource_type(rule.policy)),
            status=status,
            read_complete=read,
            resource_name=names.get(key, "") or ids.get(key, ""),
            detail=detail,
            part=part,
        )

    text = f"{rule.policy.get('description', rule.rule_id)} ({where})"
    found = {str(b.get("ResourceKey")) for b in breaches}
    out = [seen_as(key, "alert", read=True, detail=text) for key in sorted(found)]
    soon: set[str] = set()
    if rule.early is not None:
        _, early, _ = run_rule(rule.early, snap, now=now)
        soon = {str(b.get("ResourceKey")) for b in early} - found
        out += [seen_as(key, "warning", read=True, detail=text) for key in sorted(soon)]
    for state in store.open_states(part):
        key = state["resource_key"]
        if state["rule_id"] != rule.rule_id or key in found | soon:
            continue
        unknown = not complete or key in unjudged
        names.setdefault(key, state["resource_name"])
        out.append(seen_as(key, "unknown" if unknown else "clean", read=not unknown, detail=text))
    return out, complete


def _where(entry: dict[str, Any], snap: dict[str, Any] | None = None) -> str:
    """The account and region in words. An account that never answered has no digits."""
    last4 = str(entry.get("account_last4") or "")
    who = f"account ...{last4}" if last4.isdigit() else f"connection {entry.get('connection')}"
    cloud = cloud_of(snap) if snap else "aws"
    if cloud != "aws":  # one part holds all their regions, so the cloud is said instead
        return f"{NAMES.get(cloud, cloud)}, {who}"
    return f"{who}, {entry.get('region')}"


_PUBLIC_KINDS: Final = {
    "RDS_PUBLICLY_ACCESSIBLE": "db instance",
    "S3_PUBLIC_ACCESS_NOT_BLOCKED": "bucket",
    "EBS_SNAPSHOT_PUBLIC": "disk copy",
}


def _public_data(
    snap: dict[str, Any],
    part: str,
    where: str,
    store: WatchStore,
    said: list[WatchObservation],
    *,
    with_rules: bool,
    notes: list[str],
) -> list[WatchObservation]:
    """Data that everyone can reach is sent in the same round.

    Without a rules file: all of it. With one, the file says what is watched, and in addition
    data that *becomes* public after the first round is sent; what was public from the start is
    shown as a note. ``said`` are the observations of this round: a resource that a rule or
    finding alerts about already gets no second message.
    """
    coverage = snap.get("coverage") or {}
    told = {o.resource_key for o in said if o.status == "alert"}
    listed = {(o.rule_id, o.resource_key) for o in said}
    open_now = {(s["rule_id"], s["resource_key"]): s for s in store.open_states(part)}
    records = {str(r.get("key")): r for r in snap.get("resources") or []}
    before = store.latest_snapshot(str(snap.get("account_hash")), str(snap.get("region")))
    earlier = {str(r.get("key")): r for r in (before or {}).get("resources") or []}
    out: list[WatchObservation] = []
    for rule_id in sorted(PUBLIC_DATA):
        check = BY_ID[rule_id]
        if all(coverage.get(r) == "not_asked" for r in check.reads):
            continue
        complete = all(coverage.get(r) == "complete" for r in check.reads)
        found: set[str] = set()
        unknown: set[str] = set()
        for key, rec in records.items():
            if (rec.get("service"), rec.get("resource_type")) != check.target or not check.bad:
                continue
            if any((rec.get("attributes") or {}).get(f) is None for f in check.fields):
                unknown.add(key)
            elif check.bad(rec, {}):
                found.add(key)
        keys = found | {key for rule, key in open_now if rule == rule_id}
        for key in sorted(keys):
            if (rule_id, key) in listed or (key in told and (rule_id, key) not in open_now):
                continue
            bad = key in found
            if bad and with_rules and (rule_id, key) not in open_now:
                old = earlier.get(key)
                if before is None or (old is not None and check.bad and check.bad(old, {}) is True):
                    if before is None:
                        label = _PUBLIC_KINDS[rule_id]
                        notes.append(f"already public: {label} (...{key[-4:]}) ({where})")
                    continue
            clear = not bad and complete and key not in unknown
            state = open_now.get((rule_id, key), {})
            name = str((records.get(key) or {}).get("name") or state.get("resource_name") or "")
            out.append(
                WatchObservation(
                    rule_id=rule_id,
                    resource_key=key,
                    resource_type=_PUBLIC_KINDS[rule_id],
                    status="alert" if bad else "clean" if clear else "unknown",
                    read_complete=bad or clear,
                    resource_name=name or key.split(":")[-1],
                    detail=f"{check.title}. {check.what_to_do} ({where})",
                    part=part,
                )
            )
    return out


def _public_other(
    snap: dict[str, Any],
    part: str,
    where: str,
    store: WatchStore,
    said: list[WatchObservation],
    notes: list[str],
) -> list[WatchObservation]:
    """The same as ``_public_data`` with a rules file, for Azure and Google Cloud.

    Their scan judged the snapshot already: its findings say what everyone can reach.
    """
    cloud = cloud_of(snap)
    module = {"azure": azure_checks, "gcp": gcp_checks}[cloud]
    coverage = snap.get("coverage") or {}
    told = {o.resource_key for o in said if o.status == "alert"}
    listed = {(o.rule_id, o.resource_key) for o in said}
    open_now = {(s["rule_id"], s["resource_key"]): s for s in store.open_states(part)}
    names = {str(r.get("key")): str(r.get("name") or "") for r in snap.get("resources") or []}
    before = store.latest_snapshot(str(snap.get("account_hash")), str(snap.get("region")))
    earlier = {(f["rule"], f["resource_key"]) for f in (before or {}).get("findings") or []}
    unjudged = cloud_judges.unjudged(snap)
    out: list[WatchObservation] = []
    for rule_id, what_to_do in sorted(_PUBLIC_OTHER.items()):
        if rule_id not in module.CHECKS:
            continue
        complete = all(coverage.get(r) == "complete" for r in module.CHECKS[rule_id])
        found = {f["resource_key"] for f in snap.get("findings") or [] if f.get("rule") == rule_id}
        for key in sorted(found | {key for rule, key in open_now if rule == rule_id}):
            if (rule_id, key) in listed or (key in told and (rule_id, key) not in open_now):
                continue
            bad = key in found
            kind = _kind_of(key, "resource")
            if bad and (rule_id, key) not in open_now:
                if before is None:
                    notes.append(f"already public: {kind} (...{key[-4:]}) ({where})")
                    continue
                if (rule_id, key) in earlier:
                    continue
            clear = not bad and complete and (key, rule_id) not in unjudged
            state = open_now.get((rule_id, key), {})
            out.append(
                WatchObservation(
                    rule_id=rule_id,
                    resource_key=key,
                    resource_type=kind,
                    status="alert" if bad else "clean" if clear else "unknown",
                    read_complete=bad or clear,
                    resource_name=names.get(key) or state.get("resource_name") or "",
                    detail=f"{problem_title(rule_id)}. {what_to_do} ({where})",
                    part=part,
                )
            )
    return out


def read_parts(
    index_path: Path, rules: list[Rule], now: datetime, store: WatchStore, notes: list[str]
) -> list[Part]:
    """Every account and region of one scan set, with what the rules say there."""
    index, snapshots = load_scan_set(index_path)
    read = {(s["account_hash"], s["region"]): s for s in snapshots}
    parts: list[Part] = []
    for entry in index.get("entries") or []:
        if entry.get("state") == "off":
            continue
        account, region = str(entry.get("account_hash") or ""), str(entry.get("region"))
        key = f"{entry.get('connection') or account}:{region}"
        snap = read.get((account, region))
        where = _where(entry, snap)
        part = Part(key, where, seen=snap is not None)
        parts.append(part)
        if snap is None:
            continue
        for rule in rules:
            observations, complete = _rule_part(rule, snap, key, where, now, store)
            part.observations += observations
            if complete is False:
                part.seen = False
        if cloud_of(snap) == "aws":
            part.observations += _public_data(
                snap, key, where, store, part.observations, with_rules=True, notes=notes
            )
        else:
            part.observations += _public_other(snap, key, where, store, part.observations, notes)
        store.save_snapshot(snap, now=now)
    return parts


def finding_parts(index_path: Path, now: datetime, store: WatchStore) -> list[Part]:
    """Without a rules file: the findings of the scan itself are the problems."""
    index, snapshots = load_scan_set(index_path)
    read = {(s["account_hash"], s["region"]): s for s in snapshots}
    parts: list[Part] = []
    for entry in index.get("entries") or []:
        if entry.get("state") == "off":
            continue
        account, region = str(entry.get("account_hash") or ""), str(entry.get("region"))
        key = f"{entry.get('connection') or account}:{region}"
        snap = read.get((account, region))
        where = _where(entry, snap)
        seen = snap is not None and states_that_count(snap.get("coverage") or {}) == {"complete"}
        part = Part(key, where, seen=seen)
        parts.append(part)
        if snap is None:
            continue
        found = set()
        unjudged = cloud_judges.unjudged(snap)
        for finding in snap.get("findings") or []:
            found.add((finding["rule"], finding["resource_key"]))
            part.observations.append(
                WatchObservation(
                    finding["rule"],
                    finding["resource_key"],
                    _kind_of(finding["resource_key"], "resource"),
                    "alert",
                    read_complete=True,
                    detail=f"({where})",
                    part=key,
                )
            )
        public = _public_data(
            snap, key, where, store, part.observations, with_rules=False, notes=[]
        )
        part.observations += public
        found |= {(o.rule_id, o.resource_key) for o in public}
        for state in store.open_states(key):
            if (state["rule_id"], state["resource_key"]) not in found:
                known = seen and (state["resource_key"], state["rule_id"]) not in unjudged
                part.observations.append(
                    WatchObservation(
                        state["rule_id"],
                        state["resource_key"],
                        _kind_of(state["resource_key"], "resource"),
                        "clean" if known else "unknown",
                        read_complete=known,
                        detail=f"({where})",
                        part=key,
                    )
                )
        store.save_snapshot(snap, now=now)
    return parts


@dataclass(frozen=True)
class RoundResult:
    observations: int
    queued: int
    sent: int
    failed: int
    seen: bool
    shown: tuple[Any, ...]
    problem: str = ""  # why AWS could not be read at all
    notes: tuple[str, ...] = ()  # shown on screen, not sent


def budget_messages(
    store: WatchStore, settings: Settings, now: datetime, channels: list[NotifierChannel]
) -> int:
    """ "forecast over budget" once a month, "one day used more than 20%" once a day."""
    if settings.budget is None:
        return 0
    history = make_history(store.money_rows(only_cost=True))
    result = forecast(history, now, settings.budget)
    budget = q2(settings.budget)
    queued = 0
    if result.get("over_budget"):
        middle = result.get("middle_usd") or result["measured_usd"]
        queued += store.once(
            "forecast_over_budget",
            result["month"],
            "CloudSpartanX: forecast over budget",
            f"This month is heading for ${middle}; the budget is ${budget}. {ESTIMATE_NOTE}",
            now=now,
            channels=channels,
        )
    today = now.astimezone(UTC).date()
    spent = next((d.cost for d in days_of(history, only=today) if d.start.date() == today), None)
    if spent is not None and spent > settings.budget / 5:
        queued += store.once(
            "day_over_20_percent",
            today.isoformat(),
            "CloudSpartanX: one day used more than 20% of the month budget",
            f"Today used ${q2(spent)} of ${budget} so far. {ESTIMATE_NOTE}",
            now=now,
            channels=channels,
        )
    return queued


def run_round(
    *,
    scan: Any,
    rules_path: Path | None,
    data_dir: Path,
    channels: list[NotifierChannel],
    include_names: bool,
    warn_at: float,
    pause: timedelta,
    where: str,
    settings_path: Path | None = None,
) -> RoundResult:
    """``scan(folder)`` reads AWS and writes a scan set into the folder."""
    store = WatchStore(data_dir)
    try:
        # A changed rules file is used in the next round. A broken one fails the round.
        rules = load_rules(rules_path, warn_at=warn_at) if rules_path else None
        settings = load_settings(settings_path)
        notes: list[str] = []
        with tempfile.TemporaryDirectory(prefix="csx-watch-") as folder:
            try:
                index_path = scan(Path(folder))
            except (BotoCoreError, ClientError) as exc:
                # AWS refused the sign-in itself: this round saw nothing at all.
                now = clock.utc_now()
                said = store.note_visibility("scan", where, seen=False, now=now, channels=channels)
                sent, failed = store.flush_outbox(channels, now=now, pause=pause)
                return RoundResult(
                    0, len(said), sent, failed, False, tuple(store.shown), error_code(exc)
                )
            now = clock.utc_now()
            store.note_rules([rule.rule_id for rule in rules or []])
            if rules is None:
                parts = finding_parts(index_path, now, store)
            else:
                parts = read_parts(index_path, rules, now, store, notes)
        queued = 0
        observations = [o for part in parts for o in part.observations]
        queued += len(
            store.process_round(
                observations,
                round_complete=True,
                now=now,
                channels=channels,
                include_names=include_names,
                track_visibility=False,
            )
        )
        queued += len(store.note_visibility("scan", where, seen=True, now=now, channels=channels))
        for part in parts:
            key = hashlib.sha256(part.key.encode()).hexdigest()[:16]
            queued += len(
                store.note_visibility(key, part.label, seen=part.seen, now=now, channels=channels)
            )
        queued += budget_messages(store, settings, now, channels)
        sent, failed = store.flush_outbox(channels, now=now, pause=pause)
        return RoundResult(
            observations=len(observations),
            queued=queued,
            sent=sent,
            failed=failed,
            seen=all(part.seen for part in parts),
            shown=tuple(store.shown),
            notes=tuple(notes),
        )
    finally:
        store.close()


__all__ = ["RoundResult", "run_round"]
