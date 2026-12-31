"""Phase 18 extra guard helpers: starter rules, DST-safe night/weekend checks, hour warning."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Final
from zoneinfo import ZoneInfo

from cloudspartanx.guard_rules import add_to_rules_file, prepare_rule
from cloudspartanx.watcher import DEFAULT_WARNING_RATIO

# Ready rules. None of them is on: they run only when a person saves them and gives the file to
# ``guard check`` or ``watch``. ``zone`` says that the person must name a time zone.
STARTER_RULES: Final[tuple[dict[str, Any], ...]] = (
    {
        "id": "starter-ssh-public",
        "title": "No SSH open to the internet",
        "enabled": False,
        "template": "no_open_port",
        "params": {"port": 22},
    },
    {
        "id": "starter-s3-public",
        "title": "No bucket without its public access block",
        "enabled": False,
        "template": "s3_block_public",
        "params": {},
    },
    {
        "id": "starter-db-public",
        "title": "No public database",
        "enabled": False,
        "template": "no_public_rds",
        "params": {},
    },
    {
        "id": "starter-idle-hours",
        "title": "No server outside production running over 12 hours",
        "enabled": False,
        "template": "max_hours",
        "params": {"hours": 12, "non_production": True},
    },
    {
        "id": "starter-missing-owner",
        "title": "Every server has an Owner tag",
        "enabled": False,
        "template": "missing_tag",
        "params": {"resource": "aws.ec2", "tag": "Owner"},
    },
    {
        "id": "starter-weekend-running",
        "title": "No server outside production running on weekends",
        "enabled": False,
        "template": "runs_on_weekends",
        "params": {"non_production": True},
        "zone": True,
    },
)


def save_starter_rules(path: Path, zone: str) -> int:
    """Write the six rules into a rules file. Each one is built and proven first."""
    count = 0
    for starter in STARTER_RULES:
        params = dict(starter["params"])
        if starter.get("zone"):
            params["timezone"] = zone
        rule = prepare_rule(str(starter["template"]), params)
        count = add_to_rules_file(path, str(starter["title"]), rule, "Medium")
    return count


def evaluate_hour_limit(
    running_hours: float | None,
    max_hours: float,
    *,
    warning_ratio: float = DEFAULT_WARNING_RATIO,
) -> str:
    """Return ``alert``, ``warning``, ``clean``, or ``unknown`` for a numeric hour rule."""
    if running_hours is None or max_hours <= 0:
        return "unknown"
    if running_hours >= max_hours:
        return "alert"
    if running_hours >= max_hours * warning_ratio:
        return "warning"
    return "clean"


def is_night_or_weekend(
    ts_utc: datetime,
    *,
    tz_name: str | None,
    kind: str,  # "night" | "weekend"
    night_start_hour: int = 22,
    night_end_hour: int = 6,
) -> str:
    """DST-safe check returning ``alert``, ``clean``, or ``needs_timezone``."""
    if not tz_name:
        return "needs_timezone"
    local = ts_utc.astimezone(ZoneInfo(tz_name))
    if kind == "weekend":
        return "alert" if local.weekday() >= 5 else "clean"
    if kind == "night":
        hour = local.hour
        in_night = hour >= night_start_hour or hour < night_end_hour
        return "alert" if in_night else "clean"
    return "unknown"


def check_expiry_tag(value: str | None, *, now: datetime) -> str:
    """Check ``ExpiresOn`` ISO date tag: ``alert`` if expired/unreadable, ``clean`` otherwise."""
    if not value or not value.strip():
        return "clean"
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return "alert"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=now.tzinfo)
    return "alert" if dt < now else "clean"


def free_tier_question() -> str:
    """Free-tier rules always ask a question because eligibility depends on account age."""
    return "How old is this AWS account? Free tier eligibility depends on the account start date."
