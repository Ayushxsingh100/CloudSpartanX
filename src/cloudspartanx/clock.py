"""The one place where commands ask what time it is."""

from __future__ import annotations

import time
from datetime import UTC, datetime


def utc_now() -> datetime:
    """The time now, in UTC."""
    return datetime.now(UTC)


def pause(seconds: float) -> None:
    """Wait. ``watch`` waits only here, so a test can give its own pause."""
    time.sleep(seconds)
