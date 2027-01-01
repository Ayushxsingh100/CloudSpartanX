"""Centralized settings and safety limits for CloudSpartanX API and worker."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

# --- Retention & safety limits (single source of truth) ---
MAX_REQUEST_BYTES: Final = 1_048_576  # 1 MB
MAX_SNAPSHOT_BYTES: Final = 8 * 1_048_576  # a snapshot of a large account
MAX_JOB_FILES: Final = 200
MAX_JOB_TOTAL_BYTES: Final = 1_048_576  # 1 MB
JOB_INPUT_TTL_SECONDS: Final = 3600  # 1 hour
JOB_CLEANUP_INTERVAL_SECONDS: Final = 600  # 10 minutes
JOB_TIMEOUT_SECONDS: Final = 120
JOB_LEASE_SECONDS: Final = max(2, int(os.environ.get("CSX_JOB_LEASE_SECONDS", "60")))
# How often a job may be taken back from a worker that stopped in the middle of it.
JOB_MAX_LOST: Final = 20
JOB_MAX_ATTEMPTS: Final = 3
# A larger body is read only after the token was looked at.
EARLY_TOKEN_BYTES: Final = 65_536

# An export with more rows than this is noted as misuse to look at.
LARGE_EXPORT_ROWS: Final = 10_000

TOKEN_PREFIX: Final = "csx_"
TOKEN_MAX_DAYS: Final = 90
IDEMPOTENCY_TTL_SECONDS: Final = 86_400  # 24 hours
DEFAULT_PAGE_LIMIT: Final = 25
MAX_PAGE_LIMIT: Final = 100

# Rate limits (per window in PostgreSQL)
RATE_LIMIT_WINDOW_SECONDS: Final = 60
RATE_LIMIT_PER_TOKEN: Final = 120
RATE_LIMIT_PER_IP: Final = 60
# Requests with no token at all guess nothing. They have their own count, so that they cannot use up
# the count of wrong tokens, and a page with many routes can be asked without a token.
RATE_LIMIT_NO_TOKEN_PER_IP: Final = 600


def approval_days() -> int:
    """How long an approval counts (``CSX_APPROVAL_DAYS``, 1 to 30, normally 7)."""
    raw = os.environ.get("CSX_APPROVAL_DAYS", "").strip() or "7"
    if not raw.isdigit() or not 1 <= int(raw) <= 30:
        raise ValueError("CSX_APPROVAL_DAYS must be a number from 1 to 30")
    return int(raw)


def _oidc_from_env() -> tuple[Any, ...]:
    """The providers of the file that CSX_OIDC_PROVIDERS names."""
    path = os.environ.get("CSX_OIDC_PROVIDERS", "").strip()
    if not path:
        return ()
    from cloudspartanx_api.auth import read_providers

    return read_providers(json.loads(Path(path).read_text(encoding="utf-8")))


@dataclass(frozen=True)
class Settings:
    database_url: str
    cors_origins: tuple[str, ...] = ()
    supabase_jwks_url: str = ""
    supabase_issuer: str = ""
    supabase_audience: str = ""
    oidc: tuple[Any, ...] = ()  # auth.Provider

    @classmethod
    def from_env(cls) -> Settings:
        db_url = os.environ.get("CSX_DATABASE_URL", "").strip()
        raw_origins = os.environ.get("CSX_CORS_ORIGINS", "").strip()
        approval_days()  # a wrong setting stops the start, not the first approval
        origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip() and o.strip() != "*")
        jwks_url = os.environ.get("CSX_SUPABASE_JWKS_URL", "").strip()
        if jwks_url and not jwks_url.lower().startswith("https://"):
            raise ValueError("CSX_SUPABASE_JWKS_URL must use https://")
        return cls(
            database_url=db_url,
            cors_origins=origins,
            supabase_jwks_url=jwks_url,
            supabase_issuer=os.environ.get("CSX_SUPABASE_ISSUER", "").strip(),
            supabase_audience=os.environ.get("CSX_SUPABASE_AUDIENCE", "").strip(),
            oidc=_oidc_from_env(),
        )
