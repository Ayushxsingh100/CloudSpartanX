"""Are the settings of a program right? Says what is missing, wrong or dangerous (second day, B-01).

``admin check-config`` shows it, and each program asks the same at its start. The stage is
``CSX_ENVIRONMENT``: ``dev`` (normal), ``test`` or ``production``. In ``production`` a program
with any finding does not start; in the others it says what it found and goes on.

A message names the setting and the rule. It never holds the value: that may be a secret.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import parse_qs, unquote, urlsplit

_ROLES: Final = {
    "api": "csx_api",
    "worker": "csx_worker",
    "sender": "csx_sender",
    "ai_worker": "csx_ai",
}
PROGRAMS: Final = tuple(_ROLES)
STAGES: Final = ("dev", "test", "production")
_TEST_WORDS: Final = ("test", "example", "changeme", "change-me", "password", "secret", "dummy")
_TEST_HOSTS: Final = (".test", ".example", ".invalid", ".localhost", "example.com", "example.org")
_TLS_MODES: Final = ("require", "verify-ca", "verify-full")
# These accounts may see every row: row level security does not hold them back.
_OWNER_ROLES: Final = ("postgres", "csx_owner", "root", "admin")
_WHOLE_NUMBERS: Final = {
    "api": (
        ("CSX_APPROVAL_DAYS", 1, 30),
        ("CSX_MAX_REQUESTS", 1, 10_000),
        ("CSX_DB_POOL_SIZE", 1, 1_000),
        ("CSX_DB_POOL_WAIT", 1, 600),
        ("CSX_METRICS_PORT", 1, 65_535),
    ),
    "worker": (("CSX_JOB_LEASE_SECONDS", 2, 86_400), ("CSX_METRICS_PORT", 1, 65_535)),
    "sender": (("CSX_METRICS_PORT", 1, 65_535),),
    "ai_worker": (
        ("CSX_AI_LEASE_SECONDS", 1, 86_400),
        ("CSX_AI_TIMEOUT", 1, 600),
        ("CSX_METRICS_PORT", 1, 65_535),
    ),
}


@dataclass(frozen=True, order=True)
class Problem:
    program: str
    level: str  # missing, wrong or dangerous
    setting: str
    why: str

    def __str__(self) -> str:
        return f"{self.program}: {self.level}: {self.setting}: {self.why}"


def stage_of(env: Mapping[str, str]) -> str:
    return env.get("CSX_ENVIRONMENT", "").strip() or "dev"


def _local(host: str) -> bool:
    if host in ("", "localhost") or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified or address.is_link_local


def _test_value(secret: str) -> bool:
    low = secret.lower()
    return len(secret) < 16 or len(set(secret)) < 5 or any(w in low for w in _TEST_WORDS)


def _public(problems: list, setting: str, address: str, *, https: bool = True) -> None:
    """In production an address of others is reached over TLS and is no test or local one."""
    parts = urlsplit(address)
    host = (parts.hostname or "").lower()
    if https and parts.scheme != "https":
        problems.append(("dangerous", setting, "must use https://, so that it is under TLS"))
    if _local(host):
        problems.append(("dangerous", setting, "is an address of this computer itself"))
    elif host.endswith(_TEST_HOSTS):
        problems.append(("dangerous", setting, "is an address for tests"))


def _database(program: str, env: Mapping[str, str], live: bool, out: list) -> None:
    name = "CSX_DATABASE_URL"
    url = env.get(name, "").strip()
    if not url:
        out.append(("missing", name, "set it to the address of the database"))
        return
    try:
        parts = urlsplit(url)
        host, user = (parts.hostname or "").lower(), unquote(parts.username or "")
        password = unquote(parts.password or "")
        _port = parts.port  # a port that is no number is found here
    except ValueError:
        out.append(("wrong", name, "is no address of a database"))
        return
    if parts.scheme not in ("postgresql", "postgres"):
        out.append(("wrong", name, "must start with postgresql://"))
        return
    if not live:
        return
    if _local(host):
        out.append(("dangerous", name, "is a database on this computer itself"))
    if parse_qs(parts.query).get("sslmode", [""])[-1] not in _TLS_MODES:
        out.append(("missing", name, "add ?sslmode=require or verify-full, for TLS"))
    if user in _OWNER_ROLES:
        out.append(("dangerous", name, "uses the owner of the database, not the role of a program"))
    elif program in _ROLES and user != _ROLES[program]:
        out.append(("wrong", name, f"is not the database role of the program {program}"))
    if _test_value(password):
        out.append(("dangerous", name, "the password is short or looks like one of a test"))


def _api(env: Mapping[str, str], live: bool, out: list) -> None:
    origins = [o.strip() for o in env.get("CSX_CORS_ORIGINS", "").split(",") if o.strip()]
    if "*" in origins:
        level = "dangerous" if live else "wrong"
        out.append((level, "CSX_CORS_ORIGINS", "name each website; * is never used"))
    for origin in origins:
        if live and origin != "*":
            _public(out, "CSX_CORS_ORIGINS", origin)
    jwks = env.get("CSX_SUPABASE_JWKS_URL", "").strip()
    if jwks:
        if not jwks.lower().startswith("https://"):
            out.append(("wrong", "CSX_SUPABASE_JWKS_URL", "must use https://"))
        elif live:
            _public(out, "CSX_SUPABASE_JWKS_URL", jwks)
        for name in ("CSX_SUPABASE_ISSUER", "CSX_SUPABASE_AUDIENCE"):
            if not env.get(name, "").strip():
                out.append(("missing", name, "is needed with CSX_SUPABASE_JWKS_URL"))
    path = env.get("CSX_OIDC_PROVIDERS", "").strip()
    if path:
        from cloudspartanx_api.auth import read_providers

        try:
            providers = read_providers(json.loads(Path(path).read_text(encoding="utf-8")))
        except (OSError, ValueError):
            out.append(("wrong", "CSX_OIDC_PROVIDERS", "its file cannot be read as providers"))
        else:
            for provider in providers if live else ():
                _public(out, "CSX_OIDC_PROVIDERS", provider.jwks_url)
    public = env.get("CSX_PUBLIC_URL", "").strip()
    if live and not public:
        why = "set it to the https:// address under which people reach the API, with TLS"
        out.append(("missing", "CSX_PUBLIC_URL", why))
    elif live:
        _public(out, "CSX_PUBLIC_URL", public)


def _sender(env: Mapping[str, str], live: bool, out: list) -> None:
    url, key = env.get("CSX_WEBHOOK_URL", "").strip(), env.get("CSX_WEBHOOK_SECRET", "").strip()
    if url or key:
        if not url:
            out.append(("missing", "CSX_WEBHOOK_URL", "is needed with CSX_WEBHOOK_SECRET"))
        elif urlsplit(url).scheme != "https":
            out.append(("wrong", "CSX_WEBHOOK_URL", "must use https://"))
        elif live:
            _public(out, "CSX_WEBHOOK_URL", url)
        if not key:
            out.append(("missing", "CSX_WEBHOOK_SECRET", "is needed with CSX_WEBHOOK_URL"))
        elif len(key) < 32:
            out.append(("wrong", "CSX_WEBHOOK_SECRET", "needs at least 32 letters"))
        elif live and _test_value(key):
            out.append(("dangerous", "CSX_WEBHOOK_SECRET", "looks like a key of a test"))


def _ai(env: Mapping[str, str], out: list) -> None:
    path = env.get("CSX_AI_SETTINGS", "").strip()
    if path:
        from cloudspartanx_api.ai_config import load_ai_config

        try:
            load_ai_config(env)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            out.append(("wrong", "CSX_AI_SETTINGS", "its file cannot be read as AI settings"))


def check(program: str, env: Mapping[str, str], *, strict_role: bool = True) -> list[Problem]:
    """The findings for one program, always in the same order."""
    stage = stage_of(env)
    out: list[tuple[str, str, str]] = []
    if stage not in STAGES:
        out.append(("wrong", "CSX_ENVIRONMENT", "must be dev, test or production"))
    live = stage == "production"
    _database(program if strict_role else "", env, live, out)
    for name, low, high in _WHOLE_NUMBERS[program]:
        value = env.get(name, "").strip()
        if value and not (value.isdigit() and low <= int(value) <= high):
            out.append(("wrong", name, f"must be a whole number from {low} to {high}"))
    otlp = env.get("CSX_OTLP_ENDPOINT", "").strip()
    if otlp and urlsplit(otlp).scheme not in ("http", "https"):
        out.append(("wrong", "CSX_OTLP_ENDPOINT", "must start with http:// or https://"))
    if live and env.get("CSX_SENDER_ALLOW_LOCAL", "").strip():
        why = "is only for tests: it lets messages go to this computer without TLS"
        out.append(("dangerous", "CSX_SENDER_ALLOW_LOCAL", why))
    if program == "api":
        _api(env, live, out)
    elif program == "sender":
        _sender(env, live, out)
    if program in ("api", "ai_worker"):
        _ai(env, out)
    return sorted({Problem(program, *item) for item in out})


def check_at_start(program: str) -> None:
    """Say what is not right. In production, or with an unknown stage, do not start."""
    problems = check(program, os.environ)
    stage = stage_of(os.environ)
    refuse = stage == "production" or stage not in STAGES
    # Outside production the program goes on, and handles each value where it uses it, as before.
    for problem in problems:
        print(problem, file=sys.stderr)
    if refuse and problems:
        raise SystemExit(f"{program} does not start: {len(problems)} settings are not right.")
