"""Authentication (csx_ API tokens + Supabase JWKS JWT) and project RBAC."""

from __future__ import annotations

import hashlib
import re
import secrets
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import jwt
from jwt import PyJWKClient

from cloudspartanx_api.config import TOKEN_MAX_DAYS, TOKEN_PREFIX, Settings

ROLE_RANK: Final[dict[str, int]] = {"viewer": 1, "approver": 2, "owner": 3}
# Who may do what. The same table is in the database (csx_right_roles), and a test compares them.
# The first three roles keep exactly the rights they had.
_ALL: Final = ("owner", "approver", "viewer", "analyst", "engineer", "auditor", "automation")
RIGHTS: Final[dict[str, frozenset[str]]] = {
    "read": frozenset(_ALL),
    "audit": frozenset({"owner", "approver", "auditor"}),
    "write_ops": frozenset({"owner", "approver", "engineer", "automation"}),
    "triage": frozenset({"owner", "approver", "analyst"}),
    "rules_write": frozenset({"owner", "approver", "analyst"}),
    "rules_switch": frozenset({"owner", "approver"}),
    "decide": frozenset({"owner", "approver"}),
    "admin": frozenset({"owner"}),
}
# The name shown when a person has several roles.
ROLE_ORDER: Final = (
    "owner",
    "approver",
    "engineer",
    "analyst",
    "auditor",
    "automation",
    "viewer",
)


def top_role(roles: Iterable[str]) -> str | None:
    held = set(roles)
    return next((role for role in ROLE_ORDER if role in held), None)


ALLOWED_JWT_ALGS: Final = ("ES256", "RS256")
_JWKS_CACHE_SECONDS: Final = 300


@dataclass(frozen=True)
class Principal:
    user_id: str
    token_id: str | None = None
    scoped_project_id: str | None = None
    read_only: bool = False
    auth_kind: str = "token"  # "token" | "jwt"

    @property
    def limited(self) -> bool:
        """A token for one project or for reading only cannot manage the account."""
        return self.read_only or self.scoped_project_id is not None


def generate_api_token() -> tuple[str, str]:
    """Return (plain_token_shown_once, sha256_hex_digest)."""
    plain = TOKEN_PREFIX + secrets.token_hex(32)
    return plain, hash_token(plain)


def hash_token(plain_token: str) -> str:
    return hashlib.sha256(plain_token.encode("utf-8")).hexdigest()


def clamp_token_expiry(days: int) -> datetime:
    if days < 1 or days > TOKEN_MAX_DAYS:
        raise ValueError(f"token expiry must be between 1 and {TOKEN_MAX_DAYS} days")
    return datetime.now(UTC) + timedelta(days=days)


def role_allows(role: str | None, required: str) -> bool:
    if role is None:
        return False
    return ROLE_RANK.get(role, 0) >= ROLE_RANK.get(required, 999)


def can_perform(
    principal: Principal,
    member_role: str | Iterable[str] | None,
    *,
    action: str,
    project_id: str,
) -> bool:
    """Enforce RBAC matrix and token scoping on the server. Several roles add up."""
    if principal.scoped_project_id is not None and principal.scoped_project_id != project_id:
        return False
    if principal.read_only and action not in ("read", "audit"):
        return False
    roles = {member_role} if isinstance(member_role, str) else set(member_role or ())
    return bool(roles & RIGHTS.get(action, frozenset()))


class _JWKSCache:
    def __init__(self) -> None:
        self._url = ""
        self._client: PyJWKClient | None = None
        self._loaded_at = 0.0

    def get_key(self, url: str, token: str) -> Any:
        if not url.lower().startswith("https://"):
            raise jwt.InvalidTokenError("JWKS URL must use https://")
        now = time.monotonic()
        if (
            self._client is None
            or self._url != url
            or (now - self._loaded_at) > _JWKS_CACHE_SECONDS
        ):
            self._url = url
            self._client = PyJWKClient(url, cache_keys=True)
            self._loaded_at = now
        return self._client.get_signing_key_from_jwt(token).key


_JWKS = _JWKSCache()


def verify_supabase_jwt(
    token: str, settings: Settings, *, jwks_key: Any | None = None
) -> dict[str, Any]:
    """Verify a Supabase JWT strictly: ES256/RS256 only, configured JWKS/issuer/audience."""
    if (
        not (settings.supabase_jwks_url or jwks_key)
        or not settings.supabase_issuer
        or not settings.supabase_audience
    ):
        raise jwt.InvalidTokenError("JWT sign-in is not configured")
    header = jwt.get_unverified_header(token)
    alg = header.get("alg")
    if alg not in ALLOWED_JWT_ALGS:
        raise jwt.InvalidTokenError(f"disallowed JWT algorithm: {alg}")
    key = jwks_key if jwks_key is not None else _JWKS.get_key(settings.supabase_jwks_url, token)
    return dict(
        jwt.decode(
            token,
            key,
            algorithms=list(ALLOWED_JWT_ALGS),
            issuer=settings.supabase_issuer,
            audience=settings.supabase_audience,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    )


@dataclass(frozen=True)
class Provider:
    """One OpenID Connect provider from the settings."""

    name: str
    issuer: str
    audience: str
    jwks_url: str
    groups_claim: str = "groups"


_RESERVED_NAMES: Final = frozenset({"local", "supabase", "automation"})


def read_providers(raw: object) -> tuple[Provider, ...]:
    """Check the list of providers. A mistake stops the start."""
    if not isinstance(raw, list):
        raise ValueError("CSX_OIDC_PROVIDERS must hold a list of providers")
    out: list[Provider] = []
    for item in raw:
        if not isinstance(item, Mapping) or set(item) - set(Provider.__dataclass_fields__):
            raise ValueError("a provider has name, issuer, audience, jwks_url and groups_claim")
        try:
            provider = Provider(**{k: str(v) for k, v in item.items()})
        except TypeError as exc:
            raise ValueError("a provider needs name, issuer, audience and jwks_url") from exc
        url = provider.jwks_url.lower()
        local = url.startswith(("http://127.0.0.1:", "http://localhost:"))
        if not url.startswith("https://") and not local:
            raise ValueError("jwks_url must use https://")
        if not re.fullmatch(r"[a-z][a-z0-9-]{1,30}", provider.name):
            raise ValueError("a provider name is 2 to 31 small letters, digits or hyphens")
        if provider.name in _RESERVED_NAMES or not provider.issuer or not provider.audience:
            raise ValueError("this provider name is reserved, or issuer or audience is empty")
        out.append(provider)
    names, issuers = {p.name for p in out}, {p.issuer for p in out}
    if len(names) != len(out) or len(issuers) != len(out):
        raise ValueError("two providers have the same name or issuer")
    return tuple(out)


_CLIENTS: dict[str, PyJWKClient] = {}
_JWKS_COOLDOWN_SECONDS = 2


def verify_oidc(
    token: str, providers: tuple[Provider, ...]
) -> tuple[Provider, dict[str, Any]] | None:
    """(provider, claims) of a token of one of the providers, or None for an unknown issuer.

    Only ES256 and RS256. The key is taken from the list of the provider whose issuer the token
    names, and a key that is not there yet is fetched again.
    """
    header = jwt.get_unverified_header(token)
    issuer = jwt.decode(token, options={"verify_signature": False}).get("iss")
    provider = next((p for p in providers if p.issuer == issuer), None)
    if provider is None:
        return None
    if header.get("alg") not in ALLOWED_JWT_ALGS:
        raise jwt.InvalidTokenError("disallowed JWT algorithm")
    client = _CLIENTS.get(provider.jwks_url)
    if client is None:
        # An unknown key makes it ask the provider again, at most once in this many seconds, so
        # that tokens with made-up key names cannot be used to flood the provider.
        client = PyJWKClient(
            provider.jwks_url,
            cache_keys=False,
            lifespan=_JWKS_CACHE_SECONDS,
            cooldown_duration=_JWKS_COOLDOWN_SECONDS,
        )
        _CLIENTS[provider.jwks_url] = client
    claims = jwt.decode(
        token,
        client.get_signing_key_from_jwt(token).key,
        algorithms=list(ALLOWED_JWT_ALGS),
        issuer=provider.issuer,
        audience=provider.audience,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
    return provider, dict(claims)
