"""Authentication (csx_ API tokens + Supabase JWKS JWT) and project RBAC."""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import jwt
from jwt import PyJWKClient

from cloudspartanx_api.config import TOKEN_MAX_DAYS, TOKEN_PREFIX, Settings

ROLE_RANK: Final[dict[str, int]] = {"viewer": 1, "approver": 2, "owner": 3}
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
    principal: Principal, member_role: str | None, *, action: str, project_id: str
) -> bool:
    """Enforce RBAC matrix and token scoping on the server."""
    if principal.scoped_project_id is not None and principal.scoped_project_id != project_id:
        return False
    if action == "read":
        return role_allows(member_role, "viewer")
    if action == "audit":
        return role_allows(member_role, "approver")
    if action == "write_ops":
        if principal.read_only:
            return False
        return role_allows(member_role, "approver")
    if action == "admin":
        if principal.read_only:
            return False
        return role_allows(member_role, "owner")
    return False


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
