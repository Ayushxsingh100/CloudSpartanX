"""Stable resource identity and keyed account hashing.

Never stores or returns a full 12-digit AWS account ID. The account hash uses
HMAC-SHA256 with a key from ``CSX_ACCOUNT_HASH_KEY`` or a local key file outside Git.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

# Services that have no AWS region in their stable resource key.
GLOBAL_SERVICES: Final[frozenset[str]] = frozenset({"s3", "iam"})

_ACCOUNT_ID_RE: Final = re.compile(r"^\d{12}$")
_ANY_ACCOUNT_RE: Final = re.compile(r"(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])")
_DEFAULT_KEY_FILE: Final = Path.home() / ".cloudspartanx" / "account_hash.key"


class AccountKeyError(Exception):
    """Raised when the account hash key cannot be read or generated."""


@dataclass(frozen=True)
class AccountRef:
    account_hash: str
    account_last4: str


def load_or_create_hash_key(key_file: Path | None = None) -> bytes:
    """Load the HMAC key from CSX_ACCOUNT_HASH_KEY or a local file outside Git."""
    env_key = os.environ.get("CSX_ACCOUNT_HASH_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    path = key_file or _DEFAULT_KEY_FILE
    if path.is_file():
        raw = path.read_bytes().strip()
        if raw:
            return raw

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        generated = secrets.token_hex(32).encode("ascii")
        path.write_bytes(generated)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        return generated
    except OSError as exc:
        raise AccountKeyError("cannot read or create local account hash key") from exc


def make_account_ref(account_id: str, *, key: bytes | None = None) -> AccountRef:
    """Return a keyed HMAC-SHA256 hash and last 4 digits for a 12-digit AWS account ID."""
    cleaned = str(account_id or "").strip()
    if not _ACCOUNT_ID_RE.fullmatch(cleaned):
        raise ValueError("account_id must be a 12-digit AWS account number")
    secret = key if key is not None else load_or_create_hash_key()
    if not secret:
        raise ValueError("account hash key must not be empty")
    digest = hmac.new(secret, cleaned.encode("ascii"), hashlib.sha256).hexdigest()
    return AccountRef(account_hash=digest, account_last4=cleaned[-4:])


def mask_account_numbers(text: str) -> str:
    """Replace any standalone 12-digit account number with asterisks plus the last 4 digits."""
    return _ANY_ACCOUNT_RE.sub(lambda m: f"********{m.group(0)[-4:]}", text)


# The last part of a UUID also has 12 signs, and it is not an account number.
_HIDE_RE: Final = re.compile(
    r"(?<![0-9A-Za-z])(?<![0-9a-f]{4}-[0-9a-f]{4}-)\d{12}(?![0-9A-Za-z])"
)


def hide_accounts(value: Any, own_hash: str = "") -> Any:
    """Hide every account number in a text, a list or a dict.

    The scanned account keeps its last 4 digits. Another account also gets a short keyed hash, so
    that two names which differ only in the hidden digits stay two different names.
    """

    def _one(match: re.Match[str]) -> str:
        number = match.group(0)
        ref = make_account_ref(number)
        if ref.account_hash == own_hash:
            return f"********{ref.account_last4}"
        return f"********{ref.account_last4}~{ref.account_hash[:8]}"

    if isinstance(value, str):
        return _HIDE_RE.sub(_one, value)
    if isinstance(value, list | tuple):
        return [hide_accounts(v, own_hash) for v in value]
    if isinstance(value, dict):
        return {k: hide_accounts(v, own_hash) for k, v in value.items()}
    return value


def build_resource_key(
    *,
    provider: str = "aws",
    account_hash: str | None,
    region: str | None,
    service: str | None,
    resource_type: str | None,
    aws_id: str | None,
) -> str | None:
    """Build a stable resource key, or return None if any required field is missing.

    Region is omitted for global services (``s3``, ``iam``).
    """
    p = str(provider or "").strip().lower()
    acct = str(account_hash or "").strip().lower()
    svc = str(service or "").strip().lower()
    rtype = str(resource_type or "").strip().lower()
    rid = str(aws_id or "").strip()

    if not p or not acct or not svc or not rtype or not rid:
        return None

    if svc in GLOBAL_SERVICES:
        reg = "global"
    else:
        reg = str(region or "").strip().lower()
        if not reg or reg == "unknown":
            return None

    return f"{p}:{acct}:{reg}:{svc}:{rtype}:{rid}"
