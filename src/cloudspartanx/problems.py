"""One set of words for each problem, whatever the cloud calls it (second day, E-02).

Standard library only.
"""

from __future__ import annotations

from typing import Final

_STORAGE: Final = "Storage is not closed to the public"
_DATABASE: Final = "Database open to the internet"

TITLES: Final[dict[str, str]] = {
    "SSH_OPEN_TO_INTERNET": "SSH open to the internet",
    "RDP_OPEN_TO_INTERNET": "Remote desktop open to the internet",
    "DATABASE_PORT_OPEN_TO_INTERNET": "Database port open to the internet",
    "PORT_OPEN_TO_INTERNET": "Port open to the internet",
    "S3_PUBLIC_ACCESS_NOT_BLOCKED": _STORAGE,
    "STORAGE_PUBLIC_ACCESS_ALLOWED": _STORAGE,
    "BUCKET_OPEN_TO_EVERYBODY": _STORAGE,
    "RDS_PUBLICLY_ACCESSIBLE": _DATABASE,
    "DATABASE_OPEN_TO_INTERNET": _DATABASE,
    "DATABASE_OPEN_TO_ALL_OF_AZURE": "Database open to every Azure customer",
    "DATABASE_WITHOUT_TLS": "Database takes connections without TLS",
    "STORAGE_WITHOUT_HTTPS": "Storage takes requests without HTTPS",
    "DISK_WITHOUT_OWN_KEY": "Disk without a key of your own",
    "EBS_VOLUME_UNENCRYPTED": "Disk not encrypted",
    "RDS_STORAGE_UNENCRYPTED": "Database not encrypted",
    "RDS_NO_BACKUPS": "Database without backups",
    "RDS_NO_DELETION_PROTECTION": "Database can be deleted without a second step",
    "OWNER_FOR_OUTSIDERS": "Outside people hold full control",
    "DEFAULT_ACCOUNT_WIDE_RIGHTS": "A default account holds wide rights",
    "IAM_FULL_ADMIN": "A policy allows everything",
}


def title(rule: str) -> str:
    """What a person reads. A rule without words of its own is said as its name."""
    if rule.startswith("GUARD_RULE:"):
        return "Guard rule broken"
    return TITLES.get(rule) or rule.replace("_", " ").capitalize()


def cloud_of_key(resource_key: str) -> str:
    word = str(resource_key).split(":", 1)[0]
    return word if word in ("azure", "gcp") else "aws"
