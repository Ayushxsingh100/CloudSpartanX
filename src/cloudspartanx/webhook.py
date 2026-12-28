"""Signed HTTPS webhook sender with SSRF protection (Phase 12F).

- HMAC-SHA256 over ``{timestamp}.{event_id}.{body}``; secret comes from env only.
- HTTPS only.
- Refuses private, loopback, link-local, multicast, reserved, and cloud metadata IPs.
- Never follows redirects.
- Backoff schedule for at most 5 tries.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import socket
import urllib.parse
from typing import Final

MAX_ATTEMPTS: Final = 5
BACKOFF_SECONDS: Final[tuple[int, ...]] = (1, 5, 15, 60, 300)
METADATA_IPS: Final[frozenset[str]] = frozenset({"169.254.169.254", "fd00:ec2::254"})


class WebhookRefusedError(ValueError):
    """Raised when a webhook destination violates HTTPS/SSRF safety rules."""


def sign_webhook_payload(secret: bytes, timestamp: str, event_id: str, body: bytes) -> str:
    """Return hex HMAC-SHA256 signature over ``timestamp.event_id.body``."""
    if not secret:
        raise ValueError("webhook signing secret must not be empty")
    msg = timestamp.encode("utf-8") + b"." + event_id.encode("utf-8") + b"." + body
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def is_forbidden_ip(ip_str: str) -> bool:
    if ip_str in METADATA_IPS:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_webhook_url(url: str, *, resolved_ips: list[str] | None = None) -> list[str]:
    """Validate that ``url`` is HTTPS and resolves ONLY to public routable IPs."""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme != "https":
        raise WebhookRefusedError("webhook URL must use https://")
    host = parsed.hostname
    if not host:
        raise WebhookRefusedError("webhook URL must include a hostname")

    # Reject IP literals directly if forbidden.
    try:
        ipaddress.ip_address(host)
        if is_forbidden_ip(host):
            raise WebhookRefusedError(f"forbidden webhook IP address: {host}")
        return [host]
    except ValueError:
        pass

    ips = resolved_ips
    if ips is None:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        ips = sorted({str(info[4][0]) for info in infos})
    if not ips:
        raise WebhookRefusedError(f"webhook host resolved to no addresses: {host}")
    for ip_str in ips:
        if is_forbidden_ip(ip_str):
            raise WebhookRefusedError(f"webhook host resolved to forbidden IP: {ip_str}")
    return ips
