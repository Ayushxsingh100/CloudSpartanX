"""Signing and address check for webhooks (Phase 12F). Nothing sends a webhook yet.

- HMAC-SHA256 over ``{timestamp}.{event_id}.{body}``; secret comes from env only.
- HTTPS only.
- Refuses private, loopback, link-local, multicast, reserved, and cloud metadata IPs.
- The sender that is still to be built must connect to the checked address, never follow
  redirects, and stop after 5 tries.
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


_IPV6_WITH_IPV4_INSIDE: Final = tuple(
    ipaddress.IPv6Network(net)
    for net in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")
)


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
    if isinstance(ip, ipaddress.IPv6Address):
        # An IPv4 address can hide inside an IPv6 one.
        if any(ip in net for net in _IPV6_WITH_IPV4_INSIDE):
            return True
        if ip.ipv4_mapped is not None:
            return is_forbidden_ip(str(ip.ipv4_mapped))
    return bool(
        not ip.is_global
        or ip.is_private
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
        is_literal = True
    except ValueError:
        is_literal = False
    if is_literal:
        if is_forbidden_ip(host):
            raise WebhookRefusedError(f"forbidden webhook IP address: {host}")
        return [host]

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
