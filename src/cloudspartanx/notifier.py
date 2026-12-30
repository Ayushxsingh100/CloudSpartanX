"""Multi-channel alert notifier with outbox safety, escaping, and secret protection.

Supports Telegram, SMTP (TLS), Slack webhook, and the existing signed HTTPS webhook.
All URLs and tokens come from environment variables only and never appear in logs,
errors, or the SQLite state database.
"""

from __future__ import annotations

import functools
import hashlib
import html
import json
import os
import re
import smtplib
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Final

from cloudspartanx.webhook import sign_webhook_payload, validate_webhook_url

MAX_SEND_TRIES: Final = 5
_CTRL_RE: Final = re.compile(r"[\r\n\x00-\x1f\x7f]+")


def sanitize_header_text(text: str) -> str:
    """Strip CR/LF and control characters so names cannot inject mail headers."""
    return _CTRL_RE.sub(" ", str(text or "")).strip()


def escape_markdown(text: str) -> str:
    """Escape Telegram/Slack markdown control characters."""
    cleaned = sanitize_header_text(text)
    for ch in ("\\", "*", "_", "`", "[", "]", "(", ")", "~", ">", "#", "|"):
        cleaned = cleaned.replace(ch, f"\\{ch}")
    return cleaned


def format_resource_ref(
    resource_type: str,
    resource_id: str,
    *,
    name: str = "",
    include_names: bool = False,
) -> str:
    """Show full resource name only when explicitly enabled; otherwise kind + last 4."""
    last4 = resource_id[-4:] if len(resource_id) >= 4 else resource_id
    if include_names and name:
        return f"{resource_type} {sanitize_header_text(name)} (...{last4})"
    return f"{resource_type} (...{last4})"


def make_message_id(rule_id: str, resource_key: str, state: str, round_ts: str) -> str:
    raw = f"{rule_id}|{resource_key}|{state}|{round_ts}".encode()
    return hashlib.sha256(raw).hexdigest()[:24]


@dataclass(frozen=True)
class AlertMessage:
    message_id: str
    subject: str
    body: str
    channel_payload: dict[str, Any]


class NotifierChannel(ABC):
    name: str

    @abstractmethod
    def send(self, message: AlertMessage) -> None:
        """Send one message or raise an exception that contains NO secrets."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        del req, fp, code, msg, headers, newurl
        raise ValueError("webhook redirects are not allowed")


_LOOPBACK: Final = frozenset({"127.0.0.1", "localhost", "::1"})


def _local(host: str) -> bool:
    """A server on this computer, and the user said that it may be used."""
    return os.environ.get("CSX_NOTIFY_ALLOW_LOCAL", "") == "1" and host in _LOOPBACK


def _opener(url: str) -> Any:
    handlers: list[Any] = [_NoRedirect()]
    if _local(urllib.parse.urlparse(url).hostname or ""):
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _no_secrets(send: Callable[..., None]) -> Callable[..., None]:
    """Only our own sentences leave a channel. A library's text can quote a setting."""

    @functools.wraps(send)
    def safe(self: NotifierChannel, message: AlertMessage) -> None:
        try:
            send(self, message)
        except RuntimeError:
            raise
        except Exception as exc:
            raise RuntimeError(f"{self.name} send failed ({type(exc).__name__})") from None

    return safe


class TelegramChannel(NotifierChannel):
    name = "telegram"

    def __init__(
        self,
        *,
        token_env: str = "CSX_TELEGRAM_BOT_TOKEN",
        chat_id_env: str = "CSX_TELEGRAM_CHAT_ID",
        opener: Any | None = None,
    ) -> None:
        self.token_env = token_env
        self.chat_id_env = chat_id_env
        self._opener = opener

    @_no_secrets
    def send(self, message: AlertMessage) -> None:
        token = os.environ.get(self.token_env, "").strip()
        chat_id = os.environ.get(self.chat_id_env, "").strip()
        if not token or not chat_id:
            raise RuntimeError("telegram credentials missing in environment")
        base = os.environ.get("CSX_TELEGRAM_API_URL", "").strip() or "https://api.telegram.org"
        parsed = urllib.parse.urlparse(base)
        if parsed.scheme != "https" and not _local(parsed.hostname or ""):
            raise RuntimeError("telegram address must use https")
        url = f"{base.rstrip('/')}/bot{token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": f"<b>{html.escape(message.subject)}</b>\n{html.escape(message.body)}",
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        client = self._opener or _opener(url)
        try:
            with client.open(req, timeout=10.0) as resp:
                status = int(getattr(resp, "status", 200))
                if not 200 <= status < 300:
                    raise RuntimeError(f"telegram HTTP {status}")
        except Exception as exc:
            # Never leak bot token from URL or exception details.
            raise RuntimeError(f"telegram send failed ({type(exc).__name__})") from None


class SlackWebhookChannel(NotifierChannel):
    name = "slack"

    def __init__(
        self,
        *,
        url_env: str = "CSX_SLACK_WEBHOOK_URL",
        opener: Any | None = None,
        validate_url: Callable[[str], list[str]] = validate_webhook_url,
    ) -> None:
        self.url_env = url_env
        self._opener = opener
        self._validate_url = validate_url

    @_no_secrets
    def send(self, message: AlertMessage) -> None:
        url = os.environ.get(self.url_env, "").strip()
        if not url:
            raise RuntimeError("slack webhook URL missing in environment")
        if not _local(urllib.parse.urlparse(url).hostname or ""):
            self._validate_url(url)
        text = f"*{escape_markdown(message.subject)}*\n{escape_markdown(message.body)}"
        req = urllib.request.Request(
            url,
            data=json.dumps({"text": text}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        client = self._opener or _opener(url)
        try:
            with client.open(req, timeout=10.0) as resp:
                status = int(getattr(resp, "status", 200))
                if not 200 <= status < 300:
                    raise RuntimeError(f"slack HTTP {status}")
        except Exception as exc:
            raise RuntimeError(f"slack send failed ({type(exc).__name__})") from None


class SignedWebhookChannel(NotifierChannel):
    name = "webhook"

    def __init__(
        self,
        *,
        url_env: str = "CSX_WEBHOOK_URL",
        secret_env: str = "CSX_WEBHOOK_SECRET",
        opener: Any | None = None,
        validate_url: Callable[[str], list[str]] = validate_webhook_url,
    ) -> None:
        self.url_env = url_env
        self.secret_env = secret_env
        self._opener = opener
        self._validate_url = validate_url

    @_no_secrets
    def send(self, message: AlertMessage) -> None:
        url = os.environ.get(self.url_env, "").strip()
        secret = os.environ.get(self.secret_env, "").strip()
        if not url or not secret:
            raise RuntimeError("webhook URL or signing secret missing in environment")
        if not _local(urllib.parse.urlparse(url).hostname or ""):
            self._validate_url(url)
        body = json.dumps(
            {
                "event_id": message.message_id,
                "subject": message.subject,
                "body": message.body,
                "payload": message.channel_payload,
            },
            sort_keys=True,
        ).encode("utf-8")
        ts = str(message.channel_payload.get("timestamp") or "0")
        sig = sign_webhook_payload(secret.encode("utf-8"), ts, message.message_id, body)
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-CSX-Event-Id": message.message_id,
                "X-CSX-Timestamp": ts,
                "X-CSX-Signature": sig,
            },
        )
        client = self._opener or _opener(url)
        try:
            with client.open(req, timeout=10.0) as resp:
                status = int(getattr(resp, "status", 200))
                if not 200 <= status < 300:
                    raise RuntimeError(f"webhook HTTP {status}")
        except Exception as exc:
            raise RuntimeError(f"webhook send failed ({type(exc).__name__})") from None


class SmtpChannel(NotifierChannel):
    name = "smtp"

    def __init__(
        self,
        *,
        host_env: str = "CSX_SMTP_HOST",
        port_env: str = "CSX_SMTP_PORT",
        user_env: str = "CSX_SMTP_USER",
        pass_env: str = "CSX_SMTP_PASS",
        to_env: str = "CSX_SMTP_TO",
        from_env: str = "CSX_SMTP_FROM",
        smtp_factory: Callable[..., Any] = smtplib.SMTP,
    ) -> None:
        self.host_env = host_env
        self.port_env = port_env
        self.user_env = user_env
        self.pass_env = pass_env
        self.to_env = to_env
        self.from_env = from_env
        self._smtp_factory = smtp_factory

    @_no_secrets
    def send(self, message: AlertMessage) -> None:
        host = os.environ.get(self.host_env, "").strip()
        to_addr = os.environ.get(self.to_env, "").strip()
        from_addr = os.environ.get(self.from_env, "").strip() or "cloudspartanx@localhost"
        if not host or not to_addr:
            raise RuntimeError("SMTP host or recipient missing in environment")
        port = int(os.environ.get(self.port_env, "587").strip() or "587")
        user = os.environ.get(self.user_env, "").strip()
        password = os.environ.get(self.pass_env, "").strip()

        msg = EmailMessage()
        msg["Subject"] = sanitize_header_text(message.subject)
        msg["From"] = sanitize_header_text(from_addr)
        msg["To"] = sanitize_header_text(to_addr)
        msg["X-CSX-Message-Id"] = message.message_id
        msg.set_content(message.body)

        try:
            with self._smtp_factory(host, port, timeout=10.0) as client:
                if _local(host):
                    client.ehlo()
                # A mail server on this computer may not offer TLS. Any other one must.
                if not _local(host) or client.has_extn("starttls"):
                    client.starttls()
                if user and password:
                    client.login(user, password)
                client.send_message(msg)
        except Exception as exc:
            raise RuntimeError(f"smtp send failed ({type(exc).__name__})") from None


def default_channels_from_env() -> list[NotifierChannel]:
    channels: list[NotifierChannel] = []
    if os.environ.get("CSX_TELEGRAM_BOT_TOKEN") and os.environ.get("CSX_TELEGRAM_CHAT_ID"):
        channels.append(TelegramChannel())
    if os.environ.get("CSX_SLACK_WEBHOOK_URL"):
        channels.append(SlackWebhookChannel())
    if os.environ.get("CSX_WEBHOOK_URL") and os.environ.get("CSX_WEBHOOK_SECRET"):
        channels.append(SignedWebhookChannel())
    if os.environ.get("CSX_SMTP_HOST") and os.environ.get("CSX_SMTP_TO"):
        channels.append(SmtpChannel())
    return channels
