"""The one guard of every read of Azure and of Google Cloud (second day, C-02 and D-01).

A request leaves the computer only when it is a ``GET``, over ``https``, to a listed address and a
listed path, with no word in it that could turn it into something else. Every address is looked at
before it is sent, also the address of a next page. A redirect is never followed.

For trying without a cloud, ``simulate`` names a server on this computer. The address is checked
as if it were the cloud and only then sent there.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import parse_qsl, urlsplit, urlunsplit

_MAX_BYTES: Final = 20 * 1024 * 1024
MAX_PAGES: Final = 1000
_TIMEOUT: Final = 30
_TRIES: Final = 8
_LONGEST_WAIT: Final = 300
# Words of an address that change what a request does, or put a sign-in into the address.
_NEVER: Final = frozenset(
    {"$httpmethod", "_httpmethod", "$method", "_method", "access_token", "oauth_token", "key"}
)


class RefusedError(Exception):
    """An address or a method that no client ever sends."""


class CloudError(Exception):
    """A read that did not work. ``status`` is None when there was no answer."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Allowed:
    """One address that may be read."""

    host: str
    path: str  # a pattern of the whole path
    words: frozenset[str] | None = None  # the only words after "?", or None for any harmless one
    fixed: Mapping[str, str] = field(default_factory=dict)  # words that must say exactly this


@dataclass(frozen=True)
class Cloud:
    name: str
    refused: type[RefusedError]
    failed: type[CloudError]


def check_request(method: str, url: str, allowed: Iterable[Allowed], cloud: Cloud) -> None:
    """Raise unless this is one of the allowed reads."""
    if method != "GET":
        raise cloud.refused(f"only GET is sent, not {method[:10]}")
    if not url.isprintable() or " " in url:
        raise cloud.refused("the address holds signs that no address of a cloud holds")
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.fragment:
        raise cloud.refused("the address is not a plain https address")
    words = parse_qsl(parts.query, keep_blank_values=True)
    names = [name.lower() for name, _ in words]
    if _NEVER.intersection(names):
        raise cloud.refused("the address asks for something other than a read")
    for one in allowed:
        if parts.netloc.lower() not in (one.host, f"{one.host}:443"):
            continue
        if not re.fullmatch(one.path, parts.path, flags=re.I):
            continue
        strange = len(set(names)) != len(names) or not {n for n, _ in words} <= (one.words or set())
        if one.words is not None and strange:
            continue
        if all([v for n, v in words if n == name] == [value] for name, value in one.fixed.items()):
            return
    raise cloud.refused(f"the address is not in the list of reads of {cloud.name}")


def wait_asked(headers: Mapping[str, str]) -> int:
    """The seconds the cloud asks to wait. Ten when it does not say a number."""
    for name, value in headers.items():
        if name.lower() == "retry-after" and value.strip().isdigit():
            return int(value)
    return 10


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any) -> None:
        return None


class GuardedClient:
    """Sends reads of one cloud. A subclass says which addresses are reads."""

    cloud: Cloud

    def __init__(self, *, token: Callable[[], str], simulate: str | None = None) -> None:
        self._token = token
        self._simulate = None
        # The proxy settings of the computer apply to the real cloud, never to the local server.
        self._opener = urllib.request.build_opener(_NoRedirect)
        if simulate:
            parts = urlsplit(simulate)
            if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
                raise self.cloud.refused(
                    f"only a server on this computer can stand in for {self.cloud.name}"
                )
            self._simulate = parts.netloc
            self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def check(self, method: str, url: str) -> None:
        raise NotImplementedError

    def send(self, method: str, url: str) -> tuple[int, Mapping[str, str], bytes]:
        self.check(method, url)
        target = url
        if self._simulate:
            parts = urlsplit(url)
            target = urlunsplit(("http", self._simulate, parts.path, parts.query, ""))
        request = urllib.request.Request(
            target, method="GET", headers={"Authorization": f"Bearer {self._token()}"}
        )
        try:
            with self._opener.open(request, timeout=_TIMEOUT) as answer:
                body = answer.read(_MAX_BYTES + 1)
                status, headers = answer.status, dict(answer.headers)
        except urllib.error.HTTPError as exc:
            status, headers = exc.code, dict(exc.headers or {})
            try:  # why it was refused, for example a service that is switched off
                body = exc.read(_MAX_BYTES)
            except (OSError, http.client.HTTPException):
                body = b""
        except (OSError, http.client.HTTPException) as exc:
            raise self.cloud.failed(f"no answer ({type(exc).__name__})") from None
        if len(body) > _MAX_BYTES:
            raise self.cloud.failed("the answer is too large", status)
        return status, headers, body

    def fetch(self, url: str) -> tuple[int, Mapping[str, str], bytes]:
        """One read. When the cloud asks to wait, the same page is asked again."""
        for attempt in range(1, _TRIES + 1):  # the same page again, so none is lost
            status, headers, body = self.send("GET", url)
            wait = wait_asked(headers)
            if status != 429 or attempt == _TRIES or wait > _LONGEST_WAIT:
                break
            time.sleep(wait)
        return status, headers, body

    def unknown_form(self, status: int) -> CloudError:
        return self.cloud.failed("the answer has an unknown form", status)

    def read_json(self, status: int, body: bytes) -> Any:
        if status != 200:
            raise self.cloud.failed(f"HTTP {status}", status)
        try:
            return json.loads(body)
        except (ValueError, RecursionError):
            raise self.unknown_form(status) from None
