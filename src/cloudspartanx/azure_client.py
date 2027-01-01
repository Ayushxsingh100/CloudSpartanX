"""The one door to Azure (second day, C-02).

It sends ``GET`` and nothing else, only to ``https://management.azure.com``, and only to the paths
listed in ``READS``, for the one subscription it was made for. Every address is looked at before it
is sent, also the address of a next page. A redirect is never followed. No listed path returns a
key or a secret.

For trying without Azure, ``simulate`` names a server on this computer. The address is checked as
if it were Azure and only then sent there. A real token is never given to such a server by the
commands.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import quote, urlsplit, urlunsplit

HOST: Final = "management.azure.com"
TOKEN_SCOPE: Final = f"https://{HOST}/.default"
_MAX_BYTES: Final = 20 * 1024 * 1024
_MAX_PAGES: Final = 1000
_TIMEOUT: Final = 30
_TRIES: Final = 8
_LONGEST_WAIT: Final = 300


@dataclass(frozen=True)
class Read:
    path: str  # after /subscriptions/{subscription}
    version: str
    right: str  # the one action of Azure that allows it


def _provider(namespace: str, kind: str, version: str) -> Read:
    return Read(f"/providers/{namespace}/{kind}", version, f"{namespace}/{kind}/read")


def _under(namespace: str, kind: str, child: str, version: str) -> Read:
    path = f"/resourceGroups/{{group}}/providers/{namespace}/{kind}/{{server}}/{child}"
    return Read(path, version, f"{namespace}/{kind}/{child}/read")


READS: Final[dict[str, Read]] = {
    "network:virtual_networks": _provider("Microsoft.Network", "virtualNetworks", "2026-05-01"),
    "network:security_groups": _provider(
        "Microsoft.Network", "networkSecurityGroups", "2026-05-01"
    ),
    "network:interfaces": _provider("Microsoft.Network", "networkInterfaces", "2026-05-01"),
    "network:public_addresses": _provider("Microsoft.Network", "publicIPAddresses", "2026-05-01"),
    "compute:virtual_machines": _provider("Microsoft.Compute", "virtualMachines", "2026-04-01"),
    "compute:disks": _provider("Microsoft.Compute", "disks", "2026-03-02"),
    "storage:accounts": _provider("Microsoft.Storage", "storageAccounts", "2026-09-01"),
    "sql:servers": _provider("Microsoft.Sql", "servers", "2025-01-01"),
    "sql:firewall_rules": _under("Microsoft.Sql", "servers", "firewallRules", "2025-01-01"),
    "postgresql:servers": _provider("Microsoft.DBforPostgreSQL", "flexibleServers", "2025-08-01"),
    "postgresql:firewall_rules": _under(
        "Microsoft.DBforPostgreSQL", "flexibleServers", "firewallRules", "2025-08-01"
    ),
    "authorization:role_assignments": _provider(
        "Microsoft.Authorization", "roleAssignments", "2022-04-01"
    ),
}
# One part of a path: a name of Azure. No slash, no dots alone, nothing written with %.
_NAME: Final = r"(?!\.{1,2}(?:/|$))[A-Za-z0-9_.()-]{1,90}"


class AzureRefusedError(Exception):
    """An address or a method that the client never sends."""


class AzureError(Exception):
    """A read that did not work. ``status`` is None when there was no answer."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def subscription_id(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise AzureRefusedError("A subscription is named by its id, a UUID.") from None


def url_of(read: str, subscription: str, **names: str) -> str:
    of = READS[read]
    path = of.path.format(**{k: quote(v, safe="()") for k, v in names.items()})
    return f"https://{HOST}/subscriptions/{subscription}{path}?api-version={of.version}"


def _pattern(read: Read, subscription: str) -> str:
    parts = re.split(r"(\{\w+\})", read.path)
    inner = "".join(_NAME if p.startswith("{") else re.escape(p) for p in parts)
    return f"/subscriptions/{re.escape(subscription)}{inner}"


def check_request(method: str, url: str, subscription: str) -> None:
    """Raise unless this is one of the listed reads of this subscription."""
    parts = urlsplit(url)
    if method != "GET":
        raise AzureRefusedError(f"only GET is sent, not {method[:10]}")
    if parts.scheme != "https" or parts.netloc.lower() not in (HOST, f"{HOST}:443"):
        raise AzureRefusedError("the address is not https://management.azure.com")
    if not any(
        re.fullmatch(_pattern(read, subscription), parts.path, flags=re.I)
        for read in READS.values()
    ):
        raise AzureRefusedError("the path is not in the list of reads")


def _wait_asked(headers: Mapping[str, str]) -> int:
    """The seconds Azure asks to wait. Ten when it does not say a number."""
    for name, value in headers.items():
        if name.lower() == "retry-after" and value.strip().isdigit():
            return int(value)
    return 10


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any) -> None:
        return None


def _local(address: str) -> str:
    parts = urlsplit(address)
    if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise AzureRefusedError("only a server on this computer can stand in for Azure")
    return parts.netloc


def simulated_server() -> str | None:
    """The local server that stands for Azure, when one is named."""
    return os.environ.get("CSX_AZURE_SIMULATE", "").strip() or None


def client_for(subscription: str) -> AzureClient:
    """The client of one subscription: signed in at Azure, or at the server that stands for it."""
    simulate = simulated_server()
    if simulate:  # never the real sign-in for a server that is not Azure
        return AzureClient(subscription, token=lambda: "simulated", simulate=simulate)
    subscription_id(subscription)
    try:
        from azure.identity import DefaultAzureCredential
    except ImportError:
        raise AzureError(
            "azure-identity is not installed. Next: pip install -e '.[azure]'"
        ) from None
    credential = DefaultAzureCredential()

    def token() -> str:
        try:
            return str(credential.get_token(TOKEN_SCOPE).token)
        except Exception as exc:  # the text of a sign-in error can name people and tenants
            raise AzureError(
                f"the sign-in did not work ({type(exc).__name__}). Next: run `az login`."
            ) from None

    return AzureClient(subscription, token=token)


class AzureClient:
    def __init__(
        self,
        subscription: str,
        *,
        token: Callable[[], str],
        simulate: str | None = None,
    ) -> None:
        self.subscription = subscription_id(subscription)
        self._token = token
        self._simulate = _local(simulate) if simulate else None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        if not simulate:  # the proxy settings of the computer apply to the real Azure
            self._opener = urllib.request.build_opener(_NoRedirect)

    def send(self, method: str, url: str) -> tuple[int, Mapping[str, str], bytes]:
        check_request(method, url, self.subscription)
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
            status, headers, body = exc.code, dict(exc.headers or {}), b""
        except (OSError, http.client.HTTPException) as exc:
            raise AzureError(f"no answer ({type(exc).__name__})") from None
        if len(body) > _MAX_BYTES:
            raise AzureError("the answer is too large", status)
        return status, headers, body

    def page(self, url: str) -> tuple[list[dict[str, Any]], str | None]:
        """One page: its items and the address of the next one."""
        for attempt in range(1, _TRIES + 1):  # the same page again, so none is lost
            status, headers, body = self.send("GET", url)
            wait = _wait_asked(headers)
            if status != 429 or attempt == _TRIES or wait > _LONGEST_WAIT:
                break
            time.sleep(wait)
        if status != 200:
            raise AzureError(f"HTTP {status}", status)
        try:
            data = json.loads(body)
            items = data["value"]
            following = data.get("nextLink")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise AzureError("the answer has an unknown form", status) from None
        if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
            raise AzureError("the answer has an unknown form", status)
        if following is not None and not isinstance(following, str):
            raise AzureError("the address of the next page has an unknown form", status)
        return items, following or None

    def items(self, read: str, query: str = "", **names: str) -> Iterator[dict[str, Any]]:
        """Every item of every page of one read. ``query`` is added to the first address."""
        url: str | None = url_of(read, self.subscription, **names) + query
        seen: set[str] = set()
        while url:
            if url in seen or len(seen) >= _MAX_PAGES:
                raise AzureError("the pages do not come to an end")
            seen.add(url)
            items, url = self.page(url)
            yield from items
