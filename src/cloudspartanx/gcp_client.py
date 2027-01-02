"""The one door to Google Cloud (second day, D-01).

It goes through the same guard as Azure: ``GET`` and nothing else, only to the addresses and paths
listed in ``READS``, for the one project it was made for. No listed path returns a key or a secret.

Google gives the rights of a project in two ways. ``projects.getIamPolicy`` is a ``POST``, so it is
not used. ``searchAllIamPolicies`` of Cloud Asset is a ``GET`` and is used instead.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, urlencode

from cloudspartanx import cloud_guard

TOKEN_SCOPE: Final = "https://www.googleapis.com/auth/cloud-platform"


@dataclass(frozen=True)
class Read:
    service: str  # the first part of the address, for example "compute"
    path: str
    right: str  # the one permission of Google that allows it
    words: tuple[str, ...] = ("pageToken", "maxResults", "returnPartialSuccess")
    fixed: tuple[tuple[str, str], ...] = ()  # words that are always sent

    @property
    def host(self) -> str:
        return f"{self.service}.googleapis.com"


# One zone that does not answer must not take the others with it: it is named in the answer.
_SOME: Final = (("returnPartialSuccess", "true"),)


def _compute(path: str, right: str) -> Read:
    fixed = _SOME if path.startswith("/aggregated/") else ()
    return Read("compute", "/compute/v1/projects/{project}" + path, f"compute.{right}", fixed=fixed)


READS: Final[dict[str, Read]] = {
    "compute:networks": _compute("/global/networks", "networks.list"),
    "compute:subnetworks": _compute("/aggregated/subnetworks", "subnetworks.list"),
    "compute:firewalls": _compute("/global/firewalls", "firewalls.list"),
    "compute:instances": _compute("/aggregated/instances", "instances.list"),
    "compute:disks": _compute("/aggregated/disks", "disks.list"),
    "compute:addresses": _compute("/aggregated/addresses", "addresses.list"),
    "compute:effective_firewalls": Read(
        "compute",
        "/compute/v1/projects/{project}/zones/{zone}/instances/{instance}/getEffectiveFirewalls",
        "compute.instances.getEffectiveFirewalls",
        words=("networkInterface",),
    ),
    "storage:buckets": Read(
        "storage",
        "/storage/v1/b",
        "storage.buckets.list",
        words=("project", "pageToken", "maxResults", "returnPartialSuccess", "projection"),
        fixed=(("project", "{project}"), ("projection", "full"), *_SOME),
    ),
    "storage:bucket_rights": Read(
        "storage",
        "/storage/v1/b/{bucket}/iam",
        "storage.buckets.getIamPolicy",
        words=("optionsRequestedPolicyVersion",),
        fixed=(("optionsRequestedPolicyVersion", "3"),),
    ),
    "sql:instances": Read(
        "sqladmin",
        "/v1/projects/{project}/instances",
        "cloudsql.instances.list",
        words=("pageToken", "maxResults"),
    ),
    "iam:service_accounts": Read(
        "iam",
        "/v1/projects/{project}/serviceAccounts",
        "iam.serviceAccounts.list",
        words=("pageToken", "pageSize"),
    ),
    "project:rights": Read(
        "cloudasset",
        "/v1/projects/{project}:searchAllIamPolicies",
        "cloudasset.assets.searchAllIamPolicies",
        words=("pageToken", "pageSize"),
    ),
}
# One part of a path: a name of Google. No slash, no dots alone, nothing written with %.
_NAME: Final = r"(?!\.{1,2}(?:/|$))[a-z0-9][a-z0-9._-]{0,221}"
_PROJECT: Final = r"[a-z][a-z0-9-]{4,28}[a-z0-9]"


class GcpRefusedError(cloud_guard.RefusedError):
    """An address or a method that the client never sends."""


class GcpError(cloud_guard.CloudError):
    """A read that did not work. ``status`` is None when there was no answer."""


class GcpOffError(GcpError):
    """The service is not switched on for the project: its things are unknown, not absent."""


# The words Google uses for a service that is not switched on. Not confirmed by a page of Google
# that was read; any other refusal stays "refused", so nothing is ever taken as clean.
_OFF: Final = ("SERVICE_DISABLED", "accessNotConfigured")


def _switched_off(body: bytes) -> bool:
    try:
        error = json.loads(body)["error"]
        parts = [*(error.get("details") or []), *(error.get("errors") or [])]
        return any(part.get("reason") in _OFF for part in parts)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return False


# Sign-ins that Google itself renews and ends. A key file stays good until somebody deletes it.
_SHORT: Final = (
    "authorized_user",
    "external_account",
    "external_account_authorized_user",
    "impersonated_service_account",
)
_NO_KEY: Final = (
    "a key file is not accepted. Next: sign in with `gcloud auth application-default login`."
)


def sign_in_file() -> Path | None:
    """The file the sign-in of Google would be read from, when there is one."""
    named = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if named:
        return Path(named)
    config = os.environ.get("CLOUDSDK_CONFIG", "")
    if not config:
        base = os.environ.get("APPDATA") if os.name == "nt" else None
        config = str(Path(base) / "gcloud") if base else str(Path.home() / ".config" / "gcloud")
    path = Path(config) / "application_default_credentials.json"
    return path if path.is_file() else None


def _short_sign_in(value: Any) -> bool:
    """False for a key file, also for one that another sign-in starts from."""
    if not isinstance(value, dict) or "private_key" in value:
        return False
    source = value.get("source_credentials")
    return value.get("type") in _SHORT and (source is None or _short_sign_in(source))


def _credentials() -> Any:
    path = sign_in_file()
    if path:  # looked at before the library of Google reads it
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            raise GcpError("the sign-in file cannot be read. Next: sign in again.") from None
        if not _short_sign_in(value):
            raise GcpError(_NO_KEY)
    try:
        import google.auth
    except ImportError:
        raise GcpError("google-auth is not installed. Next: pip install -e '.[gcp]'") from None
    try:
        if path:
            return google.auth.load_credentials_from_file(str(path), scopes=[TOKEN_SCOPE])[0]
        return google.auth.default(scopes=[TOKEN_SCOPE])[0]  # for example of the machine it is on
    except Exception as exc:  # the text of a sign-in error can name people and projects
        raise GcpError(
            f"the sign-in did not work ({type(exc).__name__}). "
            "Next: run `gcloud auth application-default login`."
        ) from None


def client_for(project: str) -> GcpClient:
    """The client of one project: signed in at Google, or at the server that stands for it."""
    simulate = simulated_server()
    if simulate:  # never the real sign-in for a server that is not Google
        return GcpClient(project, token=lambda: "simulated", simulate=simulate)
    project_id(project)
    credentials = _credentials()

    def token() -> str:
        try:
            if not credentials.valid:
                from google.auth.transport.requests import Request

                credentials.refresh(Request())
            return str(credentials.token)
        except Exception as exc:
            raise GcpError(
                f"the sign-in did not work ({type(exc).__name__}). "
                "Next: run `gcloud auth application-default login`."
            ) from None

    return GcpClient(project, token=token)


_GOOGLE: Final = cloud_guard.Cloud("Google Cloud", GcpRefusedError, GcpError)


def project_id(value: str) -> str:
    if not re.fullmatch(_PROJECT, value):
        raise GcpRefusedError("A project is named by its id, for example my-project-1.")
    return value


def url_of(read: str, project: str, **names: str) -> str:
    of = READS[read]
    values = {name: quote(value, safe="") for name, value in names.items()}
    path = of.path.format(project=project, **values)
    words = urlencode([(name, value.format(project=project)) for name, value in of.fixed])
    return f"https://{of.host}{path}" + (f"?{words}" if words else "")


def _allowed(read: Read, project: str) -> cloud_guard.Allowed:
    parts = re.split(r"(\{\w+\})", read.path)
    inner = "".join(
        re.escape(project) if p == "{project}" else _NAME if p.startswith("{") else re.escape(p)
        for p in parts
    )
    fixed = {name: value.format(project=project) for name, value in read.fixed}
    return cloud_guard.Allowed(read.host, inner, frozenset(read.words), fixed)


def check_request(method: str, url: str, project: str) -> None:
    """Raise unless this is one of the listed reads of this project."""
    allowed = [_allowed(read, project) for read in READS.values()]
    cloud_guard.check_request(method, url, allowed, _GOOGLE)


def simulated_server() -> str | None:
    """The local server that stands for Google Cloud, when one is named."""
    return os.environ.get("CSX_GCP_SIMULATE", "").strip() or None


class GcpClient(cloud_guard.GuardedClient):
    cloud = _GOOGLE

    def __init__(
        self, project: str, *, token: Callable[[], str], simulate: str | None = None
    ) -> None:
        self.project = project_id(project)
        super().__init__(token=token, simulate=simulate)

    def check(self, method: str, url: str) -> None:
        check_request(method, url, self.project)

    def page(self, url: str) -> dict[str, Any]:
        """The answer of one address, as Google wrote it."""
        status, _headers, body = self.fetch(url)
        if status != 200 and _switched_off(body):
            raise GcpOffError("the service is switched off", status)
        data = self.read_json(status, body)
        if not isinstance(data, dict):
            raise self.unknown_form(status)
        return data

    def pages(self, read: str, **names: str) -> Iterator[dict[str, Any]]:
        """Every page of one read."""
        first = url_of(read, self.project, **names)
        url, seen = first, set[str]()
        while url:
            if url in seen or len(seen) >= cloud_guard.MAX_PAGES:
                raise GcpError("the pages do not come to an end")
            seen.add(url)
            data = self.page(url)
            yield data
            token = data.get("nextPageToken")
            if token is not None and not isinstance(token, str):
                raise self.unknown_form(200)
            url = first + ("&" if "?" in first else "?") + urlencode({"pageToken": token})
            url = url if token else ""
