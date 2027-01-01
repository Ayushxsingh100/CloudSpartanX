"""How one piece of news is sent to each kind of tool (Phase 24). Only the sender uses this.

The secret of a connection is only in the environment variable ``CSX_CONNECTION_<ID>`` of the
sender. It is never stored, logged or put into an error. Text that comes from AWS or from another
person cannot make a link, a mention or a format anywhere.
"""

from __future__ import annotations

import base64
import email.utils
import http.client
import json
import os
import re
import ssl
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from cloudspartanx.webhook import WebhookRefusedError, sign_webhook_payload, validate_webhook_url

TIMEOUT_SECONDS: Final = 10
MIN_KEY: Final = 32
MAX_ANSWER: Final = 1_000_000
_LOOPBACK: Final = frozenset({"127.0.0.1", "localhost"})
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f​-‏ -‮]+")
TITLES: Final = {
    "problem.new": "New problem",
    "problem.solved": "Solved problem",
    "problem.returned": "Returned problem",
    "finding.serious": "Serious findings in a scan",
    "guard_rule.broken": "A guard rule is broken",
    "drift.found": "Changes outside Terraform",
    "fix.waiting": "A fix waits for approval",
    "fix.approved": "A fix was approved",
    "fix.rejected": "A fix was rejected",
    "fix.emergency": "A fix was approved by the emergency path",
}


def secret_name(connection_id: str) -> str:
    """The name is made by the product. Nobody can type another one."""
    return "CSX_CONNECTION_" + connection_id.replace("-", "").upper()


def secret_of(connection_id: str) -> str:
    return os.environ.get(secret_name(connection_id), "").strip()


class SendError(Exception):
    """A send that did not work. ``reason`` never holds an address, a secret or a text of theirs."""

    def __init__(
        self, reason: str, *, what: str = "later", wait: float | None = None, refused: bool = False
    ) -> None:
        super().__init__(reason)
        self.refused = refused  # the other side surely did nothing
        self.reason = reason
        self.what = what  # later: try again; sign_in: pause; never: do not try again
        self.wait = wait


def _local_allowed(url: str) -> bool:
    """A test server on this computer, and the person who runs the sender said it may be used."""
    parsed = urllib.parse.urlparse(url)
    return (
        os.environ.get("CSX_SENDER_ALLOW_LOCAL", "") == "1"
        and parsed.scheme == "http"
        and parsed.hostname in _LOOPBACK
    )


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, min(float(value), 86_400.0))
    except ValueError:
        pass
    try:
        at = email.utils.parsedate_to_datetime(value)
        return max(0.0, min((at - datetime.now(UTC)).total_seconds(), 86_400.0))
    except (TypeError, ValueError):
        return None


class _Fixed(http.client.HTTPSConnection):
    """Connect to the address that was checked. The name can point elsewhere a moment later."""

    def __init__(self, host: str, address: str, port: int) -> None:
        self._tls = ssl.create_default_context()
        super().__init__(host, port, timeout=TIMEOUT_SECONDS, context=self._tls)
        self._address = address

    def connect(self) -> None:
        import socket

        raw = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def request(method: str, url: str, body: bytes | None, headers: Mapping[str, str]) -> Any:
    """One request. Returns the JSON of a good answer. Redirects are not followed."""
    parsed = urllib.parse.urlparse(url)
    path = urllib.parse.urlunparse(("", "", parsed.path or "/", "", parsed.query, ""))
    try:
        if _local_allowed(url):
            conn: http.client.HTTPConnection = http.client.HTTPConnection(
                str(parsed.hostname), parsed.port or 80, timeout=TIMEOUT_SECONDS
            )
        else:
            address = validate_webhook_url(url)[0]
            conn = _Fixed(str(parsed.hostname), address, parsed.port or 443)
        try:
            conn.request(
                method,
                path,
                body=body,
                headers={"User-Agent": "CloudSpartanX", **headers},
            )
            answer = conn.getresponse()
            status, raw = answer.status, answer.read(MAX_ANSWER)
            wait = _retry_after(answer.getheader("Retry-After"))
        finally:
            conn.close()
    except WebhookRefusedError:
        raise SendError("address refused", refused=True) from None
    except ConnectionRefusedError:
        raise SendError("cannot reach it (ConnectionRefusedError)", refused=True) from None
    except TimeoutError:
        raise SendError("too slow") from None
    except (OSError, http.client.HTTPException) as exc:
        raise SendError(f"cannot reach it ({type(exc).__name__})") from None
    if 200 <= status < 300:
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}
    if status == 429 or (status == 403 and wait is not None):
        raise SendError(f"answer {status}, asked to wait", wait=wait or 60.0, refused=True)
    if status in (401, 403):
        said = f"answer {status}: the sign-in was refused"
        raise SendError(said, what="sign_in", refused=True)
    if 300 <= status < 400:
        raise SendError("a redirect is not followed", refused=True)
    if status in (400, 404, 410, 422):
        raise SendError(f"answer {status}", what="never", refused=True)
    raise SendError(f"answer {status}", wait=wait)


def _post_json(url: str, value: Any, headers: Mapping[str, str]) -> Any:
    body = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return request("POST", url, body, {"Content-Type": "application/json", **headers})


def clean(value: Any, limit: int = 300) -> str:
    """One line of plain text."""
    return _CONTROL.sub(" ", str(value))[:limit].strip()


def resource_words(key: str, send_names: bool) -> str:
    """The whole key only when the connection says so, otherwise the kind and the last 4."""
    parts = str(key).split(":")
    if send_names:
        return clean(":".join(parts[3:]) if len(parts) > 3 else key)
    kind = clean(parts[-2] if len(parts) > 2 else "resource", 40)
    return f"{kind} (...{clean(parts[-1], 400)[-4:]})"


def lines_of(delivery: Mapping[str, Any], send_names: bool) -> list[str]:
    data, news = delivery["payload"], delivery["news"]
    out = [TITLES.get(news, news)]
    if news.startswith("problem."):
        out.append(f"{clean(data.get('severity'))}: {clean(data.get('rule'))}")
        out.append(clean(data.get("cause")))
        out.append(f"Environment: {clean(data.get('environment'))}")
    elif "count" in data:
        out.append(f"{int(data['count'])} found, highest: {clean(data.get('highest_severity'))}")
    elif "fix_id" in data:
        out.append(f"Fix {clean(data['fix_id'])}")
    out += [f"Resource: {resource_words(k, send_names)}" for k in delivery["names"][:5]]
    return [line for line in out if line]


def slack_message(lines: Sequence[str]) -> dict[str, Any]:
    """Only plain text blocks. The short text has no character that Slack reads as a command."""

    def plain_only(text: str) -> str:
        escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return escaped.replace("@", "@⁠").replace("://", ":⁠//")

    return {
        "text": plain_only(lines[0]),
        "mrkdwn": False,
        "unfurl_links": False,
        "blocks": [
            {"type": "section", "text": {"type": "plain_text", "text": line[:2900], "emoji": False}}
            for line in lines
        ],
    }


def next_secret_of(connection_id: str) -> str:
    """The key that is taking over, while it is being changed (``admin new-keys``)."""
    return os.environ.get(secret_name(connection_id) + "_NEXT", "").strip()


def _signed(
    url: str, key: str, event_id: str, body: bytes, content_type: str, next_key: str = ""
) -> None:
    if len(key) < MIN_KEY:
        raise SendError(f"the signing secret needs at least {MIN_KEY} letters", what="sign_in")
    stamp = str(int(datetime.now(UTC).timestamp()))
    headers = {
        "Content-Type": content_type,
        "X-CSX-Timestamp": stamp,
        "X-CSX-Event-Id": event_id,
        "X-CSX-Signature": "sha256="
        + sign_webhook_payload(key.encode("utf-8"), stamp, event_id, body),
    }
    if len(next_key) >= MIN_KEY:
        signed = sign_webhook_payload(next_key.encode("utf-8"), stamp, event_id, body)
        headers["X-CSX-Signature-Next"] = "sha256=" + signed
    request("POST", url, body, headers)


@dataclass(frozen=True)
class Ticket:
    external_id: str
    url: str


class Jira:
    def __init__(self, config: Mapping[str, Any], secret: str) -> None:
        self.base = str(config["base_url"]).rstrip("/")
        self.project = str(config["project_key"])
        self.issue_type = str(config.get("issue_type") or "Task")
        if ":" not in secret:
            raise SendError("the secret is written as email:token", what="sign_in")
        self.headers = {"Authorization": "Basic " + base64.b64encode(secret.encode()).decode()}

    def check(self) -> None:
        request("GET", f"{self.base}/rest/api/2/myself", None, self.headers)

    def find(self, label: str) -> Ticket | None:
        query = urllib.parse.urlencode(
            {"jql": f'project = "{self.project}" AND labels = "{label}"', "fields": "key"}
        )
        found = request("GET", f"{self.base}/rest/api/2/search?{query}", None, self.headers)
        issues = found.get("issues") or []
        return self._ticket(issues[0]["key"]) if issues else None

    def create(self, label: str, lines: Sequence[str]) -> Ticket:
        fields = {
            "project": {"key": self.project},
            "issuetype": {"name": self.issue_type},
            "summary": clean(" - ".join(lines[:2]), 250),
            "description": "{noformat}\n" + "\n".join(lines).replace("{", "(") + "\n{noformat}",
            "labels": [label],
        }
        made = _post_json(f"{self.base}/rest/api/2/issue", {"fields": fields}, self.headers)
        return self._ticket(str(made["key"]))

    def comment(self, ticket_id: str, marker: str, text: str) -> None:
        url = f"{self.base}/rest/api/2/issue/{urllib.parse.quote(ticket_id)}/comment"
        found = request("GET", url, None, self.headers)
        if not any(marker in str(c.get("body")) for c in found.get("comments") or []):
            _post_json(url, {"body": f"{text}\n{marker}"}, self.headers)

    def _ticket(self, key: str) -> Ticket:
        return Ticket(key, f"{self.base}/browse/{key}")


class GitHubIssues:
    def __init__(self, config: Mapping[str, Any], secret: str) -> None:
        self.base = str(config.get("api_url") or "https://api.github.com").rstrip("/")
        self.repo = str(config["repository"])
        self.headers = {
            "Authorization": f"Bearer {secret}",
            "Accept": "application/vnd.github+json",
        }

    def check(self) -> None:
        request("GET", f"{self.base}/repos/{self.repo}", None, self.headers)

    def find(self, label: str) -> Ticket | None:
        query = urllib.parse.urlencode({"labels": label, "state": "all"})
        found = request("GET", f"{self.base}/repos/{self.repo}/issues?{query}", None, self.headers)
        return self._ticket(found[0]) if isinstance(found, list) and found else None

    def create(self, label: str, lines: Sequence[str]) -> Ticket:
        # A code block: nothing in it is a mention, a link or a command.
        text = "\n".join(lines).replace("```", "'''")
        value = {
            "title": clean(" - ".join(lines[:2]), 200).replace("@", "@⁠"),
            "body": f"```\n{text}\n```",
            "labels": [label],
        }
        return self._ticket(
            _post_json(f"{self.base}/repos/{self.repo}/issues", value, self.headers)
        )

    def comment(self, ticket_id: str, marker: str, text: str) -> None:
        url = f"{self.base}/repos/{self.repo}/issues/{int(ticket_id)}/comments"
        found = request("GET", f"{url}?per_page=100", None, self.headers)
        if not any(marker in str(c.get("body")) for c in found if isinstance(c, dict)):
            _post_json(url, {"body": f"{text}\n\n<!-- {marker} -->"}, self.headers)

    def _ticket(self, issue: Mapping[str, Any]) -> Ticket:
        return Ticket(str(int(issue["number"])), str(issue.get("html_url") or ""))


def tracker(connection: Mapping[str, Any], secret: str) -> Jira | GitHubIssues:
    kind = Jira if connection["kind"] == "jira" else GitHubIssues
    return kind(connection["config"], secret)


def _message(connection: Mapping[str, Any], delivery: Mapping[str, Any]) -> dict[str, Any]:
    out = {
        "id": str(delivery["id"]),
        "event": delivery["news"],
        "project_id": str(connection["project_id"]),
        "created_at": delivery["created_at"].isoformat(),
        "data": delivery["payload"],
    }
    if connection["send_names"]:
        out["names"] = delivery["names"]
    return out


def siem_line(connection: Mapping[str, Any], delivery: Mapping[str, Any]) -> dict[str, Any]:
    """One event. The same event has the same ID every time it is sent."""
    return {**_message(connection, delivery), "id": delivery["event_key"], "mark": delivery["seq"]}


def send(connection: Mapping[str, Any], deliveries: Sequence[Mapping[str, Any]]) -> None:
    """Send to Slack, a webhook or a SIEM. Trackers are handled by the sender."""
    cid, kind = str(connection["id"]), connection["kind"]
    secret = secret_of(cid)
    if kind == "slack":
        for delivery in deliveries:
            _post_json(secret, slack_message(lines_of(delivery, connection["send_names"])), {})
        return
    url = str(connection["config"]["url"])
    if kind == "webhook":
        for delivery in deliveries:
            message = _message(connection, delivery)
            body = json.dumps(message, separators=(",", ":"), sort_keys=True).encode("utf-8")
            _signed(url, secret, message["id"], body, "application/json", next_secret_of(cid))
        return
    body = "".join(
        json.dumps(siem_line(connection, d), separators=(",", ":"), sort_keys=True) + "\n"
        for d in deliveries
    ).encode("utf-8")
    batch = f"batch-{deliveries[-1]['seq']}"
    _signed(url, secret, batch, body, "application/x-ndjson", next_secret_of(cid))


def test(connection: Mapping[str, Any]) -> None:
    """One marked test message. It makes no finding, ticket or event."""
    cid, kind = str(connection["id"]), connection["kind"]
    secret = secret_of(cid)
    text = "CloudSpartanX test message. Nothing happened."
    if kind == "slack":
        _post_json(secret, slack_message([text]), {})
    elif kind in ("webhook", "siem"):
        body = json.dumps({"event": "test", "text": text}, sort_keys=True).encode("utf-8") + b"\n"
        _signed(str(connection["config"]["url"]), secret, f"test-{cid}", body, "application/json")
    elif kind in ("jira", "github_issues"):
        tracker(connection, secret).check()
    # github_events and findings_import send nothing: they only receive.
