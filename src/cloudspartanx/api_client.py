"""Small client for the CloudSpartanX API. The token comes only from the environment."""

from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from cloudspartanx.code_bundle import CodeFolder


class ApiClientError(RuntimeError):
    """The server refused, or it cannot be reached."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None  # a redirect could carry the token to another server


class ApiClient:
    def __init__(self, project: str, *, url: str | None = None, token: str | None = None) -> None:
        self._url = (url or os.environ.get("CSX_API_URL", "")).strip().rstrip("/")
        self._token = (token or os.environ.get("CSX_API_TOKEN", "")).strip()
        parsed = urllib.parse.urlparse(self._url)
        local = parsed.hostname in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
            raise ApiClientError("set CSX_API_URL to an https address, or to http://127.0.0.1:8000")
        if not self._token:
            raise ApiClientError("set CSX_API_TOKEN to an API token")
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", project):
            raise ApiClientError("--project must be the ID of a project")
        self._base = f"{self._url}/v1/projects/{project}"
        handlers: list[Any] = [_NoRedirect()]
        if local:
            handlers.append(urllib.request.ProxyHandler({}))
        self._open = urllib.request.build_opener(*handlers).open

    def call(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
        request = urllib.request.Request(
            self._base + path,
            method=method,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
            },
        )
        try:
            with self._open(request, timeout=30) as answer:
                data = json.loads(answer.read() or b"{}")
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                problem = json.loads(exc.read())
                detail = str(problem.get("detail") or problem.get("title") or "")
            except (ValueError, AttributeError, OSError):
                pass
            raise ApiClientError(f"the server said {exc.code}. {detail}".strip()) from None
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise ApiClientError(f"cannot reach the server ({type(exc).__name__})") from None
        if not isinstance(data, dict):
            raise ApiClientError("the server gave an unknown answer")
        return data

    def server_check(
        self, old: CodeFolder, new: CodeFolder, *, wait_seconds: float = 180
    ) -> dict[str, Any]:
        """Let the server check two folders, and wait for the result."""
        job = self.call("POST", "/checks", {"old_files": old.files, "new_files": new.files})
        end = time.monotonic() + wait_seconds
        while job.get("status") in ("queued", "running"):
            if time.monotonic() > end:
                raise ApiClientError("the check takes too long. Is the worker running?")
            time.sleep(1)
            job = self.call("GET", f"/jobs/{job['id']}")
        if job.get("status") != "done":
            raise ApiClientError(f"the check ended as {job.get('status')}")
        return job
