"""Minimal Gemini REST provider conforming to the engine's LLMProvider protocol.

Uses only the Python standard library (urllib). The API key is read strictly from the
GEMINI_API_KEY environment variable and is never logged or included in error messages.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Final

from llm.adapter.provider import ProviderCall, ProviderError, ProviderReply
from llm.schemas.records import FailureClass

GEMINI_API_BASE: Final = "https://generativelanguage.googleapis.com/v1beta/models"
GEMINI_FREE_TIER_WARNING: Final = (
    "WARNING: Free-tier Gemini input may be used by Google to improve its products. "
    "Use only with demo code, never with private infrastructure or secrets."
)


class GeminiProvider:
    name = "gemini"

    def __init__(self, *, model: str, api_key: str | None = None, timeout: float = 120.0) -> None:
        self.model = model
        key = api_key if api_key is not None else os.environ.get("GEMINI_API_KEY", "")
        if not key:
            raise ProviderError(
                FailureClass.UNSUPPORTED,
                "GEMINI_API_KEY environment variable is not set",
            )
        self._api_key = key
        self.timeout = timeout

    def generate(self, call: ProviderCall) -> ProviderReply:
        safe_model = urllib.parse.quote(self.model, safe="-_.")
        url = f"{GEMINI_API_BASE}/{safe_model}:generateContent"
        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": call.system}]},
            "contents": [{"role": "user", "parts": [{"text": call.task}]}],
            # Newer Gemini models no longer take temperature or top_p, so neither is sent.
            "generationConfig": {"responseMimeType": "application/json"},
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": self._api_key,
            },
            method="POST",
        )
        start = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise ProviderError(
                    FailureClass.RATE_LIMIT, "Gemini rate limit (HTTP 429)"
                ) from None
            if exc.code in (400, 404):
                raise ProviderError(
                    FailureClass.UNSUPPORTED, f"Gemini rejected request (HTTP {exc.code})"
                ) from None
            raise ProviderError(
                FailureClass.TRANSIENT_ERROR, f"Gemini HTTP error {exc.code}"
            ) from None
        except TimeoutError:
            raise ProviderError(FailureClass.TIMEOUT, "Gemini request timed out") from None
        except urllib.error.URLError as exc:
            raise ProviderError(
                FailureClass.TRANSIENT_ERROR,
                f"Gemini connection error: {type(exc.reason).__name__}",
            ) from None

        latency_ms = (time.monotonic() - start) * 1000.0
        try:
            body = json.loads(raw)
            text = body["candidates"][0]["content"]["parts"][0]["text"]
            if not isinstance(text, str):
                raise TypeError("text is not a string")
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ProviderError(
                FailureClass.INVALID_OUTPUT, f"Gemini reply missing candidate text: {exc}"
            ) from None

        usage = body.get("usageMetadata") or {}
        token_usage: dict[str, int] = {}
        if isinstance(usage.get("promptTokenCount"), int):
            token_usage["input_tokens"] = usage["promptTokenCount"]
        if isinstance(usage.get("candidatesTokenCount"), int):
            token_usage["output_tokens"] = usage["candidatesTokenCount"]

        return ProviderReply(text=text, latency_ms=latency_ms, token_usage=token_usage)
