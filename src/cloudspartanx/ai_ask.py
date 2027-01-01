"""Ask an AI model for one small JSON answer, and let the program check it.

Used where a model may only choose from a list. The caller gives the check. An answer that fails the
check is asked for again with the reason, at most ``MAX_TRIES`` times.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final

from core.domain.hashing import content_hash
from llm.adapter.provider import ProviderCall
from llm.schemas.records import LLMConfig, LLMRequest

MAX_TRIES: Final = 3


def json_object(raw: str) -> dict[str, Any] | None:
    """The JSON object in a model answer, or None."""
    match = re.search(r"\{.*\}", raw, re.S)
    try:
        data = json.loads(match.group(0)) if match else None
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def ask_model[T](
    provider: Any,
    *,
    model_name: str,
    system: str,
    task: str,
    schema: dict[str, Any],
    check: Callable[[str], tuple[T | None, str]],
    version: str,
    max_tokens: int = 300,
    max_tries: int = MAX_TRIES,
) -> T | None:
    """Return the first answer that passes ``check``, or None."""
    config = LLMConfig(
        provider=provider.name,
        model_name=model_name,
        model_version=version,
        temperature=0.0,
        top_p=1.0,
        seed=0,
        max_output_tokens=max_tokens,
        timeout_seconds=60.0,
        retry_policy_id="cloudspartanx-choice",
        prompt_version=version,
        response_schema_version=version,
    )
    for attempt in range(max_tries):
        request = LLMRequest(
            request_id=str(uuid.uuid4()),
            attempt_id=str(uuid.uuid4()),
            attempt_number=attempt + 1,
            parent_state_id=str(uuid.uuid4()),
            trusted_state_hash=content_hash({"version": version}),
            context_version=version,
            context_hash=content_hash({"task": task}),
            prompt_hash=content_hash({"system": system, "task": task}),
            prompt_version=version,
            template_hash=content_hash({"system": system}),
            model_config=config.to_dict(),
            created_at=datetime.now(UTC),
        )
        call = ProviderCall(
            request=request, system=system, task=task, response_schema=schema, config=config
        )
        try:
            reply = provider.generate(call)
        except Exception:
            return None
        answer, problem = check(reply.text)
        if answer is not None:
            return answer
        task += f"Your last answer was refused: {problem}.\n"
    return None
