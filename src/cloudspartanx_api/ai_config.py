"""Settings of the AI tasks, their limits and their prices (Phase 21).

``CSX_AI_MODEL`` names the model. Without it no model is asked. ``CSX_AI_SETTINGS`` names a JSON
file with limits and prices. A model without a price has an unknown cost, never 0.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final

from cloudspartanx.assistant import ai_enabled

DEFAULT_REQUESTS: Final = 100
DEFAULT_TOKENS: Final = 200_000


@dataclass(frozen=True)
class Limit:
    requests_per_day: int = DEFAULT_REQUESTS
    tokens_per_day: int = DEFAULT_TOKENS
    usd_per_day: Decimal | None = None


@dataclass(frozen=True)
class AiConfig:
    enabled: bool
    model: str
    check_model: str
    url: str
    seconds: float
    project: Limit
    tasks: Mapping[str, Limit]
    prices: Mapping[str, tuple[Decimal, Decimal]]  # model -> dollars for 1,000 tokens in and out

    @property
    def model_on(self) -> bool:
        return self.enabled and bool(self.model)

    def cost(self, model: str, tokens_in: int, tokens_out: int) -> Decimal | None:
        price = self.prices.get(model)
        if price is None:
            return None
        return (price[0] * tokens_in + price[1] * tokens_out) / Decimal(1000)


def _money(value: Any) -> Decimal:
    if not isinstance(value, str):
        raise ValueError('money in CSX_AI_SETTINGS is written as a text, for example "0.50"')
    try:
        amount = Decimal(value)
    except InvalidOperation as exc:
        raise ValueError("a money value of CSX_AI_SETTINGS is not a number") from exc
    if not amount.is_finite() or amount < 0:
        raise ValueError("a money value of CSX_AI_SETTINGS is not a number from 0")
    return amount


def _limit(raw: Mapping[str, Any], base: Limit) -> Limit:
    def whole(name: str, default: int) -> int:
        value = raw.get(name, default)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} of CSX_AI_SETTINGS must be a whole number")
        return value

    usd = raw.get("usd_per_day")
    return Limit(
        whole("requests_per_day", base.requests_per_day),
        whole("tokens_per_day", base.tokens_per_day),
        base.usd_per_day if usd is None else _money(usd),
    )


def load_ai_config(env: Mapping[str, str] | None = None) -> AiConfig:
    env = os.environ if env is None else env
    data: dict[str, Any] = {}
    path = env.get("CSX_AI_SETTINGS", "").strip()
    if path:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or set(data) - {"limits", "tasks", "prices"}:
            raise ValueError("CSX_AI_SETTINGS may hold limits, tasks and prices")
    project = _limit(data.get("limits") or {}, Limit())
    seconds = float(env.get("CSX_AI_TIMEOUT", "").strip() or 60)
    if not 0 < seconds <= 600:
        raise ValueError("CSX_AI_TIMEOUT must be a number of seconds up to 600")
    return AiConfig(
        enabled=ai_enabled(),
        model=env.get("CSX_AI_MODEL", "").strip(),
        check_model=env.get("CSX_AI_CHECK_MODEL", "").strip(),
        url=env.get("CSX_AI_URL", "").strip() or "http://127.0.0.1:11434",
        seconds=seconds,
        project=project,
        tasks={name: _limit(raw, project) for name, raw in (data.get("tasks") or {}).items()},
        prices={
            model: (_money(p["input_usd_per_1k"]), _money(p["output_usd_per_1k"]))
            for model, p in (data.get("prices") or {}).items()
        },
    )
