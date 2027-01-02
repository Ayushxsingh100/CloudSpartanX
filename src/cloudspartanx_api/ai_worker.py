"""Ask a model for the AI requests that wait (Phase 21). A separate process, off by default.

It has the database role ``csx_ai``, which reads and finishes AI requests and nothing else.
Settings: ``CSX_DATABASE_URL``, ``CSX_AI_MODEL``, and see ``ai_config.py``.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Final

from cloudspartanx.ai_model import CappedOllama, model_text
from cloudspartanx.ai_tasks import task_named
from cloudspartanx_api import observe
from cloudspartanx_api.ai_config import AiConfig, load_ai_config
from cloudspartanx_api.check_config import check_at_start
from cloudspartanx_api.db import connect

POLL_SECONDS: Final = 2
# A request is taken again only when its worker stopped: every other fault is kept as a result.
MAX_ATTEMPTS: Final = 20


def _claim(database_url: str, lease: float) -> dict[str, Any] | None:
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            """
            UPDATE ai_runs SET state = 'running', attempts = attempts + 1,
              lease_expires_at = now() + make_interval(secs => %s)
            WHERE id = (
              SELECT id FROM ai_runs
              WHERE state = 'waiting' OR (state = 'running' AND lease_expires_at < now())
              ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
            RETURNING id, project_id, task, facts, question, attempts, request_id, trace_parent
            """,
            (lease,),
        )
        return cur.fetchone()


def _off(database_url: str, row: dict[str, Any]) -> bool:
    with connect(database_url) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT 1 FROM ai_switches WHERE project_id = %s AND task IN ('*', %s) LIMIT 1",
            (row["project_id"], row["task"]),
        )
        return cur.fetchone() is not None


def _finish(
    database_url: str,
    row: dict[str, Any],
    *,
    text: str | None,
    reason: str,
    model: str = "",
    tokens: tuple[int, int] = (0, 0),
    cost: Any = 0,
) -> None:
    """Keep the result. Nothing is kept when the request ended meanwhile, or AI is now off."""
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            """
            UPDATE ai_runs SET state = 'done', reason = %s, model_name = %s,
              tokens_in = %s, tokens_out = %s, cost_usd = %s, finished_at = now(),
              model_text = CASE WHEN EXISTS (
                SELECT 1 FROM ai_switches s WHERE s.project_id = ai_runs.project_id
                  AND s.task IN ('*', ai_runs.task)) THEN NULL ELSE %s END
            WHERE id = %s AND state = 'running' AND attempts = %s
            """,
            (reason[:300], model[:120], *tokens, cost, text, row["id"], row["attempts"]),
        )


def run_once(database_url: str, cfg: AiConfig | None = None) -> str | None:
    """Do one waiting request. Returns ``done``, or None when nothing waits."""
    cfg = cfg or load_ai_config()
    # Long enough for the text, the second look and the retries.
    lease = os.environ.get("CSX_AI_LEASE_SECONDS")
    row = _claim(database_url, float(lease) if lease else cfg.seconds + 30)
    if row is None:
        return None
    with observe.following(row.get("request_id"), row.get("trace_parent")):
        with observe.span("ai-worker", "ai run", **{"csx.task": row["task"]}):
            _answer(database_url, cfg, row)
        observe.NUMBERS.count("csx_ai_requests_total")
        observe.log(
            "ai-worker",
            "ai_run",
            id=str(row["id"]),
            task=row["task"],
            resource_type="ai_run",
            resource_id=str(row["id"]),
            tenant_ref=observe.ref(row["project_id"]),
        )
    return "done"


def _answer(database_url: str, cfg: AiConfig, row: dict[str, Any]) -> None:
    """Ask the model, or say why not, and keep the result."""
    if not cfg.model_on:
        _finish(database_url, row, text=None, reason="AI is off on this server")
    elif _off(database_url, row):
        _finish(database_url, row, text=None, reason="AI was switched off")
    elif row["attempts"] > MAX_ATTEMPTS:
        _finish(database_url, row, text=None, reason="the AI worker failed too often")
    else:
        deadline = time.monotonic() + cfg.seconds
        try:
            result = model_text(
                CappedOllama(base_url=cfg.url, deadline=deadline),
                task=task_named(row["task"]),
                facts=row["facts"],
                model_name=cfg.model,
                deadline=deadline,
                question=row["question"],
                check_model=cfg.check_model,
            )
        except Exception as exc:  # one bad request must not stop the worker
            _finish(database_url, row, text=None, reason=f"the model failed ({type(exc).__name__})")
            return
        cost = cfg.cost(
            cfg.model, result.tokens_in - result.check_in, result.tokens_out - result.check_out
        )
        if cfg.check_model and cost is not None:
            second = cfg.cost(cfg.check_model, result.check_in, result.check_out)
            cost = None if second is None else cost + second
        _finish(
            database_url,
            row,
            text=result.text,
            reason=result.reason,
            model=cfg.model,
            tokens=(result.tokens_in, result.tokens_out),
            cost=cost,
        )


def main() -> int:
    check_at_start("ai_worker")
    try:
        cfg = load_ai_config()
    except (ValueError, OSError, KeyError) as exc:
        print(f"AI worker is off: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if not cfg.model_on:
        print("AI worker is off: set CSX_AI_MODEL, and do not set CSX_AI_ENABLED=false")
        return 2
    database_url = os.environ.get("CSX_DATABASE_URL", "").strip()
    observe.NUMBERS.count("csx_ai_requests_total", 0)
    observe.serve_program(database_url, ("csx_ai",))
    alive = Path(tempfile.gettempdir()) / "csx-ai-alive"  # a health check looks at its time
    while True:
        try:
            alive.touch()
            if run_once(database_url, cfg) is None:
                time.sleep(POLL_SECONDS)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            observe.log("ai-worker", "ai_error", level="ERROR", type=type(exc).__name__)
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    raise SystemExit(main())
