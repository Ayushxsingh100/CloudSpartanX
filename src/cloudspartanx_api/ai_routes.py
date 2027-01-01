"""API for the AI tasks and the chat (Phase 21).

The answer that the program makes from facts comes back at once. A model text, if AI is on and the
limits allow it, is added later by ``ai_worker``. The API never calls a model.
"""

# ruff: noqa: B008

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from fastapi import Depends, FastAPI, Response

from cloudspartanx.ai_chat import CAN_ASK, Intent, change_plan, draft_rule, read_question
from cloudspartanx.ai_tasks import ANSWERS, TASKS, Task, TaskAnswer, clip, task_named
from cloudspartanx.clock import utc_now
from cloudspartanx.explain import AI_LABEL
from cloudspartanx_api import ai_facts
from cloudspartanx_api.ai_config import AiConfig, Limit, load_ai_config
from cloudspartanx_api.auth import Principal
from cloudspartanx_api.db import append_audit_event, connect, tx_lock, user_tx
from cloudspartanx_api.schemas import (
    AiLimitsRequest,
    AiSwitchRequest,
    AiTaskRequest,
    ChatRequest,
    redact_and_scrub,
)

MAX_TALKS = 50


def _switched_off(cur: psycopg.Cursor[Any], pid: str) -> set[str]:
    cur.execute("SELECT task FROM ai_switches WHERE project_id = %s", (pid,))
    return {r["task"] for r in cur.fetchall()}


def _used(cur: psycopg.Cursor[Any], pid: str, task: str | None) -> dict[str, Any]:
    start = utc_now().replace(hour=0, minute=0, second=0, microsecond=0)
    cur.execute("SELECT * FROM csx_ai_used(%s, %s, %s)", (pid, task, start))
    return cur.fetchone()


def _use_shown(row: dict[str, Any]) -> dict[str, Any]:
    unknown = bool(row["money_unknown"])
    return {
        "requests": int(row["requests"]),
        "tokens": int(row["tokens"]),
        "usd": None if unknown else str(row["money"]),
        "usd_known_part": str(row["money"]),
    }


def _own_limits(cur: psycopg.Cursor[Any], pid: str) -> dict[str, dict[str, Any]]:
    """The limits the Administrator of the project set. The task '*' is the whole project."""
    cur.execute(
        "SELECT task, requests_per_day, tokens_per_day, usd_per_day FROM ai_limits "
        "WHERE project_id = %s",
        (pid,),
    )
    return {r["task"]: r for r in cur.fetchall()}


def _tighter(server: Limit | None, own: dict[str, Any] | None) -> Limit | None:
    """The smaller of both for each part: a project never gets more than the server gives."""
    if own is None:
        return server
    base = server or Limit()

    def least(first: Any, second: Any) -> Any:
        given = [v for v in (first, second) if v is not None]
        return min(given) if given else None

    return Limit(
        least(base.requests_per_day, own["requests_per_day"]),
        least(base.tokens_per_day, own["tokens_per_day"]),
        least(base.usd_per_day, own["usd_per_day"]),
    )


def _limits_shown(limit: Limit, own: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "requests_per_day": limit.requests_per_day,
        "tokens_per_day": limit.tokens_per_day,
        "usd_per_day": None if limit.usd_per_day is None else str(limit.usd_per_day),
        "set_here": own is not None,
    }


def _over_limit(
    cur: psycopg.Cursor[Any], cfg: AiConfig, pid: str, task: Task, tokens: int, cost: Any
) -> str:
    """Why no model may be asked, or an empty text. The caller holds the lock of the project."""
    own = _own_limits(cur, pid)
    checks = (
        ("the project", _tighter(cfg.project, own.get("*")), None),
        (
            f"the task {task.name}",
            _tighter(cfg.tasks.get(task.name), own.get(task.name)),
            task.name,
        ),
    )
    for what, limit, name in checks:
        if limit is None:
            continue
        used = _used(cur, pid, name)
        if int(used["requests"]) + 1 > limit.requests_per_day:
            return f"the limit of requests of {what} for today is reached"
        if int(used["tokens"]) + tokens > limit.tokens_per_day:
            return f"the limit of tokens of {what} for today is reached"
        if limit.usd_per_day is not None:
            if cost is None or used["money_unknown"]:
                return "the price of the model is unknown, so the money limit cannot be kept"
            if used["money"] + cost > limit.usd_per_day:
                return f"the money limit of {what} for today is reached"
    return ""


def _queue(
    cur: psycopg.Cursor[Any],
    cfg: AiConfig,
    pid: str,
    user_id: str,
    task: Task,
    facts: dict[str, Any],
    *,
    read_only: bool,
    question: str = "",
    talk_id: str | None = None,
) -> dict[str, Any]:
    """Keep the request. It waits for the model, or says why no model is asked."""
    tx_lock(cur, "ai", pid)
    off = _switched_off(cur, pid)
    tokens = len(json.dumps(facts, default=str)) // 4 + len(question) // 4 + task.max_output_tokens
    if cfg.check_model:
        tokens = tokens * 2
    cost = cfg.cost(cfg.model, tokens - task.max_output_tokens, task.max_output_tokens)
    if cfg.check_model and cost is not None:
        second = cfg.cost(cfg.check_model, tokens // 2, 20)
        cost = None if second is None else cost + second
    reason = ""
    if not cfg.model_on:
        reason = "AI is off on this server"
    elif read_only:
        reason = "a read-only token does not ask a model"
    elif off & {"*", task.name}:
        reason = "AI is switched off for this task"
    else:
        reason = _over_limit(cur, cfg, pid, task, tokens, cost)
    state = "facts" if reason else "waiting"
    cur.execute(
        """
        INSERT INTO ai_runs (project_id, user_id, talk_id, task, task_version, facts, question,
          state, reason, reserved_tokens, reserved_cost_usd)
        VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s) RETURNING id
        """,
        (
            pid,
            user_id,
            talk_id,
            task.name,
            task.version,
            json.dumps(facts, default=str),
            question,
            state,
            reason,
            0 if reason else tokens,
            0 if reason else cost,
        ),
    )
    return {
        "run_id": str(cur.fetchone()["id"]),
        "state": state,
        "text": None,
        "label": AI_LABEL,
        "reason": reason,
    }


def add_ai_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import ApiError, _parse_uuid, _require_project_access

    def _facts_of(
        cur: psycopg.Cursor[Any], pid: str, name: str, body: AiTaskRequest
    ) -> dict[str, Any]:
        def need(value: str | None, field: str) -> str:
            if not value:
                raise ApiError(422, "validation_error", "Validation failed", f"{field} is needed.")
            return value

        if name in ("finding-explained", "risk-reasons"):
            fid = _parse_uuid(need(body.finding_id, "finding_id"))
            return {"finding": ai_facts.finding(cur, pid, fid)}
        if name == "investigation":
            fid = _parse_uuid(need(body.finding_id, "finding_id"))
            return ai_facts.investigation(cur, pid, fid)
        if name == "impact":
            return ai_facts.impact(cur, pid, need(body.resource, "resource"))
        if name == "daily-summary":
            return ai_facts.daily(cur, pid, body.day, body.timezone)
        if name == "report-draft":
            return ai_facts.report(cur, pid, body.month, body.compare, body.timezone)
        return ai_facts.rule(cur, pid, _parse_uuid(need(body.rule_id, "rule_id")))

    def _gather(make: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        try:
            return make()
        except ai_facts.UnknownThingError as exc:
            raise ApiError(404, "not_found", "Not found") from exc
        except (ValueError, OverflowError) as exc:
            raise ApiError(422, "validation_error", "Validation failed", str(exc)[:200]) from exc

    @app.get("/v1/projects/{project_id}/ai")
    def ai_status(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        cfg = load_ai_config()
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            off = _switched_off(cur, pid)
            own = _own_limits(cur, pid)
            whole = _tighter(cfg.project, own.get("*")) or cfg.project
            tasks = [
                task.to_dict()
                | {
                    "on": cfg.model_on and not off & {"*", task.name},
                    "switched_off": task.name in off,
                    "used_today": _use_shown(_used(cur, pid, task.name)),
                    "day_limits": _limits_shown(
                        _tighter(cfg.tasks.get(task.name) or cfg.project, own.get(task.name))
                        or cfg.project,
                        own.get(task.name),
                    ),
                }
                for task in TASKS.values()
            ]
            used = _use_shown(_used(cur, pid, None))
        return {
            "model_on": cfg.model_on,
            "model": cfg.model,
            "all_switched_off": "*" in off,
            "used_today": used,
            "day_limits": _limits_shown(whole, own.get("*")),
            "tasks": tasks,
        }

    @app.put("/v1/projects/{project_id}/ai/switch")
    def switch_ai(
        project_id: str, body: AiSwitchRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        if body.task != "*" and body.task not in TASKS:
            raise ApiError(404, "not_found", "Not found")
        stopped = 0
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            tx_lock(cur, "ai", pid)
            if body.on:
                cur.execute(
                    "DELETE FROM ai_switches WHERE project_id = %s AND task = %s", (pid, body.task)
                )
            else:
                cur.execute(
                    """
                    INSERT INTO ai_switches (project_id, task, changed_by) VALUES (%s, %s, %s)
                    ON CONFLICT (project_id, task) DO NOTHING
                    """,
                    (pid, body.task, principal.user_id),
                )
                cur.execute("SELECT csx_ai_stop(%s, %s) AS n", (pid, body.task))
                stopped = cur.fetchone()["n"]
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="ai.switched_on" if body.on else "ai.switched_off",
                target_id=body.task,
            )
        return {"task": body.task, "on": body.on, "stopped": stopped}

    @app.put("/v1/projects/{project_id}/ai/limits")
    def set_limits(
        project_id: str, body: AiLimitsRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """Limits of this project. With nothing given, only the limits of the server count."""
        pid = _parse_uuid(project_id)
        if body.task != "*" and body.task not in TASKS:
            raise ApiError(404, "not_found", "Not found")
        values = (body.requests_per_day, body.tokens_per_day, body.usd_per_day)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            tx_lock(cur, "ai", pid)
            if all(v is None for v in values):
                cur.execute(
                    "DELETE FROM ai_limits WHERE project_id = %s AND task = %s", (pid, body.task)
                )
            else:
                cur.execute(
                    """
                    INSERT INTO ai_limits (project_id, task, requests_per_day, tokens_per_day,
                      usd_per_day, changed_by) VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (project_id, task) DO UPDATE SET
                      requests_per_day = EXCLUDED.requests_per_day,
                      tokens_per_day = EXCLUDED.tokens_per_day,
                      usd_per_day = EXCLUDED.usd_per_day,
                      changed_by = EXCLUDED.changed_by, changed_at = now()
                    """,
                    (pid, body.task, *values, principal.user_id),
                )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="ai.limits_set",
                target_id=body.task,
            )
        return {"task": body.task}

    @app.post("/v1/projects/{project_id}/ai/tasks/{task_name}")
    def run_task(
        project_id: str,
        task_name: str,
        body: AiTaskRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        cfg = load_ai_config()
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            try:
                task = task_named(task_name)
            except KeyError as exc:
                raise ApiError(404, "not_found", "Not found") from exc
            if task.name not in ANSWERS:
                raise ApiError(404, "not_found", "Not found")
            facts = _gather(lambda: _facts_of(cur, pid, task.name, body))
            answer = ANSWERS[task.name](facts)
            model_facts = {"answer": answer.text, "sources": list(answer.sources)}
            ai = _queue(
                cur,
                cfg,
                pid,
                principal.user_id,
                task,
                model_facts,
                read_only=principal.read_only,
            )
        return {
            "task": task.name,
            "id": task.task_id,
            "version": task.version,
            "answer": answer.text,
            "sources": list(answer.sources),
            "data": answer.data,
            "said_by": "program",
            "ai": ai,
        }

    @app.get("/v1/projects/{project_id}/ai/runs/{run_id}")
    def get_ai_run(
        project_id: str, run_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid, rid = _parse_uuid(project_id), _parse_uuid(run_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT task, state, model_text, reason FROM ai_runs "
                "WHERE project_id = %s AND id = %s",
                (pid, rid),
            )
            row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return {
            "run_id": rid,
            "task": row["task"],
            "state": row["state"],
            "text": row["model_text"],
            "label": AI_LABEL,
            "reason": row["reason"],
        }

    add_chat_routes(app, get_principal, require_db)


def _findings_answer(cur: psycopg.Cursor[Any], pid: str, severity: str) -> TaskAnswer:
    snapshots = ai_facts.latest_snapshots(cur, pid)
    scans = tuple(f"snapshot:{s['id']}" for s in snapshots)
    cur.execute(
        """
        SELECT id, rule, severity, resource_key FROM findings
        WHERE project_id = %s AND state = ANY (%s) AND (%s = '' OR severity = %s)
        ORDER BY risk_score DESC, last_seen_at DESC, id
        """,
        (pid, list(ai_facts.OPEN_STATES), severity, severity),
    )
    rows = cur.fetchall()
    name = f"{severity} findings" if severity else "findings"
    if not snapshots:
        return TaskAnswer("There is no scan of this project yet, so this is not known.")
    gaps = ai_facts.not_read(snapshots)
    head = f"There are {len(rows)} open {name}."
    if gaps:
        head = f"At least {len(rows)} open {name}: not everything was read."
    elif not rows:
        head = f"There are no open {name} in the list. It holds only what the scans could judge."
    lines = [f"- {clip(r['rule'])} on {clip(r['resource_key'])}" for r in rows[:10]]
    if len(rows) > 10:
        lines.append(f"- and {len(rows) - 10} more")
    lines += [f"Not read: {clip(gap)}." for gap in gaps]
    sources = tuple(f"finding:{r['id']}" for r in rows) or scans
    return TaskAnswer("\n".join([head, *lines]), sources, {"count": len(rows)})


def _scan_answer(cur: psycopg.Cursor[Any], pid: str) -> TaskAnswer:
    snapshots = ai_facts.latest_snapshots(cur, pid)
    if not snapshots:
        return TaskAnswer("There is no scan of this project yet.")
    now = utc_now()
    lines = []
    for snap in snapshots:
        state = ai_facts.snapshot_freshness(snap["payload"], now=now)
        lines.append(
            f"{clip(snap['region'])}: the scan of {snap['captured_at'].isoformat()} " f"is {state}."
        )
    lines += [f"Not read: {clip(gap)}." for gap in ai_facts.not_read(snapshots)]
    return TaskAnswer("\n".join(lines), tuple(f"snapshot:{s['id']}" for s in snapshots))


def _rules_answer(cur: psycopg.Cursor[Any], pid: str) -> TaskAnswer:
    cur.execute(
        """
        SELECT r.id, r.plain, r.state, count(f.id) FILTER (WHERE f.state = ANY (%s)) AS found
        FROM guard_rules r
        LEFT JOIN findings f ON f.project_id = r.project_id AND f.rule = 'guard:' || r.id::text
        WHERE r.project_id = %s GROUP BY r.id ORDER BY r.created_at, r.id
        """,
        (list(ai_facts.OPEN_STATES), pid),
    )
    rows = cur.fetchall()
    if not rows:
        return TaskAnswer("This project has no guard rule.")
    lines = [
        f"- {clip(r['plain'], 160)}: {'on' if r['state'] == 'on' else 'off'}, "
        f"{r['found']} open problem(s)"
        for r in rows
    ]
    return TaskAnswer("\n".join(lines), tuple(f"rule:{r['id']}" for r in rows))


def _fixes_answer(cur: psycopg.Cursor[Any], pid: str) -> TaskAnswer:
    cur.execute(
        "SELECT id, resource, change_kind FROM fixes WHERE project_id = %s AND state = 'waiting' "
        "ORDER BY created_at, id",
        (pid,),
    )
    rows = cur.fetchall()
    lines = [f"{len(rows)} fix(es) wait for a decision."]
    lines += [f"- {clip(r['change_kind'])} of {clip(r['resource'])}" for r in rows[:10]]
    sources = tuple(f"fix:{r['id']}" for r in rows) or (f"project:{pid}",)
    return TaskAnswer("\n".join(lines), sources)


def _money_answer(cur: psycopg.Cursor[Any], pid: str) -> TaskAnswer:
    from cloudspartanx.money import totals_of

    snapshots = ai_facts.latest_snapshots(cur, pid)
    if not snapshots:
        return TaskAnswer("There is no scan of this project yet, so the cost is not known.")
    total = totals_of([s["payload"] for s in snapshots])
    least = "at least " if total["at_least"] else ""
    text = (
        f"What runs in the latest scans costs {least}${total['daily_usd']} a day and "
        f"{total['monthly_label']}. This is an estimate from list prices."
    )
    if total["unknown"]:
        text += f"\n{len(total['unknown'])} thing(s) have no known price."
    return TaskAnswer(text, tuple(f"snapshot:{s['id']}" for s in snapshots))


def _days_answer(
    cur: psycopg.Cursor[Any], pid: str, params: dict[str, Any], timezone: str
) -> TaskAnswer:
    today = utc_now().astimezone(ai_facts.zone_of(timezone)).date()
    word = params.get("word", "today")
    days = int(params.get("days") or (7 if word == "this week" else 1))
    days = max(1, min(days, 90))
    last = today - timedelta(days=1) if word == "yesterday" else today
    zone = ai_facts.zone_of(timezone)
    start = ai_facts.day_bounds(last - timedelta(days=days - 1), zone)[0]
    end = ai_facts.day_bounds(last, zone)[1]
    found = ai_facts.period(cur, pid, start, end)
    facts = {"day": last.isoformat(), "timezone": timezone, **found}
    answer = ANSWERS["daily-summary"](facts)
    if days == 1:
        return answer
    head = f"The last {days} days up to {last.isoformat()}."
    text = "\n".join([head, *answer.text.split("\n")[1:]]).replace("of the day", "of these days")
    text = text.replace("on this day", "in these days")
    return TaskAnswer(text, answer.sources, answer.data)


def _chat_answer(
    cur: psycopg.Cursor[Any], pid: str, intent: Intent, timezone: str
) -> tuple[TaskAnswer, dict[str, Any]]:
    """The answer of the program, and what goes with it (a draft or a plan)."""
    kind, params = intent.kind, intent.params
    if kind == "findings":
        answer = _findings_answer(cur, pid, params["severity"])
    elif kind == "impact":
        try:
            answer = ANSWERS["impact"](ai_facts.impact(cur, pid, params["name"]))
        except ai_facts.UnknownThingError:
            answer = TaskAnswer("This resource is not in the latest scans of this project.")
    elif kind == "scan":
        answer = _scan_answer(cur, pid)
    elif kind == "rules":
        answer = _rules_answer(cur, pid)
    elif kind == "fixes":
        answer = _fixes_answer(cur, pid)
    elif kind == "money":
        answer = _money_answer(cur, pid)
    elif kind == "days":
        answer = _days_answer(cur, pid, params, timezone)
    elif kind == "rule_wish":
        draft, why = draft_rule(params["rest"], timezone)
        if draft is None:
            return TaskAnswer(f"I made no rule. {why}"), {}
        text = (
            f"Draft of a rule. It is off and nothing is watched yet.\nIt checks this: "
            f"{draft['plain']}"
        )
        return TaskAnswer(text, (f"project:{pid}",)), {"rule_draft": draft}
    elif kind == "change_wish":
        plan = change_plan(params["request"])
        text = f"A plan for a change. {plan['note']}\nRun this yourself: {plan['command']}"
        return TaskAnswer(text, (f"project:{pid}",)), {"change_plan": plan}
    elif kind == "refused":
        return TaskAnswer(f"I will not do this. {params['why']}"), {"refused": True}
    else:
        return TaskAnswer(f"I do not know that. {CAN_ASK}"), {"can_ask": CAN_ASK}
    return answer, {}


def add_chat_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import ApiError, _parse_uuid, _require_project_access

    def _talk(cur: psycopg.Cursor[Any], pid: str, talk_id: str) -> dict[str, Any]:
        cur.execute(
            "SELECT id, created_at, expires_at FROM chat_talks "
            "WHERE project_id = %s AND id = %s AND expires_at > now()",
            (pid, talk_id),
        )
        row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return row

    @app.post("/v1/projects/{project_id}/chat")
    def chat(
        project_id: str, body: ChatRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        cfg = load_ai_config()
        question = str(redact_and_scrub(body.question))[:500]
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            if body.talk_id:
                talk_id = str(_talk(cur, pid, _parse_uuid(body.talk_id))["id"])
            else:
                cur.execute(
                    "INSERT INTO chat_talks (project_id, user_id) VALUES (%s, %s) RETURNING id",
                    (pid, principal.user_id),
                )
                talk_id = str(cur.fetchone()["id"])
            intent = read_question(body.question)
            if "rest" in intent.params:  # it is kept in the draft, so without secrets
                intent.params["rest"] = str(redact_and_scrub(intent.params["rest"]))
            try:
                answer, extra = _chat_answer(cur, pid, intent, body.timezone)
            except ValueError as exc:
                detail = str(exc)[:200]
                raise ApiError(422, "validation_error", "Validation failed", detail) from exc
            # A wish, a refusal and "I do not know" get no words of a model.
            if intent.kind in ("rule_wish", "change_wish", "refused", "unknown"):
                ai = {
                    "run_id": None,
                    "state": "facts",
                    "text": None,
                    "label": AI_LABEL,
                    "reason": "no model is used for this",
                }
            else:
                facts = {"answer": answer.text, "sources": list(answer.sources)}
                ai = _queue(
                    cur,
                    cfg,
                    pid,
                    principal.user_id,
                    TASKS["chat"],
                    facts,
                    read_only=principal.read_only,
                    question=question,
                    talk_id=talk_id,
                )
            cur.execute(
                """
                INSERT INTO chat_messages
                  (talk_id, project_id, user_id, question, answer, sources, data, run_id)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
                """,
                (
                    talk_id,
                    pid,
                    principal.user_id,
                    question,
                    answer.text,
                    json.dumps(list(answer.sources)),
                    json.dumps(extra),
                    ai["run_id"],
                ),
            )
        return {
            "talk_id": talk_id,
            "answer": answer.text,
            "sources": list(answer.sources),
            "data": extra,
            "said_by": "program",
            "ai": ai,
        }

    @app.get("/v1/projects/{project_id}/chat")
    def list_talks(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                """
                SELECT t.id, t.created_at, t.expires_at,
                  (SELECT question FROM chat_messages m WHERE m.talk_id = t.id
                   ORDER BY m.seq LIMIT 1) AS first_question
                FROM chat_talks t WHERE t.project_id = %s AND t.expires_at > now()
                ORDER BY t.created_at DESC, t.id LIMIT %s
                """,
                (pid, MAX_TALKS),
            )
            rows = cur.fetchall()
        return {
            "items": [
                {
                    "id": str(r["id"]),
                    "created_at": r["created_at"].isoformat(),
                    "expires_at": r["expires_at"].isoformat(),
                    "first_question": r["first_question"] or "",
                }
                for r in rows
            ]
        }

    @app.get("/v1/projects/{project_id}/chat/{talk_id}")
    def get_talk(
        project_id: str, talk_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid, tid = _parse_uuid(project_id), _parse_uuid(talk_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            talk = _talk(cur, pid, tid)
            cur.execute(
                """
                SELECT m.question, m.answer, m.sources, m.data, m.run_id, m.created_at,
                  r.state, r.model_text, r.reason
                FROM chat_messages m LEFT JOIN ai_runs r ON r.id = m.run_id
                WHERE m.talk_id = %s ORDER BY m.seq
                """,
                (tid,),
            )
            rows = cur.fetchall()
        return {
            "id": tid,
            "expires_at": talk["expires_at"].isoformat(),
            "messages": [
                {
                    "question": r["question"],
                    "answer": r["answer"],
                    "sources": r["sources"],
                    "data": r["data"],
                    "said_by": "program",
                    "ai": {
                        "run_id": str(r["run_id"]) if r["run_id"] else None,
                        "state": r["state"] or "facts",
                        "text": r["model_text"],
                        "label": AI_LABEL,
                        "reason": r["reason"] or "",
                    },
                    "created_at": r["created_at"].astimezone(UTC).isoformat(),
                }
                for r in rows
            ],
        }

    @app.delete("/v1/projects/{project_id}/chat/{talk_id}", status_code=204)
    def delete_talk(
        project_id: str, talk_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        pid, tid = _parse_uuid(project_id), _parse_uuid(talk_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            if principal.read_only:
                raise ApiError(403, "forbidden", "Forbidden")
            _talk(cur, pid, tid)
            cur.execute("DELETE FROM chat_talks WHERE project_id = %s AND id = %s", (pid, tid))
        return Response(status_code=204)


__all__ = ["add_ai_routes", "datetime"]
