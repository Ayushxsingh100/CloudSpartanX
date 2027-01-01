"""FastAPI application for CloudSpartanX API under /v1."""

# ruff: noqa: B008

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal

import jwt
import psycopg
from fastapi import Depends, FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from cloudspartanx.problems import cloud_of_key, title
from cloudspartanx_api import observe
from cloudspartanx_api.ai_routes import add_ai_routes
from cloudspartanx_api.auth import (
    RIGHTS,
    Principal,
    can_perform,
    clamp_token_expiry,
    generate_api_token,
    hash_token,
    top_role,
    verify_oidc,
    verify_supabase_jwt,
)
from cloudspartanx_api.check_config import check_at_start
from cloudspartanx_api.config import (
    DEFAULT_PAGE_LIMIT,
    EARLY_TOKEN_BYTES,
    IDEMPOTENCY_TTL_SECONDS,
    JOB_INPUT_TTL_SECONDS,
    MAX_PAGE_LIMIT,
    MAX_REQUEST_BYTES,
    MAX_SNAPSHOT_BYTES,
    RATE_LIMIT_NO_TOKEN_PER_IP,
    RATE_LIMIT_PER_IP,
    RATE_LIMIT_PER_TOKEN,
    RATE_LIMIT_WINDOW_SECONDS,
    Settings,
)
from cloudspartanx_api.connection_routes import add_connection_routes
from cloudspartanx_api.db import append_audit_event, connect, tx_lock, use_pool, user_tx
from cloudspartanx_api.fix_routes import add_fix_routes, end_approvals_of
from cloudspartanx_api.schemas import (
    CreateProjectRequest,
    CreateTokenRequest,
    RenameProjectRequest,
    SetMemberRequest,
    StartCheckRequest,
    SuppressFindingRequest,
    UploadRunRequest,
    UploadSnapshotRequest,
    redact_and_scrub,
)
from cloudspartanx_api.team_routes import add_team_routes
from cloudspartanx_api.watch_routes import add_watch_routes

# The requests that may be larger: a snapshot, and a file of findings of another tool.
_SNAPSHOT_PATH_RE: Final = re.compile(r"/v1/projects/[^/]+/(snapshots|connections/[^/]+/findings)")
_REQUEST_ID_RE: Final = re.compile(r"[A-Za-z0-9._-]{1,64}")


class ApiError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        title: str,
        detail: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(title)
        self.status_code = status_code
        self.code = code
        self.title = title
        self.detail = detail
        self.headers = headers or {}
        self.foreign: tuple[str, str] | None = None  # (user, project) of a stranger


def _log_json(event: str, **fields: Any) -> None:
    observe.log("api", event, **fields)


_LATER: Final = {"Retry-After": "5"}


def _problem(
    status_code: int,
    code: str,
    title: str,
    detail: str,
    request_id: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = {
        "type": f"https://cloudspartanx.dev/problems/{code}",
        "title": title,
        "status": status_code,
        "code": code,
        "detail": detail,
        "request_id": request_id,
    }
    return JSONResponse(
        status_code=status_code,
        content=body,
        media_type="application/problem+json",
        headers=headers,
    )


def _parse_uuid(value: str, *, not_found: bool = True) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        if not_found:
            raise ApiError(404, "not_found", "Not found") from exc
        raise ApiError(400, "invalid_id", "Invalid identifier") from exc


def _encode_cursor(created_at: datetime, item_id: str) -> str:
    raw = json.dumps({"t": created_at.isoformat(), "i": str(item_id)}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str | None) -> tuple[datetime, str] | None:
    if not cursor:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        return datetime.fromisoformat(data["t"]), str(uuid.UUID(data["i"]))
    except Exception as exc:
        raise ApiError(400, "invalid_cursor", "Invalid pagination cursor") from exc


# A fix is alive while it waits, while its approval runs, and after somebody merged it.
_NO_LIVE_FIX_SQL = """NOT EXISTS (
                     SELECT 1 FROM fixes x WHERE x.finding_id = f.id AND (
                       x.merged_at IS NOT NULL OR x.state = 'waiting'
                       OR (x.state = 'approved' AND (x.expires_at IS NULL OR x.expires_at > now()))
                     ))"""

# A suppression that has ended counts as reopened, also before the next upload. A finding whose
# fix was refused or has expired is open again.
_FINDING_STATE_SQL = f"""CASE WHEN f.state = 'suppressed' AND NOT EXISTS (
                     SELECT 1 FROM suppressions s
                     WHERE s.finding_id = f.id AND s.ended_at IS NULL AND s.expires_at > now()
                   ) THEN 'reopened'
                   WHEN f.state = 'in_repair' AND {_NO_LIVE_FIX_SQL} THEN 'open'
                   ELSE f.state END"""


def _encode_finding_cursor(score: int, seen: datetime, item_id: str) -> str:
    raw = json.dumps([int(score), seen.isoformat(), item_id], separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")


def _decode_finding_cursor(cursor: str | None) -> tuple[int, datetime, str] | None:
    if not cursor:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        score, seen, item_id = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        return int(score), datetime.fromisoformat(seen), str(uuid.UUID(item_id))
    except Exception as exc:
        raise ApiError(400, "invalid_cursor", "Invalid pagination cursor") from exc


def _encode_seq(seq: int) -> str:
    return base64.urlsafe_b64encode(str(seq).encode("ascii")).decode("ascii").rstrip("=")


def _decode_seq(cursor: str | None) -> int | None:
    if not cursor:
        return None
    try:
        return int(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode("ascii")[:18])
    except ValueError as exc:
        raise ApiError(400, "invalid_cursor", "Invalid pagination cursor") from exc


def _sha256_json(data: Any) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _check_rate_limit(
    database_url: str,
    bucket_key: str,
    *,
    limit: int,
    window_seconds: int = RATE_LIMIT_WINDOW_SECONDS,
) -> None:
    now = datetime.now(UTC)
    epoch = int(now.timestamp())
    window_start = datetime.fromtimestamp((epoch // window_seconds) * window_seconds, tz=UTC)
    with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO rate_limits (bucket_key, window_start, count)
            VALUES (%s, %s, 1)
            ON CONFLICT (bucket_key) DO UPDATE SET
              count = CASE
                WHEN rate_limits.window_start < EXCLUDED.window_start THEN 1
                ELSE rate_limits.count + 1
              END,
              window_start = CASE
                WHEN rate_limits.window_start < EXCLUDED.window_start THEN EXCLUDED.window_start
                ELSE rate_limits.window_start
              END
            RETURNING count, window_start
            """,
            (bucket_key, window_start),
        )
        row = cur.fetchone()
        assert row is not None
        if int(row["count"]) > limit:
            retry_after = max(
                1,
                int(
                    (row["window_start"] + timedelta(seconds=window_seconds) - now).total_seconds()
                ),
            )
            raise ApiError(
                429,
                "rate_limited",
                "Too many requests",
                "Rate limit exceeded. Retry later.",
                headers={"Retry-After": str(retry_after)},
            )


def _get_roles(cur: psycopg.Cursor[Any], project_id: str, user_id: str) -> frozenset[str]:
    """The roles of a person in a project: their own and those of their teams."""
    cur.execute("SELECT csx_roles_of(%s, %s) AS roles", (project_id, user_id))
    row = cur.fetchone()
    return frozenset(row["roles"] or ()) if row else frozenset()


def _get_member_role(cur: psycopg.Cursor[Any], project_id: str, user_id: str) -> str | None:
    return top_role(_get_roles(cur, project_id, user_id))


def _get_direct_role(cur: psycopg.Cursor[Any], project_id: str, user_id: str) -> str | None:
    cur.execute(
        "SELECT role FROM members WHERE project_id = %s AND user_id = %s",
        (project_id, user_id),
    )
    row = cur.fetchone()
    return str(row["role"]) if row else None


def _require_project_access(
    cur: psycopg.Cursor[Any],
    principal: Principal,
    project_id: str,
    *,
    action: str,
) -> str:
    """Return member role, raising 404 for non-members and 403 for insufficient role."""
    roles = _get_roles(cur, project_id, principal.user_id)
    if not roles:
        error = ApiError(404, "not_found", "Not found")
        error.foreign = (principal.user_id, project_id)
        raise error
    if principal.scoped_project_id is not None and principal.scoped_project_id != project_id:
        raise ApiError(404, "not_found", "Not found")
    if not can_perform(principal, roles, action=action, project_id=project_id):
        raise ApiError(403, "forbidden", "Forbidden")
    return str(top_role(roles))


def _read_idempotency(
    cur: psycopg.Cursor[Any],
    user_id: str,
    project_id: str,
    idem_key: str,
    request_hash: str,
) -> tuple[int, dict[str, Any]] | None:
    # The same key at the same moment: the second request waits here and then finds the answer.
    tx_lock(cur, "idempotency", user_id, project_id, idem_key)
    cur.execute(
        """
        SELECT request_hash, status_code, response_body, expires_at
        FROM idempotency_keys
        WHERE user_id = %s AND project_id = %s AND idem_key = %s
        """,
        (user_id, project_id, idem_key),
    )
    row = cur.fetchone()
    if row is None:
        return None
    if row["expires_at"] <= datetime.now(UTC):
        cur.execute(
            "DELETE FROM idempotency_keys WHERE user_id = %s AND project_id = %s AND idem_key = %s",
            (user_id, project_id, idem_key),
        )
        return None
    if row["request_hash"] != request_hash:
        raise ApiError(
            409,
            "idempotency_conflict",
            "Conflict",
            "Idempotency-Key was already used with a different request payload.",
        )
    return int(row["status_code"]), dict(row["response_body"])


def _save_idempotency(
    cur: psycopg.Cursor[Any],
    user_id: str,
    project_id: str,
    idem_key: str,
    request_hash: str,
    status_code: int,
    response_body: dict[str, Any],
) -> None:
    expires_at = datetime.now(UTC) + timedelta(seconds=IDEMPOTENCY_TTL_SECONDS)
    cur.execute(
        """
        INSERT INTO idempotency_keys (
          user_id, project_id, idem_key, request_hash, status_code, response_body, expires_at
        )
        VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s)
        ON CONFLICT (user_id, project_id, idem_key) DO UPDATE SET
          request_hash = EXCLUDED.request_hash,
          status_code = EXCLUDED.status_code,
          response_body = EXCLUDED.response_body,
          expires_at = EXCLUDED.expires_at
        """,
        (
            user_id,
            project_id,
            idem_key,
            request_hash,
            status_code,
            json.dumps(response_body, default=str),
            expires_at,
        ),
    )


def _insert_job_input(
    cur: psycopg.Cursor[Any], job_id: str, project_id: str, body: StartCheckRequest
) -> None:
    cur.execute(
        """
        INSERT INTO job_inputs (job_id, project_id, old_files, new_files, expires_at)
        VALUES (%s, %s, %s::jsonb, %s::jsonb, now() + make_interval(secs => %s))
        """,
        (
            job_id,
            project_id,
            json.dumps(body.old_files),
            json.dumps(body.new_files),
            JOB_INPUT_TTL_SECONDS,
        ),
    )


def _format_run(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "project_id": str(row["project_id"]),
        "source": row["source"],
        "reported_status": row["reported_status"],
        "status": row["status"],
        "severity": row["severity"],
        "payload": row["payload"],
        "created_at": row["created_at"].isoformat(),
    }


def _add_checked(cur: psycopg.Cursor[Any], pid: str, jobs: list[dict[str, Any]]) -> None:
    """The outcome of the server check of each job, and the hashes of the code that it saw."""
    cur.execute(
        "SELECT job_id, status, old_hash, new_hash FROM runs "
        "WHERE project_id = %s AND job_id = ANY(%s) AND source = 'server_check'",
        (pid, [j["id"] for j in jobs]),
    )
    found = {r["job_id"]: r for r in cur.fetchall()}
    for job in jobs:
        run = found.get(job["id"])
        job["checked"] = run and {
            "status": run["status"],
            "before_hash": run["old_hash"],
            "after_hash": run["new_hash"],
        }


def _format_job(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "project_id": str(row["project_id"]),
        "kind": row["kind"],
        "status": row["status"],
        "attempts": row["attempts"],
        "max_attempts": row["max_attempts"],
        "result": row["result"],
        "checked": row.get("checked"),
        "error": row["error"],
        "created_at": row["created_at"].isoformat(),
        "updated_at": row["updated_at"].isoformat(),
    }


def _security_event(
    database_url: str, kind: str, project: str | None, user: str | None, subject: str
) -> None:
    """Note something that may be misuse. A problem here never changes the answer."""
    try:
        with connect(database_url) as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT csx_security_event(%s, %s::uuid, %s::uuid, %s)",
                (kind, project, user, subject),
            )
    except psycopg.Error as exc:
        _log_json("security_event_lost", level="ERROR", error_type=type(exc).__name__)


def _refused_sign_in(database_url: str, client_ip: str) -> None:
    observe.NUMBERS.count("csx_sign_in_failures_total")
    _security_event(database_url, "bad_token", None, None, observe.ref(client_ip))


_NUMBERS_SERVER: list[Any] = []  # one server for one process


def _start_numbers(database_url: str) -> None:
    observe.NUMBERS.count("csx_sign_in_failures_total", 0)
    observe.NUMBERS.count("csx_audit_write_failures_total", 0)
    observe.NUMBERS.count("csx_http_errors_total", 0, route="unmatched")
    if not _NUMBERS_SERVER:
        server = observe.serve_program(database_url, ())
        if server is not None:
            _NUMBERS_SERVER.append(server)


def _cloud_unjudged(snapshot: dict[str, Any]) -> frozenset[tuple[str, str]]:
    """What a snapshot of Azure or Google cannot call solved. One that cannot be judged is
    refused."""
    from cloudspartanx import cloud_judges

    try:
        return cloud_judges.unjudged(snapshot)
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ApiError(400, "invalid_request", "The resources cannot be judged") from None


def create_app(settings: Settings | None = None, *, jwt_test_key: Any | None = None) -> FastAPI:
    if settings is None:
        check_at_start("api")
    cfg = settings or Settings.from_env()
    app = FastAPI(
        title="CloudSpartanX API",
        version="0.1.0",
        docs_url="/docs",
        redoc_url=None,
    )
    app.state.settings = cfg
    use_pool(cfg.database_url)
    _start_numbers(cfg.database_url)

    @app.middleware("http")
    async def request_guard_middleware(request: Request, call_next: Any) -> Response:
        req_id = request.headers.get("X-Request-Id", "").strip()
        if not _REQUEST_ID_RE.fullmatch(req_id):
            req_id = str(uuid.uuid4())
        request.state.request_id = req_id
        observe.request_id.set(req_id)
        observe.trace_parent.set("")  # a trace of a caller is not taken over

        # Streaming body size limit before parsing: 1 MB, and more only for a snapshot
        if request.method in ("POST", "PUT", "PATCH"):
            refused = await _refused_before_reading(request, req_id)
            if refused is not None:
                return refused
            snapshot = request.method == "POST" and _SNAPSHOT_PATH_RE.fullmatch(request.url.path)
            max_bytes = MAX_SNAPSHOT_BYTES if snapshot else MAX_REQUEST_BYTES
            cl = request.headers.get("content-length")
            if cl is not None:
                try:
                    if int(cl) > max_bytes:
                        return _problem(
                            413,
                            "payload_too_large",
                            "Payload too large",
                            f"Request body exceeds {max_bytes} bytes.",
                            req_id,
                        )
                except ValueError:
                    return _problem(
                        400, "invalid_content_length", "Invalid Content-Length", "", req_id
                    )

            chunks: list[bytes] = []
            total = 0
            async for chunk in request.stream():
                total += len(chunk)
                if total > max_bytes:
                    return _problem(
                        413,
                        "payload_too_large",
                        "Payload too large",
                        f"Request body exceeds {max_bytes} bytes.",
                        req_id,
                    )
                chunks.append(chunk)
            body = b"".join(chunks)
            request._body = body  # noqa: SLF001

        start = datetime.now(UTC)
        with observe.span("api", request.method) as attributes:
            try:
                response = await call_next(request)
            except Exception as exc:
                # Never let the server print the error: a database error can hold the sent content.
                _log_json("unhandled_error", level="ERROR", error_type=type(exc).__name__)
                response = _problem(500, "internal_error", "Internal server error", "", req_id)
            route = getattr(request.scope.get("route"), "path", "unmatched")
            attributes.update({"http.route": route, "http.status_code": response.status_code})
            trace = observe.trace_parent.get()
        elapsed_ms = int((datetime.now(UTC) - start).total_seconds() * 1000)
        response.headers["X-Request-Id"] = req_id
        _log_json(
            "http_request",
            method=request.method,
            path=route,
            operation=f"{request.method} {route}",
            status=response.status_code,
            ms=elapsed_ms,
            duration_ms=elapsed_ms,
            trace_id=trace.split("-")[1] if trace else "",
        )
        observe.NUMBERS.count(
            "csx_http_requests_total",
            method=request.method,
            route=route,
            status=str(response.status_code),
        )
        if response.status_code >= 500:
            observe.NUMBERS.count("csx_http_errors_total", route=route)
        observe.NUMBERS.took(elapsed_ms / 1000, route=route)
        return response

    async def _refused_before_reading(request: Request, req_id: str) -> JSONResponse | None:
        """A large body is read only for somebody who has a good token."""
        if not cfg.database_url or request.url.path.startswith("/v1/hooks/"):
            return None  # a hook has a signature over its body and no token
        length = request.headers.get("content-length", "")
        chunked = "chunked" in request.headers.get("transfer-encoding", "").lower()
        if not chunked and not (length.isdigit() and int(length) > EARLY_TOKEN_BYTES):
            return None
        try:
            request.state.principal = await run_in_threadpool(
                get_principal, request, request.headers.get("authorization")
            )
        except ApiError as exc:
            return _problem(exc.status_code, exc.code, exc.title, exc.detail, req_id, exc.headers)
        except psycopg.Error:
            return _problem(503, "unavailable", "Service unavailable", "", req_id, _LATER)
        return None

    # Added last, so it runs first: too much load is answered before anything else is done.
    limit = int(os.environ.get("CSX_MAX_REQUESTS", "64"))
    busy = [0]  # one event loop changes it, so it needs no lock

    @app.middleware("http")
    async def load_guard_middleware(request: Request, call_next: Any) -> Response:
        if request.url.path in ("/healthz", "/readyz"):
            return await call_next(request)
        if busy[0] >= limit:
            observe.NUMBERS.count("csx_requests_refused_total")
            detail = "Too many requests at once. Try again in a moment."
            rid = str(uuid.uuid4())
            return _problem(503, "busy", "Service unavailable", detail, rid, _LATER)
        busy[0] += 1
        try:
            return await call_next(request)
        finally:
            busy[0] -= 1

    # Added after the guards, so also their answers can be read by the website.
    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(cfg.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Request-Id"],
        )

    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        if exc.foreign and cfg.database_url:
            user, pid = exc.foreign
            _security_event(cfg.database_url, "foreign_project", pid, user, observe.ref(user))
        return _problem(exc.status_code, exc.code, exc.title, exc.detail, req_id, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        # Return only field names and error types, never raw request values
        fields = [
            ".".join(str(p) for p in err.get("loc", ()) if p != "body") for err in exc.errors()[:10]
        ]
        detail = (
            f"Invalid fields: {', '.join(f for f in fields if f)}" if fields else "Invalid request."
        )
        return _problem(422, "validation_error", "Validation failed", detail, req_id)

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        code = "not_found" if exc.status_code == 404 else "http_error"
        title = str(exc.detail) if exc.status_code in (404, 405) else "Request failed"
        return _problem(exc.status_code, code, title, "", req_id)

    @app.exception_handler(psycopg.Error)
    async def handle_database_error(request: Request, exc: psycopg.Error) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        _log_json("database_error", request_id=req_id, error_type=type(exc).__name__)
        if str(exc).startswith("approvals are stopped"):
            detail = "An owner stopped approvals in this project."
            return _problem(409, "approvals_stopped", "Conflict", detail, req_id)
        if isinstance(exc, psycopg.OperationalError):
            return _problem(503, "unavailable", "Service unavailable", "", req_id, _LATER)
        return _problem(500, "internal_error", "Internal server error", "", req_id)

    def _require_db() -> str:
        if not cfg.database_url:
            raise ApiError(503, "not_configured", "Service unavailable")
        return cfg.database_url

    def get_principal(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Principal:
        # Looked at already, before a large body was read.
        early = getattr(request.state, "principal", None)
        if early is not None:
            return early
        db_url = _require_db()
        client_ip = request.client.host if request.client else "unknown"
        if not authorization or not authorization.startswith("Bearer "):
            _check_rate_limit(db_url, f"none:{client_ip}", limit=RATE_LIMIT_NO_TOKEN_PER_IP)
            raise ApiError(401, "unauthorized", "Authentication required")
        raw_token = authorization[len("Bearer ") :].strip()
        if not raw_token:
            _check_rate_limit(db_url, f"none:{client_ip}", limit=RATE_LIMIT_NO_TOKEN_PER_IP)
            raise ApiError(401, "unauthorized", "Authentication required")

        if raw_token.startswith("csx_"):
            digest = hash_token(raw_token)
            with connect(db_url) as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute("SELECT * FROM csx_find_token(%s)", (digest,))
                row = cur.fetchone()
            if (
                row is None
                or row["revoked_at"] is not None
                or row["expires_at"] <= datetime.now(UTC)
            ):
                _refused_sign_in(db_url, client_ip)
                _check_rate_limit(db_url, f"ip:{client_ip}", limit=RATE_LIMIT_PER_IP)
                raise ApiError(401, "invalid_token", "Invalid or expired token")
            _check_rate_limit(db_url, f"tok:{row['id']}", limit=RATE_LIMIT_PER_TOKEN)
            return Principal(
                user_id=str(row["user_id"]),
                token_id=str(row["id"]),
                scoped_project_id=str(row["project_id"]) if row["project_id"] else None,
                read_only=bool(row["read_only"]),
                auth_kind="token",
            )

        # A token of a sign-in provider.
        _check_rate_limit(db_url, f"ip:{client_ip}", limit=RATE_LIMIT_PER_IP)
        if cfg.oidc:
            try:
                found = _oidc_principal(db_url, raw_token)
            except ApiError:
                _refused_sign_in(db_url, client_ip)
                raise
            if found is not None:
                return found
        try:
            claims = verify_supabase_jwt(raw_token, cfg, jwks_key=jwt_test_key)
        except jwt.PyJWTError as exc:
            _refused_sign_in(db_url, client_ip)
            raise ApiError(401, "invalid_token", "Invalid or expired token") from exc
        sub = str(claims.get("sub", "")).strip()
        if not sub:
            raise ApiError(401, "invalid_token", "Invalid token subject")
        meta = claims.get("user_metadata")
        name = claims.get("name") or (meta.get("name") if isinstance(meta, dict) else None)
        display_name = str(name or "").replace("\0", "").strip()[:120]
        if not display_name or "@" in display_name:  # never keep an email address
            display_name = "GitHub User"
        with connect(db_url) as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute("SELECT csx_sign_in(%s, %s) AS id", (sub.replace("\0", ""), display_name))
            row = cur.fetchone()
            assert row is not None
            user_id = str(row["id"])
            _refuse_signed_out(cur, user_id, claims)
        return Principal(user_id=user_id, auth_kind="jwt")

    def _refuse_signed_out(cur: psycopg.Cursor[Any], user_id: str, claims: dict[str, Any]) -> None:
        cur.execute("SELECT csx_signed_out_at(%s) AS at", (user_id,))
        at = cur.fetchone()["at"]
        issued = claims.get("iat")
        if at is not None and (not isinstance(issued, int | float) or issued <= at.timestamp()):
            raise ApiError(401, "invalid_token", "Invalid or expired token")

    def _oidc_principal(db_url: str, raw_token: str) -> Principal | None:
        try:
            found = verify_oidc(raw_token, cfg.oidc)
        except (jwt.PyJWTError, ValueError) as exc:
            raise ApiError(401, "invalid_token", "Invalid or expired token") from exc
        if found is None:
            return None
        provider, claims = found
        sub = str(claims.get("sub", "")).replace("\0", "").strip()
        if not sub:
            raise ApiError(401, "invalid_token", "Invalid token subject")
        name = str(claims.get("name") or "").replace("\0", "").strip()[:120]
        if not name or "@" in name:  # never keep an email address
            name = f"{provider.name} user"
        groups = claims.get(provider.groups_claim)
        groups = (
            sorted({str(g)[:200] for g in groups if isinstance(g, str) and "\0" not in g})
            if isinstance(groups, list)
            else []
        )
        with connect(db_url) as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute("SELECT csx_sign_in_with(%s, %s, %s) AS id", (provider.name, sub, name))
            user_id = str(cur.fetchone()["id"])
            _refuse_signed_out(cur, user_id, claims)
            cur.execute("SELECT set_config('app.user_id', %s, true)", (user_id,))
            cur.execute("SELECT csx_sync_groups(%s, %s)", (provider.name, groups))
        return Principal(user_id=user_id, auth_kind="jwt")

    # --- Health endpoints (no auth, no details) ---
    @app.get("/healthz")
    async def healthz() -> dict[str, str]:  # answers also when every worker thread is busy
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> Response:
        if not cfg.database_url:
            return JSONResponse(status_code=503, content={"status": "unavailable"})
        try:
            # Not from the pool: this asks whether the database is there now.
            with psycopg.connect(cfg.database_url, connect_timeout=2) as conn:
                conn.execute("SELECT 1")
            return JSONResponse(status_code=200, content={"status": "ok"})
        except Exception:
            return JSONResponse(status_code=503, content={"status": "unavailable"})

    # --- /v1/me ---
    @app.get("/v1/me")
    def get_me(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute(
                "SELECT id, provider, display_name, created_at FROM users WHERE id = %s",
                (principal.user_id,),
            )
            row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        if row["provider"] == "automation":
            raise ApiError(403, "forbidden", "A token of a program cannot sign in")
        return {
            "id": str(row["id"]),
            "provider": row["provider"],
            "display_name": row["display_name"],
            "created_at": row["created_at"].isoformat(),
        }

    @app.delete("/v1/me", status_code=204)
    def delete_me(principal: Principal = Depends(get_principal)) -> Response:
        if principal.limited:
            raise ApiError(403, "forbidden", "Forbidden")
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute(
                "SELECT project_id, role FROM members WHERE user_id = %s",
                (principal.user_id,),
            )
            for pid in sorted(str(m["project_id"]) for m in cur.fetchall()):
                tx_lock(cur, "members", pid)
            cur.execute(
                "SELECT project_id, role FROM members WHERE user_id = %s",
                (principal.user_id,),
            )
            memberships = cur.fetchall()
            solo_projects: list[str] = []
            for m in memberships:
                pid = str(m["project_id"])
                cur.execute(
                    "SELECT count(*) AS n FROM members "
                    "WHERE project_id = %s AND role <> 'automation'",
                    (pid,),
                )
                total_members = int(cur.fetchone()["n"])
                if total_members == 1:
                    solo_projects.append(pid)
                elif m["role"] == "owner":
                    cur.execute(
                        "SELECT count(*) AS n FROM members "
                        "WHERE project_id = %s AND role = 'owner'",
                        (pid,),
                    )
                    owners = int(cur.fetchone()["n"])
                    if owners <= 1:
                        raise ApiError(
                            409,
                            "last_owner",
                            "Conflict",
                            "Cannot delete account while last owner of a shared project.",
                        )
            for pid in solo_projects:
                cur.execute("DELETE FROM projects WHERE id = %s", (pid,))
            cur.execute("SELECT csx_hand_over_organisations()")
            cur.execute("DELETE FROM users WHERE id = %s", (principal.user_id,))
        return Response(status_code=204)

    # --- /v1/tokens ---
    @app.post("/v1/tokens", status_code=201)
    def create_token(
        body: CreateTokenRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        if principal.limited:
            raise ApiError(403, "forbidden", "A limited token cannot create tokens")
        scoped_pid = _parse_uuid(body.project_id) if body.project_id is not None else None

        db_url = _require_db()
        plain, digest = generate_api_token()
        expires_at = clamp_token_expiry(body.days)
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            if scoped_pid is not None:
                _require_project_access(cur, principal, scoped_pid, action="read")
            cur.execute(
                """
                INSERT INTO api_tokens
                  (user_id, token_hash, label, project_id, read_only, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id, label, project_id, read_only, expires_at, created_at
                """,
                (principal.user_id, digest, body.label, scoped_pid, body.read_only, expires_at),
            )
            row = cur.fetchone()
            assert row is not None
            append_audit_event(
                cur,
                project_id=scoped_pid,
                actor_id=principal.user_id,
                action="token.created",
                target_id=str(row["id"]),
            )
        return {
            "id": str(row["id"]),
            "label": row["label"],
            "token": plain,
            "project_id": str(row["project_id"]) if row["project_id"] else None,
            "read_only": bool(row["read_only"]),
            "expires_at": row["expires_at"].isoformat(),
            "created_at": row["created_at"].isoformat(),
        }

    @app.get("/v1/tokens")
    def list_tokens(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        own_only = principal.token_id if principal.limited else None
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute(
                """
                SELECT id, label, project_id, read_only, expires_at, revoked_at, created_at
                FROM api_tokens
                WHERE user_id = %s AND (%s::uuid IS NULL OR id = %s::uuid)
                ORDER BY created_at DESC, id DESC
                """,
                (principal.user_id, own_only, own_only),
            )
            rows = cur.fetchall()
        return {
            "items": [
                {
                    "id": str(r["id"]),
                    "label": r["label"],
                    "project_id": str(r["project_id"]) if r["project_id"] else None,
                    "read_only": bool(r["read_only"]),
                    "expires_at": r["expires_at"].isoformat(),
                    "revoked_at": r["revoked_at"].isoformat() if r["revoked_at"] else None,
                    "created_at": r["created_at"].isoformat(),
                }
                for r in rows
            ]
        }

    @app.delete("/v1/tokens/{token_id}", status_code=204)
    def revoke_token(
        token_id: str,
        principal: Principal = Depends(get_principal),
    ) -> Response:
        tid = _parse_uuid(token_id)
        if principal.limited and tid != principal.token_id:
            raise ApiError(404, "not_found", "Not found")
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute(
                """
                UPDATE api_tokens
                SET revoked_at = COALESCE(revoked_at, now())
                WHERE id = %s AND user_id = %s
                RETURNING id, project_id
                """,
                (tid, principal.user_id),
            )
            row = cur.fetchone()
            if row is None:
                raise ApiError(404, "not_found", "Not found")
            append_audit_event(
                cur,
                project_id=str(row["project_id"]) if row["project_id"] else None,
                actor_id=principal.user_id,
                action="token.revoked",
                target_id=tid,
            )
        return Response(status_code=204)

    # --- /v1/projects ---
    @app.post("/v1/projects", status_code=201)
    def create_project(
        body: CreateProjectRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        if principal.limited:
            raise ApiError(403, "forbidden", "Forbidden")
        db_url = _require_db()
        pid = str(uuid.uuid4())
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            # Generate UUID upfront and avoid RETURNING before the owner membership row exists,
            # because PostgreSQL checks the SELECT RLS policy on INSERT ... RETURNING.
            cur.execute(
                "INSERT INTO projects (id, name) VALUES (%s, %s)",
                (pid, body.name),
            )
            cur.execute(
                "INSERT INTO members (project_id, user_id, role) VALUES (%s, %s, 'owner')",
                (pid, principal.user_id),
            )
            cur.execute("SELECT id, name, created_at FROM projects WHERE id = %s", (pid,))
            proj = cur.fetchone()
            assert proj is not None
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="project.created",
                target_id=pid,
            )
        return {
            "id": pid,
            "name": proj["name"],
            "role": "owner",
            "created_at": proj["created_at"].isoformat(),
        }

    @app.get("/v1/projects")
    def list_projects(
        limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        decoded = _decode_cursor(cursor)
        db_url = _require_db()
        params: list[Any] = [principal.user_id]
        where = ["cardinality(csx_roles_of(p.id, %s)) > 0"]
        if principal.scoped_project_id is not None:
            where.append("p.id = %s")
            params.append(principal.scoped_project_id)
        if decoded is not None:
            where.append("(p.created_at, p.id) < (%s, %s)")
            params.extend([decoded[0], decoded[1]])
        params.append(limit + 1)
        sql = f"""
            SELECT p.id, p.name, csx_roles_of(p.id, %s) AS roles, p.created_at,
              p.organisation_id
            FROM projects p
            WHERE {' AND '.join(where)}
            ORDER BY p.created_at DESC, p.id DESC
            LIMIT %s
        """
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute(sql, [principal.user_id, *params])
            rows = cur.fetchall()
        has_more = len(rows) > limit
        page = rows[:limit]
        next_cursor = (
            _encode_cursor(page[-1]["created_at"], str(page[-1]["id"]))
            if has_more and page
            else None
        )
        return {
            "items": [
                {
                    "id": str(r["id"]),
                    "name": r["name"],
                    "role": top_role(r["roles"]),
                    "organisation_id": str(r["organisation_id"]),
                    "created_at": r["created_at"].isoformat(),
                }
                for r in page
            ],
            "next_cursor": next_cursor,
        }

    @app.get("/v1/projects/{project_id}")
    def get_project(
        project_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            role = _require_project_access(cur, principal, pid, action="read")
            cur.execute("SELECT id, name, created_at FROM projects WHERE id = %s", (pid,))
            row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return {
            "id": str(row["id"]),
            "name": row["name"],
            "role": role,
            "created_at": row["created_at"].isoformat(),
        }

    @app.patch("/v1/projects/{project_id}")
    def rename_project(
        project_id: str,
        body: RenameProjectRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            role = _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "UPDATE projects SET name = %s WHERE id = %s RETURNING id, name, created_at",
                (body.name, pid),
            )
            row = cur.fetchone()
            if row is None:
                raise ApiError(404, "not_found", "Not found")
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="project.renamed",
                target_id=pid,
            )
        return {
            "id": str(row["id"]),
            "name": row["name"],
            "role": role,
            "created_at": row["created_at"].isoformat(),
        }

    @app.delete("/v1/projects/{project_id}", status_code=204)
    def delete_project(
        project_id: str,
        principal: Principal = Depends(get_principal),
    ) -> Response:
        pid = _parse_uuid(project_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="project.deleted",
                target_id=pid,
            )
            cur.execute("DELETE FROM projects WHERE id = %s", (pid,))
        return Response(status_code=204)

    # --- /v1/projects/{id}/members ---
    @app.get("/v1/projects/{project_id}/members")
    def list_members(
        project_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                """
                SELECT m.user_id, u.display_name, m.role, m.created_at
                FROM members m
                JOIN users u ON u.id = m.user_id
                WHERE m.project_id = %s
                ORDER BY m.created_at ASC, m.user_id ASC
                """,
                (pid,),
            )
            rows = cur.fetchall()
        return {
            "items": [
                {
                    "user_id": str(r["user_id"]),
                    "display_name": r["display_name"],
                    "role": r["role"],
                    "created_at": r["created_at"].isoformat(),
                }
                for r in rows
            ]
        }

    @app.put("/v1/projects/{project_id}/members/{member_user_id}")
    def set_member(
        project_id: str,
        member_user_id: str,
        body: SetMemberRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        uid = _parse_uuid(member_user_id)
        if body.user_id != member_user_id and _parse_uuid(body.user_id) != uid:
            raise ApiError(400, "invalid_request", "Body user_id must match path")
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)
            _require_project_access(cur, principal, pid, action="admin")
            current = _get_direct_role(cur, pid, uid)
            if current == "automation":
                raise ApiError(409, "a_program", "Conflict", "This is the token of a program.")
            if current == "owner" and body.role != "owner":
                cur.execute(
                    "SELECT count(*) AS n FROM members WHERE project_id = %s AND role = 'owner'",
                    (pid,),
                )
                if int(cur.fetchone()["n"]) <= 1:
                    raise ApiError(
                        409, "last_owner", "Conflict", "Project must keep at least one owner."
                    )
            if current is None:
                # The database refuses an unknown user. Say so instead of failing.
                try:
                    with cur.connection.transaction():
                        cur.execute(
                            "INSERT INTO members (project_id, user_id, role) VALUES (%s, %s, %s)",
                            (pid, uid, body.role),
                        )
                except psycopg.errors.ForeignKeyViolation as exc:
                    raise ApiError(404, "not_found", "Not found", "Unknown user.") from exc
            cur.execute(
                """
                INSERT INTO members (project_id, user_id, role)
                VALUES (%s, %s, %s)
                ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role
                RETURNING project_id, user_id, role, created_at
                """,
                (pid, uid, body.role),
            )
            row = cur.fetchone()
            assert row is not None
            if not _get_roles(cur, pid, uid) & RIGHTS["decide"]:
                end_approvals_of(cur, pid, uid)
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="member.role_set",
                target_id=uid,
            )
        return {
            "project_id": pid,
            "user_id": uid,
            "role": row["role"],
            "created_at": row["created_at"].isoformat(),
        }

    @app.delete("/v1/projects/{project_id}/members/{member_user_id}", status_code=204)
    def remove_member(
        project_id: str,
        member_user_id: str,
        principal: Principal = Depends(get_principal),
    ) -> Response:
        pid = _parse_uuid(project_id)
        uid = _parse_uuid(member_user_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)
            _require_project_access(cur, principal, pid, action="admin")
            current = _get_direct_role(cur, pid, uid)
            if current is None:
                raise ApiError(404, "not_found", "Not found")
            if current == "automation":
                raise ApiError(409, "a_program", "Conflict", "Revoke the token of the program.")
            if current == "owner":
                cur.execute(
                    "SELECT count(*) AS n FROM members WHERE project_id = %s AND role = 'owner'",
                    (pid,),
                )
                if int(cur.fetchone()["n"]) <= 1:
                    raise ApiError(
                        409, "last_owner", "Conflict", "Project must keep at least one owner."
                    )
            cur.execute("DELETE FROM members WHERE project_id = %s AND user_id = %s", (pid, uid))
            end_approvals_of(cur, pid, uid)
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="member.removed",
                target_id=uid,
            )
        return Response(status_code=204)

    # --- /v1/projects/{id}/runs ---
    @app.post("/v1/projects/{project_id}/runs", status_code=201)
    def upload_run(
        project_id: str,
        body: UploadRunRequest,
        idempotency_key: str | None = Header(
            default=None, alias="Idempotency-Key", min_length=1, max_length=128
        ),
        principal: Principal = Depends(get_principal),
    ) -> Response:
        pid = _parse_uuid(project_id)
        raw_payload = body.model_dump(by_alias=True, exclude_none=True)
        req_hash = _sha256_json(raw_payload)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            if idempotency_key:
                cached = _read_idempotency(cur, principal.user_id, pid, idempotency_key, req_hash)
                if cached is not None:
                    # Only the ID is kept with the key, so a deleted run is really gone.
                    cur.execute(
                        """
                        SELECT id, project_id, source, reported_status, status, severity,
                          payload, created_at
                        FROM runs WHERE project_id = %s AND id = %s
                        """,
                        (pid, cached[1]["id"]),
                    )
                    first = cur.fetchone()
                    if first is None:
                        raise ApiError(404, "not_found", "Not found", "The run was deleted.")
                    return JSONResponse(status_code=cached[0], content=_format_run(first))
            clean_payload = redact_and_scrub(raw_payload)
            severity = str(clean_payload["finding"]["severity"])[:32]
            reported_status = body.status
            cur.execute(
                """
                INSERT INTO runs
                  (project_id, source, reported_status, status, severity, payload, created_by)
                VALUES (%s, 'uploaded', %s, 'claim', %s, %s::jsonb, %s)
                RETURNING id, project_id, source, reported_status, status, severity,
                  payload, created_at
                """,
                (
                    pid,
                    reported_status,
                    severity,
                    json.dumps(clean_payload),
                    principal.user_id,
                ),
            )
            row = cur.fetchone()
            assert row is not None
            result = _format_run(row)
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="run.uploaded",
                target_id=result["id"],
            )
            if idempotency_key:
                _save_idempotency(
                    cur,
                    principal.user_id,
                    pid,
                    idempotency_key,
                    req_hash,
                    201,
                    {"id": result["id"]},
                )
        return JSONResponse(status_code=201, content=result)

    @app.get("/v1/projects/{project_id}/runs")
    def list_runs(
        project_id: str,
        status: str | None = Query(default=None),
        reported_status: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        since: datetime | None = Query(default=None),
        until: datetime | None = Query(default=None),
        limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        decoded = _decode_cursor(cursor)
        db_url = _require_db()
        where = ["project_id = %s"]
        params: list[Any] = [pid]
        if status:
            where.append("status = %s")
            params.append(status)
        if reported_status:
            where.append("reported_status = %s")
            params.append(reported_status)
        if severity:
            where.append("severity = %s")
            params.append(severity)
        if since:
            where.append("created_at >= %s")
            params.append(since)
        if until:
            where.append("created_at <= %s")
            params.append(until)
        if decoded is not None:
            where.append("(created_at, id) < (%s, %s)")
            params.extend([decoded[0], decoded[1]])
        params.append(limit + 1)
        sql = f"""
            SELECT id, project_id, source, reported_status, status, severity, payload, created_at
            FROM runs
            WHERE {' AND '.join(where)}
            ORDER BY created_at DESC, id DESC
            LIMIT %s
        """
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(sql, params)
            rows = cur.fetchall()
        has_more = len(rows) > limit
        page = rows[:limit]
        next_cursor = (
            _encode_cursor(page[-1]["created_at"], str(page[-1]["id"]))
            if has_more and page
            else None
        )
        return {"items": [_format_run(r) for r in page], "next_cursor": next_cursor}

    @app.get("/v1/projects/{project_id}/runs/{run_id}")
    def get_run(
        project_id: str,
        run_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        rid = _parse_uuid(run_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                """
                SELECT id, project_id, source, reported_status, status, severity,
                  payload, created_at
                FROM runs
                WHERE project_id = %s AND id = %s
                """,
                (pid, rid),
            )
            row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return _format_run(row)

    @app.delete("/v1/projects/{project_id}/runs/{run_id}", status_code=204)
    def delete_run(
        project_id: str,
        run_id: str,
        principal: Principal = Depends(get_principal),
    ) -> Response:
        pid = _parse_uuid(project_id)
        rid = _parse_uuid(run_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "DELETE FROM runs WHERE project_id = %s AND id = %s RETURNING id",
                (pid, rid),
            )
            if cur.fetchone() is None:
                raise ApiError(404, "not_found", "Not found")
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="run.deleted",
                target_id=rid,
            )
        return Response(status_code=204)

    # --- /v1/projects/{id}/checks & /jobs ---
    @app.post("/v1/projects/{project_id}/checks", status_code=202)
    def start_check(
        project_id: str,
        body: StartCheckRequest,
        idempotency_key: str | None = Header(
            default=None, alias="Idempotency-Key", min_length=1, max_length=128
        ),
        principal: Principal = Depends(get_principal),
    ) -> Response:
        pid = _parse_uuid(project_id)
        req_hash = _sha256_json({"old_files": body.old_files, "new_files": body.new_files})
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            if idempotency_key:
                cached = _read_idempotency(cur, principal.user_id, pid, idempotency_key, req_hash)
                if cached is not None:
                    return JSONResponse(status_code=cached[0], content=cached[1])
            cur.execute(
                """
                INSERT INTO jobs (project_id, kind, status, created_by)
                VALUES (%s, 'check', 'queued', %s)
                RETURNING id, project_id, kind, status, attempts, max_attempts,
                  result, error, created_at, updated_at
                """,
                (pid, principal.user_id),
            )
            job_row = cur.fetchone()
            assert job_row is not None
            job_id = str(job_row["id"])
            _insert_job_input(cur, job_id, pid, body)
            result = _format_job(job_row)
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="job.created",
                target_id=job_id,
            )
            if idempotency_key:
                _save_idempotency(
                    cur, principal.user_id, pid, idempotency_key, req_hash, 202, result
                )
        return JSONResponse(status_code=202, content=result)

    @app.get("/v1/projects/{project_id}/jobs")
    def list_jobs(
        project_id: str,
        status: Literal["queued", "running", "done", "failed", "cancelled"] | None = Query(
            default=None
        ),
        since: datetime | None = Query(default=None),
        until: datetime | None = Query(default=None),
        limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        decoded = _decode_cursor(cursor)
        db_url = _require_db()
        where = ["project_id = %s"]
        params: list[Any] = [pid]
        if status:
            where.append("status = %s")
            params.append(status)
        if since:
            where.append("created_at >= %s")
            params.append(since)
        if until:
            where.append("created_at <= %s")
            params.append(until)
        if decoded is not None:
            where.append("(created_at, id) < (%s, %s)")
            params.extend([decoded[0], decoded[1]])
        params.append(limit + 1)
        sql = f"""
            SELECT id, project_id, kind, status, attempts, max_attempts,
              result, error, created_at, updated_at
            FROM jobs
            WHERE {' AND '.join(where)}
            ORDER BY created_at DESC, id DESC
            LIMIT %s
        """
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(sql, params)
            rows = cur.fetchall()
            _add_checked(cur, pid, rows)
        has_more = len(rows) > limit
        page = rows[:limit]
        next_cursor = (
            _encode_cursor(page[-1]["created_at"], str(page[-1]["id"]))
            if has_more and page
            else None
        )
        return {"items": [_format_job(r) for r in page], "next_cursor": next_cursor}

    @app.get("/v1/projects/{project_id}/jobs/{job_id}")
    def get_job(
        project_id: str,
        job_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        jid = _parse_uuid(job_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                """
                SELECT id, project_id, kind, status, attempts, max_attempts,
                  result, error, created_at, updated_at
                FROM jobs
                WHERE project_id = %s AND id = %s
                """,
                (pid, jid),
            )
            row = cur.fetchone()
            _add_checked(cur, pid, [row] if row else [])
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return _format_job(row)

    @app.post("/v1/projects/{project_id}/jobs/{job_id}/cancel")
    def cancel_job(
        project_id: str,
        job_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        jid = _parse_uuid(job_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            cur.execute(
                """
                UPDATE jobs
                SET status = 'cancelled', lease_token = NULL,
                    lease_expires_at = NULL, updated_at = now()
                WHERE project_id = %s AND id = %s AND status IN ('queued', 'running')
                RETURNING id, project_id, kind, status, attempts, max_attempts,
                  result, error, created_at, updated_at
                """,
                (pid, jid),
            )
            row = cur.fetchone()
            if row is None:
                cur.execute("SELECT status FROM jobs WHERE project_id = %s AND id = %s", (pid, jid))
                existing = cur.fetchone()
                if existing is None:
                    raise ApiError(404, "not_found", "Not found")
                raise ApiError(
                    409,
                    "invalid_state",
                    "Conflict",
                    "Job cannot be cancelled in its current state.",
                )
            cur.execute("DELETE FROM job_inputs WHERE job_id = %s", (jid,))
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="job.cancelled",
                target_id=jid,
            )
        return _format_job(row)

    @app.post("/v1/projects/{project_id}/jobs/{job_id}/retry")
    def retry_job(
        project_id: str,
        job_id: str,
        body: StartCheckRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        jid = _parse_uuid(job_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            # The files were deleted when the job failed, so the caller sends them again.
            cur.execute(
                """
                UPDATE jobs
                SET status = 'queued', attempts = 0, error = NULL, lease_token = NULL,
                    lease_expires_at = NULL, updated_at = now()
                WHERE project_id = %s AND id = %s AND status = 'failed'
                RETURNING id, project_id, kind, status, attempts, max_attempts,
                  result, error, created_at, updated_at
                """,
                (pid, jid),
            )
            row = cur.fetchone()
            if row is None:
                cur.execute("SELECT status FROM jobs WHERE project_id = %s AND id = %s", (pid, jid))
                existing = cur.fetchone()
                if existing is None:
                    raise ApiError(404, "not_found", "Not found")
                raise ApiError(409, "invalid_state", "Conflict", "Only failed jobs can be retried.")
            _insert_job_input(cur, jid, pid, body)
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="job.retried",
                target_id=jid,
            )
        return _format_job(row)

    # --- /v1/projects/{id}/audit ---
    @app.get("/v1/projects/{project_id}/audit")
    def list_audit(
        project_id: str,
        limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        decoded = _decode_seq(cursor)
        db_url = _require_db()
        where = ["project_id = %s"]
        params: list[Any] = [pid]
        if decoded is not None:
            where.append("seq < %s")
            params.append(decoded)
        params.append(limit + 1)
        sql = f"""
            SELECT id, seq, project_id, actor_id, action, target_id,
              prev_hash, event_hash, created_at
            FROM audit_events
            WHERE {' AND '.join(where)}
            ORDER BY seq DESC
            LIMIT %s
        """
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="audit")
            cur.execute(sql, params)
            rows = cur.fetchall()
        has_more = len(rows) > limit
        page = rows[:limit]
        next_cursor = _encode_seq(int(page[-1]["seq"])) if has_more and page else None
        return {
            "items": [
                {
                    "id": str(r["id"]),
                    "seq": int(r["seq"]),
                    "project_id": str(r["project_id"]) if r["project_id"] else None,
                    "actor_id": str(r["actor_id"]) if r["actor_id"] else None,
                    "action": r["action"],
                    "target_id": r["target_id"],
                    "prev_hash": r["prev_hash"],
                    "event_hash": r["event_hash"],
                    "created_at": r["created_at"].isoformat(),
                }
                for r in page
            ],
            "next_cursor": next_cursor,
        }

    # --- /v1/projects/{id}/snapshots, /resources, /findings (Phase 7G) ---
    @app.post("/v1/projects/{project_id}/snapshots", status_code=201)
    def upload_snapshot(
        project_id: str,
        body: UploadSnapshotRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        from cloudspartanx.findings_lifecycle import (
            FindingRecord,
            Suppression,
            apply_scan_to_findings,
            finding_fingerprint,
        )
        from cloudspartanx.guard_rules import RULE_PREFIX
        from cloudspartanx.risk import compute_risk_score
        from cloudspartanx.snapshot import (
            MAX_FUTURE_MINUTES,
            check_resource_record,
            snapshot_freshness,
            states_that_count,
        )
        from cloudspartanx_api.fix_routes import messages_for_findings, prove_after_merge
        from cloudspartanx_api.guard_routes import run_rules_on_upload

        pid = _parse_uuid(project_id)
        try:
            captured_at = datetime.fromisoformat(body.captured_at.replace("Z", "+00:00"))
            if captured_at.tzinfo is None:
                captured_at = captured_at.replace(tzinfo=UTC)
            captured_at = captured_at.astimezone(UTC)
        except ValueError as exc:
            raise ApiError(400, "invalid_timestamp", "Invalid captured_at timestamp") from exc

        now = datetime.now(UTC)
        if captured_at > now + timedelta(minutes=MAX_FUTURE_MINUTES):
            raise ApiError(400, "invalid_timestamp", "captured_at is in the future")
        for raw in body.resources:
            problem = check_resource_record(
                raw, account_hash=body.account_hash, region=body.region, cloud=body.cloud
            )
            if problem:
                raise ApiError(400, "invalid_resource", "Resource refused", problem)
        own_prefixes = (
            f"{body.cloud}:{body.account_hash.lower()}:{body.region.lower()}:",
            f"{body.cloud}:{body.account_hash.lower()}:global:",
        )
        if not all(f.resource_key.startswith(own_prefixes) for f in body.findings):
            raise ApiError(
                400,
                "invalid_finding",
                "Finding refused",
                "a finding does not belong to the account and region of the snapshot",
            )
        if any(f.rule.strip().upper().startswith(RULE_PREFIX) for f in body.findings):
            raise ApiError(
                400,
                "invalid_finding",
                "Finding refused",
                "only the server makes findings of guard rules",
            )
        is_complete = states_that_count(body.coverage) == {"complete"}
        clean_payload = redact_and_scrub(body.model_dump(by_alias=True, exclude={"findings"}))

        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            tx_lock(cur, "snapshots", pid)

            cur.execute(
                """
                INSERT INTO snapshots
                  (cloud, project_id, account_hash, account_last4, region, captured_at,
                   is_complete, coverage, not_checked, payload, created_by)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s)
                RETURNING id, cloud, project_id, account_hash, account_last4, region,
                          captured_at, is_complete, coverage, not_checked, created_at
                """,
                (
                    body.cloud,
                    pid,
                    body.account_hash,
                    body.account_last4,
                    body.region,
                    captured_at,
                    is_complete,
                    json.dumps(body.coverage),
                    json.dumps(redact_and_scrub(body.not_checked)),
                    json.dumps(clean_payload),
                    principal.user_id,
                ),
            )
            snap_row = cur.fetchone()
            assert snap_row is not None
            snap_id = str(snap_row["id"])

            # What newer scans of the same account and region already read completely.
            cur.execute(
                """
                SELECT coverage FROM snapshots
                WHERE project_id = %s AND account_hash = %s AND region = %s AND captured_at > %s
                """,
                (pid, body.account_hash, body.region, captured_at),
            )
            newer_reads = frozenset(
                read
                for newer in cur.fetchall()
                for read, read_state in (newer["coverage"] or {}).items()
                if read_state == "complete"
            )

            cur.executemany(
                """
                INSERT INTO resources
                  (project_id, snapshot_id, resource_key, service, resource_type,
                   aws_id, region, name, read_name, attributes)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                """,
                [
                    (
                        pid,
                        snap_id,
                        rec.get("key"),
                        str(rec.get("service") or "unknown")[:64],
                        str(rec.get("resource_type") or "unknown")[:64],
                        str(rec.get("aws_id") or ""),
                        str(rec.get("region") or body.region),
                        str(rec.get("name") or ""),
                        str(rec.get("read") or ""),
                        json.dumps(rec.get("attributes") or {}),
                    )
                    for rec in clean_payload.get("resources") or []
                    if isinstance(rec, dict)
                ],
            )

            # At most 100 snapshots per project. The newest one and the newest complete one of each
            # account and region always stay: scanning one often never removes another.
            cur.execute(
                """
                SELECT id, is_complete, account_hash, region FROM snapshots
                WHERE project_id = %s
                ORDER BY captured_at DESC, id DESC
                """,
                (pid,),
            )
            all_snaps = cur.fetchall()
            if len(all_snaps) > 100:
                newest: dict[tuple[str, str, bool], str] = {}
                for s in all_snaps:  # newest first
                    newest.setdefault((s["account_hash"], s["region"], False), str(s["id"]))
                    if s["is_complete"]:
                        newest.setdefault((s["account_hash"], s["region"], True), str(s["id"]))
                keep = set(newest.values())
                for old_s in all_snaps[100:]:
                    if str(old_s["id"]) not in keep:
                        cur.execute("DELETE FROM snapshots WHERE id = %s", (old_s["id"],))

            # Update finding lifecycle from observed findings.
            cur.execute(
                f"""
                SELECT f.id, f.fingerprint, f.resource_key, f.rule, f.cause, f.severity,
                       CASE WHEN f.state = 'in_repair' AND {_NO_LIVE_FIX_SQL}
                         THEN 'open' ELSE f.state END AS state,
                       f.required_reads, f.first_seen_at, f.last_seen_at, f.last_scan_at,
                       s.reason AS sup_reason, s.expires_at AS sup_expires,
                       s.created_at AS sup_created, s.created_by AS sup_actor
                FROM findings f
                LEFT JOIN suppressions s ON s.finding_id = f.id AND s.ended_at IS NULL
                WHERE f.project_id = %s
                """,
                (pid,),
            )
            existing_map: dict[str, FindingRecord] = {}
            id_by_fp: dict[str, str] = {}
            for fr in cur.fetchall():
                sup = None
                if fr["sup_expires"] is not None:
                    sup = Suppression(
                        reason=str(fr["sup_reason"] or ""),
                        expires_at=fr["sup_expires"],
                        created_at=fr["sup_created"],
                        actor_id=str(fr["sup_actor"]) if fr["sup_actor"] else None,
                    )
                existing_map[fr["fingerprint"]] = FindingRecord(
                    fingerprint=fr["fingerprint"],
                    resource_key=fr["resource_key"],
                    rule=fr["rule"],
                    cause=fr["cause"],
                    severity=fr["severity"],
                    state=fr["state"],
                    required_reads=tuple(fr["required_reads"] or ()),
                    first_seen_at=fr["first_seen_at"],
                    last_seen_at=fr["last_seen_at"],
                    last_scan_at=fr["last_scan_at"],
                    suppression=sup,
                )
                id_by_fp[fr["fingerprint"]] = str(fr["id"])

            if body.cloud != "aws":  # the rules of a project are about AWS
                guard_found, not_judged = [], _cloud_unjudged(clean_payload)
            else:
                guard_found, not_judged = run_rules_on_upload(cur, pid, clean_payload, captured_at)
            all_found = [*body.findings, *guard_found]
            obs_list = [f.model_dump() for f in all_found]
            updated_map, events = apply_scan_to_findings(
                existing_map,
                obs_list,
                coverage=body.coverage,
                scan_time=captured_at,
                now=now,
                account_hash=body.account_hash,
                region=body.region,
                newer_complete_reads=newer_reads,
                not_judged=not_judged,
                cloud=body.cloud,
            )
            obs_by_fp = {finding_fingerprint(f.resource_key, f.rule, f.cause): f for f in all_found}
            for fp, rec in updated_map.items():
                if rec is existing_map.get(fp):
                    continue
                obs_f = obs_by_fp.get(fp)
                risk = compute_risk_score(
                    rec.severity,
                    internet_reachable=obs_f.internet_reachable if obs_f else None,
                    reaches_db=obs_f.reaches_db if obs_f else None,
                    sensitive_data=obs_f.sensitive_data if obs_f else None,
                )
                if fp not in id_by_fp:
                    fid = str(uuid.uuid4())
                    cur.execute(
                        """
                        INSERT INTO findings
                          (id, project_id, fingerprint, resource_key, rule, cause, severity,
                           state, risk_score, risk_at_least, risk_details, required_reads,
                           first_seen_at, last_seen_at, last_scan_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb,
                                %s::jsonb, %s, %s, %s)
                        """,
                        (
                            fid,
                            pid,
                            fp,
                            rec.resource_key,
                            rec.rule,
                            rec.cause,
                            rec.severity,
                            rec.state,
                            risk.score,
                            risk.at_least,
                            json.dumps(risk.to_dict()),
                            json.dumps(list(rec.required_reads)),
                            rec.first_seen_at,
                            rec.last_seen_at,
                            rec.last_scan_at,
                        ),
                    )
                    id_by_fp[fp] = fid
                else:
                    cur.execute(
                        """
                        UPDATE findings
                        SET severity = %s, state = %s, last_seen_at = %s, last_scan_at = %s,
                            updated_at = now()
                        WHERE id = %s
                        """,
                        (
                            rec.severity,
                            rec.state,
                            rec.last_seen_at,
                            rec.last_scan_at,
                            id_by_fp[fp],
                        ),
                    )
                    if obs_f is not None:
                        cur.execute(
                            """
                            UPDATE findings
                            SET risk_score = %s, risk_at_least = %s, risk_details = %s::jsonb,
                                required_reads = %s::jsonb
                            WHERE id = %s
                            """,
                            (
                                risk.score,
                                risk.at_least,
                                json.dumps(risk.to_dict()),
                                json.dumps(obs_f.required_reads),
                                id_by_fp[fp],
                            ),
                        )

            for ev in events:
                fid = id_by_fp.get(ev.fingerprint)
                if not fid:
                    continue
                if ev.event_type == "suppression_expired":
                    cur.execute(
                        """
                        UPDATE suppressions SET ended_at = now()
                        WHERE finding_id = %s AND ended_at IS NULL
                        """,
                        (fid,),
                    )
                cur.execute(
                    """
                    INSERT INTO finding_events
                      (project_id, finding_id, event_type, from_state, to_state, reason, actor_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        pid,
                        fid,
                        ev.event_type,
                        ev.from_state,
                        ev.to_state,
                        ev.reason,
                        principal.user_id,
                    ),
                )

            opened = [updated_map[e.fingerprint] for e in events if e.to_state != e.from_state]
            messages_for_findings(
                cur,
                pid,
                [
                    (r.rule, r.severity, r.resource_key)
                    for r in opened
                    if r.state in ("open", "reopened")
                ],
            )
            prove_after_merge(
                cur,
                pid,
                account_hash=body.account_hash,
                captured_at=captured_at,
                complete=is_complete,
                coverage=dict(body.coverage),
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="snapshot.uploaded",
                target_id=snap_id,
            )

        return {
            "id": snap_id,
            "source": "uploaded",
            "cloud": snap_row["cloud"],
            "project_id": pid,
            "account_hash": snap_row["account_hash"],
            "account_last4": snap_row["account_last4"],
            "region": snap_row["region"],
            "captured_at": snap_row["captured_at"].isoformat(),
            "is_complete": bool(snap_row["is_complete"]),
            "state": snapshot_freshness(clean_payload, now=now),
            "coverage": snap_row["coverage"],
            "not_checked": snap_row["not_checked"],
            "resource_count": len(body.resources),
        }

    @app.get("/v1/projects/{project_id}/snapshots")
    def list_snapshots(
        project_id: str,
        limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        from cloudspartanx.snapshot import snapshot_freshness

        pid = _parse_uuid(project_id)
        after = _decode_cursor(cursor)
        after_sql = "AND (captured_at, id) < (%s, %s)" if after else ""
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                f"""
                SELECT id, cloud, account_hash, account_last4, region, captured_at,
                       is_complete, coverage, not_checked, created_at
                FROM snapshots
                WHERE project_id = %s {after_sql}
                ORDER BY captured_at DESC, id DESC
                LIMIT %s
                """,
                (pid, *(after or ()), limit + 1),
            )
            rows = cur.fetchall()
        has_more, rows = len(rows) > limit, rows[:limit]
        now = datetime.now(UTC)
        return {
            "next_cursor": (
                _encode_cursor(rows[-1]["captured_at"], str(rows[-1]["id"])) if has_more else None
            ),
            "items": [
                {
                    "id": str(r["id"]),
                    "source": "uploaded",
                    "cloud": r["cloud"],
                    "account_hash": r["account_hash"],
                    "account_last4": r["account_last4"],
                    "region": r["region"],
                    "captured_at": r["captured_at"].isoformat(),
                    "is_complete": bool(r["is_complete"]),
                    "freshness": snapshot_freshness(
                        {**r, "captured_at": r["captured_at"].isoformat()}, now=now
                    ),
                    "coverage": r["coverage"],
                    "not_checked": r["not_checked"],
                    "created_at": r["created_at"].isoformat(),
                }
                for r in rows
            ],
        }

    @app.get("/v1/projects/{project_id}/accounts")
    def list_project_accounts(
        project_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """List each account and region with the state and age of its latest snapshot."""
        from cloudspartanx.snapshot import snapshot_freshness

        pid = _parse_uuid(project_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                """
                SELECT DISTINCT ON (account_hash, region)
                       id, cloud, account_hash, account_last4, region,
                       captured_at, is_complete, coverage
                FROM snapshots
                WHERE project_id = %s
                ORDER BY account_hash, region, captured_at DESC, id DESC
                """,
                (pid,),
            )
            rows = cur.fetchall()
        now = datetime.now(UTC)
        items = []
        for r in rows:
            captured = r["captured_at"]
            age_seconds = max(0, int((now - captured).total_seconds()))
            items.append(
                {
                    "cloud": r["cloud"],
                    "account_hash": r["account_hash"],
                    "account_last4": r["account_last4"],
                    "region": r["region"],
                    "latest_snapshot_id": str(r["id"]),
                    "captured_at": captured.isoformat(),
                    "age_seconds": age_seconds,
                    "is_complete": bool(r["is_complete"]),
                    "state": snapshot_freshness(
                        {**r, "captured_at": captured.isoformat()}, now=now
                    ),
                }
            )
        return {"items": items}

    @app.get("/v1/projects/{project_id}/snapshots/compare")
    def compare_snapshots(
        project_id: str,
        old: str = Query(...),
        new: str = Query(...),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        from cloudspartanx.snapshot import diff_snapshots

        pid = _parse_uuid(project_id)
        old_id = _parse_uuid(old)
        new_id = _parse_uuid(new)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT id, payload FROM snapshots WHERE project_id = %s AND id IN (%s, %s)",
                (pid, old_id, new_id),
            )
            rows = {str(r["id"]): r["payload"] for r in cur.fetchall()}
        if old_id not in rows or new_id not in rows:
            raise ApiError(404, "not_found", "Not found")
        try:
            diff = diff_snapshots(rows[old_id], rows[new_id], now=datetime.now(UTC))
        except ValueError as exc:
            raise ApiError(400, "invalid_comparison", str(exc)) from exc
        return diff.to_dict()

    @app.get("/v1/projects/{project_id}/snapshots/{snapshot_id}")
    def get_snapshot(
        project_id: str,
        snapshot_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        sid = _parse_uuid(snapshot_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                """
                SELECT id, account_hash, account_last4, region, captured_at,
                       is_complete, coverage, not_checked, payload, created_at
                FROM snapshots
                WHERE project_id = %s AND id = %s
                """,
                (pid, sid),
            )
            row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return {
            "id": str(row["id"]),
            "source": "uploaded",
            "account_hash": row["account_hash"],
            "account_last4": row["account_last4"],
            "region": row["region"],
            "captured_at": row["captured_at"].isoformat(),
            "is_complete": bool(row["is_complete"]),
            "coverage": row["coverage"],
            "not_checked": row["not_checked"],
            "payload": row["payload"],
            "created_at": row["created_at"].isoformat(),
        }

    @app.get("/v1/projects/{project_id}/resources")
    def list_resources(
        project_id: str,
        snapshot_id: str | None = Query(default=None),
        service: str | None = Query(default=None),
        resource_type: str | None = Query(default=None, alias="type"),
        limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        sid = _parse_uuid(snapshot_id) if snapshot_id else None
        where = ["project_id = %s"]
        params: list[Any] = [pid]
        if sid:
            where.append("snapshot_id = %s")
            params.append(sid)
        if service:
            where.append("service = %s")
            params.append(service)
        if resource_type:
            where.append("resource_type = %s")
            params.append(resource_type)
        after = _decode_cursor(cursor)
        if after:
            where.append("(created_at, id) < (%s, %s)")
            params.extend(after)
        params.append(limit + 1)
        sql = f"""
            SELECT id, snapshot_id, resource_key, service, resource_type, aws_id,
                   region, name, attributes, created_at
            FROM resources
            WHERE {' AND '.join(where)}
            ORDER BY created_at DESC, id DESC
            LIMIT %s
        """
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(sql, params)
            rows = cur.fetchall()
        has_more, rows = len(rows) > limit, rows[:limit]
        return {
            "next_cursor": (
                _encode_cursor(rows[-1]["created_at"], str(rows[-1]["id"])) if has_more else None
            ),
            "items": [
                {
                    "id": str(r["id"]),
                    "snapshot_id": str(r["snapshot_id"]),
                    "resource_key": r["resource_key"],
                    "service": r["service"],
                    "resource_type": r["resource_type"],
                    "aws_id": r["aws_id"],
                    "region": r["region"],
                    "name": r["name"],
                    "attributes": r["attributes"],
                    "created_at": r["created_at"].isoformat(),
                }
                for r in rows
            ],
        }

    @app.get("/v1/projects/{project_id}/findings")
    def list_findings(
        project_id: str,
        rule: str | None = Query(default=None, alias="type"),
        state: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        min_score: int | None = Query(default=None, ge=0, le=100),
        cloud: Literal["aws", "azure", "gcp"] | None = Query(default=None),
        limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        where = ["project_id = %s"]
        params: list[Any] = [pid]
        if rule:
            where.append("rule = %s")
            params.append(rule)
        if state:
            where.append(f"({_FINDING_STATE_SQL}) = %s")
            params.append(state)
        if severity:
            where.append("severity = %s")
            params.append(severity)
        if min_score is not None:
            where.append("risk_score >= %s")
            params.append(min_score)
        if cloud:  # a key begins with its cloud
            where.append("starts_with(resource_key, %s)")
            params.append(f"{cloud}:")
        after = _decode_finding_cursor(cursor)
        if after:
            where.append("(risk_score, last_seen_at, id) < (%s, %s, %s)")
            params.extend(after)
        params.append(limit + 1)
        sql = f"""
            SELECT id, fingerprint, resource_key, rule, cause, severity,
                   {_FINDING_STATE_SQL} AS state,
                   risk_score, risk_at_least, risk_details, required_reads,
                   first_seen_at, last_seen_at, last_scan_at
            FROM findings f
            WHERE {' AND '.join(where)}
            ORDER BY risk_score DESC, last_seen_at DESC, id DESC
            LIMIT %s
        """
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(sql, params)
            rows = cur.fetchall()
        has_more, rows = len(rows) > limit, rows[:limit]
        last = rows[-1] if rows else None
        return {
            "next_cursor": (
                _encode_finding_cursor(last["risk_score"], last["last_seen_at"], str(last["id"]))
                if has_more and last
                else None
            ),
            "items": [
                {
                    "id": str(r["id"]),
                    "source": "uploaded",
                    "fingerprint": r["fingerprint"],
                    "resource_key": r["resource_key"],
                    "cloud": cloud_of_key(r["resource_key"]),
                    "rule": r["rule"],
                    "title": title(r["rule"]),
                    "cause": r["cause"],
                    "severity": r["severity"],
                    "state": r["state"],
                    "risk_score": int(r["risk_score"]),
                    "risk_at_least": bool(r["risk_at_least"]),
                    "risk_details": r["risk_details"],
                    "first_seen_at": r["first_seen_at"].isoformat(),
                    "last_seen_at": r["last_seen_at"].isoformat(),
                    "last_scan_at": r["last_scan_at"].isoformat(),
                }
                for r in rows
            ],
        }

    @app.get("/v1/projects/{project_id}/findings/{finding_id}")
    def get_finding(
        project_id: str,
        finding_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        fid = _parse_uuid(finding_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                f"""
                SELECT id, fingerprint, resource_key, rule, cause, severity,
                       {_FINDING_STATE_SQL} AS state,
                       risk_score, risk_at_least, risk_details, required_reads,
                       first_seen_at, last_seen_at, last_scan_at
                FROM findings f
                WHERE project_id = %s AND id = %s
                """,
                (pid, fid),
            )
            r = cur.fetchone()
            if r is None:
                raise ApiError(404, "not_found", "Not found")
            cur.execute(
                """
                SELECT id, seq, event_type, from_state, to_state, reason, actor_id, created_at
                FROM finding_events
                WHERE project_id = %s AND finding_id = %s
                ORDER BY seq ASC
                """,
                (pid, fid),
            )
            ev_rows = cur.fetchall()
            cur.execute(
                """
                SELECT reason, expires_at FROM suppressions
                WHERE project_id = %s AND finding_id = %s AND ended_at IS NULL
                  AND expires_at > now()
                """,
                (pid, fid),
            )
            accepted = cur.fetchone()
        return {
            "id": str(r["id"]),
            "source": "uploaded",
            "fingerprint": r["fingerprint"],
            "resource_key": r["resource_key"],
            "cloud": cloud_of_key(r["resource_key"]),
            "rule": r["rule"],
            "title": title(r["rule"]),
            "cause": r["cause"],
            "severity": r["severity"],
            "state": r["state"],
            "risk_score": int(r["risk_score"]),
            "risk_at_least": bool(r["risk_at_least"]),
            "risk_details": r["risk_details"],
            "first_seen_at": r["first_seen_at"].isoformat(),
            "last_seen_at": r["last_seen_at"].isoformat(),
            "last_scan_at": r["last_scan_at"].isoformat(),
            "accepted": accepted
            and {"reason": accepted["reason"], "expires_at": accepted["expires_at"].isoformat()},
            "events": [
                {
                    "id": str(e["id"]),
                    "seq": int(e["seq"]),
                    "event_type": e["event_type"],
                    "from_state": e["from_state"],
                    "to_state": e["to_state"],
                    "reason": e["reason"],
                    "actor_id": str(e["actor_id"]) if e["actor_id"] else None,
                    "created_at": e["created_at"].isoformat(),
                }
                for e in ev_rows
            ],
        }

    @app.post("/v1/projects/{project_id}/findings/{finding_id}/suppress")
    def suppress_finding(
        project_id: str,
        finding_id: str,
        body: SuppressFindingRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        from cloudspartanx.findings_lifecycle import validate_suppression

        pid = _parse_uuid(project_id)
        fid = _parse_uuid(finding_id)
        try:
            exp = datetime.fromisoformat(body.expires_at.replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
            sup = validate_suppression(
                reason=body.reason,
                expires_at=exp,
                now=datetime.now(UTC),
                actor_id=principal.user_id,
            )
        except ValueError as exc:
            raise ApiError(400, "invalid_suppression", str(exc)) from exc

        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="triage")
            tx_lock(cur, "snapshots", pid)
            cur.execute(
                "SELECT state FROM findings WHERE project_id = %s AND id = %s",
                (pid, fid),
            )
            row = cur.fetchone()
            if row is None:
                raise ApiError(404, "not_found", "Not found")
            prev_state = str(row["state"])
            if prev_state == "fixed":
                raise ApiError(409, "already_fixed", "Conflict", "This finding is already fixed.")
            if prev_state == "closed":
                raise ApiError(409, "already_closed", "Conflict", "Its guard rule is switched off.")
            cur.execute(
                """
                UPDATE suppressions SET ended_at = now()
                WHERE project_id = %s AND finding_id = %s AND ended_at IS NULL
                """,
                (pid, fid),
            )
            cur.execute(
                """
                INSERT INTO suppressions (project_id, finding_id, reason, expires_at, created_by)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, reason, expires_at, created_at
                """,
                (pid, fid, sup.reason, sup.expires_at, principal.user_id),
            )
            srow = cur.fetchone()
            assert srow is not None
            cur.execute(
                "UPDATE findings SET state = 'suppressed', updated_at = now() WHERE id = %s",
                (fid,),
            )
            cur.execute(
                """
                INSERT INTO finding_events
                  (project_id, finding_id, event_type, from_state, to_state, reason, actor_id)
                VALUES (%s, %s, 'suppressed', %s, 'suppressed', %s, %s)
                """,
                (pid, fid, prev_state, sup.reason, principal.user_id),
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="finding.suppressed",
                target_id=fid,
            )
        return {
            "id": str(srow["id"]),
            "finding_id": fid,
            "state": "suppressed",
            "reason": srow["reason"],
            "expires_at": srow["expires_at"].isoformat(),
        }

    @app.post("/v1/projects/{project_id}/findings/{finding_id}/acknowledge")
    def acknowledge_finding(
        project_id: str,
        finding_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """A person has seen it. It stays in every list and is still a problem."""
        pid = _parse_uuid(project_id)
        fid = _parse_uuid(finding_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="triage")
            tx_lock(cur, "snapshots", pid)
            cur.execute(
                f"SELECT {_FINDING_STATE_SQL} AS state FROM findings f "
                "WHERE f.project_id = %s AND f.id = %s",
                (pid, fid),
            )
            row = cur.fetchone()
            if row is None:
                raise ApiError(404, "not_found", "Not found")
            prev_state = str(row["state"])
            if prev_state not in ("open", "reopened"):
                raise ApiError(
                    409, "not_open", "Conflict", "Only an open finding can be acknowledged."
                )
            cur.execute(
                "UPDATE findings SET state = 'acknowledged', updated_at = now() WHERE id = %s",
                (fid,),
            )
            cur.execute(
                """
                INSERT INTO finding_events
                  (project_id, finding_id, event_type, from_state, to_state, reason, actor_id)
                VALUES (%s, %s, 'acknowledged', %s, 'acknowledged', 'a person has seen it', %s)
                """,
                (pid, fid, prev_state, principal.user_id),
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="finding.acknowledged",
                target_id=fid,
            )
        return {"finding_id": fid, "state": "acknowledged"}

    @app.delete("/v1/projects/{project_id}/findings/{finding_id}/suppress", status_code=204)
    def end_suppression(
        project_id: str,
        finding_id: str,
        principal: Principal = Depends(get_principal),
    ) -> Response:
        pid = _parse_uuid(project_id)
        fid = _parse_uuid(finding_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="triage")
            tx_lock(cur, "snapshots", pid)
            cur.execute(
                "SELECT state FROM findings WHERE project_id = %s AND id = %s",
                (pid, fid),
            )
            row = cur.fetchone()
            if row is None:
                raise ApiError(404, "not_found", "Not found")
            prev_state = str(row["state"])
            cur.execute(
                """
                UPDATE suppressions SET ended_at = now()
                WHERE project_id = %s AND finding_id = %s AND ended_at IS NULL
                """,
                (pid, fid),
            )
            if prev_state == "suppressed":
                cur.execute(
                    "UPDATE findings SET state = 'reopened', updated_at = now() WHERE id = %s",
                    (fid,),
                )
                cur.execute(
                    """
                    INSERT INTO finding_events
                      (project_id, finding_id, event_type, from_state, to_state, reason, actor_id)
                    VALUES (%s, %s, 'suppression_ended', 'suppressed', 'reopened',
                            'suppression ended by user', %s)
                    """,
                    (pid, fid, principal.user_id),
                )
                append_audit_event(
                    cur,
                    project_id=pid,
                    actor_id=principal.user_id,
                    action="finding.suppression_ended",
                    target_id=fid,
                )
        return Response(status_code=204)

    from cloudspartanx_api.guard_routes import add_guard_routes

    add_guard_routes(app, get_principal, _require_db)
    add_fix_routes(app, get_principal, _require_db)
    add_ai_routes(app, get_principal, _require_db)
    add_team_routes(app, get_principal, _require_db)
    add_connection_routes(app, get_principal, _require_db)
    from cloudspartanx_api.web_routes import add_web_routes

    add_web_routes(app, get_principal, _require_db)
    add_watch_routes(app, get_principal, _require_db)

    # --- /v1/projects/{id}/graph & /impact (Phase 8D) ---
    @app.get("/v1/projects/{project_id}/graph")
    def get_graph(
        project_id: str,
        snapshot_id: str = Query(...),
        resource: str = Query(...),
        depth: int = Query(default=2, ge=1, le=6),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        from cloudspartanx.dep_graph import build_graph, subgraph_around

        pid = _parse_uuid(project_id)
        sid = _parse_uuid(snapshot_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT payload FROM snapshots WHERE project_id = %s AND id = %s",
                (pid, sid),
            )
            row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        graph = build_graph(row["payload"])
        return subgraph_around(graph, resource, depth=depth)

    @app.get("/v1/projects/{project_id}/impact")
    def get_impact(
        project_id: str,
        snapshot_id: str = Query(...),
        resource: str = Query(...),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        from cloudspartanx.dep_graph import build_graph, compute_impact

        pid = _parse_uuid(project_id)
        sid = _parse_uuid(snapshot_id)
        db_url = _require_db()
        with connect(db_url) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT payload FROM snapshots WHERE project_id = %s AND id = %s",
                (pid, sid),
            )
            row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        snap = row["payload"]
        graph = build_graph(snap)
        return compute_impact(graph, resource, snapshot=snap, now=datetime.now(UTC))

    return app


app = create_app()
