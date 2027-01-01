"""Logs, numbers and traces of the four programs (Phase 26). Numbers and traces are off at first.

Numbers have the Prometheus text format and are served on their own local address. Traces are sent
as OTLP/HTTP JSON to an OpenTelemetry collector. Both are written here, so no package is needed.
No label, log line or span holds a name, a secret, an account number or the content of a request.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import os
import queue
import re
import secrets
import sys
import threading
import time
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final

REQUEST_ID: Final = re.compile(r"[A-Za-z0-9._-]{1,64}")
_TRACE_PARENT: Final = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-0[01]")

request_id: contextvars.ContextVar[str] = contextvars.ContextVar("csx_request_id", default="")
trace_parent: contextvars.ContextVar[str] = contextvars.ContextVar("csx_trace", default="")

# --- logs --------------------------------------------------------------------------------------

_LOGGER = logging.getLogger("cloudspartanx_api")
if not _LOGGER.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _LOGGER.addHandler(_handler)
    _LOGGER.setLevel(logging.INFO)

_EXTRA: Final = (
    "request_id",
    "correlation_id",
    "trace_id",
    "tenant_ref",
    "actor_ref",
    "resource_type",
    "resource_id",
    "operation",
    "status",
    "duration_ms",
    "error_code",
    "retryable",
    "provider",
)  # fmt: off


def ref(value: Any) -> str:
    """A short reference to a person or a project that does not name it."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12] if value else ""


def log(service: str, event: str, *, level: str = "INFO", message: str = "", **fields: Any) -> None:
    """One line with the fields of the observability specification, section 6."""
    now = datetime.now(UTC).isoformat()
    line: dict[str, Any] = {
        "ts": now,
        "timestamp": now,
        "level": level,
        "service": service,
        "environment": os.environ.get("CSX_ENVIRONMENT", "dev"),
        "event": event,
        "event_name": event,
        "message": message or event.replace("_", " "),
    }
    parent = _TRACE_PARENT.fullmatch(trace_parent.get())
    known = {
        "request_id": request_id.get(),
        "correlation_id": request_id.get(),
        "trace_id": parent.group(1) if parent else "",
    }
    line.update({name: fields.get(name, known.get(name, "")) for name in _EXTRA})
    line.update({k: v for k, v in fields.items() if k not in line})
    text = json.dumps(line, separators=(",", ":"), default=str)
    if service == "api":
        _LOGGER.info(text)
    else:
        print(text, flush=True)


# --- numbers -----------------------------------------------------------------------------------

_BUCKETS: Final = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
Labels = tuple[tuple[str, str], ...]


class Registry:
    """Counters and times of this process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: dict[str, dict[Labels, float]] = {}
        self._times: dict[Labels, list[float]] = {}

    def count(self, name: str, amount: float = 1, **labels: str) -> None:
        key = tuple(sorted(labels.items()))
        with self._lock:
            values = self._values.setdefault(name, {})
            values[key] = values.get(key, 0) + amount

    def took(self, seconds: float, **labels: str) -> None:
        key = tuple(sorted(labels.items()))
        with self._lock:
            row = self._times.setdefault(key, [0.0] * (len(_BUCKETS) + 2))
            for i, edge in enumerate(_BUCKETS):
                row[i] += seconds <= edge
            row[-2] += 1
            row[-1] += seconds

    def value(self, name: str, **labels: str) -> float:
        with self._lock:
            return self._values.get(name, {}).get(tuple(sorted(labels.items())), 0)

    def lines(self) -> list[str]:
        with self._lock:
            out: list[str] = []
            for name in sorted(self._values):
                out.append(f"# TYPE {name} counter")
                out += [_line(name, k, v) for k, v in sorted(self._values[name].items())]
            if self._times:
                base = "csx_http_request_duration_seconds"
                out.append(f"# TYPE {base} histogram")
                for key, row in sorted(self._times.items()):
                    for i, edge in enumerate(_BUCKETS):
                        out.append(_line(f"{base}_bucket", (*key, ("le", str(edge))), row[i]))
                    out.append(_line(f"{base}_bucket", (*key, ("le", "+Inf")), row[-2]))
                    out.append(_line(f"{base}_count", key, row[-2]))
                    out.append(_line(f"{base}_sum", key, row[-1]))
            return out


def _line(name: str, labels: Labels, value: float) -> str:
    inner = ",".join(f'{k}="{v}"' for k, v in labels)
    number = str(int(value)) if float(value).is_integer() else f"{value:.6f}"
    return f"{name}{{{inner}}} {number}" if inner else f"{name} {number}"


def gauge_lines(numbers: list[dict[str, Any]]) -> list[str]:
    """``[{"name", "labels", "value"}]`` as text. A value that is not known gives no line."""
    out: list[str] = []
    seen: set[str] = set()
    for item in sorted(numbers, key=lambda n: (n["name"], sorted(n["labels"].items()))):
        if item["value"] is None:
            continue
        if item["name"] not in seen:
            seen.add(item["name"])
            out.append(f"# TYPE {item['name']} gauge")
        labels = tuple(sorted((k, str(v)) for k, v in item["labels"].items()))
        out.append(_line(item["name"], labels, float(item["value"])))
    return out


def serve_numbers(render: Callable[[], str]) -> ThreadingHTTPServer | None:
    """Give the numbers at ``/metrics`` when ``CSX_METRICS_PORT`` is set, else do nothing."""
    port = os.environ.get("CSX_METRICS_PORT", "").strip()
    if not port:
        return None
    address = os.environ.get("CSX_METRICS_ADDRESS", "").strip() or "127.0.0.1"

    class Page(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/metrics":
                self.send_error(404)
                return
            try:
                body = render().encode("utf-8")
            except Exception as exc:  # a broken number must not stop the program
                log("metrics", "metrics_error", level="ERROR", error_code=type(exc).__name__)
                self.send_error(500)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: Any) -> None:
            pass

    server = ThreadingHTTPServer((address, int(port)), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


NUMBERS: Final = Registry()  # the counters of this process


def database_numbers(database_url: str, prefixes: tuple[str, ...]) -> list[str]:
    """The totals that the database knows. When it cannot be asked, they are left out, never 0."""
    import psycopg

    try:
        with psycopg.connect(database_url, connect_timeout=3) as conn, conn.cursor() as cur:
            cur.execute("SELECT name, label, value FROM csx_numbers()")
            rows = cur.fetchall()
    except psycopg.Error:
        return gauge_lines([{"name": "csx_database_up", "labels": {}, "value": 0}])
    names = {
        "csx_jobs": "status",
        "csx_checks": "result",
        "csx_messages": "status",
        "csx_ai_runs": "state",
        "csx_ai_tokens": "direction",
        "csx_incidents_open": "kind",
    }
    numbers = [{"name": "csx_database_up", "labels": {}, "value": 1}]
    numbers += [
        {"name": name, "labels": {names[name]: label} if name in names else {}, "value": value}
        for name, label, value in rows
        if name.startswith(prefixes)
    ]
    return gauge_lines(numbers)


def serve_program(database_url: str, prefixes: tuple[str, ...]) -> ThreadingHTTPServer | None:
    """The numbers of one program: its counters and its part of the totals."""
    count_trace_failures_in(NUMBERS)
    return serve_numbers(
        lambda: "\n".join([*NUMBERS.lines(), *database_numbers(database_url, prefixes), ""])
    )


# --- traces ------------------------------------------------------------------------------------

_SPANS: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=500)
_sender_started = threading.Lock()
_started = False
_failed_counter: Registry | None = None


def _send_spans() -> None:
    while True:
        service, span_row = _SPANS.get()
        endpoint = os.environ.get("CSX_OTLP_ENDPOINT", "").strip().rstrip("/")
        body = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": f"csx-{service}"}}
                        ]
                    },
                    "scopeSpans": [{"scope": {"name": "cloudspartanx"}, "spans": [span_row]}],
                }
            ]
        }
        try:
            request = urllib.request.Request(
                f"{endpoint}/v1/traces",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=2):  # noqa: S310
                pass
        except (OSError, ValueError):
            if _failed_counter:
                _failed_counter.count("csx_trace_export_failures_total")
        finally:
            _SPANS.task_done()


def _queue_span(service: str, span_row: dict[str, Any]) -> None:
    global _started
    with _sender_started:
        if not _started:
            threading.Thread(target=_send_spans, daemon=True).start()
            _started = True
    try:
        _SPANS.put_nowait((service, span_row))
    except queue.Full:  # a collector that is down never makes the program wait
        if _failed_counter:
            _failed_counter.count("csx_trace_export_failures_total")


def count_trace_failures_in(registry: Registry) -> None:
    global _failed_counter
    _failed_counter = registry
    registry.count("csx_trace_export_failures_total", 0)


@contextmanager
def span(service: str, name: str, **attributes: str | int) -> Iterator[dict[str, Any]]:
    """One step of a trace. It continues the trace of ``trace_parent`` when there is one.

    The yielded dictionary may get more attributes. Without ``CSX_OTLP_ENDPOINT`` it does nothing.
    """
    extra: dict[str, Any] = dict(attributes)
    if not os.environ.get("CSX_OTLP_ENDPOINT", "").strip():
        yield extra
        return
    parent = _TRACE_PARENT.fullmatch(trace_parent.get())
    trace_id = parent.group(1) if parent else secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    token = trace_parent.set(f"00-{trace_id}-{span_id}-01")
    start = time.time_ns()
    failed = False
    try:
        yield extra
    except BaseException:
        failed = True
        raise
    finally:
        trace_parent.reset(token)
        if request_id.get():
            extra["csx.request_id"] = request_id.get()
        row: dict[str, Any] = {
            "traceId": trace_id,
            "spanId": span_id,
            "name": name,
            "kind": 2,
            "startTimeUnixNano": str(start),
            "endTimeUnixNano": str(time.time_ns()),
            "attributes": [
                {"key": k, "value": {"stringValue": str(v)}} for k, v in sorted(extra.items())
            ],
            "status": {"code": 2 if failed else 1},
        }
        if parent:
            row["parentSpanId"] = parent.group(2)
        _queue_span(service, row)


@contextmanager
def following(request: str | None, parent: str | None) -> Iterator[None]:
    """Work that was asked for earlier: keep the request ID and the trace of who asked."""
    one = request_id.set(request if request and REQUEST_ID.fullmatch(request) else "")
    two = trace_parent.set(parent if parent and _TRACE_PARENT.fullmatch(parent) else "")
    try:
        yield
    finally:
        request_id.reset(one)
        trace_parent.reset(two)


def request_values() -> tuple[str, str]:
    """The request ID and the trace of now, each empty when there is none."""
    rid, parent = request_id.get(), trace_parent.get()
    return (
        rid if REQUEST_ID.fullmatch(rid) else "",
        parent if _TRACE_PARENT.fullmatch(parent) else "",
    )


def connect_options() -> str | None:
    """Settings of a new database connection, so that new rows remember who asked."""
    parts = []
    if REQUEST_ID.fullmatch(request_id.get()):
        parts.append(f"-c csx.request_id={request_id.get()}")
    if _TRACE_PARENT.fullmatch(trace_parent.get()):
        parts.append(f"-c csx.trace_parent={trace_parent.get()}")
    return " ".join(parts) or None
