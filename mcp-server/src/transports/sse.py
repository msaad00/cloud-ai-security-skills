"""SSE / streamable-HTTP transport for the MCP wrapper.

The transport listener uses rotating bearer keys and shares the audit
chain with stdio dispatch.

The transport speaks the same JSON-RPC contract as `server.py` (stdio).
Both surfaces call into `dispatch.handle_request`; the only difference
on the audit record is `transport="sse"`. The HMAC chain in
`audit_sink.AuditSink` is shared across both surfaces — `dispatch`
serialises every emit through `_AUDIT_LOCK` so concurrent SSE clients
cannot interleave their chain links.

Endpoints
---------
- `GET /healthz` — unauthenticated liveness probe.
- `GET /sse`    — opens the long-lived SSE event stream (one per
                  client session). First event is `event: endpoint`
                  carrying `/messages?session=<token>`; subsequent
                  events are JSON-RPC responses keyed by request id.
                  Requires `Authorization: Bearer <key>`.
- `POST /messages?session=<token>` — accepts one JSON-RPC message,
                  hands it to `dispatch.handle_request`, queues the
                  response onto the matching SSE stream, and returns
                  `202 Accepted`. Requires `Authorization: Bearer <key>`.

Bind defaults are `127.0.0.1:8765`. The server refuses to bind to a
public address unless `MCP_SSE_ALLOW_PUBLIC_BIND=1` AND at least one
bearer key is configured — accidental exposure is the primary concern
this guard addresses.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

CURRENT_DIR = Path(__file__).resolve().parent
PARENT_DIR = CURRENT_DIR.parent
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

import dispatch  # noqa: E402
import wire_json  # noqa: E402
from key_rotation import (  # noqa: E402
    KEYS_ENV_FALLBACK,
    KEYS_FILE_ENV,
    EmptyKeyStoreError,
    KeyStore,
)

try:  # pragma: no cover - exercised only when the extra is missing
    from sse_starlette.sse import EventSourceResponse
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route
except ModuleNotFoundError as exc:  # pragma: no cover
    raise ModuleNotFoundError(
        "mcp-server SSE transport requires `sse-starlette`, `starlette`, and "
        "`uvicorn`. Install with "
        "`uv sync --group dev --group mcp-sse --group http-runtime` or pin "
        "those packages in your deployment image."
    ) from exc

SSE_TRANSPORT_LABEL = "sse"
BIND_ENV = "MCP_SSE_BIND"
PORT_ENV = "MCP_SSE_PORT"
KEYS_ENV = KEYS_ENV_FALLBACK
ALLOW_PUBLIC_BIND_ENV = "MCP_SSE_ALLOW_PUBLIC_BIND"
MAX_BODY_ENV = "MCP_SSE_MAX_BODY_BYTES"
DEFAULT_MAX_BODY_BYTES = 1024 * 1024

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 8765

# Localhost forms that do not count as "public" for the bind guard.
_LOCAL_BINDS = frozenset({"127.0.0.1", "localhost", "::1"})


def _bind_is_public(bind: str) -> bool:
    """`0.0.0.0` and any non-localhost address counts as public."""
    return bind not in _LOCAL_BINDS


def _truthy_env(name: str, env: dict[str, str] | None = None) -> bool:
    src = os.environ if env is None else env
    return (src.get(name) or "").strip().lower() in {"1", "true", "yes", "on"}


def _check_bind_safety(bind: str, has_keys: bool, env: dict[str, str] | None = None) -> None:
    """Raise SystemExit when the requested bind is unsafe.

    The two cases that fail:
    - Public bind without `MCP_SSE_ALLOW_PUBLIC_BIND=1` (operators must
      acknowledge the broader exposure).
    - Public bind with the override on but no bearer keys configured
      (an open door is never the right default).

    Both write a one-line rationale to stderr so a misconfigured deploy
    surfaces the cause in the supervisor's logs.
    """
    if not _bind_is_public(bind):
        return
    if not _truthy_env(ALLOW_PUBLIC_BIND_ENV, env):
        sys.stderr.write(
            f"[mcp-sse] refusing to bind on public address {bind!r}: set "
            f"{ALLOW_PUBLIC_BIND_ENV}=1 to acknowledge the exposure and "
            f"configure {KEYS_ENV} or {KEYS_FILE_ENV} with at least one "
            f"bearer key.\n"
        )
        sys.stderr.flush()
        raise SystemExit(2)
    if not has_keys:
        sys.stderr.write(
            f"[mcp-sse] refusing to bind on public address {bind!r} without "
            f"bearer keys configured: set {KEYS_ENV}=key1[,key2,...] or "
            f"{KEYS_FILE_ENV}=/path/to/keys.json before enabling "
            f"{ALLOW_PUBLIC_BIND_ENV}.\n"
        )
        sys.stderr.flush()
        raise SystemExit(2)


def _max_body_bytes(src: Mapping[str, str]) -> int:
    raw = (src.get(MAX_BODY_ENV) or "").strip()
    if not raw:
        return DEFAULT_MAX_BODY_BYTES
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value <= 0:
        sys.stderr.write(f"[mcp-sse] {MAX_BODY_ENV} must be a positive integer, got {raw!r}\n")
        sys.stderr.flush()
        raise SystemExit(2)
    return value


class _BodyError(Exception):
    def __init__(self, status_code: int, error: str) -> None:
        super().__init__(error)
        self.status_code = status_code
        self.error = error


async def _read_json_object(request: Request, max_bytes: int) -> dict[str, Any]:
    """Read at most `max_bytes` of body and decode one JSON object. The
    stream is consumed incrementally so a chunked upload without
    Content-Length cannot buffer past the cap."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise _BodyError(413, "payload_too_large")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > max_bytes:
            raise _BodyError(413, "payload_too_large")
        body.extend(chunk)
    try:
        payload = wire_json.loads(bytes(body))
    except ValueError as exc:
        raise _BodyError(400, "invalid_json") from exc
    if not isinstance(payload, dict):
        raise _BodyError(400, "invalid_payload")
    return payload


def _verify_bearer(request: Request, key_store: KeyStore) -> bool:
    """Constant-time bearer-token check against the live key store.

    Empty store => unauthenticated mode is forbidden: this function
    always returns False. The `_check_bind_safety` guard already keeps
    public binds from reaching here without keys; this is the second
    gate so a localhost-bound deploy still requires a key.
    """
    raw = request.headers.get("authorization") or request.headers.get("Authorization") or ""
    if not raw.lower().startswith("bearer "):
        return False
    presented = raw.split(" ", 1)[1].strip()
    if not presented:
        return False
    return bool(key_store.verify_token(presented))


def _positive(src: Mapping[str, str], name: str, default: int) -> int:
    try:
        value = int(src.get(name, str(default)))
    except ValueError:
        raise ValueError(f"{name} must be a positive integer") from None
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


class _Admission:
    def __init__(self, limit: int, rate: int, burst: int) -> None:
        self.limit, self.rate, self.burst = limit, rate, burst
        self.active = 0
        self.tokens = float(burst)
        self.updated = time.monotonic()
        self.lock = threading.Lock()

    def acquire(self) -> bool:
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.rate)
            self.updated = now
            if self.active >= self.limit or self.tokens < 1:
                return False
            self.active += 1
            self.tokens -= 1
            return True

    def release(self) -> None:
        with self.lock:
            self.active -= 1


class _Session:
    def __init__(self, max_bytes: int = 2 * 1024 * 1024) -> None:
        self.queue: asyncio.Queue[str | None] = asyncio.Queue(maxsize=64)
        self.max_bytes = max_bytes
        self.queued_bytes = 0
        self.pending = 0
        self.closed = False

    def put(self, response: dict[str, Any]) -> bool:
        encoded = json.dumps(response, sort_keys=True)
        size = len(encoded.encode("utf-8"))
        if self.closed or self.queue.full() or self.queued_bytes + size > self.max_bytes:
            return False
        self.queue.put_nowait(encoded)
        self.queued_bytes += size
        return True

    async def get(self) -> str | None:
        value = await self.queue.get()
        if value is not None:
            self.queued_bytes -= len(value.encode("utf-8"))
        return value


class _SessionRegistry:
    def __init__(self, max_sessions: int = 64, queue_bytes: int = 2 * 1024 * 1024) -> None:
        self._lock = asyncio.Lock()
        self._sessions: dict[str, _Session] = {}
        self.max_sessions = max_sessions
        self.queue_bytes = queue_bytes

    async def open(self) -> tuple[str, _Session]:
        async with self._lock:
            if len(self._sessions) >= self.max_sessions:
                raise _BodyError(429, "session_capacity_exceeded")
            token = secrets.token_urlsafe(32)
            session = _Session(self.queue_bytes)
            self._sessions[token] = session
        return token, session

    async def get(self, token: str) -> _Session | None:
        async with self._lock:
            return self._sessions.get(token)

    async def close(self, token: str) -> None:
        async with self._lock:
            session = self._sessions.pop(token, None)
        if session is not None:
            session.closed = True
            # No reader may remain. Discard pending responses and wake any
            # surviving reader without waiting for queue capacity.
            while not session.queue.empty():
                session.queue.get_nowait()
            session.queued_bytes = 0
            session.queue.put_nowait(None)


def create_app(
    *,
    bind: str | None = None,
    env: dict[str, str] | None = None,
    install_sighup: bool = False,
) -> Starlette:
    """Build the Starlette app. Performs the bind-safety check up-front
    so a misconfigured operator never gets a half-bound listener.

    When `install_sighup=True` (set by `serve()`), the resulting key
    store wires `SIGHUP` to a synchronous reload so operators can
    rotate bearer keys without bouncing the listener. Tests leave the
    flag off so signal handlers do not leak across the suite.
    """
    src = os.environ if env is None else env
    effective_bind = (
        bind if bind is not None else (src.get(BIND_ENV) or DEFAULT_BIND).strip() or DEFAULT_BIND
    )
    try:
        key_store = KeyStore(env=src, emit_audit=dispatch.emit_audit_event)
    except EmptyKeyStoreError as exc:
        sys.stderr.write(f"[mcp-sse] {exc}\n")
        sys.stderr.flush()
        raise SystemExit(2) from exc
    except ValueError as exc:
        sys.stderr.write(f"[mcp-sse] keys file is malformed: {exc}\n")
        sys.stderr.flush()
        raise SystemExit(2) from exc
    if install_sighup:
        key_store.install_sighup_handler()
    _check_bind_safety(effective_bind, key_store.has_keys(), env)
    max_body_bytes = _max_body_bytes(src)
    try:
        dispatch.audit_sink()
    except ValueError as exc:
        sys.stderr.write(f"[mcp-sse] {exc}\n")
        sys.stderr.flush()
        raise SystemExit(2) from exc

    registry = _SessionRegistry(
        _positive(src, "MCP_SSE_MAX_SESSIONS", 64),
        _positive(src, "MCP_SSE_QUEUE_BYTES", 2 * 1024 * 1024),
    )
    admission = _Admission(
        _positive(src, "MCP_SSE_MAX_INFLIGHT", 8),
        _positive(src, "MCP_SSE_REQUESTS_PER_SECOND", 20),
        _positive(src, "MCP_SSE_REQUEST_BURST", 40),
    )
    body_timeout = _positive(src, "MCP_SSE_BODY_TIMEOUT_SECONDS", 15)
    idle_timeout = _positive(src, "MCP_SSE_IDLE_TIMEOUT_SECONDS", 300)
    send_timeout = _positive(src, "MCP_SSE_SEND_TIMEOUT_SECONDS", 30)

    def overloaded(error: str = "request_capacity_exceeded") -> Response:
        return JSONResponse({"error": error}, status_code=429, headers={"Retry-After": "1"})

    async def healthz(request: Request) -> Response:  # noqa: ARG001
        return JSONResponse({"status": "ok", "service": "mcp-sse"})

    async def sse(request: Request) -> Response:
        if not _verify_bearer(request, key_store):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if not admission.acquire():
            return overloaded()
        try:
            token, session = await registry.open()
        except _BodyError as exc:
            return overloaded(exc.error)
        finally:
            admission.release()

        async def event_stream() -> Any:
            try:
                yield {"event": "endpoint", "data": f"/messages?session={token}"}
                while True:
                    try:
                        message = await asyncio.wait_for(session.get(), idle_timeout)
                    except TimeoutError:
                        return
                    if message is None:
                        return
                    yield {"event": "message", "data": message}
            finally:
                await registry.close(token)

        return EventSourceResponse(event_stream(), send_timeout=send_timeout)

    async def execute(request: Request, *, streaming: bool) -> Response:
        if not _verify_bearer(request, key_store):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if not admission.acquire():
            return overloaded()
        task: asyncio.Task[Any] | None = None
        session: _Session | None = None
        reserved = False
        try:
            try:
                payload = await asyncio.wait_for(
                    _read_json_object(request, max_body_bytes), body_timeout
                )
            except TimeoutError:
                return JSONResponse({"error": "body_timeout"}, status_code=408)
            except _BodyError as exc:
                return JSONResponse({"error": exc.error}, status_code=exc.status_code)
            if streaming:
                token = request.query_params.get("session", "")
                if not token:
                    return JSONResponse({"error": "missing_session"}, status_code=400)
                session = await registry.get(token)
                if session is None or session.closed:
                    return JSONResponse({"error": "unknown_session"}, status_code=404)
                if (
                    session.queue.qsize() + session.pending >= session.queue.maxsize
                    or session.queued_bytes >= session.max_bytes
                ):
                    return overloaded("session_queue_full")
                session.pending += 1
                reserved = True
            task = asyncio.create_task(
                asyncio.to_thread(dispatch.handle_request, payload, transport=SSE_TRANSPORT_LABEL)
            )
            response = await asyncio.shield(task)
            if streaming:
                assert session is not None
                if response is not None and not session.put(response):
                    await registry.close(token)
                    return JSONResponse(
                        {"error": "session_response_capacity_exceeded"}, status_code=503
                    )
                return JSONResponse({"accepted": True}, status_code=202)
            return Response(status_code=204) if response is None else JSONResponse(response)
        finally:
            if reserved and session is not None:
                session.pending -= 1
            # Cancellation cannot undo a running dispatch thread. Keep its
            # admission slot until the work actually completes.
            if task is not None and not task.done():

                def done(completed: asyncio.Task[Any]) -> None:
                    if not completed.cancelled():
                        completed.exception()
                    admission.release()

                task.add_done_callback(done)
            else:
                admission.release()

    async def messages(request: Request) -> Response:
        return await execute(request, streaming=True)

    async def rpc(request: Request) -> Response:
        return await execute(request, streaming=False)

    app = Starlette(
        debug=False,
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/sse", sse, methods=["GET"]),
            Route("/messages", messages, methods=["POST"]),
            Route("/rpc", rpc, methods=["POST"]),
        ],
    )
    app.state.admission = admission
    app.state.sessions = registry
    return app


def serve() -> int:
    """Bind + run the SSE listener under uvicorn."""
    try:
        import uvicorn
    except ModuleNotFoundError as exc:  # pragma: no cover
        raise ModuleNotFoundError(
            "mcp-server SSE transport requires `uvicorn`. Install with "
            "`uv sync --group dev --group http-runtime`."
        ) from exc
    bind = (os.environ.get(BIND_ENV) or DEFAULT_BIND).strip() or DEFAULT_BIND
    port_raw = (os.environ.get(PORT_ENV) or "").strip()
    port = int(port_raw) if port_raw else DEFAULT_PORT
    app = create_app(bind=bind, install_sighup=True)
    uvicorn.run(app, host=bind, port=port, log_level="info", access_log=False)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(serve())
