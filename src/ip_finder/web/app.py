"""FastAPI application factory for the local ip-finder web interface."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from ip_finder import __version__
from ip_finder.contracts import ScanMode
from ip_finder.web.context import WebContext, default_web_context
from ip_finder.web.errors import (
    WebDependencyError,
    error_response,
    register_error_handlers,
)
from ip_finder.web.events import DEFAULT_HEARTBEAT_INTERVAL_S, event_stream
from ip_finder.web.jobs import BrowserJobQueue, InvalidJobRequestError, normalize_site_key
from ip_finder.web.requests import read_json_object
from ip_finder.web.security import (
    SecurityConfig,
    SecurityMiddleware,
    SessionManager,
    parse_host_values,
    read_session_cookie,
    same_origin_token_allowed,
    session_cookie_header,
)
from ip_finder.web.server import DEFAULT_HOST, DEFAULT_PORT

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _site_key_from_payload(payload: dict[str, Any]) -> str:
    if set(payload) != {"site_key"}:
        raise InvalidJobRequestError("Request must contain only site_key.")
    raw = payload.get("site_key")
    if not isinstance(raw, str):
        raise InvalidJobRequestError("site_key must be a string.")
    return normalize_site_key(raw)


def _refresh_options_from_payload(
    payload: dict[str, Any],
) -> tuple[tuple[str, ...], bool]:
    allowed = {"site_keys", "all", "all_sites"}
    if set(payload) - allowed:
        raise InvalidJobRequestError("Request contains unexpected fields.")
    if "all" in payload and "all_sites" in payload:
        raise InvalidJobRequestError("Specify all only once.")
    all_value = payload.get("all", payload.get("all_sites", False))
    if not isinstance(all_value, bool):
        raise InvalidJobRequestError("all must be a boolean.")
    raw_sites = payload.get("site_keys", [])
    if not isinstance(raw_sites, list) or any(not isinstance(item, str) for item in raw_sites):
        raise InvalidJobRequestError("site_keys must be a list of strings.")
    site_keys = tuple(normalize_site_key(item) for item in raw_sites)
    return site_keys, all_value


def create_app(
    context: WebContext | None = None,
    *,
    static_dir: Path | None = None,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL_S,
) -> Any:
    """Create the local web application with an injected context.

    FastAPI is imported lazily so importing this module does not require the
    optional ``web`` extras.
    """
    if heartbeat_interval <= 0:
        raise ValueError("heartbeat_interval must be positive")
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
        from fastapi.staticfiles import StaticFiles
    except ImportError as exc:
        raise WebDependencyError(
            'Web UI dependencies are not installed. Install them with `pip install -e ".[web]"`.'
        ) from exc

    resolved_context = default_web_context() if context is None else context
    assets_dir = STATIC_DIR if static_dir is None else static_dir
    security_config = SecurityConfig(bind_host=host, bind_port=port)
    sessions = SessionManager(resolved_context.now)
    queue = (
        BrowserJobQueue(
            resolved_context.db_path,
            config=resolved_context.config,
            clock=resolved_context.now,
        )
        if resolved_context.queue is None
        else resolved_context.queue
    )

    @asynccontextmanager
    async def lifespan(_app: Any) -> AsyncIterator[None]:
        queue.events.bind_loop(asyncio.get_running_loop())
        try:
            yield
        finally:
            await asyncio.to_thread(queue.shutdown)

    app = FastAPI(
        title="ip-finder",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.web_context = resolved_context
    app.state.security_config = security_config
    app.state.web_sessions = sessions
    app.state.job_queue = queue
    app.state.web_events = queue.events
    register_error_handlers(app)
    app.add_middleware(SecurityMiddleware, config=security_config, sessions=sessions)

    @app.get("/", include_in_schema=False)
    async def index() -> Any:
        return FileResponse(assets_dir / "index.html", media_type="text/html; charset=utf-8")

    @app.get("/api/health")
    async def health() -> Any:
        return {
            "status": "ok",
            "version": __version__,
            "mode": resolved_context.paths.mode.value,
            "time": resolved_context.now().isoformat(),
        }

    async def session(request: Any) -> Any:
        parsed_host = getattr(request.state, "parsed_host", None)
        if parsed_host is None:
            try:
                parsed_host = parse_host_values(request.headers.getlist("host"))
            except ValueError:
                return error_response(
                    403,
                    code="invalid_host",
                    message="Host header is not allowed.",
                )
        if not same_origin_token_allowed(request.headers, parsed_host, security_config):
            return error_response(
                403,
                code="invalid_origin",
                message="Origin header is not allowed.",
            )
        record, created = sessions.resolve_or_create(read_session_cookie(request.headers))
        response = JSONResponse(
            content={
                "status": "ok",
                "authenticated": True,
                "csrf_token": record.csrf_token,
            }
        )
        response.headers["Cache-Control"] = "no-store"
        if created:
            response.headers.append("set-cookie", session_cookie_header(record.session_id))
        return response

    # Resolve FastAPI's Request annotation without importing Starlette eagerly.
    session.__annotations__["request"] = Request
    app.add_api_route("/api/session", session, methods=["GET"], include_in_schema=False)

    async def queue_snapshot() -> Any:
        response = JSONResponse(content=queue.snapshot().to_dict())
        response.headers["Cache-Control"] = "no-store"
        return response

    app.add_api_route("/api/queue", queue_snapshot, methods=["GET"], include_in_schema=False)

    async def enqueue_scan(request: Any) -> Any:
        payload = await read_json_object(request)
        site_key = _site_key_from_payload(payload)
        snapshot = queue.enqueue_scan(site_key, mode=ScanMode.HEADLESS)
        return {"job": snapshot.to_dict()}

    enqueue_scan.__annotations__["request"] = Request
    app.add_api_route(
        "/api/queue/scan",
        enqueue_scan,
        methods=["POST"],
        status_code=202,
        include_in_schema=False,
    )

    async def enqueue_interactive(request: Any) -> Any:
        payload = await read_json_object(request)
        site_key = _site_key_from_payload(payload)
        snapshot = queue.enqueue_scan(site_key, mode=ScanMode.INTERACTIVE)
        return {"job": snapshot.to_dict()}

    enqueue_interactive.__annotations__["request"] = Request
    app.add_api_route(
        "/api/queue/interactive",
        enqueue_interactive,
        methods=["POST"],
        status_code=202,
        include_in_schema=False,
    )

    async def enqueue_refresh(request: Any) -> Any:
        payload = await read_json_object(request)
        site_keys, all_sites = _refresh_options_from_payload(payload)
        result = queue.enqueue_refresh(site_keys, all_sites=all_sites)
        return result.to_dict()

    enqueue_refresh.__annotations__["request"] = Request
    app.add_api_route(
        "/api/queue/refresh",
        enqueue_refresh,
        methods=["POST"],
        status_code=202,
        include_in_schema=False,
    )

    async def cancel_job(job_id: str) -> Any:
        snapshot = queue.cancel(job_id)
        return {"job": snapshot.to_dict()}

    app.add_api_route(
        "/api/queue/jobs/{job_id}/cancel",
        cancel_job,
        methods=["POST"],
        include_in_schema=False,
    )

    async def events() -> Any:
        return StreamingResponse(
            event_stream(
                queue,
                queue.events,
                heartbeat_interval=heartbeat_interval,
                now=resolved_context.now,
            ),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    app.add_api_route("/api/events", events, methods=["GET"], include_in_schema=False)

    app.mount("/static", StaticFiles(directory=str(assets_dir)), name="static")
    return app
