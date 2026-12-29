"""FastAPI application factory for the local ip-finder web interface."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ip_finder import __version__
from ip_finder.web.context import WebContext, default_web_context
from ip_finder.web.errors import (
    WebDependencyError,
    error_response,
    register_error_handlers,
)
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


def create_app(
    context: WebContext | None = None,
    *,
    static_dir: Path | None = None,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> Any:
    """Create the local web application with an injected context.

    FastAPI is imported lazily so importing this module does not require the
    optional ``web`` extras.
    """
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import FileResponse, JSONResponse
        from fastapi.staticfiles import StaticFiles
    except ImportError as exc:
        raise WebDependencyError(
            'Web UI dependencies are not installed. Install them with `pip install -e ".[web]"`.'
        ) from exc

    resolved_context = default_web_context() if context is None else context
    assets_dir = STATIC_DIR if static_dir is None else static_dir
    security_config = SecurityConfig(bind_host=host, bind_port=port)
    sessions = SessionManager(resolved_context.now)

    app = FastAPI(
        title="ip-finder",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.web_context = resolved_context
    app.state.security_config = security_config
    app.state.web_sessions = sessions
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

    app.mount("/static", StaticFiles(directory=str(assets_dir)), name="static")
    return app
