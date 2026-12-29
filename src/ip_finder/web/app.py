"""FastAPI application factory for the local ip-finder web interface."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ip_finder import __version__
from ip_finder.web.context import WebContext, default_web_context
from ip_finder.web.errors import WebDependencyError, register_error_handlers

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(context: WebContext | None = None, *, static_dir: Path | None = None) -> Any:
    """Create the local web application with an injected context.

    FastAPI is imported lazily so importing this module does not require the
    optional ``web`` extras.
    """
    try:
        from fastapi import FastAPI
        from fastapi.responses import FileResponse
        from fastapi.staticfiles import StaticFiles
    except ImportError as exc:
        raise WebDependencyError(
            'Web UI dependencies are not installed. Install them with `pip install -e ".[web]"`.'
        ) from exc

    resolved_context = default_web_context() if context is None else context
    assets_dir = STATIC_DIR if static_dir is None else static_dir
    app = FastAPI(
        title="ip-finder",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.web_context = resolved_context
    register_error_handlers(app)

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

    @app.get("/api/session")
    async def session() -> Any:
        return {
            "status": "ok",
            "authenticated": False,
            "csrf_token": None,
        }

    app.mount("/static", StaticFiles(directory=str(assets_dir)), name="static")
    return app
