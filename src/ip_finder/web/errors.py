"""Error representation and startup exceptions for the local web server."""

from __future__ import annotations

from typing import Any


class WebError(Exception):
    """Base error for local web startup and configuration failures."""


class WebDependencyError(WebError):
    """Raised when the optional FastAPI/Uvicorn dependencies are missing."""


class WebStartError(WebError):
    """Raised when the local web server cannot be started."""


def error_payload(code: str, message: str) -> dict[str, dict[str, str]]:
    """Return the unified, safe JSON error envelope."""
    return {"error": {"code": code, "message": message}}


def error_response(status_code: int, *, code: str, message: str) -> Any:
    """Build a JSON error response without importing FastAPI eagerly."""
    from fastapi.responses import JSONResponse

    return JSONResponse(status_code=status_code, content=error_payload(code, message))


def register_error_handlers(app: Any) -> None:
    """Register basic HTTP error representations on the FastAPI application."""
    from starlette.exceptions import HTTPException as StarletteHTTPException

    async def _handle_http_exception(_request: Any, exc: StarletteHTTPException) -> Any:
        code = {
            404: "not_found",
            405: "method_not_allowed",
        }.get(exc.status_code, "http_error")
        detail = exc.detail
        message = detail if isinstance(detail, str) and detail else "Request failed."
        return error_response(exc.status_code, code=code, message=message)

    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
