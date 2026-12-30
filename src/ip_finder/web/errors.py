"""Error representation and startup exceptions for the local web server."""

from __future__ import annotations

import logging
from typing import Any

from ip_finder.services.errors import (
    BackupError,
    BenchmarkLoadError,
    BenchmarkOutputError,
    DatabaseError,
    ExportError,
    ExportValidationError,
    InvalidSiteError,
    LibraryTransferError,
    ReportError,
    ReportValidationError,
    ServiceError,
    SiteAlreadyExistsError,
    SiteDoesNotExistError,
)
from ip_finder.web.csp import apply_security_headers

logger = logging.getLogger("ip_finder.web")


class WebError(Exception):
    """Base error for local web startup and configuration failures."""


class WebDependencyError(WebError):
    """Raised when the optional FastAPI/Uvicorn dependencies are missing."""


class WebStartError(WebError):
    """Raised when the local web server cannot be started."""


class WebRequestError(Exception):
    """Base error for safe HTTP request failures handled by the web layer."""

    status_code: int = 400
    code: str = "bad_request"
    default_message: str = "Request failed."

    def __init__(self, message: str | None = None) -> None:
        super().__init__(self.default_message if message is None else message)
        self.message = self.default_message if message is None else message


class PayloadTooLargeError(WebRequestError):
    """Raised when a request body exceeds the configured limit."""

    status_code = 413
    code = "payload_too_large"
    default_message = "Payload too large."


class UploadValidationError(WebRequestError):
    """Raised when a multipart upload is malformed or violates its contract."""

    status_code = 400
    code = "invalid_upload"
    default_message = "Invalid upload."


class InvalidJsonError(WebRequestError):
    """Raised when a JSON request body is malformed or not an object."""

    status_code = 400
    code = "invalid_json"
    default_message = "Request body must be a JSON object."


class InvalidSiteRequestError(WebRequestError):
    """Raised when a site library request body or query is malformed."""

    status_code = 422
    code = "invalid_site_request"
    default_message = "Invalid site request."


class InvalidExportRequestError(WebRequestError):
    """Raised when an export preview or commit request is malformed."""

    status_code = 422
    code = "invalid_export_request"
    default_message = "Invalid export request."


class CommitRequiresDiffError(WebRequestError):
    """Raised when a caller tries to commit export state outside diff mode."""

    status_code = 422
    code = "commit_requires_diff"
    default_message = "Export state can only be committed in diff mode."


class ExportStateConflictError(WebRequestError):
    """Raised when a commit fingerprint no longer matches the preview state."""

    status_code = 409
    code = "export_preview_stale"
    default_message = "Export preview is stale. Refresh the preview and try again."


class InvalidRestoreRequestError(WebRequestError):
    """Raised when a restore upload lacks explicit confirmation."""

    status_code = 422
    code = "invalid_restore_request"
    default_message = "Restore requires explicit confirmation with force=true."


class RestoreBlockedError(WebRequestError):
    """Raised when a restore is attempted while browser jobs are active."""

    status_code = 409
    code = "restore_blocked"
    default_message = "Restore is unavailable while browser jobs are active or queued."


class ToolStorageError(WebRequestError):
    """Raised when a server-owned temporary file cannot be prepared."""

    status_code = 500
    code = "tool_storage_error"
    default_message = "Cannot prepare a temporary file."


class BenchmarkUnavailableError(WebRequestError):
    """Raised when the fixed benchmark specification is missing or invalid."""

    status_code = 404
    code = "benchmark_unavailable"
    default_message = "Benchmark specification is unavailable."


class BenchmarkResultUnavailableError(WebRequestError):
    """Raised when no completed benchmark artifacts are held in memory."""

    status_code = 404
    code = "benchmark_result_unavailable"
    default_message = "Benchmark result is not available."


def error_payload(code: str, message: str) -> dict[str, dict[str, str]]:
    """Return the unified, safe JSON error envelope."""
    return {"error": {"code": code, "message": message}}


def error_response(status_code: int, *, code: str, message: str) -> Any:
    """Build a JSON error response without importing FastAPI eagerly."""
    from fastapi.responses import JSONResponse

    response = JSONResponse(status_code=status_code, content=error_payload(code, message))
    apply_security_headers(response.headers)
    return response


_SERVICE_ERROR_RESPONSES: tuple[tuple[type[ServiceError], int, str, str], ...] = (
    (InvalidSiteError, 422, "invalid_site", "Invalid site URL."),
    (SiteAlreadyExistsError, 409, "site_exists", "Site already exists in the library."),
    (SiteDoesNotExistError, 404, "site_not_found", "Site not found."),
    (ReportValidationError, 422, "invalid_report_request", "Invalid report request."),
    (ReportError, 404, "report_unavailable", "Report is not available."),
    (ExportValidationError, 422, "invalid_export_request", "Invalid export options."),
    (ExportError, 400, "export_failed", "Export failed."),
    (LibraryTransferError, 400, "library_transfer_failed", "Library transfer failed."),
    (BackupError, 400, "backup_failed", "Backup operation failed."),
    (BenchmarkLoadError, 400, "benchmark_unavailable", "Benchmark specification is unavailable."),
    (BenchmarkOutputError, 400, "benchmark_failed", "Benchmark output failed."),
    (DatabaseError, 500, "database_error", "Database is unavailable."),
)


def _service_error_response(exc: ServiceError) -> Any:
    status_code = 400
    code = "service_error"
    message = "Request failed."
    for error_type, mapped_status, mapped_code, mapped_message in _SERVICE_ERROR_RESPONSES:
        if isinstance(exc, error_type):
            status_code = mapped_status
            code = mapped_code
            message = mapped_message
            break
    logger.warning(
        "Service error while handling web request: %s: %s",
        type(exc).__name__,
        exc,
    )
    return error_response(status_code, code=code, message=message)


_HTTP_STATUS_MESSAGES: dict[int, tuple[str, str]] = {
    400: ("bad_request", "Bad Request"),
    403: ("forbidden", "Forbidden"),
    404: ("not_found", "Not Found"),
    405: ("method_not_allowed", "Method Not Allowed"),
    409: ("conflict", "Conflict"),
    413: ("payload_too_large", "Payload Too Large"),
    422: ("validation_error", "Unprocessable Entity"),
}


def register_error_handlers(app: Any) -> None:
    """Register unified JSON error representations on the FastAPI application."""
    from fastapi.exceptions import RequestValidationError
    from starlette.exceptions import HTTPException as StarletteHTTPException

    async def _handle_web_request_error(_request: Any, exc: WebRequestError) -> Any:
        return error_response(exc.status_code, code=exc.code, message=exc.message)

    async def _handle_http_exception(_request: Any, exc: StarletteHTTPException) -> Any:
        code, message = _HTTP_STATUS_MESSAGES.get(
            exc.status_code,
            ("http_error", "Request failed."),
        )
        return error_response(exc.status_code, code=code, message=message)

    async def _handle_validation_error(_request: Any, exc: RequestValidationError) -> Any:
        logger.info("Web request validation failed: %s", type(exc).__name__)
        return error_response(
            422,
            code="validation_error",
            message="Request validation failed.",
        )

    async def _handle_service_error(_request: Any, exc: ServiceError) -> Any:
        return _service_error_response(exc)

    async def _handle_unexpected_error(_request: Any, exc: Exception) -> Any:
        logger.exception("Unhandled error while processing a web request")
        return error_response(
            500,
            code="internal_error",
            message="Internal server error.",
        )

    app.add_exception_handler(WebRequestError, _handle_web_request_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(ServiceError, _handle_service_error)
    app.add_exception_handler(Exception, _handle_unexpected_error)
