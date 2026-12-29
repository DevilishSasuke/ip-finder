"""Content Security Policy and security headers for the local web interface."""

from __future__ import annotations

from typing import Any

APP_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

REPORT_CSP = (
    "sandbox allow-scripts; "
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src data:; "
    "font-src data:; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

COMMON_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def security_headers(*, csp: str = APP_CSP) -> dict[str, str]:
    """Return the complete set of headers for application or report responses."""
    headers = {"Content-Security-Policy": csp}
    headers.update(COMMON_SECURITY_HEADERS)
    return headers


def apply_security_headers(
    headers: Any,
    *,
    csp: str | None = None,
) -> None:
    """Set default security headers without overriding an explicit CSP."""
    if csp is not None:
        headers.setdefault("Content-Security-Policy", csp)
    elif "content-security-policy" not in {key.lower() for key in headers}:
        headers["Content-Security-Policy"] = APP_CSP
    for name, value in COMMON_SECURITY_HEADERS.items():
        if name.lower() not in {key.lower() for key in headers}:
            headers[name] = value


def report_html_response(html: str, *, status_code: int = 200) -> Any:
    """Build an HTML report response with the sandboxed report CSP.

    FastAPI/Starlette are imported lazily so this module stays usable without
    the optional web extras.
    """
    from fastapi.responses import HTMLResponse

    return HTMLResponse(
        content=html,
        status_code=status_code,
        media_type="text/html; charset=utf-8",
        headers=security_headers(csp=REPORT_CSP),
    )
