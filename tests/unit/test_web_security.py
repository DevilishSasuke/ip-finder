"""Offline tests for the local web security boundary, CSP and bounded uploads."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from starlette.requests import Request

from ip_finder.config import AppConfig
from ip_finder.paths import detect_runtime_paths
from ip_finder.reporters import build_report, render_html
from ip_finder.reporters.html import _SCRIPT as REPORT_SCRIPT
from ip_finder.services.errors import (
    ReportValidationError,
    ServiceError,
    SiteDoesNotExistError,
)
from ip_finder.web import WebContext, create_app
from ip_finder.web.csp import APP_CSP, REPORT_CSP, report_html_response
from ip_finder.web.errors import PayloadTooLargeError, UploadValidationError
from ip_finder.web.security import (
    MAX_SESSIONS,
    SESSION_COOKIE_NAME,
    SESSION_TTL,
    SessionManager,
    parse_host_values,
)
from ip_finder.web.uploads import (
    MAX_LIBRARY_JSON_BYTES,
    MAX_SQLITE_RESTORE_BYTES,
    read_limited_body,
    single_file_upload,
    validate_content_length,
)
from tests.unit.report_fixtures import make_report_scan

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
DEFAULT_ORIGIN = "http://127.0.0.1:8765"


class MutableClock:
    def __init__(self, current: datetime = FIXED_NOW) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current = self.current + delta


def _context(tmp_path: Path, *, clock: Any = None) -> WebContext:
    runtime = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    return WebContext(
        paths=runtime,
        config=AppConfig(),
        db_path=runtime.db_path,
        clock=(lambda: FIXED_NOW) if clock is None else clock,
    )


def _request(
    chunks: list[bytes],
    *,
    headers: dict[str, str] | None = None,
    method: str = "POST",
    path: str = "/upload",
) -> tuple[Request, list[int]]:
    raw_headers = [
        (name.lower().encode("latin-1"), value.encode("latin-1"))
        for name, value in (headers or {}).items()
    ]
    messages: list[dict[str, Any]] = []
    for chunk in chunks:
        messages.append({"type": "http.request", "body": chunk, "more_body": True})
    messages.append({"type": "http.request", "body": b"", "more_body": False})
    consumed: list[int] = []

    async def receive() -> dict[str, Any]:
        if not messages:
            return {"type": "http.disconnect"}
        consumed.append(1)
        return messages.pop(0)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8765),
        "root_path": "",
    }
    return Request(scope, receive), consumed


def _multipart_body(
    parts: list[tuple[str, str, bytes]],
    *,
    boundary: str = "----ipfinderboundary",
) -> bytes:
    chunks: list[bytes] = []
    for name, filename, content in parts:
        chunks.append(f"--{boundary}\r\n".encode("ascii"))
        if filename:
            chunks.append(
                (
                    f'Content-Disposition: form-data; name="{name}"; '
                    f'filename="{filename}"\r\n'
                    "Content-Type: application/octet-stream\r\n\r\n"
                ).encode()
            )
        else:
            chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        chunks.append(content)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(chunks)


def test_host_parser_rejects_malformed_and_duplicate_values() -> None:
    with pytest.raises(ValueError):
        parse_host_values([])
    with pytest.raises(ValueError):
        parse_host_values(["127.0.0.1:8765", "localhost:8765"])
    for value in (
        "127.0.0.1:abc",
        "127.0.0.1:99999",
        "127.0.0.1:0",
        ":8765",
        "::1:8765",
        "[::1",
        "127.0.0.1:8765/path",
        "user@127.0.0.1:8765",
        "127.0.0.1:8765 extra",
    ):
        with pytest.raises(ValueError, match="Host"):
            parse_host_values([value])

    parsed = parse_host_values(["localhost"])
    assert parsed.port == 80
    parsed = parse_host_values(["[::1]:8765"])
    assert parsed.hostname == "::1"
    assert parsed.port == 8765


@pytest.mark.asyncio
async def test_host_header_is_validated_before_all_routes(tmp_path: Path) -> None:
    app = create_app(_context(tmp_path))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url=DEFAULT_ORIGIN,
    ) as client:
        for path in ("/", "/static/styles.css", "/api/health", "/api/missing"):
            for host in (
                "evil.example:8765",
                "127.0.0.1:9999",
                "127.0.0.1",
                "127.0.0.1:8765.evil",
                "[::1]:9999",
                "user@127.0.0.1:8765",
            ):
                response = await client.get(path, headers={"host": host})
                assert response.status_code == 403, (path, host)
                assert response.json()["error"]["code"] == "invalid_host"
                assert "content-security-policy" in response.headers

        for host in ("127.0.0.1:8765", "localhost:8765", "[::1]:8765"):
            response = await client.get("/api/health", headers={"host": host})
            assert response.status_code == 200

        # DNS rebinding protection: proxy headers never influence the Host check.
        spoofed = await client.get(
            "/api/health",
            headers={"host": "evil.example:8765", "x-forwarded-host": "127.0.0.1:8765"},
        )
        assert spoofed.status_code == 403
        ignored = await client.get(
            "/api/health",
            headers={"host": "127.0.0.1:8765", "x-forwarded-host": "evil.example:8765"},
        )
        assert ignored.status_code == 200


@pytest.mark.asyncio
async def test_non_loopback_bind_allows_ip_literals_and_explicit_bind_host(
    tmp_path: Path,
) -> None:
    app = create_app(_context(tmp_path), host="192.168.1.20", port=9000)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://192.168.1.20:9000",
    ) as client:
        for host in (
            "192.168.1.20:9000",
            "10.0.0.5:9000",
            "localhost:9000",
            "[::1]:9000",
        ):
            response = await client.get("/api/health", headers={"host": host})
            assert response.status_code == 200, host
        for host in ("evil.example:9000", "192.168.1.20:8765"):
            response = await client.get("/api/health", headers={"host": host})
            assert response.status_code == 403, host

    named_app = create_app(_context(tmp_path), host="myhost.lan", port=9000)
    named_transport = httpx.ASGITransport(app=named_app)
    async with httpx.AsyncClient(
        transport=named_transport,
        base_url="http://myhost.lan:9000",
    ) as client:
        assert (
            await client.get("/api/health", headers={"host": "myhost.lan:9000"})
        ).status_code == 200
        assert (
            await client.get("/api/health", headers={"host": "10.0.0.5:9000"})
        ).status_code == 200
        assert (
            await client.get("/api/health", headers={"host": "evil.example:9000"})
        ).status_code == 403


@pytest.mark.asyncio
async def test_session_cookie_flags_and_same_origin_csrf_flow(tmp_path: Path) -> None:
    app = create_app(_context(tmp_path))
    transport = httpx.ASGITransport(app=app)

    async def mutation() -> dict[str, str]:
        return {"status": "ok"}

    app.add_api_route("/api/test-mutation", mutation, methods=["POST"])

    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        session = await client.get("/api/session")
        assert session.status_code == 200
        body = session.json()
        csrf_token = body["csrf_token"]
        set_cookie = session.headers["set-cookie"]
        assert f"{SESSION_COOKIE_NAME}=" in set_cookie
        assert "HttpOnly" in set_cookie
        assert "SameSite=Strict" in set_cookie
        assert "Path=/" in set_cookie
        assert "Secure" not in set_cookie
        assert session.headers["cache-control"] == "no-store"
        assert "access-control-allow-origin" not in session.headers

        # The session token is stable for the same cookie.
        again = await client.get("/api/session")
        assert again.json()["csrf_token"] == csrf_token

        missing_origin = await client.post(
            "/api/test-mutation",
            headers={"x-csrf-token": csrf_token},
        )
        assert missing_origin.status_code == 403
        assert missing_origin.json()["error"]["code"] == "invalid_origin"

        wrong_origin = await client.post(
            "/api/test-mutation",
            headers={
                "origin": "http://evil.example:8765",
                "x-csrf-token": csrf_token,
            },
        )
        assert wrong_origin.status_code == 403
        assert wrong_origin.json()["error"]["code"] == "invalid_origin"

        missing_csrf = await client.post(
            "/api/test-mutation",
            headers={"origin": DEFAULT_ORIGIN},
        )
        assert missing_csrf.status_code == 403
        assert missing_csrf.json()["error"]["code"] == "invalid_csrf"

        wrong_csrf = await client.post(
            "/api/test-mutation",
            headers={"origin": DEFAULT_ORIGIN, "x-csrf-token": "wrong-token"},
        )
        assert wrong_csrf.status_code == 403
        assert wrong_csrf.json()["error"]["code"] == "invalid_csrf"

        ok = await client.post(
            "/api/test-mutation",
            headers={"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf_token},
        )
        assert ok.status_code == 200
        assert ok.json() == {"status": "ok"}

        # Unsafe methods are rejected before routing even when the route is absent.
        preflight = await client.put("/api/health")
        assert preflight.status_code == 403
        assert preflight.json()["error"]["code"] == "invalid_origin"

    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as no_cookie:
        no_session = await no_cookie.post(
            "/api/test-mutation",
            headers={"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf_token},
        )
        assert no_session.status_code == 403
        assert no_session.json()["error"]["code"] == "invalid_csrf"


@pytest.mark.asyncio
async def test_session_token_requires_same_origin_request(tmp_path: Path) -> None:
    app = create_app(_context(tmp_path))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        for headers in (
            {"origin": "http://evil.example:8765"},
            {"referer": "http://evil.example:8765/page"},
            {"sec-fetch-site": "cross-site"},
            {"sec-fetch-site": "same-site"},
        ):
            response = await client.get("/api/session", headers=headers)
            assert response.status_code == 403, headers
            assert response.json()["error"]["code"] == "invalid_origin"
            assert "set-cookie" not in response.headers
            assert "csrf_token" not in response.text

        allowed = await client.get(
            "/api/session",
            headers={
                "origin": DEFAULT_ORIGIN,
                "referer": f"{DEFAULT_ORIGIN}/",
                "sec-fetch-site": "same-origin",
            },
        )
        assert allowed.status_code == 200
        assert allowed.json()["csrf_token"]


@pytest.mark.asyncio
async def test_stale_session_is_rejected_after_ttl(tmp_path: Path) -> None:
    clock = MutableClock()
    app = create_app(_context(tmp_path, clock=clock))
    transport = httpx.ASGITransport(app=app)

    async def mutation() -> dict[str, str]:
        return {"status": "ok"}

    app.add_api_route("/api/test-mutation", mutation, methods=["POST"])

    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        token = (await client.get("/api/session")).json()["csrf_token"]
        ok = await client.post(
            "/api/test-mutation",
            headers={"origin": DEFAULT_ORIGIN, "x-csrf-token": token},
        )
        assert ok.status_code == 200

        clock.advance(SESSION_TTL + timedelta(seconds=1))
        stale = await client.post(
            "/api/test-mutation",
            headers={"origin": DEFAULT_ORIGIN, "x-csrf-token": token},
        )
        assert stale.status_code == 403
        assert stale.json()["error"]["code"] == "invalid_csrf"

        renewed = await client.get("/api/session")
        assert renewed.status_code == 200
        assert renewed.json()["csrf_token"] != token


def test_session_manager_bounds_count_and_ttl() -> None:
    assert MAX_SESSIONS > 1
    clock = MutableClock()
    manager = SessionManager(clock, ttl=timedelta(minutes=5), max_sessions=2)
    first = manager.create()
    second = manager.create()
    assert manager.count() == 2

    third = manager.create()
    assert manager.count() == 2
    assert manager.get(first.session_id) is None
    assert manager.get(second.session_id) is not None
    assert manager.get(third.session_id) is not None

    clock.advance(timedelta(minutes=4))
    assert manager.get(third.session_id) is not None
    clock.advance(timedelta(minutes=6))
    assert manager.get(third.session_id) is None
    assert manager.count() == 0

    existing, created = manager.resolve_or_create(None)
    assert created is True
    reused, created_again = manager.resolve_or_create(existing.session_id)
    assert created_again is False
    assert reused.csrf_token == existing.csrf_token


@pytest.mark.asyncio
async def test_csp_and_security_headers_on_app_and_report_responses(tmp_path: Path) -> None:
    app = create_app(_context(tmp_path))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        for path in ("/", "/static/styles.css", "/api/health", "/api/missing"):
            response = await client.get(path)
            assert response.headers["content-security-policy"] == APP_CSP
            assert response.headers["x-content-type-options"] == "nosniff"
            assert response.headers["x-frame-options"] == "DENY"
            assert response.headers["referrer-policy"] == "no-referrer"
            assert "access-control-allow-origin" not in response.headers

    for directive in (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    ):
        assert directive in APP_CSP
    assert "unsafe-inline" not in APP_CSP
    assert "unsafe-eval" not in APP_CSP

    html = render_html(build_report(make_report_scan()))
    response = report_html_response(html)
    assert response.status_code == 200
    assert response.headers["content-security-policy"] == REPORT_CSP
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.body.decode("utf-8") == html

    for directive in (
        "sandbox allow-scripts",
        "default-src 'none'",
        "style-src 'unsafe-inline'",
        "script-src 'unsafe-inline'",
        "img-src data:",
        "font-src data:",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ):
        assert directive in REPORT_CSP
    assert "allow-same-origin" not in REPORT_CSP
    assert "allow-forms" not in REPORT_CSP

    # The report's inline style and DOM-only script are compatible with the sandbox CSP.
    assert "<style>" in html
    assert "<script>" in html
    assert "details.collapsible" in REPORT_SCRIPT
    for forbidden in (
        "fetch",
        "XMLHttpRequest",
        "localStorage",
        "sessionStorage",
        "document.cookie",
        "eval(",
        "Function(",
        "innerHTML",
        "window.open",
    ):
        assert forbidden not in REPORT_SCRIPT


def test_upload_limit_constants() -> None:
    assert MAX_LIBRARY_JSON_BYTES == 1024 * 1024
    assert MAX_SQLITE_RESTORE_BYTES == 64 * 1024 * 1024


def test_content_length_limit_is_checked() -> None:
    assert validate_content_length({"content-length": "1024"}, 1024) == 1024
    assert validate_content_length({}, 1024) is None
    with pytest.raises(PayloadTooLargeError):
        validate_content_length({"content-length": "1025"}, 1024)
    with pytest.raises(UploadValidationError):
        validate_content_length({"content-length": "-1"}, 1024)
    with pytest.raises(UploadValidationError):
        validate_content_length({"content-length": "12, 12"}, 1024)


@pytest.mark.asyncio
async def test_read_limited_body_checks_declared_and_chunked_sizes() -> None:
    request, consumed = _request(
        [b"12345", b"67890"],
        headers={"content-length": "11"},
    )
    with pytest.raises(PayloadTooLargeError):
        await read_limited_body(request, 10)
    assert consumed == []

    chunked, consumed = _request([b"12345", b"67890"])
    with pytest.raises(PayloadTooLargeError):
        await read_limited_body(chunked, 8)
    assert len(consumed) == 2

    ok_request, _ = _request([b"abc", b"def"])
    assert await read_limited_body(ok_request, 6) == b"abcdef"


@pytest.mark.asyncio
async def test_streaming_single_file_upload_success_and_cleanup(tmp_path: Path) -> None:
    body = _multipart_body(
        [
            ("force", "", b"true"),
            ("file", "../../evil\\library.json", b'{"sites": []}'),
        ]
    )
    request, _ = _request(
        [body[:20], body[20:]],
        headers={
            "content-type": "multipart/form-data; boundary=----ipfinderboundary",
            "content-length": str(len(body)),
        },
    )
    saved_path: Path | None = None
    async with single_file_upload(
        request,
        allowed_fields={"file", "force"},
        max_bytes=1024,
        temp_dir=tmp_path,
    ) as upload:
        saved_path = upload.file.temp_path
        assert upload.fields == {"force": "true"}
        assert upload.file.field_name == "file"
        assert upload.file.size == len(b'{"sites": []}')
        assert upload.file.content_type == "application/octet-stream"
        assert saved_path.parent == tmp_path
        assert "evil" not in saved_path.name
        assert "library" not in saved_path.name
        assert saved_path.read_bytes() == b'{"sites": []}'
    assert saved_path is not None
    assert not saved_path.exists()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "parts",
    [
        [("file", "a.json", b"{}"), ("file", "b.json", b"{}")],
        [("file", "a.json", b"{}"), ("unexpected", "", b"x")],
        [("force", "", b"true"), ("force", "", b"false"), ("file", "a.json", b"{}")],
        [("force", "", b"true")],
    ],
)
async def test_streaming_upload_rejects_invalid_parts_and_cleans_up(
    tmp_path: Path,
    parts: list[tuple[str, str, bytes]],
) -> None:
    body = _multipart_body(parts)
    request, _ = _request(
        [body],
        headers={
            "content-type": "multipart/form-data; boundary=----ipfinderboundary",
        },
    )
    with pytest.raises(UploadValidationError):
        async with single_file_upload(
            request,
            allowed_fields={"file", "force"},
            max_bytes=4096,
            temp_dir=tmp_path,
        ):
            pytest.fail("invalid upload should not yield")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_streaming_upload_rejects_wrong_content_type_and_malformed_body(
    tmp_path: Path,
) -> None:
    request, _ = _request(
        [b"{}"],
        headers={"content-type": "application/json"},
    )
    with pytest.raises(UploadValidationError):
        async with single_file_upload(
            request,
            allowed_fields={"file"},
            max_bytes=1024,
            temp_dir=tmp_path,
        ):
            pytest.fail("wrong content type should not yield")
    assert list(tmp_path.iterdir()) == []

    malformed, _ = _request(
        [b"--broken\r\nnot really multipart"],
        headers={"content-type": "multipart/form-data; boundary=----ipfinderboundary"},
    )
    with pytest.raises(UploadValidationError):
        async with single_file_upload(
            malformed,
            allowed_fields={"file"},
            max_bytes=1024,
            temp_dir=tmp_path,
        ):
            pytest.fail("malformed multipart should not yield")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_streaming_upload_enforces_limit_for_declared_and_chunked_bodies(
    tmp_path: Path,
) -> None:
    large_content = b"x" * 512
    body = _multipart_body([("file", "a.json", large_content)])

    declared, consumed = _request(
        [body],
        headers={
            "content-type": "multipart/form-data; boundary=----ipfinderboundary",
            "content-length": str(len(body)),
        },
    )
    with pytest.raises(PayloadTooLargeError):
        async with single_file_upload(
            declared,
            allowed_fields={"file"},
            max_bytes=128,
            temp_dir=tmp_path,
        ):
            pytest.fail("oversized declared upload should not yield")
    assert consumed == []
    assert list(tmp_path.iterdir()) == []

    chunks = [body[index : index + 64] for index in range(0, len(body), 64)]
    chunked, consumed = _request(
        chunks,
        headers={"content-type": "multipart/form-data; boundary=----ipfinderboundary"},
    )
    with pytest.raises(PayloadTooLargeError):
        async with single_file_upload(
            chunked,
            allowed_fields={"file"},
            max_bytes=200,
            temp_dir=tmp_path,
        ):
            pytest.fail("oversized chunked upload should not yield")
    assert 0 < len(consumed) < len(chunks) + 1
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_error_envelopes_hide_exceptions_and_secrets(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = create_app(_context(tmp_path))
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)

    async def validate(value: int) -> dict[str, int]:
        return {"value": value}

    async def service_missing() -> dict[str, str]:
        raise SiteDoesNotExistError("secret-dsn password=service-secret")

    async def service_generic() -> dict[str, str]:
        raise ServiceError("password=generic-secret")

    async def service_validation() -> dict[str, str]:
        raise ReportValidationError("path=/secret/path")

    async def too_large() -> dict[str, str]:
        raise PayloadTooLargeError()

    async def boom() -> dict[str, str]:
        raise RuntimeError("password=boom-secret Traceback (most recent call last)")

    app.add_api_route("/api/validate", validate, methods=["GET"])
    app.add_api_route("/api/service-missing", service_missing, methods=["GET"])
    app.add_api_route("/api/service-generic", service_generic, methods=["GET"])
    app.add_api_route("/api/service-validation", service_validation, methods=["GET"])
    app.add_api_route("/api/too-large", too_large, methods=["GET"])
    app.add_api_route("/api/boom", boom, methods=["GET"])

    with caplog.at_level(logging.ERROR, logger="ip_finder.web"):
        async with httpx.AsyncClient(
            transport=transport,
            base_url=DEFAULT_ORIGIN,
        ) as client:
            validation = await client.get("/api/validate", params={"value": "not-an-int"})
            assert validation.status_code == 422
            assert validation.json() == {
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed.",
                }
            }
            assert "not-an-int" not in validation.text
            assert "Traceback" not in validation.text

            missing = await client.get("/api/service-missing")
            assert missing.status_code == 404
            assert missing.json()["error"]["code"] == "site_not_found"
            assert "service-secret" not in missing.text
            assert "Traceback" not in missing.text

            generic = await client.get("/api/service-generic")
            assert generic.status_code == 400
            assert generic.json()["error"]["code"] == "service_error"
            assert "generic-secret" not in generic.text

            report = await client.get("/api/service-validation")
            assert report.status_code == 422
            assert report.json()["error"]["code"] == "invalid_report_request"
            assert "/secret/path" not in report.text

            too_large_response = await client.get("/api/too-large")
            assert too_large_response.status_code == 413
            assert too_large_response.json()["error"]["code"] == "payload_too_large"

            not_found = await client.get("/api/missing")
            assert not_found.status_code == 404
            assert not_found.json()["error"]["code"] == "not_found"

            method_not_allowed = await client.put("/api/health")
            assert method_not_allowed.status_code == 403

            session = await client.get("/api/session")
            csrf = session.json()["csrf_token"]
            method_not_allowed = await client.post(
                "/api/health",
                headers={"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf},
            )
            assert method_not_allowed.status_code == 405
            assert method_not_allowed.json()["error"]["code"] == "method_not_allowed"

            boom_response = await client.get("/api/boom")
            assert boom_response.status_code == 500
            assert boom_response.json() == {
                "error": {
                    "code": "internal_error",
                    "message": "Internal server error.",
                }
            }
            assert "boom-secret" not in boom_response.text
            assert "Traceback" not in boom_response.text
            assert "RuntimeError" not in boom_response.text
            assert "content-security-policy" in boom_response.headers

    assert "boom-secret" in caplog.text
    assert "Traceback" in caplog.text
