"""Local security boundary: Host/Origin checks, sessions and CSRF protection."""

from __future__ import annotations

import ipaddress
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.cookies import CookieError, SimpleCookie
from typing import Any
from urllib.parse import urlsplit

from ip_finder.web.csp import APP_CSP, COMMON_SECURITY_HEADERS
from ip_finder.web.errors import error_response

SESSION_COOKIE_NAME = "ip_finder_session"
CSRF_HEADER_NAME = "x-csrf-token"
SESSION_TTL = timedelta(hours=24)
MAX_SESSIONS = 64
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass(frozen=True, slots=True)
class ParsedHost:
    """Normalized Host header value."""

    hostname: str
    port: int
    raw: str
    is_ip: bool


def _normalize_hostname(value: str) -> tuple[str, bool]:
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return candidate.lower(), False
    return str(address).lower(), True


def _parse_port(raw: str) -> int:
    if not raw.isdigit():
        raise ValueError("Invalid port in Host header")
    port = int(raw)
    if not 1 <= port <= 65535:
        raise ValueError("Port out of range in Host header")
    return port


def parse_host_values(values: list[str], *, default_port: int = 80) -> ParsedHost:
    """Parse exactly one Host header value.

    Rejects missing/duplicate headers, whitespace, credentials, paths and
    malformed ports. Unbracketed IPv6 literals are rejected as required by the
    HTTP Host header syntax.
    """
    if len(values) != 1:
        raise ValueError("Exactly one Host header is required")
    raw = values[0]
    if not raw:
        raise ValueError("Empty Host header")
    if any(char.isspace() for char in raw):
        raise ValueError("Whitespace in Host header")
    if any(char in raw for char in "/\\@,?#"):
        raise ValueError("Invalid character in Host header")

    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise ValueError("Malformed IPv6 Host header")
        host_part = raw[1:end]
        rest = raw[end + 1 :]
        if rest == "":
            port = default_port
        elif rest.startswith(":"):
            port = _parse_port(rest[1:])
        else:
            raise ValueError("Malformed Host header suffix")
        try:
            address = ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise ValueError("Invalid IPv6 literal in Host header") from exc
        hostname = str(address).lower()
        hostname, is_ip = _normalize_hostname(hostname)
        return ParsedHost(hostname=hostname, port=port, raw=raw, is_ip=is_ip)

    if raw.count(":") > 1:
        raise ValueError("Unbracketed IPv6 literals are not allowed in Host")
    if ":" in raw:
        host_part, port_part = raw.rsplit(":", 1)
        port = _parse_port(port_part)
    else:
        host_part = raw
        port = default_port
    if not host_part:
        raise ValueError("Empty host in Host header")
    hostname, is_ip = _normalize_hostname(host_part)
    return ParsedHost(hostname=hostname, port=port, raw=raw, is_ip=is_ip)


def _bind_hostname(bind_host: str) -> tuple[str, bool]:
    return _normalize_hostname(bind_host)


@dataclass(frozen=True, slots=True)
class SecurityConfig:
    """Bind address and port expected in Host and Origin headers."""

    bind_host: str = "127.0.0.1"
    bind_port: int = 8765

    @property
    def bind_hostname(self) -> str:
        return _bind_hostname(self.bind_host)[0]

    @property
    def bind_is_loopback(self) -> bool:
        hostname = self.bind_hostname
        if hostname == "localhost":
            return True
        try:
            return ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            return False


def is_allowed_host(parsed: ParsedHost, config: SecurityConfig) -> bool:
    """Return whether a parsed Host header is acceptable for this bind config."""
    if parsed.port != config.bind_port:
        return False
    if parsed.hostname in _LOOPBACK_NAMES:
        return True
    if parsed.hostname == config.bind_hostname:
        return True
    return bool(not config.bind_is_loopback and parsed.is_ip)


def _normalize_url_hostname(value: str | None) -> str | None:
    if value is None or not value:
        return None
    return _normalize_hostname(value)[0]


def _origin_matches(
    origin: str,
    parsed_host: ParsedHost,
    config: SecurityConfig,
) -> bool:
    if not origin or origin.strip().lower() == "null":
        return False
    try:
        split = urlsplit(origin)
    except ValueError:
        return False
    if split.scheme.lower() != "http":
        return False
    if split.username is not None or split.password is not None:
        return False
    if split.path not in ("", "/") or split.query or split.fragment:
        return False
    hostname = _normalize_url_hostname(split.hostname)
    if hostname is None or hostname != parsed_host.hostname:
        return False
    try:
        port = split.port
    except ValueError:
        return False
    effective_port = 80 if port is None else port
    return effective_port == config.bind_port and effective_port == parsed_host.port


def _referer_matches(
    referer: str,
    parsed_host: ParsedHost,
    config: SecurityConfig,
) -> bool:
    try:
        split = urlsplit(referer)
    except ValueError:
        return False
    if split.scheme.lower() != "http":
        return False
    if split.username is not None or split.password is not None:
        return False
    hostname = _normalize_url_hostname(split.hostname)
    if hostname is None or hostname != parsed_host.hostname:
        return False
    try:
        port = split.port
    except ValueError:
        return False
    effective_port = 80 if port is None else port
    return effective_port == config.bind_port and effective_port == parsed_host.port


def same_origin_token_allowed(
    headers: Any,
    parsed_host: ParsedHost,
    config: SecurityConfig,
) -> bool:
    """Return whether GET /api/session may issue a token to this request.

    Browsers attach Origin, Referer or Sec-Fetch-Site to cross-origin requests.
    Every provided hint must agree with the already-validated Host; clients that
    send none of them (non-browser local tooling) are still same-origin.
    """
    origin_values = headers.getlist("origin")
    if origin_values:
        if len(origin_values) != 1:
            return False
        if not _origin_matches(origin_values[0], parsed_host, config):
            return False

    referer_values = headers.getlist("referer")
    if referer_values:
        if len(referer_values) != 1:
            return False
        if not _referer_matches(referer_values[0], parsed_host, config):
            return False

    fetch_site_values = headers.getlist("sec-fetch-site")
    if fetch_site_values:
        if len(fetch_site_values) != 1:
            return False
        if fetch_site_values[0].strip().lower() not in {"same-origin", "none"}:
            return False

    return True


@dataclass(slots=True)
class Session:
    """Server-side session record held only in process memory."""

    session_id: str
    csrf_token: str
    created_at: datetime
    last_seen: datetime


def _aware_now(clock: Callable[[], datetime]) -> datetime:
    value = clock()
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class SessionManager:
    """Bounded in-memory session store with TTL and per-session CSRF tokens."""

    def __init__(
        self,
        clock: Callable[[], datetime],
        *,
        ttl: timedelta = SESSION_TTL,
        max_sessions: int = MAX_SESSIONS,
    ) -> None:
        if max_sessions < 1:
            raise ValueError("max_sessions must be positive")
        self._clock = clock
        self._ttl = ttl
        self._max_sessions = max_sessions
        self._sessions: dict[str, Session] = {}
        self._lock = threading.RLock()

    @property
    def max_sessions(self) -> int:
        return self._max_sessions

    def _prune_locked(self, now: datetime) -> None:
        expired = [
            session_id
            for session_id, session in self._sessions.items()
            if now - session.last_seen > self._ttl
        ]
        for session_id in expired:
            del self._sessions[session_id]

    def get(self, session_id: str | None) -> Session | None:
        if not session_id:
            return None
        with self._lock:
            now = _aware_now(self._clock)
            self._prune_locked(now)
            session = self._sessions.get(session_id)
            if session is None:
                return None
            session.last_seen = now
            return session

    def create(self) -> Session:
        with self._lock:
            now = _aware_now(self._clock)
            self._prune_locked(now)
            while len(self._sessions) >= self._max_sessions:
                oldest_id = min(
                    self._sessions,
                    key=lambda key: (self._sessions[key].last_seen, self._sessions[key].created_at),
                )
                del self._sessions[oldest_id]
            session = Session(
                session_id=secrets.token_urlsafe(32),
                csrf_token=secrets.token_urlsafe(32),
                created_at=now,
                last_seen=now,
            )
            self._sessions[session.session_id] = session
            return session

    def resolve_or_create(self, session_id: str | None) -> tuple[Session, bool]:
        existing = self.get(session_id)
        if existing is not None:
            return existing, False
        return self.create(), True

    def count(self) -> int:
        with self._lock:
            self._prune_locked(_aware_now(self._clock))
            return len(self._sessions)

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()


def read_session_cookie(headers: Any) -> str | None:
    """Extract the single session cookie value from request headers."""
    values: list[str] = []
    for raw_cookie in headers.getlist("cookie"):
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except CookieError:
            continue
        morsel = cookie.get(SESSION_COOKIE_NAME)
        if morsel is not None:
            values.append(morsel.value)
    if len(values) != 1:
        return None
    return values[0]


def session_cookie_header(session_id: str) -> str:
    """Build the hardened session cookie header."""
    return f"{SESSION_COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Path=/"


def _send_error(status_code: int, code: str, message: str) -> Any:
    return error_response(status_code, code=code, message=message)


class SecurityMiddleware:
    """ASGI middleware enforcing Host, Origin and CSRF before routing."""

    def __init__(
        self,
        app: Any,
        *,
        config: SecurityConfig,
        sessions: SessionManager,
    ) -> None:
        self.app = app
        self.config = config
        self.sessions = sessions

    async def _reject(
        self,
        scope: Any,
        receive: Any,
        send: Any,
        *,
        code: str,
        message: str,
    ) -> None:
        response = _send_error(403, code, message)
        await response(scope, receive, send)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        from starlette.datastructures import Headers

        headers = Headers(scope=scope)
        try:
            parsed_host = parse_host_values(headers.getlist("host"))
        except ValueError:
            await self._reject(
                scope,
                receive,
                send,
                code="invalid_host",
                message="Host header is not allowed.",
            )
            return
        if not is_allowed_host(parsed_host, self.config):
            await self._reject(
                scope,
                receive,
                send,
                code="invalid_host",
                message="Host header is not allowed.",
            )
            return
        scope.setdefault("state", {})["parsed_host"] = parsed_host

        method = str(scope.get("method", "GET")).upper()
        if method not in SAFE_METHODS:
            origin_values = headers.getlist("origin")
            if len(origin_values) != 1 or not _origin_matches(
                origin_values[0],
                parsed_host,
                self.config,
            ):
                await self._reject(
                    scope,
                    receive,
                    send,
                    code="invalid_origin",
                    message="Origin header is not allowed.",
                )
                return
            session_id = read_session_cookie(headers)
            session = self.sessions.get(session_id)
            csrf_values = headers.getlist(CSRF_HEADER_NAME)
            valid_token = (
                session is not None
                and len(csrf_values) == 1
                and secrets.compare_digest(
                    csrf_values[0].encode("utf-8"),
                    session.csrf_token.encode("ascii"),
                )
            )
            if not valid_token:
                await self._reject(
                    scope,
                    receive,
                    send,
                    code="invalid_csrf",
                    message="CSRF validation failed.",
                )
                return

        async def send_with_headers(message: Any) -> None:
            if message["type"] == "http.response.start":
                raw_headers = list(message.get("headers", []))
                existing_names = {key.decode("latin-1").lower() for key, _value in raw_headers}
                if "content-security-policy" not in existing_names:
                    raw_headers.append((b"content-security-policy", APP_CSP.encode("latin-1")))
                    existing_names.add("content-security-policy")
                for name, value in COMMON_SECURITY_HEADERS.items():
                    lower = name.lower()
                    if lower not in existing_names:
                        raw_headers.append((lower.encode("latin-1"), value.encode("latin-1")))
                        existing_names.add(lower)
                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)
