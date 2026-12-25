"""URL, hostname and resource-type normalization for the offline core."""

from __future__ import annotations

import ipaddress
from urllib.parse import quote, urlsplit

from ip_finder.contracts import (
    EvidenceKind,
    validate_domain_name,
    validate_sanitized_url,
    validate_site_url,
)

_ALLOWED_URL_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_SITE_URL_SCHEMES = frozenset({"http", "https"})
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_PATH_SAFE = "/:@!$&'()*+,;=-._~%"
_RESOURCE_TYPE_KINDS = {
    "document": EvidenceKind.DOCUMENT,
    "xhr": EvidenceKind.XHR,
    "fetch": EvidenceKind.FETCH,
    "script": EvidenceKind.SCRIPT,
    "stylesheet": EvidenceKind.STYLESHEET,
    "image": EvidenceKind.IMAGE,
    "media": EvidenceKind.MEDIA,
    "font": EvidenceKind.FONT,
    "websocket": EvidenceKind.WEBSOCKET,
    "iframe": EvidenceKind.IFRAME,
    "manifest": EvidenceKind.MANIFEST,
}


class NormalizationError(ValueError):
    """Raised when a raw host, URL or resource type cannot be normalized."""


def _has_control_character(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def normalize_hostname(raw: str) -> str:
    """Normalize a domain or IP literal to a lowercase ASCII canonical form.

    Domains are IDNA-encoded, stripped of a single trailing root dot and validated.
    IPv4/IPv6 literals are canonicalized; zone identifiers and host:port pairs are
    rejected because this function accepts a bare host only.
    """
    if not raw:
        raise NormalizationError("hostname must not be empty")
    if _has_control_character(raw) or any(char.isspace() for char in raw):
        raise NormalizationError("hostname must not contain whitespace or control characters")
    if "%" in raw:
        raise NormalizationError("hostname must not contain a zone identifier or percent escape")

    if raw.startswith("[") or raw.endswith("]"):
        if not (raw.startswith("[") and raw.endswith("]")):
            raise NormalizationError("hostname has mismatched brackets")
        inner = raw[1:-1]
        try:
            address = ipaddress.ip_address(inner)
        except ValueError as exc:
            raise NormalizationError("brackets are only valid around an IPv6 address") from exc
        return str(address)

    value = raw
    if value.endswith("."):
        value = value[:-1]
        if not value or value.endswith("."):
            raise NormalizationError("hostname contains an empty label")

    try:
        parsed_ip = ipaddress.ip_address(value)
    except ValueError:
        parsed_ip = None
    if parsed_ip is not None:
        return str(parsed_ip)

    if ":" in value or "[" in value or "]" in value:
        raise NormalizationError(f"invalid IP address: {raw!r}")

    try:
        ascii_host = value.lower().encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise NormalizationError(f"invalid IDN hostname {raw!r}: {exc}") from exc
    try:
        return validate_domain_name(ascii_host)
    except ValueError as exc:
        raise NormalizationError(f"invalid hostname {raw!r}: {exc}") from exc


def normalize_domain_name(raw: str) -> str:
    """Normalize a hostname that must be a DNS domain (IP addresses are rejected)."""
    normalized = normalize_hostname(raw)
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    raise NormalizationError(f"IP address is not a domain name: {raw!r}")


def sanitize_url(raw: str) -> str:
    """Return a safe request URL containing only scheme, host, port and path.

    Credentials, query strings and fragments are always dropped. Hostnames are
    normalized, default ports are omitted, and unsafe path characters are
    percent-encoded so the result always satisfies the ``SanitizedUrl`` contract.
    """
    if not raw or not raw.strip():
        raise NormalizationError("URL must not be empty")
    if _has_control_character(raw):
        raise NormalizationError("URL must not contain control characters")
    text = raw.strip()

    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise NormalizationError(f"invalid URL {raw!r}: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_URL_SCHEMES:
        label = scheme or "<missing>"
        raise NormalizationError(f"unsupported URL scheme {label!r}")
    if "\\" in parts.netloc:
        raise NormalizationError("URL authority must not contain backslashes")
    hostname = parts.hostname
    if hostname is None:
        raise NormalizationError("URL must contain a host")
    normalized_host = normalize_hostname(hostname)

    try:
        port = parts.port
    except ValueError as exc:
        raise NormalizationError(f"URL has an invalid port: {exc}") from exc
    if port == 0:
        raise NormalizationError("URL port must be between 1 and 65535")
    if port == _DEFAULT_PORTS[scheme]:
        port = None

    host_part = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    netloc = host_part if port is None else f"{host_part}:{port}"
    path = quote(parts.path or "/", safe=_PATH_SAFE)
    sanitized = f"{scheme}://{netloc}{path}"

    try:
        return validate_sanitized_url(sanitized)
    except ValueError as exc:
        raise NormalizationError(f"invalid sanitized URL {sanitized!r}: {exc}") from exc


def normalize_site_url(raw: str) -> str:
    """Normalize an HTTP(S) site URL accepted by ``ScanRequest``/``ScanResult``."""
    sanitized = sanitize_url(raw)
    scheme = sanitized.partition("://")[0]
    if scheme not in _SITE_URL_SCHEMES:
        raise NormalizationError("site URL scheme must be http or https")
    try:
        return validate_site_url(sanitized)
    except ValueError as exc:
        raise NormalizationError(f"invalid site URL {sanitized!r}: {exc}") from exc


def normalize_resource_type(raw: str | None) -> str | None:
    """Normalize a browser resource type; missing or blank values become ``None``."""
    if raw is None:
        return None
    value = raw.strip().lower()
    if not value:
        return None
    if _has_control_character(value) or any(char.isspace() for char in value):
        raise NormalizationError("resource type must be a single lowercase token")
    return value


def evidence_kind_for_resource_type(resource_type: str | None) -> EvidenceKind:
    """Map a Playwright-style resource type to the canonical evidence kind."""
    normalized = normalize_resource_type(resource_type)
    if normalized is None:
        return EvidenceKind.OTHER
    return _RESOURCE_TYPE_KINDS.get(normalized, EvidenceKind.OTHER)
