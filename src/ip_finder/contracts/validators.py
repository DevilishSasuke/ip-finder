"""Reusable scalar validators and normalized string types."""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import AfterValidator, Field

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def validate_domain_name(value: str) -> str:
    """Validate an already-normalized lowercase ASCII hostname (no IPs)."""
    if not value:
        raise ValueError("domain must not be empty")
    if value != value.lower():
        raise ValueError("domain must be lowercase")
    if len(value) > 253:
        raise ValueError("domain must not exceed 253 characters")
    if _is_ip(value):
        raise ValueError("an IP address is not a domain name")
    labels = value.split(".")
    if len(labels) < 2:
        raise ValueError("domain must contain at least two labels")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise ValueError(f"invalid domain label: {label!r}")
    if labels[-1].isdigit():
        raise ValueError("top-level domain must not be all digits")
    return value


def validate_rule_id(value: str) -> str:
    if not _RULE_ID_RE.fullmatch(value):
        raise ValueError("identifier must match ^[a-z0-9][a-z0-9_-]{0,63}$")
    return value


def canonicalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc


def _canonicalize_ip_version(value: str, version: int) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"invalid IPv{version} address: {value!r}") from exc
    if address.version != version:
        raise ValueError(f"expected an IPv{version} address")
    return str(address)


def canonicalize_ipv4(value: str) -> str:
    return _canonicalize_ip_version(value, 4)


def canonicalize_ipv6(value: str) -> str:
    return _canonicalize_ip_version(value, 6)


def _canonicalize_network(value: str, version: int) -> str:
    if "/" not in value:
        raise ValueError("CIDR prefix length is required")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(f"invalid canonical IPv{version} CIDR: {value!r}") from exc
    if network.version != version:
        raise ValueError(f"expected an IPv{version} CIDR")
    return str(network)


def canonicalize_ipv4_cidr(value: str) -> str:
    return _canonicalize_network(value, 4)


def canonicalize_ipv6_cidr(value: str) -> str:
    return _canonicalize_network(value, 6)


def _reject_query_and_fragment(value: str) -> None:
    if "?" in value or "#" in value:
        raise ValueError("URL must not contain a query string or fragment")


def _validate_url_base(value: str) -> tuple[str, str, int | None]:
    if not value:
        raise ValueError("URL must not be empty")
    if any(char.isspace() or ord(char) < 32 for char in value):
        raise ValueError("URL must not contain whitespace or control characters")
    _reject_query_and_fragment(value)
    raw_scheme, _, _ = value.partition(":")
    if raw_scheme != raw_scheme.lower():
        raise ValueError("URL scheme must be lowercase")
    parts = urlsplit(value)
    if parts.scheme != parts.scheme.lower():
        raise ValueError("URL scheme must be lowercase")
    if parts.netloc != parts.netloc.lower():
        raise ValueError("URL host must be lowercase")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL must not contain credentials")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("URL has an invalid port") from exc
    hostname = parts.hostname
    if hostname is None:
        raise ValueError("URL must contain a host")
    return parts.scheme, hostname, port


def validate_site_url(value: str) -> str:
    """Validate a normalized http(s) site URL without query or fragment."""
    scheme, hostname, _ = _validate_url_base(value)
    if scheme not in {"http", "https"}:
        raise ValueError("site URL scheme must be http or https")
    validate_domain_name(hostname)
    return value


def validate_sanitized_url(value: str) -> str:
    """Validate a normalized request URL (domain or IP host, no query/fragment)."""
    scheme, hostname, _ = _validate_url_base(value)
    if scheme not in {"http", "https", "ws", "wss"}:
        raise ValueError("URL scheme must be http, https, ws or wss")
    if not _is_ip(hostname):
        validate_domain_name(hostname)
    return value


def validate_https_url(value: str) -> str:
    """Validate an HTTPS endpoint URL; query strings are allowed for APIs."""
    if not value:
        raise ValueError("URL must not be empty")
    if any(char.isspace() or ord(char) < 32 for char in value):
        raise ValueError("URL must not contain whitespace or control characters")
    if "#" in value:
        raise ValueError("URL must not contain a fragment")
    raw_scheme, _, _ = value.partition(":")
    if raw_scheme != raw_scheme.lower():
        raise ValueError("URL scheme must be lowercase")
    parts = urlsplit(value)
    if parts.scheme != "https":
        raise ValueError("URL must use https")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL must not contain credentials")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError("URL has an invalid port") from exc
    if parts.hostname is None:
        raise ValueError("URL must contain a host")
    return value


DomainName = Annotated[str, AfterValidator(validate_domain_name)]
SiteUrl = Annotated[str, AfterValidator(validate_site_url)]
SanitizedUrl = Annotated[str, AfterValidator(validate_sanitized_url)]
HttpsUrl = Annotated[str, AfterValidator(validate_https_url)]
RuleId = Annotated[str, AfterValidator(validate_rule_id)]

IpAddress = Annotated[str, AfterValidator(canonicalize_ip)]
IPv4Host = Annotated[str, AfterValidator(canonicalize_ipv4)]
IPv6Host = Annotated[str, AfterValidator(canonicalize_ipv6)]
IPv4Cidr = Annotated[str, AfterValidator(canonicalize_ipv4_cidr)]
IPv6Cidr = Annotated[str, AfterValidator(canonicalize_ipv6_cidr)]

Asn = Annotated[int, Field(ge=1, le=4_294_967_295)]


def sorted_unique(values: tuple[str, ...]) -> tuple[str, ...]:
    """Return deduplicated values in deterministic order."""
    return tuple(sorted(set(values)))
