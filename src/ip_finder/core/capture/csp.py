"""Strict, side-effect-free CSP parser extracting host-source candidates."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from ip_finder.core.normalize import NormalizationError, normalize_domain_name

_CSP_NETWORK_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_DIRECTIVE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_QUOTED_KEYWORD_RE = re.compile(r"^'[^']+'$")


class CspParseError(ValueError):
    """Raised when a CSP header cannot be parsed safely."""


@dataclass(frozen=True, slots=True)
class CspHostCandidate:
    """Normalized host candidate plus its CSP provenance."""

    hostname: str
    directive: str
    source: str

    @property
    def detail(self) -> str:
        return f"{self.directive} {self.source}"


def parse_csp_header(header: str) -> tuple[CspHostCandidate, ...]:
    """Parse CSP header(s) into unique host candidates in header order.

    Keywords (``'self'``, ``'unsafe-*'``, nonces/hashes), scheme-only sources
    (``https:``), non-network schemes (``data:``, ``blob:``), relative paths and
    bare ``*`` are ignored. Malformed directives, unterminated quotes, broken
    host-sources or invalid ports raise :class:`CspParseError`.
    """
    if any(ord(char) < 32 for char in header):
        raise CspParseError("CSP header contains control characters")
    text = header.strip()
    if not text:
        raise CspParseError("CSP header is empty")

    candidates: list[CspHostCandidate] = []
    seen: set[tuple[str, str, str]] = set()
    for raw_policy in text.split(","):
        policy = raw_policy.strip()
        if not policy:
            raise CspParseError("CSP policy is empty")
        directives = [part.strip() for part in policy.split(";")]
        non_empty = [directive for directive in directives if directive]
        if not non_empty:
            raise CspParseError("CSP policy contains no directives")
        for directive_text in non_empty:
            tokens = directive_text.split()
            name = tokens[0].lower()
            if not _DIRECTIVE_NAME_RE.fullmatch(name):
                raise CspParseError(f"invalid CSP directive name {tokens[0]!r}")
            for token in tokens[1:]:
                candidate = _parse_source_expression(name, token)
                if candidate is None:
                    continue
                key = (candidate.hostname, candidate.directive, candidate.source)
                if key not in seen:
                    seen.add(key)
                    candidates.append(candidate)
    return tuple(candidates)


def _parse_source_expression(directive: str, token: str) -> CspHostCandidate | None:
    if "'" in token:
        if _QUOTED_KEYWORD_RE.fullmatch(token) is not None:
            return None
        raise CspParseError(f"invalid quoted source expression {token!r}")
    if token == "*" or token.startswith("/"):
        return None

    if "://" in token:
        raw_scheme, _, rest = token.partition("://")
        scheme = raw_scheme.lower()
        if _SCHEME_PREFIX_RE.fullmatch(f"{raw_scheme}:") is None:
            raise CspParseError(f"invalid URL scheme {raw_scheme!r} in source expression")
        if scheme not in _CSP_NETWORK_SCHEMES:
            return None
        if not rest:
            raise CspParseError("host-source is missing a host")
        return _parse_host_source(directive, rest, scheme=scheme)

    scheme_match = _SCHEME_PREFIX_RE.match(token)
    if scheme_match is not None:
        scheme = scheme_match.group(1).lower()
        rest = token[scheme_match.end() :]
        if "." not in scheme:
            if rest == "":
                return None
            if scheme in _CSP_NETWORK_SCHEMES:
                raise CspParseError("network scheme source must use '://'")
            if not rest.isdigit():
                return None

    return _parse_host_source(directive, token, scheme=None)


def _parse_host_source(
    directive: str,
    value: str,
    *,
    scheme: str | None,
) -> CspHostCandidate | None:
    host_port, _, _path = value.partition("/")
    if not host_port:
        raise CspParseError("host-source is missing a host")

    if host_port.startswith("["):
        _parse_ipv6_host(host_port)
        return None
    if "]" in host_port:
        raise CspParseError("unmatched closing bracket in host-source")

    if host_port.count(":") > 1:
        raise CspParseError("unbracketed IPv6 host-source")
    host_part, port_sep, port = host_port.partition(":")
    if port_sep and not (port == "*" or (port.isdigit() and 1 <= int(port) <= 65535)):
        raise CspParseError(f"invalid port in host-source {host_port!r}")
    if not host_part:
        raise CspParseError("host-source is missing a host")
    if host_part == "*":
        return None

    wildcard = False
    host = host_part
    if host.startswith("*."):
        wildcard = True
        host = host[2:]
        if not host:
            raise CspParseError("wildcard host-source is missing a domain")
    if "*" in host:
        raise CspParseError(f"invalid wildcard in host-source {host_part!r}")
    if "." not in host:
        return None

    try:
        hostname = normalize_domain_name(host)
    except NormalizationError:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise CspParseError(f"invalid host in CSP source expression {host!r}") from None
        return None

    expression = ("*." if wildcard else "") + hostname
    if scheme is not None:
        expression = f"{scheme}://{expression}"
    return CspHostCandidate(hostname=hostname, directive=directive, source=expression)


def _parse_ipv6_host(host_port: str) -> bool:
    closing = host_port.find("]")
    if closing == -1:
        raise CspParseError("unterminated IPv6 host-source")
    inner = host_port[1:closing]
    try:
        ipaddress.IPv6Address(inner)
    except ValueError:
        raise CspParseError("invalid IPv6 host-source") from None
    tail = host_port[closing + 1 :]
    if not tail:
        return True
    if not tail.startswith(":"):
        raise CspParseError("unexpected characters after IPv6 host-source")
    port = tail[1:]
    if port == "*":
        return True
    if port.isdigit() and 1 <= int(port) <= 65535:
        return True
    raise CspParseError("invalid port in IPv6 host-source")
