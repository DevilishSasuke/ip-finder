"""Aggregate browser observations, CSP/SAN/CNAME candidates and warnings."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from ip_finder.contracts import (
    Evidence,
    EvidenceKind,
    EvidenceSource,
    ScanWarning,
    ScanWarningCode,
    WarningSeverity,
)
from ip_finder.core.capture.csp import CspParseError, parse_csp_header
from ip_finder.core.capture.protocols import RequestEvent
from ip_finder.core.normalize import (
    NormalizationError,
    evidence_kind_for_resource_type,
    normalize_domain_name,
    normalize_resource_type,
    sanitize_url,
)

_CSP_HEADER_NAMES = frozenset({"content-security-policy", "content-security-policy-report-only"})


@dataclass(frozen=True, slots=True)
class _EvidenceKey:
    hostname: str
    source: EvidenceSource
    kind: EvidenceKind
    resource_type: str | None
    url: str | None
    detail: str | None


_WarningKey = tuple[ScanWarningCode, str, str | None, str | None]


class EvidenceCollector:
    """Collect raw browser events into deterministic contract evidence.

    Observed requests are sanitized and aggregated by host, resource type and
    cleaned URL. Passive CSP, certificate SAN and CNAME entries never become
    observed evidence and retain their provenance in ``detail``.
    """

    def __init__(self) -> None:
        self._counts: dict[_EvidenceKey, int] = {}
        self._warnings: dict[_WarningKey, ScanWarning] = {}
        self._has_observed = False

    @property
    def has_observed(self) -> bool:
        return self._has_observed

    def on_request(self, event: RequestEvent) -> None:
        self.record_request(
            event.url,
            event.resource_type,
            is_subframe=event.is_subframe,
        )

    def record_request(
        self,
        url: str,
        resource_type: str | None = None,
        *,
        is_subframe: bool = False,
    ) -> None:
        """Record one observed request, ignoring unsafe or unsupported URLs."""
        try:
            sanitized = sanitize_url(url)
            raw_hostname = urlsplit(sanitized).hostname
            if raw_hostname is None:
                return
            hostname = normalize_domain_name(raw_hostname)
        except (NormalizationError, ValueError):
            return

        try:
            normalized_type = normalize_resource_type(resource_type)
        except NormalizationError:
            normalized_type = None
        if is_subframe and normalized_type == "document":
            normalized_type = "iframe"

        kind = evidence_kind_for_resource_type(normalized_type)
        self._record(
            _EvidenceKey(
                hostname=hostname,
                source=EvidenceSource.OBSERVED,
                kind=kind,
                resource_type=normalized_type,
                url=sanitized,
                detail=None,
            )
        )

    def on_response_headers(self, headers: Sequence[tuple[str, str]]) -> None:
        for raw_name, raw_value in headers:
            if raw_name.strip().lower() in _CSP_HEADER_NAMES:
                self._record_csp_header(raw_value)

    def _record_csp_header(self, value: str) -> None:
        try:
            candidates = parse_csp_header(value)
        except CspParseError:
            self.add_warning(
                ScanWarningCode.CSP_HEADER_INVALID,
                "Content-Security-Policy header could not be parsed",
            )
            return
        for candidate in candidates:
            self._record(
                _EvidenceKey(
                    hostname=candidate.hostname,
                    source=EvidenceSource.CSP,
                    kind=EvidenceKind.CSP,
                    resource_type=None,
                    url=None,
                    detail=candidate.detail,
                )
            )

    def on_certificate(self, san_names: Sequence[str] | None) -> None:
        if san_names is None:
            self.add_warning(
                ScanWarningCode.CERTIFICATE_UNAVAILABLE,
                "TLS certificate details are unavailable",
            )
            return
        for raw_name in san_names:
            if not isinstance(raw_name, str):
                continue
            stripped = raw_name.strip()
            if not stripped:
                continue
            wildcard = stripped.startswith("*.")
            if wildcard:
                stripped = stripped[2:]
            if not stripped:
                continue
            try:
                hostname = normalize_domain_name(stripped)
            except NormalizationError:
                continue
            expression = f"*.{hostname}" if wildcard else hostname
            self._record(
                _EvidenceKey(
                    hostname=hostname,
                    source=EvidenceSource.SAN,
                    kind=EvidenceKind.SAN,
                    resource_type=None,
                    url=None,
                    detail=f"certificate SAN {expression}",
                )
            )

    def on_cname(self, hostname: str, detail: str) -> None:
        """Add a passive CNAME candidate; DNS resolution fills chains in Stage 5."""
        try:
            normalized = normalize_domain_name(hostname)
        except NormalizationError:
            return
        text = detail.strip()
        if not text or any(ord(char) < 32 for char in text):
            raise ValueError("CNAME provenance detail must be non-empty single-line text")
        self._record(
            _EvidenceKey(
                hostname=normalized,
                source=EvidenceSource.CNAME,
                kind=EvidenceKind.CNAME,
                resource_type=None,
                url=None,
                detail=text,
            )
        )

    def on_page_error(self, message: str) -> None:
        # Raw browser error text can contain URLs, tokens or page data; never
        # persist it in a scan warning.
        del message
        self.add_warning(
            ScanWarningCode.PAGE_ERROR,
            "The page reported an error during capture",
        )

    def add_warning(
        self,
        code: ScanWarningCode,
        message: str,
        *,
        host: str | None = None,
        address: str | None = None,
        severity: WarningSeverity = WarningSeverity.WARNING,
    ) -> None:
        normalized_host: str | None = None
        if host is not None:
            try:
                normalized_host = normalize_domain_name(host)
            except NormalizationError:
                normalized_host = None
        normalized_address: str | None = None
        if address is not None:
            try:
                normalized_address = str(ipaddress.ip_address(address))
            except ValueError:
                normalized_address = None
        warning = ScanWarning(
            code=code,
            message=message,
            severity=severity,
            host=normalized_host,
            address=normalized_address,
        )
        key: _WarningKey = (code, message, normalized_host, normalized_address)
        self._warnings.setdefault(key, warning)

    def hostnames(self) -> tuple[str, ...]:
        return tuple(sorted({key.hostname for key in self._counts}))

    def evidence_for(self, hostname: str) -> tuple[Evidence, ...]:
        normalized = normalize_domain_name(hostname)
        entries = [
            (key, count) for key, count in self._counts.items() if key.hostname == normalized
        ]
        entries.sort(key=_evidence_sort_key)
        return tuple(
            Evidence(
                source=key.source,
                kind=key.kind,
                resource_type=key.resource_type,
                url=key.url,
                detail=key.detail,
                seen_count=count,
            )
            for key, count in entries
        )

    def warnings(self) -> tuple[ScanWarning, ...]:
        return tuple(
            sorted(
                self._warnings.values(),
                key=lambda warning: (
                    warning.host or "",
                    warning.code.value,
                    warning.address or "",
                    warning.message,
                    warning.severity.value,
                ),
            )
        )

    def _record(self, key: _EvidenceKey) -> None:
        if key.source is EvidenceSource.OBSERVED:
            self._has_observed = True
        self._counts[key] = self._counts.get(key, 0) + 1


def _evidence_sort_key(entry: tuple[_EvidenceKey, int]) -> tuple[int, str, str, str, str, str]:
    key, _count = entry
    return (
        0 if key.source is EvidenceSource.OBSERVED else 1,
        key.source.value,
        key.kind.value,
        key.url or "",
        key.detail or "",
        key.resource_type or "",
    )
