"""Offline tests for CSP parsing and passive CSP evidence collection."""

from __future__ import annotations

import pytest

from ip_finder.contracts import (
    EvidenceKind,
    EvidenceSource,
    ScanWarningCode,
)
from ip_finder.core.capture.csp import CspHostCandidate, CspParseError, parse_csp_header
from ip_finder.core.capture.evidence import EvidenceCollector


def test_parse_csp_header_extracts_host_sources_with_provenance() -> None:
    header = (
        "default-src 'self'; "
        "script-src https://cdn.example.com 'unsafe-inline' "
        "*.assets.example.net data: blob: *; "
        "connect-src 'self' wss://api.example.com:8443/v1/stream?token=secret#frag; "
        "img-src https://cdn.example.com"
    )

    candidates = parse_csp_header(header)

    assert candidates == (
        CspHostCandidate(
            hostname="cdn.example.com",
            directive="script-src",
            source="https://cdn.example.com",
        ),
        CspHostCandidate(
            hostname="assets.example.net",
            directive="script-src",
            source="*.assets.example.net",
        ),
        CspHostCandidate(
            hostname="api.example.com",
            directive="connect-src",
            source="wss://api.example.com",
        ),
        CspHostCandidate(
            hostname="cdn.example.com",
            directive="img-src",
            source="https://cdn.example.com",
        ),
    )
    details = tuple(candidate.detail for candidate in candidates)
    assert details == (
        "script-src https://cdn.example.com",
        "script-src *.assets.example.net",
        "connect-src wss://api.example.com",
        "img-src https://cdn.example.com",
    )
    joined = " ".join(details)
    for forbidden in ("secret", "token", "frag", "'self'", "data:", "blob:"):
        assert forbidden not in joined


def test_parse_csp_header_handles_multiple_policies_and_normalizes_hosts() -> None:
    candidates = parse_csp_header(
        "default-src 'self' https://EXAMPLE.com.:8443/Path, "
        "SCRIPT-SRC 'self' http://cdn.example.com:8080; report-uri /collect"
    )

    assert candidates == (
        CspHostCandidate(
            hostname="example.com",
            directive="default-src",
            source="https://example.com",
        ),
        CspHostCandidate(
            hostname="cdn.example.com",
            directive="script-src",
            source="http://cdn.example.com",
        ),
    )


def test_parse_csp_header_normalizes_policies_and_ignores_keywords() -> None:
    candidates = parse_csp_header(
        "default-src 'self' 'strict-dynamic' 'nonce-abc' 'sha256-hash' "
        "data: blob: https: ftp://files.example.com http://192.0.2.1/x "
        "https://[2001:db8::1]/x localhost relative/path *, "
        "script-src 'self'; ; SCRIPT-SRC https://EXAMPLE.com.:8443/Path"
    )

    assert candidates == (
        CspHostCandidate(
            hostname="example.com",
            directive="script-src",
            source="https://example.com",
        ),
    )


def test_parse_csp_header_expands_wildcard_and_idn_hosts() -> None:
    candidates = parse_csp_header(
        "script-src *.Example.COM https://пример.рф/app; "
        "script-src *.Example.COM https://example.com"
    )

    assert candidates == (
        CspHostCandidate(
            hostname="example.com",
            directive="script-src",
            source="*.example.com",
        ),
        CspHostCandidate(
            hostname="xn--e1afmkfd.xn--p1ai",
            directive="script-src",
            source="https://xn--e1afmkfd.xn--p1ai",
        ),
        CspHostCandidate(
            hostname="example.com",
            directive="script-src",
            source="https://example.com",
        ),
    )


@pytest.mark.parametrize(
    "header",
    [
        "",
        "   ",
        ";;;",
        "default-src 'self', ",
        "default-src 'self",
        "default-src 'self'junk",
        "123-src https://cdn.example.com",
        "default-src https://",
        "default-src https://cdn.example.com:0",
        "default-src https://cdn.example.com:65536",
        "default-src https://cdn.example.com:bad",
        "default-src :443",
        "default-src http://[2001:db8::1/x",
        "default-src http://[not-an-ip]/x",
        "default-src http://[2001:db8::1]junk",
        "default-src http://[2001:db8::1]:bad",
        "default-src http://2001:db8::1/x",
        "default-src *.*.example.com",
        "default-src https://bad_host.example.com",
        "default-src https://cdn.example.com?token=secret",
        "default-src 'self'\r\nX-Injected: 1",
        "default-src https://bad..example.com",
    ],
)
def test_parse_csp_header_rejects_invalid_headers(header: str) -> None:
    with pytest.raises(CspParseError):
        parse_csp_header(header)


def test_parse_csp_header_rejects_wildcard_only_suffix() -> None:
    with pytest.raises(CspParseError, match="missing a domain"):
        parse_csp_header("img-src *.")


def test_collector_extracts_csp_and_report_only_evidence() -> None:
    collector = EvidenceCollector()

    collector.on_response_headers(
        (
            ("Content-Type", "text/html"),
            ("Set-Cookie", "session=top-secret"),
            (
                "Content-Security-Policy",
                "default-src 'self'; connect-src https://api.example.com/v1?token=secret",
            ),
            (
                "content-security-policy-report-only",
                "script-src *.cdn.example.net 'self'; img-src data: blob:",
            ),
        )
    )

    assert collector.hostnames() == ("api.example.com", "cdn.example.net")
    assert collector.has_observed is False
    api_evidence = collector.evidence_for("api.example.com")
    assert len(api_evidence) == 1
    assert api_evidence[0].source is EvidenceSource.CSP
    assert api_evidence[0].kind is EvidenceKind.CSP
    assert api_evidence[0].detail == "connect-src https://api.example.com"
    assert api_evidence[0].url is None
    assert api_evidence[0].resource_type is None
    assert api_evidence[0].seen_count == 1

    cdn_evidence = collector.evidence_for("cdn.example.net")
    assert cdn_evidence[0].detail == "script-src *.cdn.example.net"
    assert collector.warnings() == ()
    payload = repr(collector.evidence_for("api.example.com"))
    assert "secret" not in payload
    assert "token" not in payload


def test_collector_reports_invalid_csp_without_leaking_header_text() -> None:
    collector = EvidenceCollector()

    collector.on_response_headers(
        (
            (
                "Content-Security-Policy",
                "default-src 'self; report-uri https://user:pass@example.com/secret",
            ),
            (
                "Content-Security-Policy",
                "default-src 'self; report-uri https://user:pass@example.com/secret",
            ),
        )
    )

    assert collector.hostnames() == ()
    warnings = collector.warnings()
    assert len(warnings) == 1
    assert warnings[0].code is ScanWarningCode.CSP_HEADER_INVALID
    assert warnings[0].message == "Content-Security-Policy header could not be parsed"
    assert "pass" not in warnings[0].message
    assert "secret" not in warnings[0].message


def test_collector_deduplicates_identical_csp_evidence_across_responses() -> None:
    collector = EvidenceCollector()
    headers = (("Content-Security-Policy", "default-src https://cdn.example.com"),)

    collector.on_response_headers(headers)
    collector.on_response_headers(headers)

    evidence = collector.evidence_for("cdn.example.com")
    assert len(evidence) == 1
    assert evidence[0].seen_count == 2
