"""Offline tests for the capture evidence collector."""

from __future__ import annotations

import pytest

from ip_finder.contracts import (
    EvidenceKind,
    EvidenceSource,
    ScanWarningCode,
    WarningSeverity,
)
from ip_finder.core import evidence_kind_for_resource_type
from ip_finder.core.capture.evidence import EvidenceCollector
from ip_finder.core.capture.protocols import RequestEvent


def test_observed_requests_are_aggregated_and_sanitized() -> None:
    collector = EvidenceCollector()
    collector.record_request(
        "HTTPS://CDN.Example.COM:443/assets/app.js?token=secret#frag",
        " Script ",
    )
    collector.record_request(
        "https://cdn.example.com/assets/app.js?other=1",
        "script",
    )
    collector.record_request("https://cdn.example.com/assets/app.js", "image")
    collector.record_request("https://cdn.example.com/beacon", "beacon")
    collector.record_request("https://cdn.example.com/other", "bad type")
    collector.record_request("https://cdn.example.com/no-type")

    assert collector.hostnames() == ("cdn.example.com",)
    assert collector.has_observed is True
    evidence = collector.evidence_for("cdn.example.com")
    by_key = {(item.kind, item.resource_type, item.url): item for item in evidence}

    script = by_key[(EvidenceKind.SCRIPT, "script", "https://cdn.example.com/assets/app.js")]
    assert script.source is EvidenceSource.OBSERVED
    assert script.seen_count == 2
    assert script.detail is None
    assert script.url == "https://cdn.example.com/assets/app.js"

    image = by_key[(EvidenceKind.IMAGE, "image", "https://cdn.example.com/assets/app.js")]
    assert image.seen_count == 1

    beacon = by_key[(EvidenceKind.OTHER, "beacon", "https://cdn.example.com/beacon")]
    assert beacon.seen_count == 1
    unknown = by_key[(EvidenceKind.OTHER, None, "https://cdn.example.com/other")]
    assert unknown.seen_count == 1
    no_type = by_key[(EvidenceKind.OTHER, None, "https://cdn.example.com/no-type")]
    assert no_type.seen_count == 1

    serialized = " ".join(item.model_dump_json() for item in evidence)
    for forbidden in ("token", "secret", "frag", "other=1"):
        assert forbidden not in serialized
    assert collector.warnings() == ()


def test_subframe_document_and_websocket_evidence_kinds() -> None:
    collector = EvidenceCollector()
    collector.record_request(
        "https://frame.example.com/embed?session=secret",
        "document",
        is_subframe=True,
    )
    collector.on_request(
        RequestEvent(url="wss://socket.example.com/ws?key=secret", resource_type="websocket")
    )
    collector.record_request("https://frame.example.com/explicit", "iframe")

    frame_evidence = collector.evidence_for("frame.example.com")
    assert {(item.kind, item.resource_type, item.url) for item in frame_evidence} == {
        (EvidenceKind.IFRAME, "iframe", "https://frame.example.com/embed"),
        (EvidenceKind.IFRAME, "iframe", "https://frame.example.com/explicit"),
    }
    socket_evidence = collector.evidence_for("socket.example.com")
    assert socket_evidence[0].kind is EvidenceKind.WEBSOCKET
    assert socket_evidence[0].resource_type == "websocket"
    assert socket_evidence[0].url == "wss://socket.example.com/ws"
    assert evidence_kind_for_resource_type("iframe") is EvidenceKind.IFRAME


def test_unsupported_and_unsafe_requests_are_ignored_without_failures() -> None:
    collector = EvidenceCollector()
    ignored = (
        "",
        "   ",
        "data:text/html,<p>secret</p>",
        "blob:https://example.com/1234",
        "about:blank",
        "chrome-extension://abcdef/page.html",
        "chrome://settings",
        "javascript:alert(1)",
        "file:///C:/secret.txt",
        "ftp://example.com/file",
        "https://93.184.216.34/a",
        "http://[2001:db8::1]/x",
        "ws://192.0.2.10/socket",
        "https://bad_host.example.com/",
        "https://example.com:99999/",
        "https://example.com/a\nb",
        "not a url",
    )
    for url in ignored:
        collector.on_request(RequestEvent(url=url, resource_type="document"))

    assert collector.hostnames() == ()
    assert collector.has_observed is False
    assert collector.warnings() == ()


def test_san_certificate_evidence_is_passive_and_normalized() -> None:
    collector = EvidenceCollector()
    collector.on_certificate(
        (
            "Example.COM",
            "*.cdn.example.net",
            "EXAMPLE.ORG.",
            "",
            "192.0.2.1",
            "bad_host.example.com",
        )
    )

    assert collector.has_observed is False
    assert collector.hostnames() == ("cdn.example.net", "example.com", "example.org")
    assert collector.warnings() == ()

    example = collector.evidence_for("example.com")
    assert len(example) == 1
    assert example[0].source is EvidenceSource.SAN
    assert example[0].kind is EvidenceKind.SAN
    assert example[0].detail == "certificate SAN example.com"
    assert example[0].url is None
    assert example[0].seen_count == 1

    wildcard = collector.evidence_for("cdn.example.net")
    assert wildcard[0].detail == "certificate SAN *.cdn.example.net"

    collector.on_certificate(())
    assert collector.warnings() == ()


def test_missing_certificate_adds_a_single_warning() -> None:
    collector = EvidenceCollector()

    collector.on_certificate(None)
    collector.on_certificate(None)

    warnings = collector.warnings()
    assert len(warnings) == 1
    assert warnings[0].code is ScanWarningCode.CERTIFICATE_UNAVAILABLE
    assert warnings[0].message == "TLS certificate details are unavailable"
    assert collector.hostnames() == ()


def test_cname_candidates_keep_provenance_and_validate_input() -> None:
    collector = EvidenceCollector()

    collector.on_cname("Edge.Example.NET.", "cname chain captured during resolution")
    collector.on_cname("bad_host", "ignored")

    assert collector.has_observed is False
    assert collector.hostnames() == ("edge.example.net",)
    evidence = collector.evidence_for("edge.example.net")
    assert len(evidence) == 1
    assert evidence[0].source is EvidenceSource.CNAME
    assert evidence[0].kind is EvidenceKind.CNAME
    assert evidence[0].detail == "cname chain captured during resolution"
    assert evidence[0].url is None
    assert evidence[0].seen_count == 1

    with pytest.raises(ValueError, match="provenance detail"):
        collector.on_cname("edge.example.net", "")
    with pytest.raises(ValueError, match="provenance detail"):
        collector.on_cname("edge.example.net", "line\nbreak")


def test_page_error_warning_is_static_and_does_not_leak_message() -> None:
    collector = EvidenceCollector()

    collector.on_page_error("Uncaught Error: request failed https://example.com/?token=top-secret")

    warnings = collector.warnings()
    assert len(warnings) == 1
    assert warnings[0].code is ScanWarningCode.PAGE_ERROR
    assert warnings[0].message == "The page reported an error during capture"
    assert "secret" not in warnings[0].model_dump_json()
    assert "example.com" not in warnings[0].model_dump_json()


def test_mixed_evidence_sorts_observed_before_passive() -> None:
    collector = EvidenceCollector()
    collector.on_certificate(("cdn.example.com",))
    collector.record_request("https://cdn.example.com/app.js", "script")
    collector.on_response_headers(
        (("Content-Security-Policy", "script-src https://cdn.example.com"),)
    )
    collector.on_cname("cdn.example.com", "cname chain")

    evidence = collector.evidence_for("cdn.example.com")

    assert [item.source for item in evidence] == [
        EvidenceSource.OBSERVED,
        EvidenceSource.CNAME,
        EvidenceSource.CSP,
        EvidenceSource.SAN,
    ]
    assert collector.has_observed is True


def test_evidence_and_warning_order_is_independent_of_insertion_order() -> None:
    events: list[tuple[str, str, str | None]] = [
        ("request", "https://cdn.example.com/app.js", "script"),
        ("request", "https://cdn.example.com/logo.png", "image"),
        ("request", "https://cdn.example.com/fetch", "fetch"),
        ("request", "https://cdn.example.com/app.js", "script"),
    ]

    def build(order: list[tuple[str, str, str | None]]) -> EvidenceCollector:
        collector = EvidenceCollector()
        for kind, url, resource_type in order:
            if kind == "request":
                collector.record_request(url, resource_type)
            elif kind == "csp":
                collector.on_response_headers((("Content-Security-Policy", url),))
            elif kind == "san":
                collector.on_certificate((url,))
        return collector

    first = build(events)
    first.on_response_headers((("Content-Security-Policy", "script-src https://api.example.com"),))
    first.on_certificate(("cdn.example.com",))
    first.add_warning(
        ScanWarningCode.PAGE_ERROR,
        "beta",
        host="B.Example.COM",
        address="2001:0DB8::1",
    )
    first.add_warning(ScanWarningCode.CSP_HEADER_INVALID, "alpha")
    first.add_warning(ScanWarningCode.CSP_HEADER_INVALID, "alpha")
    first.add_warning(
        ScanWarningCode.NO_REQUESTS_CAPTURED,
        "bad host dropped",
        host="bad_host",
        address="not-an-ip",
    )

    second = build(list(reversed(events)))
    second.on_certificate(("cdn.example.com",))
    second.on_response_headers((("Content-Security-Policy", "script-src https://api.example.com"),))
    second.add_warning(
        ScanWarningCode.NO_REQUESTS_CAPTURED,
        "bad host dropped",
        host="bad_host",
        address="not-an-ip",
    )
    second.add_warning(ScanWarningCode.CSP_HEADER_INVALID, "alpha")
    second.add_warning(
        ScanWarningCode.PAGE_ERROR,
        "beta",
        host="B.Example.COM",
        address="2001:0DB8::1",
        severity=WarningSeverity.WARNING,
    )
    second.add_warning(ScanWarningCode.CSP_HEADER_INVALID, "alpha")

    assert (
        first.hostnames()
        == second.hostnames()
        == (
            "api.example.com",
            "cdn.example.com",
        )
    )
    for hostname in first.hostnames():
        assert first.evidence_for(hostname) == second.evidence_for(hostname)
    assert first.warnings() == second.warnings()

    warnings = first.warnings()
    assert [(warning.host, warning.code, warning.message) for warning in warnings] == [
        (None, ScanWarningCode.CSP_HEADER_INVALID, "alpha"),
        (None, ScanWarningCode.NO_REQUESTS_CAPTURED, "bad host dropped"),
        ("b.example.com", ScanWarningCode.PAGE_ERROR, "beta"),
    ]
    assert warnings[2].address == "2001:db8::1"
    assert warnings[1].address is None
    assert warnings[1].host is None
