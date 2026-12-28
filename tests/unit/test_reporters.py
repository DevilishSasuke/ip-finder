from __future__ import annotations

import re
import socket
from pathlib import Path

import pytest

from ip_finder.contracts import (
    EvidenceSource,
    HostCategory,
    IpScope,
    ScanWarning,
    ScanWarningCode,
    WarningSeverity,
)
from ip_finder.reporters import build_report, render_html, render_terminal_text
from ip_finder.reporters.model import _sanitize_url
from tests.unit.factories import (
    make_cdn_info,
    make_host_record,
    make_ip_record,
    make_observed_evidence,
    make_passive_evidence,
    make_scan_result,
)
from tests.unit.report_fixtures import make_report_scan

GOLDEN_TERMINAL = Path(__file__).resolve().parents[1] / "golden" / "reporters" / "terminal.txt"


def test_report_model_summarizes_categories_passive_cdn_trackers_and_warnings() -> None:
    model = build_report(make_report_scan())

    assert model.site_key == "example.com"
    assert model.total_host_count == 4
    assert model.included_host_count == 2
    assert model.passive_host_count == 1
    assert model.tracker_host_count == 1
    assert model.public_ip_count == 4
    assert [category.category for category in model.categories] == [
        HostCategory.CORE,
        HostCategory.MEDIA_CDN,
        HostCategory.THIRD_PARTY,
    ]
    assert [category.label for category in model.categories] == [
        "Core",
        "Media / CDN",
        "Third-party",
    ]
    assert [host.hostname for host in model.trackers] == ["tracker.ads-example.net"]
    assert [candidate.hostname for candidate in model.passive_candidates] == ["passive.example.com"]
    assert [item.source for item in model.passive_candidates[0].evidence] == [
        EvidenceSource.CSP,
        EvidenceSource.SAN,
    ]
    assert [(entry.address, entry.provider_name) for entry in model.shared_cdn] == [
        ("93.184.216.34", "Cloudflare"),
        ("93.184.216.35", "Cloudflare"),
        ("2606:2800:220:1:248:1893:25c8:1946", "Cloudflare"),
    ]
    assert [warning.code for warning in model.warnings] == [
        ScanWarningCode.DOH_FALLBACK_TO_SYSTEM,
        ScanWarningCode.SHARED_CDN_DETECTED,
    ]


def test_terminal_tree_matches_golden_and_contains_all_sections() -> None:
    model = build_report(make_report_scan())
    rendered = render_terminal_text(model, width=200)
    expected = GOLDEN_TERMINAL.read_text(encoding="utf-8").replace("\r\n", "\n").strip()
    assert rendered.strip() == expected
    assert "Scan report: example.com" in rendered
    assert "Categories" in rendered
    assert "SHARED CDN" in rendered
    assert "BGP 93.184.216.0/24" in rendered
    assert "AS15133 Example Edge" in rendered
    assert "Passive candidates (1)" in rendered
    assert "Trackers & ads (excluded from export) (1)" in rendered
    assert "tracker.ads-example.net" in rendered
    assert "doh_fallback_to_system" in rendered


def test_html_is_autonomous_dark_and_contains_all_sections() -> None:
    html = render_html(build_report(make_report_scan()))

    assert html.startswith("<!DOCTYPE html>")
    assert '<html lang="en">' in html
    assert "<style>" in html and "</style>" in html
    assert "<script>" in html and "</script>" in html
    assert "color-scheme: dark" in html
    assert re.search(r"<link\b", html, re.IGNORECASE) is None
    assert re.search(r"<img\b", html, re.IGNORECASE) is None
    assert re.search(r"<iframe\b", html, re.IGNORECASE) is None
    assert re.search(r"\b(?:src|href)\s*=\s*[\"']?https?://", html, re.IGNORECASE) is None
    assert "@import" not in html.lower()
    assert "url(" not in html.lower()

    assert "example.com" in html
    assert "www.example.com" in html
    assert "Shared CDN: Cloudflare" in html
    assert "AS15133 Example Edge" in html
    assert "BGP 93.184.216.0/24" in html
    assert "default-src https://cdn.example.com" in html
    assert "Passive candidates (1)" in html
    assert "DNS:passive.example.com" in html
    assert "Trackers &amp; ads" in html
    assert "tracker.ads-example.net" in html
    assert "excluded from export" in html
    assert "doh_fallback_to_system" in html
    assert "<details" in html
    assert "collapse-all" in html


def test_report_html_escapes_xss_strings_from_details_warnings_and_cdn() -> None:
    warning_payload = '<script>alert("xss")</script>'
    detail_payload = '"><svg/onload=alert(2)>'
    cdn_payload = "<img src=x onerror=alert(3)>"
    host = make_host_record(
        "evil.example.com",
        canonical_key="example.com",
        evidence=(
            make_observed_evidence("https://evil.example.com/a.js"),
            make_passive_evidence(EvidenceSource.CSP, detail=detail_payload),
        ),
        ips=(
            make_ip_record(
                "93.184.216.34",
                cdn=make_cdn_info("evilcdn", cdn_payload),
            ),
        ),
    )
    scan = make_scan_result(
        hosts=(host,),
        warnings=(
            ScanWarning(
                code=ScanWarningCode.PAGE_ERROR,
                message=warning_payload,
                severity=WarningSeverity.ERROR,
                host="evil.example.com",
            ),
        ),
    )
    html = render_html(build_report(scan))

    assert warning_payload not in html
    assert detail_payload not in html
    assert cdn_payload not in html
    assert "<svg/onload" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(3)&gt;" in html
    assert "&lt;svg/onload=alert(2)&gt;" in html


def test_report_empty_scan_renders_clean_empty_state() -> None:
    scan = make_scan_result(hosts=(), warnings=())
    model = build_report(scan)
    terminal = render_terminal_text(model)
    html = render_html(model)

    assert model.total_host_count == 0
    assert model.categories == ()
    assert model.trackers == ()
    assert "No hosts captured" in terminal
    assert "No warnings" in terminal
    assert "No passive candidates" in terminal
    assert "No shared CDN IPs" in terminal
    assert "No trackers or ads" in terminal
    assert "No hosts captured" in html
    assert "No warnings" in html
    assert "No trackers or ads" in html


def test_report_large_scan_is_complete_and_deterministic() -> None:
    hosts = tuple(
        make_host_record(
            f"h{index:03d}.scale.example.com",
            canonical_key="example.com",
            category=HostCategory.CORE if index % 2 == 0 else HostCategory.MEDIA_CDN,
            evidence=(make_observed_evidence(f"https://h{index:03d}.scale.example.com/a.js"),),
            ips=(
                make_ip_record(
                    f"10.1.0.{index + 1}",
                    asn=None,
                    asn_name=None,
                    is_public=False,
                    scope=IpScope.PRIVATE,
                ),
            ),
        )
        for index in range(150)
    )
    model = build_report(make_scan_result(hosts=hosts))
    terminal = render_terminal_text(model, width=200)
    html = render_html(model)

    assert model.total_host_count == 150
    assert len(model.categories) == 2
    assert "h000.scale.example.com" in terminal
    assert "h149.scale.example.com" in terminal
    assert terminal.index("h000.scale.example.com") < terminal.index("h149.scale.example.com")
    assert "h000.scale.example.com" in html
    assert "h149.scale.example.com" in html
    assert len(html) > 50_000
    assert render_html(model) == html


def test_report_url_sanitization_drops_credentials_query_and_fragment() -> None:
    assert (
        _sanitize_url("https://user:pass@example.com:8443/a/b?token=secret#frag")
        == "https://example.com:8443/a/b"
    )
    assert _sanitize_url("https://[2001:db8::1]:8443/x?q=1#frag") == "https://[2001:db8::1]:8443/x"

    report = build_report(make_report_scan())
    rendered = render_terminal_text(report) + render_html(report)
    assert "token=" not in rendered
    assert "frag" not in rendered
    assert "password" not in rendered


def test_report_rendering_makes_no_network_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_network(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise AssertionError("report rendering attempted network access")

    monkeypatch.setattr(socket, "socket", fail_network)
    monkeypatch.setattr(socket, "create_connection", fail_network)

    model = build_report(make_report_scan())
    assert render_terminal_text(model)
    assert render_html(model)
