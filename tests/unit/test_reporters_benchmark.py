"""Offline tests for benchmark terminal and standalone HTML renderers."""

from __future__ import annotations

import json
import re
import socket
from pathlib import Path

import pytest

from ip_finder.contracts import (
    BenchmarkError,
    BenchmarkErrorCode,
    BenchmarkPatternSummary,
    BenchmarkSiteStatus,
    BenchmarkSiteSummary,
    BenchmarkSummary,
)
from ip_finder.reporters import (
    build_benchmark_terminal_tree,
    render_benchmark_html,
    render_benchmark_terminal_text,
)
from tests.unit.benchmark_fixtures import make_benchmark_summary
from tests.unit.factories import FIXED_END

GOLDEN_DIR = Path(__file__).resolve().parents[1] / "golden" / "benchmark"


def test_benchmark_terminal_summary_is_structured_and_contains_errors() -> None:
    summary = make_benchmark_summary()

    tree = build_benchmark_terminal_tree(summary)
    rendered = render_benchmark_terminal_text(summary, width=200)

    assert tree is not None
    assert "Benchmark report" in rendered
    assert "Sites: 2 | completed 1 | failed 1" in rendered
    assert "Required: 1/2 | optional: 1/2 | coverage: 50.00%" in rendered
    assert "Example [example] — completed" in rendered
    assert "Broken Site [broken] — failed" in rendered
    assert "example.com [required] — matched: cdn.example.com, www.example.com" in rendered
    assert "*.example.org [optional] — unmatched" in rendered
    assert "ads.example.net" in rendered
    assert "[asn_lookup_failed] ASN lookup returned no data" in rendered
    assert "[navigation_timeout] Navigation timed out" in rendered


def test_benchmark_html_is_autonomous_dark_and_matches_summary() -> None:
    summary = make_benchmark_summary()
    html = render_benchmark_html(summary)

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
    assert "ip-finder benchmark" in html
    assert "50.00%" in html
    assert "coverage 100.00%" in html
    assert "Example" in html and "Broken Site" in html
    assert "cdn.example.com, www.example.com" in html
    assert "ads.example.net" in html
    assert "asn_lookup_failed" in html
    assert "ASN lookup returned no data" in html
    assert "navigation_timeout" in html
    assert "Navigation timed out" in html
    assert "collapse-all" in html


def test_benchmark_html_escapes_untrusted_text() -> None:
    payload = '<script>alert("xss")</script>'
    summary = BenchmarkSummary(
        generated_at=FIXED_END,
        sites_total=1,
        sites_completed=1,
        sites_failed=0,
        required_total=1,
        required_found=1,
        optional_total=0,
        optional_found=0,
        coverage_percent=100.0,
        sites=(
            BenchmarkSiteSummary(
                site_id="evil",
                name=payload,
                url="https://evil.example/",
                status=BenchmarkSiteStatus.COMPLETED,
                coverage_percent=100.0,
                required_total=1,
                required_found=1,
                optional_total=0,
                optional_found=0,
                observed_hosts=1,
                resolved_ips=1,
                public_ips=1,
                shared_cdn_ips=0,
                patterns=(
                    BenchmarkPatternSummary(
                        pattern="evil.example",
                        required=True,
                        matched=True,
                        matched_hosts=("evil.example",),
                    ),
                ),
                unexpected_hosts=(),
                errors=(
                    BenchmarkError(
                        code=BenchmarkErrorCode.UNEXPECTED_ERROR,
                        message=payload,
                    ),
                ),
            ),
        ),
    )
    html = render_benchmark_html(summary)
    assert payload not in html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html


def test_benchmark_terminal_and_html_render_without_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_network(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise AssertionError("benchmark rendering attempted network access")

    monkeypatch.setattr(socket, "socket", fail_network)
    monkeypatch.setattr(socket, "create_connection", fail_network)
    summary = make_benchmark_summary()
    assert render_benchmark_terminal_text(summary)
    assert render_benchmark_html(summary)


def test_benchmark_terminal_html_and_json_share_summary_values() -> None:
    summary = make_benchmark_summary()
    terminal = render_benchmark_terminal_text(summary, width=200)
    html = render_benchmark_html(summary)
    payload = json.loads(summary.model_dump_json())

    assert payload["sites_total"] == 2
    assert payload["sites_completed"] == 1
    assert payload["sites_failed"] == 1
    assert payload["coverage_percent"] == 50.0
    assert payload["sites"][0]["patterns"][0]["matched_hosts"] == [
        "cdn.example.com",
        "www.example.com",
    ]
    assert payload["sites"][0]["errors"][0]["code"] == "asn_lookup_failed"
    assert payload["sites"][1]["errors"][0]["code"] == "navigation_timeout"
    for expected in (
        "Sites: 2 | completed 1 | failed 1",
        "coverage: 50.00%",
        "Example [example] — completed",
        "asn_lookup_failed",
        "navigation_timeout",
    ):
        assert expected in terminal
    for expected in (
        "Sites",
        "50.00%",
        "Example",
        "asn_lookup_failed",
        "navigation_timeout",
    ):
        assert expected in html


def test_benchmark_html_and_json_match_golden() -> None:
    summary = make_benchmark_summary()
    expected_json = GOLDEN_DIR / "benchmark-summary.json"
    expected_html = GOLDEN_DIR / "benchmark.html"

    actual_json = summary.model_dump_json(indent=2)
    assert actual_json + "\n" == expected_json.read_text(encoding="utf-8")
    assert json.loads(actual_json) == summary.model_dump(mode="json")

    actual_html = render_benchmark_html(summary)
    assert actual_html == expected_html.read_text(encoding="utf-8")
