"""Shared deterministic benchmark fixtures for reporter and service tests."""

from __future__ import annotations

from ip_finder.contracts import (
    BenchmarkError,
    BenchmarkErrorCode,
    BenchmarkPatternSummary,
    BenchmarkSiteStatus,
    BenchmarkSiteSummary,
    BenchmarkSummary,
)
from tests.unit.factories import FIXED_END


def make_benchmark_summary() -> BenchmarkSummary:
    completed = BenchmarkSiteSummary(
        site_id="example",
        name="Example",
        url="https://example.com/",
        status=BenchmarkSiteStatus.COMPLETED,
        coverage_percent=100.0,
        required_total=1,
        required_found=1,
        optional_total=2,
        optional_found=1,
        observed_hosts=2,
        resolved_ips=3,
        public_ips=2,
        shared_cdn_ips=1,
        patterns=(
            BenchmarkPatternSummary(
                pattern="example.com",
                required=True,
                matched=True,
                matched_hosts=("cdn.example.com", "www.example.com"),
            ),
            BenchmarkPatternSummary(
                pattern="*.example.com",
                required=False,
                matched=True,
                matched_hosts=("cdn.example.com",),
            ),
            BenchmarkPatternSummary(
                pattern="*.example.org",
                required=False,
                matched=False,
                matched_hosts=(),
            ),
        ),
        unexpected_hosts=("ads.example.net",),
        errors=(
            BenchmarkError(
                code=BenchmarkErrorCode.ASN_LOOKUP_FAILED,
                message="ASN lookup returned no data",
                host="cdn.example.com",
                address="93.184.216.35",
            ),
        ),
    )
    failed = BenchmarkSiteSummary(
        site_id="broken",
        name="Broken Site",
        url="https://broken.example/",
        status=BenchmarkSiteStatus.FAILED,
        coverage_percent=0.0,
        required_total=1,
        required_found=0,
        optional_total=0,
        optional_found=0,
        observed_hosts=0,
        resolved_ips=0,
        public_ips=0,
        shared_cdn_ips=0,
        patterns=(
            BenchmarkPatternSummary(
                pattern="broken.example",
                required=True,
                matched=False,
                matched_hosts=(),
            ),
        ),
        unexpected_hosts=(),
        errors=(
            BenchmarkError(
                code=BenchmarkErrorCode.NAVIGATION_TIMEOUT,
                message="Navigation timed out",
            ),
        ),
    )
    return BenchmarkSummary(
        generated_at=FIXED_END,
        sites_total=2,
        sites_completed=1,
        sites_failed=1,
        required_total=2,
        required_found=1,
        optional_total=2,
        optional_found=1,
        coverage_percent=50.0,
        sites=(completed, failed),
    )
