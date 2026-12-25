"""Tests for benchmark specification, result and summary contracts."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from pydantic import ValidationError

from ip_finder.contracts import (
    BenchmarkError,
    BenchmarkErrorCode,
    BenchmarkIpCheck,
    BenchmarkPattern,
    BenchmarkPatternResult,
    BenchmarkResult,
    BenchmarkSiteResult,
    BenchmarkSiteSpec,
    BenchmarkSiteStatus,
    BenchmarkSpec,
    BenchmarkSummary,
    ExportDisposition,
    pattern_matches_host,
    summarize_benchmark,
    validate_benchmark_pattern,
)
from tests.unit.factories import (
    FIXED_END,
    FIXED_START,
    make_host_record,
    make_pattern_result,
    make_scan_result,
)


@pytest.mark.parametrize(
    "pattern",
    [
        "example.com",
        "*.example.com",
        "ytimg.com",
        "rr?.googlevideo.com",
        "*.s3.eu-west-1.amazonaws.com",
    ],
)
def test_valid_benchmark_patterns(pattern: str) -> None:
    assert validate_benchmark_pattern(pattern) == pattern


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        "Example.com",
        "localhost",
        "foo_bar.com",
        "*.example.com.",
        "example..com",
        "-bad.example.com",
        "bad-.example.com",
        "a" * 254,
    ],
)
def test_invalid_benchmark_patterns(pattern: str) -> None:
    with pytest.raises(ValueError):
        validate_benchmark_pattern(pattern)


def test_benchmark_spec_accepts_pattern_shorthand_and_dicts() -> None:
    spec = BenchmarkSpec.model_validate(
        {
            "version": 1,
            "sites": [
                {
                    "id": "example",
                    "name": "Example",
                    "url": "https://example.com/",
                    "expected": [
                        "example.com",
                        {"pattern": "*.example.com", "required": False, "note": "CDN"},
                    ],
                },
                {
                    "id": "example-org",
                    "url": "https://example.org/",
                    "expected": ["example.org"],
                },
            ],
        }
    )

    assert spec.version == 1
    assert spec.sites[0].expected == (
        BenchmarkPattern(pattern="example.com", required=True),
        BenchmarkPattern(pattern="*.example.com", required=False, note="CDN"),
    )
    assert spec.sites[1].name is None

    with pytest.raises(ValidationError):
        BenchmarkSpec.model_validate({"version": 2, "sites": []})


def test_benchmark_spec_rejects_invalid_sites() -> None:
    with pytest.raises(ValidationError, match="expected"):
        BenchmarkSiteSpec.model_validate(
            {"id": "empty", "url": "https://example.com/", "expected": []}
        )
    with pytest.raises(ValidationError, match="unique within a site"):
        BenchmarkSiteSpec.model_validate(
            {
                "id": "dupe",
                "url": "https://example.com/",
                "expected": ["example.com", "example.com"],
            }
        )
    with pytest.raises(ValidationError, match="at least one required pattern"):
        BenchmarkSiteSpec.model_validate(
            {
                "id": "optional",
                "url": "https://example.com/",
                "expected": [{"pattern": "example.com", "required": False}],
            }
        )
    with pytest.raises(ValidationError, match="blank"):
        BenchmarkSiteSpec.model_validate(
            {
                "id": "blank-name",
                "name": "   ",
                "url": "https://example.com/",
                "expected": ["example.com"],
            }
        )
    with pytest.raises(ValidationError, match="unique"):
        BenchmarkSpec.model_validate(
            {
                "version": 1,
                "sites": [
                    {"id": "same", "url": "https://example.com/", "expected": ["example.com"]},
                    {"id": "same", "url": "https://example.org/", "expected": ["example.org"]},
                ],
            }
        )
    with pytest.raises(ValidationError):
        BenchmarkSpec.model_validate({"version": 1, "sites": []})


@pytest.mark.parametrize(
    ("pattern", "hostname", "expected"),
    [
        ("example.com", "example.com", True),
        ("example.com", "cdn.example.com", True),
        ("example.com", "notexample.com", False),
        ("*.googlevideo.com", "rr1---sn.googlevideo.com", True),
        ("*.googlevideo.com", "a.b.googlevideo.com", True),
        ("*.googlevideo.com", "googlevideo.com", False),
        ("rr?.googlevideo.com", "rr1.googlevideo.com", True),
        ("rr?.googlevideo.com", "rr12.googlevideo.com", False),
    ],
)
def test_pattern_matches_host(pattern: str, hostname: str, expected: bool) -> None:
    assert pattern_matches_host(pattern, hostname) is expected


def test_pattern_result_validates_match_consistency() -> None:
    matched = make_pattern_result(
        "example.com", ("cdn.example.com", "a.example.com", "cdn.example.com")
    )
    assert matched.matched is True
    assert matched.matched_hosts == ("a.example.com", "cdn.example.com")

    unmatched = make_pattern_result("example.com")
    assert unmatched.matched is False
    assert unmatched.matched_hosts == ()

    with pytest.raises(ValidationError, match="matched must be true"):
        BenchmarkPatternResult(pattern="example.com", matched=True, matched_hosts=())
    with pytest.raises(ValidationError, match="matched must be true"):
        BenchmarkPatternResult(
            pattern="example.com", matched=False, matched_hosts=("cdn.example.com",)
        )


def test_benchmark_error_and_ip_check_validation() -> None:
    error = BenchmarkError(
        code=BenchmarkErrorCode.DNS_LOOKUP_FAILED,
        message="DoH failed",
        host="cdn.example.com",
        address="not-an-ip",
    )
    assert error.code is BenchmarkErrorCode.DNS_LOOKUP_FAILED

    with pytest.raises(ValidationError):
        BenchmarkError(code=BenchmarkErrorCode.NETWORK_ERROR, message="")
    with pytest.raises(ValidationError):
        BenchmarkError(code=BenchmarkErrorCode.NETWORK_ERROR, message="failed", host="Bad Host")

    check = BenchmarkIpCheck(
        host="cdn.example.com",
        address="2001:0DB8::1",
        is_public=True,
        has_asn=True,
        has_bgp_prefix=False,
        is_shared_cdn=False,
    )
    assert check.address == "2001:db8::1"
    assert check.has_bgp_prefix is False


def _completed_site() -> BenchmarkSiteResult:
    scan = make_scan_result(
        hosts=(
            make_host_record("cdn.example.com", ips=()),
            make_host_record(
                "api.example.com",
                disposition=ExportDisposition.PASSIVE_CANDIDATE,
            ),
        )
    )
    return BenchmarkSiteResult(
        site_id="example",
        name="Example",
        url="https://example.com/",
        status=BenchmarkSiteStatus.COMPLETED,
        scan=scan,
        pattern_results=(
            make_pattern_result("example.com", ("cdn.example.com",)),
            make_pattern_result("vk.com"),
            make_pattern_result(
                "*.example.com", ("edge.example.com", "cdn.example.com"), required=False
            ),
            make_pattern_result("optional.example.com", required=False),
        ),
        ip_checks=(
            BenchmarkIpCheck(
                host="cdn.example.com",
                address="93.184.216.34",
                is_public=True,
                has_asn=True,
                has_bgp_prefix=True,
                is_shared_cdn=True,
            ),
            BenchmarkIpCheck(
                host="edge.example.com",
                address="2001:db8::1",
                is_public=False,
                has_asn=False,
                has_bgp_prefix=False,
                is_shared_cdn=False,
            ),
            BenchmarkIpCheck(
                host="edge.example.com",
                address="93.184.216.35",
                is_public=True,
                has_asn=True,
                has_bgp_prefix=False,
                is_shared_cdn=False,
            ),
        ),
        unexpected_hosts=("extra.example.com", "cdn.example.com", "extra.example.com"),
        errors=(
            BenchmarkError(
                code=BenchmarkErrorCode.ASN_LOOKUP_FAILED,
                message="ASN lookup timed out",
                host="edge.example.com",
                address="2001:db8::1",
            ),
        ),
    )


def _failed_site() -> BenchmarkSiteResult:
    return BenchmarkSiteResult(
        site_id="failed",
        name="Failed Site",
        url="https://failed.example.com/",
        status=BenchmarkSiteStatus.FAILED,
        scan=None,
        pattern_results=(
            make_pattern_result("failed.example.com"),
            make_pattern_result("cdn.failed.example.com", required=False),
        ),
        errors=(
            BenchmarkError(
                code=BenchmarkErrorCode.DNS_LOOKUP_FAILED,
                message="Could not resolve host",
                host="failed.example.com",
            ),
        ),
    )


def test_benchmark_site_result_validates_status_and_uniqueness() -> None:
    completed = _completed_site()
    assert completed.status is BenchmarkSiteStatus.COMPLETED
    assert completed.errors
    assert completed.unexpected_hosts == ("cdn.example.com", "extra.example.com")

    with pytest.raises(ValidationError, match="completed benchmark sites require a ScanResult"):
        BenchmarkSiteResult(
            site_id="bad",
            name="Bad",
            url="https://example.com/",
            status=BenchmarkSiteStatus.COMPLETED,
            pattern_results=(make_pattern_result("example.com"),),
        )
    with pytest.raises(ValidationError, match="failed benchmark sites must not carry a ScanResult"):
        BenchmarkSiteResult(
            site_id="bad",
            name="Bad",
            url="https://example.com/",
            status=BenchmarkSiteStatus.FAILED,
            scan=make_scan_result(),
            pattern_results=(make_pattern_result("example.com"),),
            errors=(BenchmarkError(code=BenchmarkErrorCode.SCAN_FAILED, message="boom"),),
        )
    with pytest.raises(
        ValidationError, match="failed benchmark sites must describe at least one error"
    ):
        BenchmarkSiteResult(
            site_id="bad",
            name="Bad",
            url="https://example.com/",
            status=BenchmarkSiteStatus.FAILED,
            pattern_results=(make_pattern_result("example.com"),),
        )
    with pytest.raises(ValidationError, match="pattern_results must be unique"):
        BenchmarkSiteResult(
            site_id="bad",
            name="Bad",
            url="https://example.com/",
            status=BenchmarkSiteStatus.COMPLETED,
            scan=make_scan_result(),
            pattern_results=(
                make_pattern_result("example.com"),
                make_pattern_result("example.com"),
            ),
        )
    duplicate_check = BenchmarkIpCheck(
        host="cdn.example.com",
        address="93.184.216.34",
        is_public=True,
        has_asn=True,
        has_bgp_prefix=True,
        is_shared_cdn=False,
    )
    with pytest.raises(ValidationError, match="ip_checks must be unique"):
        BenchmarkSiteResult(
            site_id="bad",
            name="Bad",
            url="https://example.com/",
            status=BenchmarkSiteStatus.COMPLETED,
            scan=make_scan_result(),
            pattern_results=(make_pattern_result("example.com"),),
            ip_checks=(duplicate_check, duplicate_check),
        )


def test_benchmark_result_validates_timestamps_and_unique_sites() -> None:
    completed = _completed_site()
    result = BenchmarkResult(started_at=FIXED_START, finished_at=FIXED_END, sites=(completed,))

    assert BenchmarkResult.model_validate_json(result.model_dump_json()) == result

    with pytest.raises(ValidationError, match="finished_at must not precede started_at"):
        BenchmarkResult(
            started_at=FIXED_START,
            finished_at=FIXED_START - timedelta(seconds=1),
            sites=(completed,),
        )
    with pytest.raises(ValidationError, match="site ids must be unique"):
        BenchmarkResult(started_at=FIXED_START, finished_at=FIXED_END, sites=(completed, completed))
    with pytest.raises(ValidationError):
        BenchmarkResult(started_at=FIXED_START, finished_at=FIXED_END, sites=())


def test_summarize_benchmark_aggregates_completed_and_failed_sites() -> None:
    result = BenchmarkResult(
        started_at=FIXED_START,
        finished_at=FIXED_END,
        sites=(_completed_site(), _failed_site()),
    )

    summary = summarize_benchmark(result)

    assert summary.generated_at == FIXED_END
    assert summary.sites_total == 2
    assert summary.sites_completed == 1
    assert summary.sites_failed == 1
    assert summary.required_total == 3
    assert summary.required_found == 1
    assert summary.optional_total == 3
    assert summary.optional_found == 1
    assert summary.coverage_percent == 33.33

    completed, failed = summary.sites
    assert completed.site_id == "example"
    assert completed.coverage_percent == 50.0
    assert completed.required_total == 2
    assert completed.required_found == 1
    assert completed.optional_total == 2
    assert completed.optional_found == 1
    assert completed.observed_hosts == 1
    assert completed.resolved_ips == 3
    assert completed.public_ips == 2
    assert completed.shared_cdn_ips == 1
    assert [item.pattern for item in completed.patterns] == [
        "example.com",
        "vk.com",
        "*.example.com",
        "optional.example.com",
    ]
    assert completed.patterns[0].matched_hosts == ("cdn.example.com",)
    assert completed.patterns[1].matched is False
    assert completed.patterns[2].required is False
    assert completed.errors[0].code is BenchmarkErrorCode.ASN_LOOKUP_FAILED

    assert failed.status is BenchmarkSiteStatus.FAILED
    assert failed.coverage_percent == 0.0
    assert failed.observed_hosts == 0
    assert failed.resolved_ips == 0
    assert failed.patterns[0].matched is False
    assert failed.errors[0].code is BenchmarkErrorCode.DNS_LOOKUP_FAILED

    dumped = json.loads(summary.model_dump_json())
    assert dumped["coverage_percent"] == 33.33
    assert BenchmarkSummary.model_validate(dumped) == summary


def test_summarize_benchmark_counts_optional_patterns_separately() -> None:
    scan = make_scan_result()
    site = BenchmarkSiteResult(
        site_id="example",
        name="Example",
        url="https://example.com/",
        status=BenchmarkSiteStatus.COMPLETED,
        scan=scan,
        pattern_results=(
            make_pattern_result("example.com", ("cdn.example.com",)),
            make_pattern_result("cdn.example.com", ("cdn.example.com",), required=False),
        ),
    )
    result = BenchmarkResult(started_at=FIXED_START, finished_at=FIXED_END, sites=(site,))

    summary = summarize_benchmark(result)

    assert summary.coverage_percent == 100.0
    assert summary.required_found == 1
    assert summary.optional_found == 1
