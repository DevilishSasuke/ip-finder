"""Offline tests for benchmark spec loading and the benchmark service."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import NoReturn
from urllib.parse import urlsplit

import httpx
import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    BenchmarkErrorCode,
    BenchmarkSiteStatus,
    BenchmarkSpec,
    EvidenceSource,
    ExportDisposition,
    IpScope,
    RulesBundle,
    ScanRequest,
    ScanResult,
    ScanWarning,
    ScanWarningCode,
    WarningSeverity,
)
from ip_finder.core import (
    BrowserSessionFactory,
    CaptureError,
    HostCollapser,
    NavigationError,
    NavigationTimeoutError,
)
from ip_finder.services.atomic import AtomicWriteError
from ip_finder.services.benchmark import (
    BenchmarkService,
    load_benchmark_spec,
    resolve_benchmark_output_paths,
)
from ip_finder.services.errors import (
    BenchmarkLoadError,
    BenchmarkOutputError,
    ScanError,
)
from tests.unit.factories import (
    FIXED_START,
    make_cdn_info,
    make_host_record,
    make_ip_record,
    make_observed_evidence,
    make_passive_evidence,
    make_scan_result,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class _Clock:
    def __init__(self) -> None:
        self.value = FIXED_START

    def __call__(self) -> datetime:
        current = self.value
        self.value += timedelta(seconds=10)
        return current


def _spec(*sites: dict[str, object]) -> BenchmarkSpec:
    return BenchmarkSpec.model_validate({"version": 1, "sites": list(sites)})


def _site(
    site_id: str,
    url: str,
    *patterns: object,
) -> dict[str, object]:
    return {"id": site_id, "name": site_id.title(), "url": url, "expected": list(patterns)}


def _capture_fake(
    responses: dict[str, ScanResult | Exception],
) -> Callable[..., ScanResult]:
    def capture(
        request: ScanRequest,
        *,
        rules: RulesBundle,
        collapser: HostCollapser,
        session_factory: BrowserSessionFactory | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> ScanResult:
        del rules, collapser, session_factory, now
        hostname = urlsplit(request.url).hostname
        assert hostname is not None
        response = responses[hostname]
        if isinstance(response, Exception):
            raise response
        return response

    return capture


async def _enrich_identity(scan: ScanResult, **kwargs: object) -> ScanResult:
    del kwargs
    return scan


def test_root_benchmarks_yaml_loads_default_sites() -> None:
    spec = load_benchmark_spec(PROJECT_ROOT / "benchmarks.yaml")

    assert [(site.id, str(site.url)) for site in spec.sites] == [
        ("vk", "https://vk.com/"),
        ("youtube", "https://www.youtube.com/"),
        ("github", "https://github.com/"),
        ("discord", "https://discord.com/"),
        ("twitch", "https://www.twitch.tv/"),
    ]
    for site in spec.sites:
        assert any(pattern.required for pattern in site.expected)
    patterns_by_site = {
        site.id: {pattern.pattern for pattern in site.expected} for site in spec.sites
    }
    assert "*.vk.ru" in patterns_by_site["vk"]
    assert {"*.jtvnw.net", "*.live-video.net"} <= patterns_by_site["twitch"]


def test_load_benchmark_spec_accepts_custom_yaml(tmp_path: Path) -> None:
    path = tmp_path / "custom.yaml"
    path.write_text(
        "version: 1\n"
        "sites:\n"
        "  - id: example\n"
        "    url: https://example.com/\n"
        "    expected:\n"
        "      - example.com\n",
        encoding="utf-8",
    )

    spec = load_benchmark_spec(path)

    assert spec.sites[0].id == "example"
    assert spec.sites[0].name is None
    assert spec.sites[0].expected[0].pattern == "example.com"
    assert spec.sites[0].expected[0].required is True


def test_load_benchmark_spec_errors_are_clear(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    with pytest.raises(BenchmarkLoadError, match="Cannot read benchmark spec"):
        load_benchmark_spec(missing)

    bad_utf8 = tmp_path / "bad-utf8.yaml"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(BenchmarkLoadError, match="not valid UTF-8"):
        load_benchmark_spec(bad_utf8)

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("sites: [", encoding="utf-8")
    with pytest.raises(BenchmarkLoadError, match="Invalid YAML"):
        load_benchmark_spec(bad_yaml)

    non_mapping = tmp_path / "list.yaml"
    non_mapping.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(BenchmarkLoadError, match="expected a YAML mapping"):
        load_benchmark_spec(non_mapping)

    bad_schema = tmp_path / "invalid.yaml"
    bad_schema.write_text(
        "version: 1\nsites:\n  - id: bad\n    url: https://example.com/\n    expected: []\n",
        encoding="utf-8",
    )
    with pytest.raises(BenchmarkLoadError, match="Invalid benchmark spec") as exc_info:
        load_benchmark_spec(bad_schema)
    assert "expected" in str(exc_info.value)


def _successful_scan() -> ScanResult:
    shared_cdn = make_cdn_info()
    www = make_host_record(
        "www.example.com",
        canonical_key="example.com",
        ips=(
            make_ip_record(
                "93.184.216.34",
                asn=15133,
                asn_name="Example Edge",
                bgp_prefix="93.184.216.0/24",
                cdn=shared_cdn,
            ),
        ),
    )
    cdn = make_host_record(
        "cdn.example.com",
        canonical_key="example.com",
        ips=(
            make_ip_record(
                "93.184.216.35",
                asn=13335,
                asn_name="Cloudflare",
                bgp_prefix="93.184.216.0/24",
            ),
            make_ip_record(
                "2606:2800:220:1:248:1893:25c8:1946",
                asn=13335,
                asn_name="Cloudflare",
                bgp_prefix="2606:2800:220::/48",
            ),
        ),
    )
    passive = make_host_record(
        "passive.example.com",
        canonical_key="example.com",
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        evidence=(make_passive_evidence(EvidenceSource.CSP),),
        ips=(),
    )
    unexpected = make_host_record(
        "ads.example.net",
        canonical_key="example.net",
        ips=(
            make_ip_record(
                "198.51.100.7",
                asn=None,
                asn_name=None,
                bgp_prefix=None,
                is_public=False,
                scope=IpScope.DOCUMENTATION,
            ),
        ),
    )
    return make_scan_result(hosts=(www, cdn, passive, unexpected))


def test_benchmark_multi_site_success_writes_atomic_artifacts(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    spec = _spec(
        _site(
            "example",
            "https://www.example.com/",
            {"pattern": "example.com", "required": True},
            {"pattern": "*.example.com", "required": False},
            {"pattern": "*.example.org", "required": False},
        ),
        _site(
            "second",
            "https://second.example/",
            {"pattern": "second.example", "required": True},
        ),
    )
    scan = _successful_scan()
    second_scan = make_scan_result(
        hosts=(
            make_host_record(
                "second.example",
                canonical_key="second.example",
                ips=(
                    make_ip_record(
                        "93.184.216.40",
                        asn=15133,
                        bgp_prefix="93.184.216.0/24",
                    ),
                ),
            ),
        ),
        site_key="second.example",
        requested_url="https://second.example/",
        final_url="https://second.example/",
    )
    output = tmp_path / "out" / "benchmark.html"
    progress: list[str] = []
    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )

    result = asyncio.run(
        service.benchmark(
            spec,
            output=output,
            capture_fn=_capture_fake(
                {
                    "www.example.com": scan,
                    "second.example": second_scan,
                }
            ),
            enrich_fn=_enrich_identity,
            progress=progress.append,
        )
    )

    assert result.html_path == output
    assert result.summary_path == output.parent / "benchmark-summary.json"
    assert output.read_text(encoding="utf-8") == result.html
    assert result.summary_path.read_text(encoding="utf-8") == result.summary_json
    assert json.loads(result.summary_json) == result.summary.model_dump(mode="json")
    assert sorted(path.name for path in output.parent.iterdir()) == [
        "benchmark-summary.json",
        "benchmark.html",
    ]

    assert result.result.started_at < result.result.finished_at
    assert result.summary.sites_total == 2
    assert result.summary.sites_completed == 2
    assert result.summary.sites_failed == 0
    assert result.summary.required_found == 2
    assert result.summary.optional_found == 1
    assert result.summary.coverage_percent == 100.0
    first, second = result.summary.sites
    assert first.status is BenchmarkSiteStatus.COMPLETED
    assert first.observed_hosts == 3  # passive host is not observed
    assert first.resolved_ips == 4
    assert first.public_ips == 3
    assert first.shared_cdn_ips == 1
    assert first.patterns[0].matched_hosts == ("cdn.example.com", "www.example.com")
    assert first.patterns[2].matched is False
    assert first.unexpected_hosts == ("ads.example.net",)
    assert any(error.code is BenchmarkErrorCode.NON_PUBLIC_IP for error in first.errors)
    assert second.status is BenchmarkSiteStatus.COMPLETED
    assert progress[0] == "[1/2] Scanning example (https://www.example.com/)..."
    assert progress[1].startswith("[1/2] example: completed")
    assert progress[2] == "[2/2] Scanning second (https://second.example/)..."
    assert progress[3].startswith("[2/2] second: completed")
    assert "required_total" in json.loads(result.summary_json)


def test_benchmark_partial_errors_do_not_drop_report(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    spec = _spec(
        _site(
            "partial",
            "https://partial.example/",
            {"pattern": "partial.example", "required": True},
        )
    )
    good_ip = make_ip_record(
        "93.184.216.34",
        asn=15133,
        bgp_prefix="93.184.216.0/24",
    )
    invalid_ip = good_ip.model_copy(update={"address": "not-an-ip"})
    invalid_host = make_host_record(
        "badip.partial.example",
        canonical_key="partial.example",
        ips=(good_ip,),
    ).model_copy(update={"ips": (invalid_ip,)})
    ok_host = make_host_record(
        "ok.partial.example",
        canonical_key="partial.example",
        ips=(good_ip,),
    )
    no_ip_host = make_host_record(
        "noip.partial.example",
        canonical_key="partial.example",
        ips=(),
    )
    empty_host = make_host_record(
        "empty.partial.example",
        canonical_key="partial.example",
        ips=(),
    )
    scan = make_scan_result(
        hosts=(ok_host, no_ip_host, empty_host, invalid_host),
        warnings=(
            ScanWarning(
                code=ScanWarningCode.DOH_LOOKUP_FAILED,
                message="DoH failed for noip",
                severity=WarningSeverity.WARNING,
                host="noip.partial.example",
            ),
            ScanWarning(
                code=ScanWarningCode.ASN_LOOKUP_FAILED,
                message="ASN lookup timed out",
                severity=WarningSeverity.WARNING,
                host="ok.partial.example",
                address="93.184.216.34",
            ),
            ScanWarning(
                code=ScanWarningCode.BGP_PREFIX_UNAVAILABLE,
                message="BGP prefix unavailable",
                severity=WarningSeverity.WARNING,
                host="ok.partial.example",
                address="93.184.216.34",
            ),
            ScanWarning(
                code=ScanWarningCode.NON_PUBLIC_IP,
                message="Private IP skipped",
                severity=WarningSeverity.WARNING,
                host="ok.partial.example",
                address="10.0.0.1",
            ),
        ),
    )
    output = tmp_path / "report.html"
    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )
    result = asyncio.run(
        service.benchmark(
            spec,
            output=output,
            capture_fn=_capture_fake({"partial.example": scan}),
            enrich_fn=_enrich_identity,
        )
    )

    site = result.summary.sites[0]
    codes = {error.code for error in site.errors}
    assert site.status is BenchmarkSiteStatus.COMPLETED
    assert BenchmarkErrorCode.DNS_LOOKUP_FAILED in codes
    assert BenchmarkErrorCode.ASN_LOOKUP_FAILED in codes
    assert BenchmarkErrorCode.BGP_PREFIX_UNAVAILABLE in codes
    assert BenchmarkErrorCode.NON_PUBLIC_IP in codes
    assert BenchmarkErrorCode.INVALID_IP in codes
    assert BenchmarkErrorCode.NO_IPS_RESOLVED in codes
    assert output.is_file()
    assert result.summary_path.is_file()
    saved = json.loads(result.summary_path.read_text(encoding="utf-8"))
    saved_codes = {error["code"] for error in saved["sites"][0]["errors"]}
    assert "invalid_ip" in saved_codes
    assert "dns_lookup_failed" in saved_codes
    assert all(error["message"].strip() for error in saved["sites"][0]["errors"])


def test_benchmark_all_sites_failing_still_writes_report(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    spec = _spec(
        _site("one", "https://one.example/", {"pattern": "one.example"}),
        _site("two", "https://two.example/", {"pattern": "two.example"}),
    )
    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )
    result = asyncio.run(
        service.benchmark(
            spec,
            output=tmp_path / "failed.html",
            capture_fn=_capture_fake(
                {
                    "one.example": NavigationTimeoutError("timed out"),
                    "two.example": NavigationError("connection refused"),
                }
            ),
            enrich_fn=_enrich_identity,
        )
    )

    assert result.summary.sites_failed == 2
    assert result.summary.sites_completed == 0
    assert result.summary.coverage_percent == 0.0
    first, second = result.summary.sites
    assert first.status is BenchmarkSiteStatus.FAILED
    assert first.patterns[0].matched is False
    assert first.errors[0].code is BenchmarkErrorCode.NAVIGATION_TIMEOUT
    assert second.errors[0].code is BenchmarkErrorCode.NETWORK_ERROR
    assert result.html_path.is_file()
    assert result.summary_path.is_file()
    assert "timed out" in result.html
    assert "connection refused" in result.html


def test_benchmark_isolates_failed_site_from_successful_site(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    spec = _spec(
        _site("broken", "https://broken.example/", {"pattern": "broken.example"}),
        _site("working", "https://working.example/", {"pattern": "working.example"}),
    )
    good_scan = make_scan_result(
        hosts=(
            make_host_record(
                "working.example",
                canonical_key="working.example",
                ips=(
                    make_ip_record(
                        "93.184.216.34",
                        asn=15133,
                        bgp_prefix="93.184.216.0/24",
                    ),
                ),
            ),
        ),
        site_key="working.example",
        requested_url="https://working.example/",
        final_url="https://working.example/",
    )
    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )
    result = asyncio.run(
        service.benchmark(
            spec,
            output=tmp_path / "isolation.html",
            capture_fn=_capture_fake(
                {
                    "broken.example": RuntimeError("unexpected capture bug"),
                    "working.example": good_scan,
                }
            ),
            enrich_fn=_enrich_identity,
        )
    )

    broken, working = result.summary.sites
    assert broken.status is BenchmarkSiteStatus.FAILED
    assert broken.errors[0].code is BenchmarkErrorCode.UNEXPECTED_ERROR
    assert working.status is BenchmarkSiteStatus.COMPLETED
    assert working.required_found == 1
    assert working.coverage_percent == 100.0


@pytest.mark.parametrize(
    ("exception", "expected_code"),
    [
        (NavigationTimeoutError("timeout"), BenchmarkErrorCode.NAVIGATION_TIMEOUT),
        (TimeoutError("socket timeout"), BenchmarkErrorCode.NAVIGATION_TIMEOUT),
        (httpx.ReadTimeout("timeout"), BenchmarkErrorCode.NAVIGATION_TIMEOUT),
        (NavigationError("nav failed"), BenchmarkErrorCode.NETWORK_ERROR),
        (ConnectionError("refused"), BenchmarkErrorCode.NETWORK_ERROR),
        (httpx.ConnectError("connect failed"), BenchmarkErrorCode.NETWORK_ERROR),
        (CaptureError("browser failed"), BenchmarkErrorCode.SCAN_FAILED),
        (ScanError("scan failed"), BenchmarkErrorCode.SCAN_FAILED),
        (ValueError("bad value"), BenchmarkErrorCode.UNEXPECTED_ERROR),
    ],
)
def test_benchmark_exception_error_code_mapping(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
    exception: Exception,
    expected_code: BenchmarkErrorCode,
) -> None:
    spec = _spec(_site("site", "https://site.example/", {"pattern": "site.example"}))
    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )
    result = asyncio.run(
        service.benchmark(
            spec,
            output=tmp_path / "errors.html",
            capture_fn=_capture_fake({"site.example": exception}),
            enrich_fn=_enrich_identity,
        )
    )
    assert result.summary.sites[0].errors[0].code is expected_code


@pytest.mark.parametrize(
    ("warning_code", "expected_code"),
    [
        (ScanWarningCode.DOH_LOOKUP_FAILED, BenchmarkErrorCode.DNS_LOOKUP_FAILED),
        (
            ScanWarningCode.DNS_FALLBACK_DISABLED_BY_PROXY,
            BenchmarkErrorCode.DNS_LOOKUP_FAILED,
        ),
        (ScanWarningCode.CNAME_LOOKUP_FAILED, BenchmarkErrorCode.DNS_LOOKUP_FAILED),
        (ScanWarningCode.ASN_LOOKUP_FAILED, BenchmarkErrorCode.ASN_LOOKUP_FAILED),
        (
            ScanWarningCode.BGP_PREFIX_UNAVAILABLE,
            BenchmarkErrorCode.BGP_PREFIX_UNAVAILABLE,
        ),
        (ScanWarningCode.NON_PUBLIC_IP, BenchmarkErrorCode.NON_PUBLIC_IP),
        (ScanWarningCode.CAPTURE_TIMEOUT, BenchmarkErrorCode.NAVIGATION_TIMEOUT),
        (ScanWarningCode.PAGE_ERROR, BenchmarkErrorCode.NETWORK_ERROR),
        (ScanWarningCode.NO_REQUESTS_CAPTURED, BenchmarkErrorCode.SCAN_FAILED),
    ],
)
def test_benchmark_scan_warning_error_code_mapping(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
    warning_code: ScanWarningCode,
    expected_code: BenchmarkErrorCode,
) -> None:
    spec = _spec(_site("site", "https://site.example/", {"pattern": "site.example"}))
    scan = make_scan_result(
        hosts=(
            make_host_record(
                "site.example",
                canonical_key="site.example",
                ips=(
                    make_ip_record(
                        "93.184.216.34",
                        asn=15133,
                        bgp_prefix="93.184.216.0/24",
                    ),
                ),
            ),
        ),
        warnings=(
            ScanWarning(
                code=warning_code,
                message=f"warning {warning_code.value}",
                severity=WarningSeverity.WARNING,
                host="site.example",
            ),
        ),
    )
    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )
    result = asyncio.run(
        service.benchmark(
            spec,
            output=tmp_path / "warning.html",
            capture_fn=_capture_fake({"site.example": scan}),
            enrich_fn=_enrich_identity,
        )
    )
    codes = {error.code for error in result.summary.sites[0].errors}
    assert expected_code in codes


def test_benchmark_output_resolution_and_write_errors(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory = tmp_path / "outdir"
    directory.mkdir()
    html_path, summary_path = resolve_benchmark_output_paths(directory)
    assert html_path == directory / "benchmark-report.html"
    assert summary_path == directory / "benchmark-summary.json"

    html_path, summary_path = resolve_benchmark_output_paths(tmp_path / "custom.html")
    assert html_path == tmp_path / "custom.html"
    assert summary_path == tmp_path / "benchmark-summary.json"

    html_path, summary_path = resolve_benchmark_output_paths(tmp_path / "newdir")
    assert html_path == tmp_path / "newdir" / "benchmark-report.html"
    assert summary_path == tmp_path / "newdir" / "benchmark-summary.json"

    with pytest.raises(BenchmarkOutputError, match="conflicts"):
        resolve_benchmark_output_paths(tmp_path / "benchmark-summary.json")

    spec = _spec(_site("site", "https://site.example/", {"pattern": "site.example"}))
    scan = make_scan_result()
    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )

    def failing_write(files: object, *, create_parents: bool = True) -> NoReturn:
        del files, create_parents
        raise AtomicWriteError("disk full")

    monkeypatch.setattr("ip_finder.services.benchmark.atomic_write_many", failing_write)
    with pytest.raises(BenchmarkOutputError, match="disk full"):
        asyncio.run(
            service.benchmark(
                spec,
                output=tmp_path / "fail.html",
                capture_fn=_capture_fake({"site.example": scan}),
                enrich_fn=_enrich_identity,
            )
        )


def test_benchmark_runs_capture_without_running_event_loop(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    spec = _spec(_site("site", "https://site.example/", {"pattern": "site.example"}))
    scan = make_scan_result()
    base_capture = _capture_fake({"site.example": scan})
    loop_errors: list[RuntimeError] = []

    def capture(
        request: ScanRequest,
        *,
        rules: RulesBundle,
        collapser: HostCollapser,
        session_factory: BrowserSessionFactory | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> ScanResult:
        try:
            asyncio.get_running_loop()
        except RuntimeError as exc:
            loop_errors.append(exc)
        else:
            raise AssertionError("capture_impl ran inside an active asyncio loop")
        return base_capture(
            request,
            rules=rules,
            collapser=collapser,
            session_factory=session_factory,
            now=now,
        )

    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )
    result = asyncio.run(
        service.benchmark(
            spec,
            output=tmp_path / "capture-thread.html",
            capture_fn=capture,
            enrich_fn=_enrich_identity,
        )
    )

    assert result.summary.sites_completed == 1
    assert len(loop_errors) == 1


def test_benchmark_site_matching_ignores_passive_hosts(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    spec = _spec(
        _site(
            "example",
            "https://example.com/",
            {"pattern": "example.com", "required": True},
        )
    )
    observed = make_host_record(
        "www.example.com",
        canonical_key="example.com",
        evidence=(make_observed_evidence("https://www.example.com/"),),
        ips=(
            make_ip_record(
                "93.184.216.34",
                asn=15133,
                bgp_prefix="93.184.216.0/24",
            ),
        ),
    )
    passive = make_host_record(
        "passive.example.com",
        canonical_key="example.com",
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        evidence=(make_passive_evidence(),),
        ips=(),
    )
    scan = make_scan_result(hosts=(observed, passive))
    service = BenchmarkService(
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
        now=_Clock(),
    )
    result = asyncio.run(
        service.benchmark(
            spec,
            output=tmp_path / "passive.html",
            capture_fn=_capture_fake({"example.com": scan}),
            enrich_fn=_enrich_identity,
        )
    )
    site = result.summary.sites[0]
    assert site.patterns[0].matched_hosts == ("www.example.com",)
    assert site.unexpected_hosts == ()
    assert site.observed_hosts == 1
