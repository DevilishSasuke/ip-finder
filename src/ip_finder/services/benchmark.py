"""Benchmark scenario: load YAML specs, scan sites and persist summary artifacts."""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx
import yaml
from pydantic import ValidationError
from rich.tree import Tree

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    BenchmarkError as BenchmarkErrorRecord,
)
from ip_finder.contracts import (
    BenchmarkErrorCode,
    BenchmarkIpCheck,
    BenchmarkPatternResult,
    BenchmarkResult,
    BenchmarkSiteResult,
    BenchmarkSiteSpec,
    BenchmarkSiteStatus,
    BenchmarkSpec,
    BenchmarkSummary,
    EvidenceSource,
    RulesBundle,
    ScanMode,
    ScanRequest,
    ScanResult,
    ScanWarning,
    ScanWarningCode,
    pattern_matches_host,
    summarize_benchmark,
)
from ip_finder.core import (
    AsnClient,
    BrowserSessionFactory,
    CaptureError,
    DnsResolver,
    EnrichmentOptions,
    HostCollapser,
    MemoryEnrichmentCache,
    NavigationError,
    NavigationTimeoutError,
    SystemLookup,
    canonical_ip,
    capture_scan,
    enrich_scan_result,
    is_public_ip,
)
from ip_finder.reporters import build_benchmark_terminal_tree, render_benchmark_html
from ip_finder.services.atomic import AtomicWriteError, atomic_write_many
from ip_finder.services.browser import with_browser_install_hint
from ip_finder.services.errors import (
    BenchmarkLoadError,
    BenchmarkOutputError,
    RulesetFailure,
    ScanError,
)
from ip_finder.services.library import collapser_context
from ip_finder.services.rulesets import RulesetError, load_rulesets
from ip_finder.services.scan import (
    CaptureCallable,
    EnrichCallable,
    enrichment_options_from_config,
)

_BENCHMARK_HTML_NAME = "benchmark-report.html"
_BENCHMARK_SUMMARY_NAME = "benchmark-summary.json"

_WARNING_ERROR_CODES: dict[ScanWarningCode, BenchmarkErrorCode] = {
    ScanWarningCode.DOH_LOOKUP_FAILED: BenchmarkErrorCode.DNS_LOOKUP_FAILED,
    ScanWarningCode.DNS_FALLBACK_DISABLED_BY_PROXY: BenchmarkErrorCode.DNS_LOOKUP_FAILED,
    ScanWarningCode.CNAME_LOOKUP_FAILED: BenchmarkErrorCode.DNS_LOOKUP_FAILED,
    ScanWarningCode.ASN_LOOKUP_FAILED: BenchmarkErrorCode.ASN_LOOKUP_FAILED,
    ScanWarningCode.BGP_PREFIX_UNAVAILABLE: BenchmarkErrorCode.BGP_PREFIX_UNAVAILABLE,
    ScanWarningCode.NON_PUBLIC_IP: BenchmarkErrorCode.NON_PUBLIC_IP,
    ScanWarningCode.CAPTURE_TIMEOUT: BenchmarkErrorCode.NAVIGATION_TIMEOUT,
    ScanWarningCode.PAGE_ERROR: BenchmarkErrorCode.NETWORK_ERROR,
    ScanWarningCode.NO_REQUESTS_CAPTURED: BenchmarkErrorCode.SCAN_FAILED,
}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _validation_details(exc: ValidationError) -> str:
    parts: list[str] = []
    for error in exc.errors(include_url=False, include_input=False, include_context=False):
        location = ".".join(str(part) for part in error["loc"]) or "<root>"
        parts.append(f"{location}: {error['msg']}")
    return "; ".join(parts)


def load_benchmark_spec(path: str | Path) -> BenchmarkSpec:
    """Read and validate a ``benchmarks.yaml`` file into a canonical spec."""
    source = Path(path)
    try:
        raw = source.read_bytes()
    except OSError as exc:
        raise BenchmarkLoadError(f"Cannot read benchmark spec {source}: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BenchmarkLoadError(f"Benchmark spec {source} is not valid UTF-8: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise BenchmarkLoadError(f"Invalid YAML in benchmark spec {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise BenchmarkLoadError(f"Invalid benchmark spec {source}: expected a YAML mapping")
    try:
        return BenchmarkSpec.model_validate(data)
    except ValidationError as exc:
        raise BenchmarkLoadError(
            f"Invalid benchmark spec {source}: {_validation_details(exc)}"
        ) from exc


def resolve_benchmark_output_paths(output: str | Path) -> tuple[Path, Path]:
    """Resolve an HTML file or directory target and the sibling summary path."""
    target = Path(output)
    if target.name.lower() == _BENCHMARK_SUMMARY_NAME:
        raise BenchmarkOutputError(
            f"HTML output path conflicts with the summary filename: {target}"
        )
    if target.exists():
        html_path = target / _BENCHMARK_HTML_NAME if target.is_dir() else target
    elif target.suffix.lower() in {".html", ".htm"}:
        html_path = target
    else:
        html_path = target / _BENCHMARK_HTML_NAME
    summary_path = html_path.parent / _BENCHMARK_SUMMARY_NAME
    if html_path.name.lower() == _BENCHMARK_SUMMARY_NAME:
        raise BenchmarkOutputError(
            f"HTML output path conflicts with the summary filename: {html_path}"
        )
    return html_path, summary_path


def _error_from_exception(exc: Exception) -> BenchmarkErrorRecord:
    message = with_browser_install_hint(str(exc).strip() or type(exc).__name__)
    if isinstance(exc, (NavigationTimeoutError, TimeoutError, httpx.TimeoutException)):
        code = BenchmarkErrorCode.NAVIGATION_TIMEOUT
    elif isinstance(exc, (NavigationError, httpx.HTTPError, ConnectionError, OSError)):
        code = BenchmarkErrorCode.NETWORK_ERROR
    elif isinstance(exc, (CaptureError, ScanError)):
        code = BenchmarkErrorCode.SCAN_FAILED
    else:
        code = BenchmarkErrorCode.UNEXPECTED_ERROR
    return BenchmarkErrorRecord(code=code, message=message)


def _pattern_results_for_spec(
    site: BenchmarkSiteSpec,
    observed_hosts: tuple[str, ...],
) -> tuple[tuple[BenchmarkPatternResult, ...], tuple[str, ...]]:
    pattern_results: list[BenchmarkPatternResult] = []
    for expected in site.expected:
        matched = tuple(
            hostname
            for hostname in observed_hosts
            if pattern_matches_host(expected.pattern, hostname)
        )
        pattern_results.append(
            BenchmarkPatternResult(
                pattern=expected.pattern,
                required=expected.required,
                matched=bool(matched),
                matched_hosts=matched,
            )
        )
    unexpected = tuple(
        hostname
        for hostname in observed_hosts
        if not any(pattern_matches_host(expected.pattern, hostname) for expected in site.expected)
    )
    return tuple(pattern_results), unexpected


def _observed_hosts(scan: ScanResult) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                host.hostname
                for host in scan.hosts
                if any(item.source is EvidenceSource.OBSERVED for item in host.evidence)
            }
        )
    )


def _collect_site_errors(
    scan: ScanResult,
    ip_checks: tuple[BenchmarkIpCheck, ...],
) -> tuple[BenchmarkErrorRecord, ...]:
    errors: list[BenchmarkErrorRecord] = []
    seen: set[tuple[BenchmarkErrorCode, str | None, str | None]] = set()
    dns_failed_hosts: set[str] = set()

    def add(
        code: BenchmarkErrorCode,
        message: str,
        *,
        host: str | None = None,
        address: str | None = None,
    ) -> None:
        key = (code, host, address)
        if key in seen:
            return
        seen.add(key)
        errors.append(
            BenchmarkErrorRecord(
                code=code,
                message=message.strip() or code.value,
                host=host,
                address=address,
            )
        )
        if code is BenchmarkErrorCode.DNS_LOOKUP_FAILED and host is not None:
            dns_failed_hosts.add(host)

    for warning in scan.warnings:
        mapped = _WARNING_ERROR_CODES.get(warning.code)
        if mapped is not None:
            add(
                mapped,
                _warning_message(warning),
                host=warning.host,
                address=warning.address,
            )

    for check in ip_checks:
        if not check.is_public:
            add(
                BenchmarkErrorCode.NON_PUBLIC_IP,
                f"Non-public IP address {check.address}",
                host=check.host,
                address=check.address,
            )
            continue
        if not check.has_asn:
            add(
                BenchmarkErrorCode.ASN_LOOKUP_FAILED,
                f"ASN lookup failed for {check.address}",
                host=check.host,
                address=check.address,
            )
        elif not check.has_bgp_prefix:
            add(
                BenchmarkErrorCode.BGP_PREFIX_UNAVAILABLE,
                f"BGP prefix is unavailable for {check.address}",
                host=check.host,
                address=check.address,
            )

    observed = _observed_hosts(scan)
    hosts_with_ips = {host.hostname for host in scan.hosts if host.ips}
    for hostname in observed:
        if hostname not in hosts_with_ips and hostname not in dns_failed_hosts:
            add(
                BenchmarkErrorCode.NO_IPS_RESOLVED,
                f"No IP addresses resolved for {hostname}",
                host=hostname,
            )

    if not ip_checks and not any(
        error.code in {BenchmarkErrorCode.NO_IPS_RESOLVED, BenchmarkErrorCode.DNS_LOOKUP_FAILED}
        for error in errors
    ):
        add(BenchmarkErrorCode.NO_IPS_RESOLVED, "No IP addresses resolved")

    return tuple(errors)


def _warning_message(warning: ScanWarning) -> str:
    return warning.message.strip() or warning.code.value


def _build_ip_checks(
    scan: ScanResult,
    add_invalid_ip: Callable[[str, str], None],
) -> tuple[BenchmarkIpCheck, ...]:
    checks: list[BenchmarkIpCheck] = []
    seen: set[tuple[str, str]] = set()
    for host in sorted(scan.hosts, key=lambda item: item.hostname):
        for ip_record in sorted(host.ips, key=lambda item: item.address):
            raw_address = ip_record.address
            try:
                address = canonical_ip(raw_address)
                ipaddress.ip_address(address)
            except ValueError:
                add_invalid_ip(host.hostname, raw_address)
                continue
            key = (host.hostname, address)
            if key in seen:
                continue
            seen.add(key)
            checks.append(
                BenchmarkIpCheck(
                    host=host.hostname,
                    address=address,
                    is_public=is_public_ip(address),
                    has_asn=ip_record.asn is not None,
                    has_bgp_prefix=ip_record.bgp_prefix is not None,
                    is_shared_cdn=ip_record.is_shared_cdn,
                )
            )
    return tuple(checks)


def _completed_site_result(
    site: BenchmarkSiteSpec,
    scan: ScanResult,
) -> BenchmarkSiteResult:
    observed_hosts = _observed_hosts(scan)
    pattern_results, unexpected_hosts = _pattern_results_for_spec(site, observed_hosts)

    invalid_errors: list[BenchmarkErrorRecord] = []

    def add_invalid_ip(hostname: str, raw_address: str) -> None:
        invalid_errors.append(
            BenchmarkErrorRecord(
                code=BenchmarkErrorCode.INVALID_IP,
                message=f"Invalid IP address: {raw_address}",
                host=hostname,
                address=raw_address or "<empty>",
            )
        )

    ip_checks = _build_ip_checks(scan, add_invalid_ip)
    errors = _collect_site_errors(scan, ip_checks)
    if invalid_errors:
        existing = {(error.code, error.host, error.address) for error in errors}
        merged = list(errors)
        for error in invalid_errors:
            key = (error.code, error.host, error.address)
            if key not in existing:
                existing.add(key)
                merged.append(error)
        errors = tuple(merged)

    return BenchmarkSiteResult(
        site_id=site.id,
        name=site.name if site.name is not None else site.id,
        url=site.url,
        status=BenchmarkSiteStatus.COMPLETED,
        scan=scan,
        pattern_results=pattern_results,
        ip_checks=ip_checks,
        unexpected_hosts=unexpected_hosts,
        errors=errors,
    )


def _failed_site_result(
    site: BenchmarkSiteSpec,
    error: BenchmarkErrorRecord,
) -> BenchmarkSiteResult:
    pattern_results = tuple(
        BenchmarkPatternResult(
            pattern=expected.pattern,
            required=expected.required,
            matched=False,
            matched_hosts=(),
        )
        for expected in site.expected
    )
    return BenchmarkSiteResult(
        site_id=site.id,
        name=site.name if site.name is not None else site.id,
        url=site.url,
        status=BenchmarkSiteStatus.FAILED,
        scan=None,
        pattern_results=pattern_results,
        ip_checks=(),
        unexpected_hosts=(),
        errors=(error,),
    )


@dataclass(frozen=True, slots=True)
class BenchmarkRunResult:
    """Benchmark result, shared summary and persisted artifact details."""

    result: BenchmarkResult
    summary: BenchmarkSummary
    terminal: Tree
    html: str
    summary_json: str
    html_path: Path
    summary_path: Path


class BenchmarkService:
    """Runs benchmark sites with per-site error isolation and writes reports."""

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        rules: RulesBundle | None = None,
        now: Callable[[], datetime] | None = None,
        collapser: HostCollapser | None = None,
    ) -> None:
        self._config = AppConfig() if config is None else config
        self._rules = rules
        self._now = _utc_now if now is None else now
        self._collapser = collapser

    def _load_rules(self) -> RulesBundle:
        if self._rules is not None:
            return self._rules
        try:
            loaded = load_rulesets(self._config.rulesets_dir)
        except RulesetError as exc:
            raise RulesetFailure(str(exc)) from exc
        self._rules = loaded
        return loaded

    async def benchmark(
        self,
        spec: BenchmarkSpec,
        *,
        output: str | Path,
        mode: ScanMode = ScanMode.HEADLESS,
        profile_dir: str | None = None,
        capture_fn: CaptureCallable | None = None,
        enrich_fn: EnrichCallable | None = None,
        session_factory: BrowserSessionFactory | None = None,
        dns_resolver: DnsResolver | None = None,
        asn_resolver: AsnClient | None = None,
        http_client: httpx.AsyncClient | None = None,
        system_lookup: SystemLookup | None = None,
        enrichment_options: EnrichmentOptions | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> BenchmarkRunResult:
        html_path, summary_path = resolve_benchmark_output_paths(output)
        rules = self._load_rules()
        options = (
            enrichment_options_from_config(self._config)
            if enrichment_options is None
            else enrichment_options
        )
        capture_impl = capture_scan if capture_fn is None else capture_fn
        enrich_impl = enrich_scan_result if enrich_fn is None else enrich_fn
        asn_cache = MemoryEnrichmentCache()
        started_at = self._now()
        site_results: list[BenchmarkSiteResult] = []
        total = len(spec.sites)

        with collapser_context(
            config=self._config,
            rules=rules,
            collapser=self._collapser,
        ) as collapser:
            for index, site in enumerate(spec.sites, start=1):
                self._emit(progress, f"[{index}/{total}] Scanning {site.id} ({site.url})...")
                site_result = await self._benchmark_site(
                    site,
                    rules=rules,
                    collapser=collapser,
                    mode=mode,
                    profile_dir=profile_dir,
                    capture_impl=capture_impl,
                    enrich_impl=enrich_impl,
                    options=options,
                    asn_cache=asn_cache,
                    session_factory=session_factory,
                    dns_resolver=dns_resolver,
                    asn_resolver=asn_resolver,
                    http_client=http_client,
                    system_lookup=system_lookup,
                )
                site_results.append(site_result)
                error_count = len(site_result.errors)
                self._emit(
                    progress,
                    f"[{index}/{total}] {site.id}: {site_result.status.value} "
                    f"({error_count} error(s))",
                )

        finished_at = self._now()
        if finished_at < started_at:
            finished_at = started_at
        result = BenchmarkResult(
            started_at=started_at,
            finished_at=finished_at,
            sites=tuple(site_results),
        )
        summary = summarize_benchmark(result)
        html = render_benchmark_html(summary)
        terminal = build_benchmark_terminal_tree(summary)
        summary_json = summary.model_dump_json(indent=2) + "\n"
        try:
            atomic_write_many(
                {
                    html_path: html.encode("utf-8"),
                    summary_path: summary_json.encode("utf-8"),
                }
            )
        except AtomicWriteError as exc:
            raise BenchmarkOutputError(str(exc)) from exc
        return BenchmarkRunResult(
            result=result,
            summary=summary,
            terminal=terminal,
            html=html,
            summary_json=summary_json,
            html_path=html_path,
            summary_path=summary_path,
        )

    async def _benchmark_site(
        self,
        site: BenchmarkSiteSpec,
        *,
        rules: RulesBundle,
        collapser: HostCollapser,
        mode: ScanMode,
        profile_dir: str | None,
        capture_impl: CaptureCallable,
        enrich_impl: EnrichCallable,
        options: EnrichmentOptions,
        asn_cache: MemoryEnrichmentCache,
        session_factory: BrowserSessionFactory | None,
        dns_resolver: DnsResolver | None,
        asn_resolver: AsnClient | None,
        http_client: httpx.AsyncClient | None,
        system_lookup: SystemLookup | None,
    ) -> BenchmarkSiteResult:
        request = ScanRequest(
            url=site.url,
            mode=mode,
            profile_dir=profile_dir,
            proxy=self._config.proxy,
            capture=self._config.capture,
        )
        try:
            captured = await asyncio.to_thread(
                capture_impl,
                request,
                rules=rules,
                collapser=collapser,
                session_factory=session_factory,
                now=self._now,
            )
            enriched = await enrich_impl(
                captured,
                rules=rules,
                options=options,
                asn_cache=asn_cache,
                dns_resolver=dns_resolver,
                asn_resolver=asn_resolver,
                http_client=http_client,
                system_lookup=system_lookup,
                now=self._now,
            )
        except Exception as exc:
            return _failed_site_result(site, _error_from_exception(exc))
        return _completed_site_result(site, enriched)

    @staticmethod
    def _emit(progress: Callable[[str], None] | None, message: str) -> None:
        if progress is not None:
            progress(message)
