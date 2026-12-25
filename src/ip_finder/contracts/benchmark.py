"""Benchmark specification, results and deterministic summary models."""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, Field, field_validator, model_validator

from ip_finder.contracts.base import SCHEMA_VERSION, ContractModel, UtcDatetime
from ip_finder.contracts.enums import (
    BenchmarkErrorCode,
    BenchmarkSiteStatus,
    EvidenceSource,
)
from ip_finder.contracts.scan import ScanResult
from ip_finder.contracts.validators import DomainName, IpAddress, RuleId, SiteUrl, sorted_unique

_PATTERN_RE = re.compile(
    r"^[a-z0-9*?](?:[a-z0-9*?-]{0,61}[a-z0-9*?])?"
    r"(?:\.[a-z0-9*?](?:[a-z0-9*?-]{0,61}[a-z0-9*?])?)+$"
)


def validate_benchmark_pattern(value: str) -> str:
    """Validate a lowercase domain suffix or a simple ``*``/``?`` glob."""
    if not value:
        raise ValueError("pattern must not be empty")
    if value != value.lower():
        raise ValueError("pattern must be lowercase")
    if len(value) > 253:
        raise ValueError("pattern must not exceed 253 characters")
    if not _PATTERN_RE.fullmatch(value):
        raise ValueError("pattern must be a domain or glob such as *.example.com")
    return value


BenchmarkPatternValue = Annotated[str, AfterValidator(validate_benchmark_pattern)]


def pattern_matches_host(pattern: str, hostname: str) -> bool:
    """Match a hostname against a benchmark pattern.

    Bare domains act as suffixes (``ytimg.com`` matches ``i.ytimg.com``).
    Patterns containing ``*`` or ``?`` are matched against the full hostname.
    """
    if "*" in pattern or "?" in pattern:
        return fnmatchcase(hostname, pattern)
    return hostname == pattern or hostname.endswith(f".{pattern}")


class BenchmarkPattern(ContractModel):
    pattern: BenchmarkPatternValue
    required: bool = True
    note: str | None = None


class BenchmarkSiteSpec(ContractModel):
    id: RuleId
    name: str | None = Field(default=None, min_length=1)
    url: SiteUrl
    expected: tuple[BenchmarkPattern, ...] = Field(min_length=1)

    @model_validator(mode="before")
    @classmethod
    def _allow_pattern_shorthand(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        expected = data.get("expected")
        if not isinstance(expected, (list, tuple)):
            return data
        normalized = [{"pattern": item} if isinstance(item, str) else item for item in expected]
        return {**data, "expected": normalized}

    @model_validator(mode="after")
    def _check_patterns(self) -> BenchmarkSiteSpec:
        if self.name is not None and not self.name.strip():
            raise ValueError("site name must not be blank")
        patterns = [item.pattern for item in self.expected]
        if len(set(patterns)) != len(patterns):
            raise ValueError("expected patterns must be unique within a site")
        if not any(item.required for item in self.expected):
            raise ValueError("a benchmark site must have at least one required pattern")
        return self


class BenchmarkSpec(ContractModel):
    version: Literal[1] = 1
    sites: tuple[BenchmarkSiteSpec, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_site_ids(self) -> BenchmarkSpec:
        ids = [site.id for site in self.sites]
        if len(set(ids)) != len(ids):
            raise ValueError("benchmark site ids must be unique")
        return self


class BenchmarkPatternResult(ContractModel):
    pattern: BenchmarkPatternValue
    required: bool = True
    matched: bool
    matched_hosts: tuple[DomainName, ...] = ()

    @field_validator("matched_hosts")
    @classmethod
    def _normalize_hosts(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return sorted_unique(value)

    @model_validator(mode="after")
    def _check_match_consistency(self) -> BenchmarkPatternResult:
        if self.matched != bool(self.matched_hosts):
            raise ValueError("matched must be true exactly when matched_hosts is non-empty")
        return self


class BenchmarkError(ContractModel):
    code: BenchmarkErrorCode
    message: str = Field(min_length=1)
    host: DomainName | None = None
    address: str | None = Field(default=None, min_length=1)


class BenchmarkIpCheck(ContractModel):
    host: DomainName
    address: IpAddress
    is_public: bool
    has_asn: bool
    has_bgp_prefix: bool
    is_shared_cdn: bool


class BenchmarkSiteResult(ContractModel):
    site_id: RuleId
    name: str = Field(min_length=1)
    url: SiteUrl
    status: BenchmarkSiteStatus
    scan: ScanResult | None = None
    pattern_results: tuple[BenchmarkPatternResult, ...] = Field(min_length=1)
    ip_checks: tuple[BenchmarkIpCheck, ...] = ()
    unexpected_hosts: tuple[DomainName, ...] = ()
    errors: tuple[BenchmarkError, ...] = ()

    @field_validator("unexpected_hosts")
    @classmethod
    def _normalize_unexpected(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return sorted_unique(value)

    @model_validator(mode="after")
    def _check_site_result(self) -> BenchmarkSiteResult:
        patterns = [item.pattern for item in self.pattern_results]
        if len(set(patterns)) != len(patterns):
            raise ValueError("pattern_results must be unique by pattern")
        checks = [(item.host, item.address) for item in self.ip_checks]
        if len(set(checks)) != len(checks):
            raise ValueError("ip_checks must be unique by host and address")
        if self.status is BenchmarkSiteStatus.COMPLETED and self.scan is None:
            raise ValueError("completed benchmark sites require a ScanResult")
        if self.status is BenchmarkSiteStatus.FAILED:
            if self.scan is not None:
                raise ValueError("failed benchmark sites must not carry a ScanResult")
            if not self.errors:
                raise ValueError("failed benchmark sites must describe at least one error")
        return self


class BenchmarkResult(ContractModel):
    schema_version: int = Field(default=SCHEMA_VERSION, ge=1, le=SCHEMA_VERSION)
    started_at: UtcDatetime
    finished_at: UtcDatetime
    sites: tuple[BenchmarkSiteResult, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_result(self) -> BenchmarkResult:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not precede started_at")
        ids = [site.site_id for site in self.sites]
        if len(set(ids)) != len(ids):
            raise ValueError("benchmark result site ids must be unique")
        return self


class BenchmarkPatternSummary(ContractModel):
    pattern: BenchmarkPatternValue
    required: bool
    matched: bool
    matched_hosts: tuple[DomainName, ...] = ()


class BenchmarkSiteSummary(ContractModel):
    site_id: RuleId
    name: str = Field(min_length=1)
    url: SiteUrl
    status: BenchmarkSiteStatus
    coverage_percent: float = Field(ge=0, le=100)
    required_total: int = Field(ge=0)
    required_found: int = Field(ge=0)
    optional_total: int = Field(ge=0)
    optional_found: int = Field(ge=0)
    observed_hosts: int = Field(ge=0)
    resolved_ips: int = Field(ge=0)
    public_ips: int = Field(ge=0)
    shared_cdn_ips: int = Field(ge=0)
    patterns: tuple[BenchmarkPatternSummary, ...] = Field(min_length=1)
    unexpected_hosts: tuple[DomainName, ...] = ()
    errors: tuple[BenchmarkError, ...] = ()


class BenchmarkSummary(ContractModel):
    """Compact machine-readable summary written next to the HTML report."""

    schema_version: int = Field(default=SCHEMA_VERSION, ge=1, le=SCHEMA_VERSION)
    generated_at: UtcDatetime
    sites_total: int = Field(ge=0)
    sites_completed: int = Field(ge=0)
    sites_failed: int = Field(ge=0)
    required_total: int = Field(ge=0)
    required_found: int = Field(ge=0)
    optional_total: int = Field(ge=0)
    optional_found: int = Field(ge=0)
    coverage_percent: float = Field(ge=0, le=100)
    sites: tuple[BenchmarkSiteSummary, ...] = Field(min_length=1)


def _coverage_percent(found: int, total: int) -> float:
    if total == 0:
        return 0.0
    return round(found * 100.0 / total, 2)


def summarize_benchmark(result: BenchmarkResult) -> BenchmarkSummary:
    """Build the single summary shared by terminal, HTML and benchmark-summary.json."""
    site_summaries: list[BenchmarkSiteSummary] = []
    for site in result.sites:
        patterns = tuple(
            BenchmarkPatternSummary(
                pattern=item.pattern,
                required=item.required,
                matched=item.matched,
                matched_hosts=item.matched_hosts,
            )
            for item in site.pattern_results
        )
        required = [item for item in site.pattern_results if item.required]
        optional = [item for item in site.pattern_results if not item.required]
        required_found = sum(1 for item in required if item.matched)
        optional_found = sum(1 for item in optional if item.matched)
        observed_hosts = (
            sum(
                1
                for host in site.scan.hosts
                if any(item.source is EvidenceSource.OBSERVED for item in host.evidence)
            )
            if site.scan is not None
            else 0
        )
        site_summaries.append(
            BenchmarkSiteSummary(
                site_id=site.site_id,
                name=site.name,
                url=site.url,
                status=site.status,
                coverage_percent=_coverage_percent(required_found, len(required)),
                required_total=len(required),
                required_found=required_found,
                optional_total=len(optional),
                optional_found=optional_found,
                observed_hosts=observed_hosts,
                resolved_ips=len(site.ip_checks),
                public_ips=sum(1 for check in site.ip_checks if check.is_public),
                shared_cdn_ips=sum(1 for check in site.ip_checks if check.is_shared_cdn),
                patterns=patterns,
                unexpected_hosts=site.unexpected_hosts,
                errors=site.errors,
            )
        )

    required_total = sum(item.required_total for item in site_summaries)
    required_found = sum(item.required_found for item in site_summaries)
    optional_total = sum(item.optional_total for item in site_summaries)
    optional_found = sum(item.optional_found for item in site_summaries)
    return BenchmarkSummary(
        generated_at=result.finished_at,
        sites_total=len(site_summaries),
        sites_completed=sum(
            1 for site in site_summaries if site.status is BenchmarkSiteStatus.COMPLETED
        ),
        sites_failed=sum(1 for site in site_summaries if site.status is BenchmarkSiteStatus.FAILED),
        required_total=required_total,
        required_found=required_found,
        optional_total=optional_total,
        optional_found=optional_found,
        coverage_percent=_coverage_percent(required_found, required_total),
        sites=tuple(site_summaries),
    )
