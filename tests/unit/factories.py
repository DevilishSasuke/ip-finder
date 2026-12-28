"""Builders for canonical contract models used across unit tests."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import NAMESPACE_URL, UUID, uuid5

from ip_finder.contracts import (
    BenchmarkPatternResult,
    CdnInfo,
    CdnMatch,
    DnsSource,
    DnsTransport,
    Evidence,
    EvidenceKind,
    EvidenceSource,
    ExportBundle,
    ExportDisposition,
    ExportMode,
    ExportOptions,
    ExportWarning,
    HostCategory,
    HostRecord,
    IpRecord,
    IpScope,
    RuleItem,
    RuleKind,
    ScanMode,
    ScanResult,
    ScanWarning,
    SitePolicy,
)

FIXED_START = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
FIXED_END = FIXED_START + timedelta(seconds=5)
FIXED_GENERATED = FIXED_END + timedelta(seconds=1)
SCAN_ID = uuid5(NAMESPACE_URL, "https://example.com/scan")


def make_dns_source(
    transport: DnsTransport = DnsTransport.DOH, provider: str = "cloudflare"
) -> DnsSource:
    return DnsSource(transport=transport, provider=provider)


def make_cdn_info(
    provider_id: str = "cloudflare",
    provider_name: str = "Cloudflare",
    matched_by: tuple[CdnMatch, ...] = (CdnMatch.ASN,),
) -> CdnInfo:
    return CdnInfo(
        provider_id=provider_id,
        provider_name=provider_name,
        matched_by=matched_by,
    )


def make_ip_record(
    address: str = "93.184.216.34",
    *,
    version: Literal[4, 6] | None = None,
    sources: tuple[DnsSource, ...] | None = None,
    asn: int | None = 15133,
    asn_name: str | None = "Example Edge",
    bgp_prefix: str | None = None,
    is_public: bool | None = None,
    scope: IpScope = IpScope.PUBLIC,
    cdn: CdnInfo | None = None,
) -> IpRecord:
    parsed = ipaddress.ip_address(address)
    detected: Literal[4, 6] = 4 if parsed.version == 4 else 6
    resolved_version = detected if version is None else version
    resolved_public = (scope is IpScope.PUBLIC) if is_public is None else is_public
    resolved_sources = (make_dns_source(),) if sources is None else sources
    return IpRecord(
        address=address,
        version=resolved_version,
        sources=resolved_sources,
        asn=asn,
        asn_name=asn_name,
        bgp_prefix=bgp_prefix,
        is_public=resolved_public,
        scope=scope,
        is_shared_cdn=cdn is not None,
        cdn=cdn,
    )


def make_observed_evidence(
    url: str = "https://cdn.example.com/app.js",
    *,
    kind: EvidenceKind = EvidenceKind.SCRIPT,
    resource_type: str | None = None,
    seen_count: int = 1,
) -> Evidence:
    return Evidence(
        source=EvidenceSource.OBSERVED,
        kind=kind,
        resource_type=resource_type,
        url=url,
        seen_count=seen_count,
    )


def make_passive_evidence(
    source: EvidenceSource = EvidenceSource.CSP,
    *,
    detail: str = "default-src https://cdn.example.com",
) -> Evidence:
    if source is EvidenceSource.OBSERVED:
        raise ValueError("passive evidence requires a passive source")
    kinds = {
        EvidenceSource.CSP: EvidenceKind.CSP,
        EvidenceSource.SAN: EvidenceKind.SAN,
        EvidenceSource.CNAME: EvidenceKind.CNAME,
    }
    return Evidence(source=source, kind=kinds[source], detail=detail)


def make_host_record(
    hostname: str = "cdn.example.com",
    *,
    canonical_key: str = "example.com",
    category: HostCategory = HostCategory.CORE,
    disposition: ExportDisposition = ExportDisposition.INCLUDED,
    evidence: tuple[Evidence, ...] | None = None,
    matched_rule: str | None = None,
    cname_chain: tuple[str, ...] = (),
    ips: tuple[IpRecord, ...] = (),
) -> HostRecord:
    if evidence is None:
        if disposition is ExportDisposition.PASSIVE_CANDIDATE:
            evidence = (make_passive_evidence(),)
        elif disposition is ExportDisposition.EXCLUDED_TRACKER:
            evidence = (make_observed_evidence(url=f"https://{hostname}/track.js"),)
        else:
            evidence = (make_observed_evidence(url=f"https://{hostname}/app.js"),)
    return HostRecord(
        hostname=hostname,
        canonical_key=canonical_key,
        category=category,
        disposition=disposition,
        evidence=evidence,
        matched_rule=matched_rule,
        cname_chain=cname_chain,
        ips=ips,
    )


def make_scan_result(
    hosts: tuple[HostRecord, ...] | None = None,
    *,
    warnings: tuple[ScanWarning, ...] = (),
    site_key: str = "example.com",
    requested_url: str = "https://example.com/",
    final_url: str | None = "https://example.com/",
    mode: ScanMode = ScanMode.HEADLESS,
    started_at: datetime = FIXED_START,
    finished_at: datetime = FIXED_END,
    scan_id: UUID = SCAN_ID,
) -> ScanResult:
    records = (make_host_record(),) if hosts is None else hosts
    return ScanResult(
        scan_id=scan_id,
        site_key=site_key,
        requested_url=requested_url,
        final_url=final_url,
        mode=mode,
        started_at=started_at,
        finished_at=finished_at,
        engine_version="0.1.0",
        ruleset_version="test",
        hosts=records,
        warnings=warnings,
    )


def make_rule_item(
    kind: RuleKind = RuleKind.DOMAIN_SUFFIX,
    value: str = "example.com",
    *,
    sites: tuple[str, ...] = ("example.com",),
    category: HostCategory = HostCategory.CORE,
    origins: tuple[str, ...] = ("example.com",),
    cdn_provider: str | None = None,
    passive_only: bool = False,
    action: SitePolicy | None = None,
) -> RuleItem:
    return RuleItem(
        kind=kind,
        value=value,
        sites=sites,
        category=category,
        origins=origins,
        is_shared_cdn=cdn_provider is not None,
        cdn_provider=cdn_provider,
        passive_only=passive_only,
        action=action,
    )


def make_bundle(
    *,
    mode: ExportMode = ExportMode.ALL,
    options: ExportOptions | None = None,
    sites: tuple[str, ...] = ("example.com",),
    items: tuple[RuleItem, ...] | None = None,
    removed: tuple[RuleItem, ...] = (),
    excluded_shared_cdn: tuple[RuleItem, ...] = (),
    warnings: tuple[ExportWarning, ...] = (),
    previous_export_id: UUID | None = None,
    generated_at: datetime = FIXED_GENERATED,
) -> ExportBundle:
    bundle_items = (make_rule_item(),) if items is None else items
    return ExportBundle(
        mode=mode,
        options=ExportOptions() if options is None else options,
        sites=sites,
        items=bundle_items,
        removed=removed,
        excluded_shared_cdn=excluded_shared_cdn,
        warnings=warnings,
        previous_export_id=previous_export_id,
        generated_at=generated_at,
    )


def make_pattern_result(
    pattern: str,
    matched_hosts: tuple[str, ...] = (),
    *,
    required: bool = True,
) -> BenchmarkPatternResult:
    return BenchmarkPatternResult(
        pattern=pattern,
        required=required,
        matched=bool(matched_hosts),
        matched_hosts=matched_hosts,
    )
