"""Offline-testable enrichment orchestration: DNS, ASN/BGP and shared CDN."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

import httpx

from ip_finder.contracts import (
    DnsSource,
    Evidence,
    EvidenceKind,
    EvidenceSource,
    HostRecord,
    IpRecord,
    IpScope,
    RulesBundle,
    ScanResult,
    ScanWarning,
    ScanWarningCode,
)
from ip_finder.core.asn import (
    DEFAULT_RIPESTAT_URL,
    AsnClient,
    CachedAsnResolver,
    FallbackAsnClient,
    RipestatAsnClient,
    TeamCymruAsnClient,
    validate_bgp_prefix,
)
from ip_finder.core.cache import EnrichmentCache, utc_now
from ip_finder.core.cdn import match_shared_cdn
from ip_finder.core.dns import (
    DEFAULT_DOH_ENDPOINTS,
    DnsLookupResult,
    DnsResolver,
    DohClient,
    DohEndpointLike,
    DohResolver,
    SystemLookup,
)
from ip_finder.core.ip_scope import canonical_ip, classify_ip_scope
from ip_finder.core.normalize import NormalizationError, normalize_domain_name
from ip_finder.core.warnings import make_warning, merge_warnings

_MAX_ASN = 4_294_967_295


@dataclass(frozen=True, slots=True)
class EnrichmentOptions:
    """Core-side enrichment settings equivalent to config values without imports.

    Passive-only hosts are resolved only when ``enrich_passive`` is true.
    """

    doh_endpoints: tuple[DohEndpointLike, ...] = DEFAULT_DOH_ENDPOINTS
    ripestat_url: str = DEFAULT_RIPESTAT_URL
    dns_timeout_s: float = 5.0
    asn_timeout_s: float = 5.0
    system_fallback: bool = True
    proxy_configured: bool = False
    max_cname_depth: int = 8
    success_ttl_days: int = 30
    error_ttl_hours: float = 1.0
    enrich_passive: bool = False


def _is_active_host(host: HostRecord) -> bool:
    return any(item.source is EvidenceSource.OBSERVED for item in host.evidence)


def _normalize_cname_chain(values: Iterable[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in values:
        try:
            host = normalize_domain_name(raw)
        except NormalizationError:
            continue
        if host in seen:
            continue
        seen.add(host)
        normalized.append(host)
    return tuple(normalized)


def _with_cname_provenance(host: HostRecord, chain: tuple[str, ...]) -> tuple[Evidence, ...]:
    """Attach a discovered CNAME chain as passive evidence, never as observed."""
    if not chain:
        return host.evidence
    if _is_active_host(host):
        return host.evidence
    detail = "DNS CNAME chain: " + " -> ".join(chain)
    if any(
        item.source is EvidenceSource.CNAME
        and item.kind is EvidenceKind.CNAME
        and item.detail == detail
        for item in host.evidence
    ):
        return host.evidence
    extra = Evidence(
        source=EvidenceSource.CNAME,
        kind=EvidenceKind.CNAME,
        detail=detail,
    )
    return (*host.evidence, extra)


def _address_sort_key(address: str) -> tuple[int, int]:
    parsed = ipaddress.ip_address(address)
    return (parsed.version, int(parsed))


def _build_asn_client(
    options: EnrichmentOptions, http_client: httpx.AsyncClient | None
) -> AsnClient:
    doh_client = DohClient(
        options.doh_endpoints,
        timeout_s=options.asn_timeout_s,
        http_client=http_client,
    )
    team_cymru = TeamCymruAsnClient(doh_client.query_txt)
    ripestat = RipestatAsnClient(
        options.ripestat_url,
        timeout_s=options.asn_timeout_s,
        http_client=http_client,
    )
    return FallbackAsnClient(team_cymru, ripestat)


async def enrich_scan_result(
    scan: ScanResult,
    *,
    rules: RulesBundle,
    dns_resolver: DnsResolver | None = None,
    asn_resolver: AsnClient | None = None,
    asn_cache: EnrichmentCache | None = None,
    options: EnrichmentOptions | None = None,
    http_client: httpx.AsyncClient | None = None,
    system_lookup: SystemLookup | None = None,
    now: Callable[[], datetime] | None = None,
) -> ScanResult:
    """Return a new enriched snapshot; the input ``scan`` is never mutated."""
    resolved_options = EnrichmentOptions() if options is None else options
    now_fn = utc_now if now is None else now

    owned_client: httpx.AsyncClient | None = None
    if http_client is None and (dns_resolver is None or asn_resolver is None):
        owned_client = httpx.AsyncClient()
        http_client = owned_client
    try:
        resolver: DnsResolver = (
            DohResolver(
                resolved_options.doh_endpoints,
                timeout_s=resolved_options.dns_timeout_s,
                system_fallback=resolved_options.system_fallback,
                proxy_configured=resolved_options.proxy_configured,
                max_cname_depth=resolved_options.max_cname_depth,
                http_client=http_client,
                system_lookup=system_lookup,
            )
            if dns_resolver is None
            else dns_resolver
        )
        raw_asn_client = (
            _build_asn_client(resolved_options, http_client)
            if asn_resolver is None
            else asn_resolver
        )
        cached_asn = CachedAsnResolver(
            raw_asn_client,
            asn_cache,
            success_ttl_days=resolved_options.success_ttl_days,
            error_ttl_hours=resolved_options.error_ttl_hours,
            now=now_fn,
        )

        new_hosts: list[HostRecord] = []
        collected_warnings: list[ScanWarning] = []
        for host in scan.hosts:
            if not resolved_options.enrich_passive and not _is_active_host(host):
                new_hosts.append(host)
                continue
            try:
                dns_result = await resolver.resolve(host.hostname)
            except Exception:
                dns_result = DnsLookupResult(
                    hostname=host.hostname,
                    warnings=(
                        make_warning(
                            ScanWarningCode.DOH_LOOKUP_FAILED,
                            "DNS resolution failed",
                            host=host.hostname,
                        ),
                    ),
                )
            enriched_host, host_warnings = await _enrich_host(
                host,
                rules=rules,
                dns_result=dns_result,
                asn_resolver=cached_asn,
            )
            new_hosts.append(enriched_host)
            collected_warnings.extend(host_warnings)
    finally:
        if owned_client is not None:
            await owned_client.aclose()

    return ScanResult(
        schema_version=scan.schema_version,
        scan_id=scan.scan_id,
        site_key=scan.site_key,
        requested_url=scan.requested_url,
        final_url=scan.final_url,
        mode=scan.mode,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        engine_version=scan.engine_version,
        ruleset_version=scan.ruleset_version,
        hosts=tuple(new_hosts),
        warnings=merge_warnings(scan.warnings, collected_warnings),
    )


async def _enrich_host(
    host: HostRecord,
    *,
    rules: RulesBundle,
    dns_result: DnsLookupResult,
    asn_resolver: CachedAsnResolver,
) -> tuple[HostRecord, list[ScanWarning]]:
    warnings: list[ScanWarning] = list(dns_result.warnings)
    resolved_chain = _normalize_cname_chain(dns_result.cname_chain)
    effective_chain = resolved_chain if resolved_chain else host.cname_chain

    grouped_sources: dict[str, list[DnsSource]] = {}
    for resolved in dns_result.addresses:
        try:
            address = canonical_ip(resolved.address)
        except ValueError:
            continue
        sources = grouped_sources.setdefault(address, [])
        if resolved.source not in sources:
            sources.append(resolved.source)

    ip_records: list[IpRecord] = []
    for address in sorted(grouped_sources, key=_address_sort_key):
        sources_tuple = tuple(
            sorted(grouped_sources[address], key=lambda item: (item.transport.value, item.provider))
        )
        parsed_address = ipaddress.ip_address(address)
        version: Literal[4, 6] = 4 if parsed_address.version == 4 else 6
        scope = classify_ip_scope(address)
        if scope is not IpScope.PUBLIC:
            warnings.append(
                make_warning(
                    ScanWarningCode.NON_PUBLIC_IP,
                    f"Non-public IP address {address} ({scope.value}) is not exported",
                    host=host.hostname,
                    address=address,
                )
            )
            ip_records.append(
                IpRecord(
                    address=address,
                    version=version,
                    sources=sources_tuple,
                    asn=None,
                    asn_name=None,
                    bgp_prefix=None,
                    is_public=False,
                    scope=scope,
                    is_shared_cdn=False,
                    cdn=None,
                )
            )
            continue

        asn_result = await asn_resolver.lookup(address)
        asn = asn_result.asn if not asn_result.error else None
        if asn is not None and not (1 <= asn <= _MAX_ASN):
            asn = None
        asn_name: str | None = None
        bgp_prefix: str | None = None
        if asn is None:
            warnings.append(
                make_warning(
                    ScanWarningCode.ASN_LOOKUP_FAILED,
                    f"ASN lookup failed for {address}",
                    host=host.hostname,
                    address=address,
                )
            )
        else:
            if asn_result.asn_name is not None:
                stripped_name = asn_result.asn_name.strip()
                asn_name = stripped_name or None
            bgp_prefix = validate_bgp_prefix(asn_result.bgp_prefix, address)
            if bgp_prefix is None:
                warnings.append(
                    make_warning(
                        ScanWarningCode.BGP_PREFIX_UNAVAILABLE,
                        f"BGP prefix is unavailable for {address}",
                        host=host.hostname,
                        address=address,
                    )
                )

        cdn = match_shared_cdn(
            host.hostname,
            asn=asn,
            cname_chain=effective_chain,
            cdn_rules=rules.cdn,
        )
        if cdn is not None:
            warnings.append(
                make_warning(
                    ScanWarningCode.SHARED_CDN_DETECTED,
                    f"IP belongs to shared CDN {cdn.provider_name} ({cdn.provider_id})",
                    host=host.hostname,
                    address=address,
                )
            )
        ip_records.append(
            IpRecord(
                address=address,
                version=version,
                sources=sources_tuple,
                asn=asn,
                asn_name=asn_name,
                bgp_prefix=bgp_prefix,
                is_public=True,
                scope=scope,
                is_shared_cdn=cdn is not None,
                cdn=cdn,
            )
        )

    enriched_host = HostRecord(
        hostname=host.hostname,
        canonical_key=host.canonical_key,
        category=host.category,
        disposition=host.disposition,
        evidence=_with_cname_provenance(host, effective_chain),
        matched_rule=host.matched_rule,
        cname_chain=effective_chain,
        ips=tuple(ip_records),
    )
    return enriched_host, warnings
