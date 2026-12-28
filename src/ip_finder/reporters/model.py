"""Unified report view model built from canonical scan contracts."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from ip_finder.contracts import (
    CdnMatch,
    DnsSource,
    Evidence,
    EvidenceKind,
    EvidenceSource,
    ExportDisposition,
    HostCategory,
    HostRecord,
    IpRecord,
    IpScope,
    ScanMode,
    ScanResult,
    ScanWarning,
    ScanWarningCode,
    WarningSeverity,
)

CATEGORY_ORDER: tuple[HostCategory, ...] = (
    HostCategory.CORE,
    HostCategory.MEDIA_CDN,
    HostCategory.AUTH_CAPTCHA,
    HostCategory.THIRD_PARTY,
)

CATEGORY_LABELS: dict[HostCategory, str] = {
    HostCategory.CORE: "Core",
    HostCategory.MEDIA_CDN: "Media / CDN",
    HostCategory.AUTH_CAPTCHA: "Auth / Captcha",
    HostCategory.THIRD_PARTY: "Third-party",
    HostCategory.TRACKERS_ADS: "Trackers & ads",
}


def _sanitize_url(value: str | None) -> str | None:
    """Defensively strip credentials, query and fragment from displayed URLs."""
    if value is None:
        return None
    parts = urlsplit(value)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


@dataclass(frozen=True, slots=True)
class ReportEvidence:
    source: EvidenceSource
    kind: EvidenceKind
    resource_type: str | None
    url: str | None
    detail: str | None
    seen_count: int

    @property
    def is_passive(self) -> bool:
        return self.source is not EvidenceSource.OBSERVED


@dataclass(frozen=True, slots=True)
class ReportIp:
    address: str
    version: int
    sources: tuple[DnsSource, ...]
    asn: int | None
    asn_name: str | None
    bgp_prefix: str | None
    is_public: bool
    scope: IpScope
    is_shared_cdn: bool
    cdn_provider_id: str | None
    cdn_provider_name: str | None
    cdn_matched_by: tuple[CdnMatch, ...]


@dataclass(frozen=True, slots=True)
class ReportHost:
    hostname: str
    canonical_key: str
    category: HostCategory
    disposition: ExportDisposition
    matched_rule: str | None
    cname_chain: tuple[str, ...]
    evidence: tuple[ReportEvidence, ...]
    ips: tuple[ReportIp, ...]

    @property
    def passive_evidence(self) -> tuple[ReportEvidence, ...]:
        return tuple(item for item in self.evidence if item.is_passive)


@dataclass(frozen=True, slots=True)
class CategoryReport:
    category: HostCategory
    label: str
    hosts: tuple[ReportHost, ...]


@dataclass(frozen=True, slots=True)
class PassiveCandidateReport:
    hostname: str
    canonical_key: str
    category: HostCategory
    evidence: tuple[ReportEvidence, ...]


@dataclass(frozen=True, slots=True)
class SharedCdnReport:
    address: str
    provider_id: str
    provider_name: str
    matched_by: tuple[CdnMatch, ...]
    hosts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReportWarning:
    code: ScanWarningCode
    message: str
    severity: WarningSeverity
    host: str | None
    address: str | None


@dataclass(frozen=True, slots=True)
class ReportModel:
    scan_id: str
    site_key: str
    requested_url: str
    final_url: str | None
    mode: ScanMode
    started_at: str
    finished_at: str
    engine_version: str
    ruleset_version: str
    categories: tuple[CategoryReport, ...]
    trackers: tuple[ReportHost, ...]
    passive_candidates: tuple[PassiveCandidateReport, ...]
    shared_cdn: tuple[SharedCdnReport, ...]
    warnings: tuple[ReportWarning, ...]
    total_host_count: int
    included_host_count: int
    passive_host_count: int
    tracker_host_count: int
    public_ip_count: int


def _build_evidence(evidence: tuple[Evidence, ...]) -> tuple[ReportEvidence, ...]:
    items = [
        ReportEvidence(
            source=item.source,
            kind=item.kind,
            resource_type=item.resource_type,
            url=_sanitize_url(item.url),
            detail=item.detail,
            seen_count=item.seen_count,
        )
        for item in evidence
    ]
    items.sort(
        key=lambda item: (
            item.source.value,
            item.kind.value,
            item.url or "",
            item.detail or "",
            item.seen_count,
        )
    )
    return tuple(items)


def _build_ip(ip: IpRecord) -> ReportIp:
    cdn = ip.cdn
    return ReportIp(
        address=ip.address,
        version=ip.version,
        sources=ip.sources,
        asn=ip.asn,
        asn_name=ip.asn_name,
        bgp_prefix=ip.bgp_prefix,
        is_public=ip.is_public,
        scope=ip.scope,
        is_shared_cdn=ip.is_shared_cdn,
        cdn_provider_id=None if cdn is None else cdn.provider_id,
        cdn_provider_name=None if cdn is None else cdn.provider_name,
        cdn_matched_by=() if cdn is None else cdn.matched_by,
    )


def _build_host(host: HostRecord) -> ReportHost:
    ips = sorted(
        (_build_ip(ip) for ip in host.ips),
        key=lambda item: (item.version, item.address),
    )
    return ReportHost(
        hostname=host.hostname,
        canonical_key=host.canonical_key,
        category=host.category,
        disposition=host.disposition,
        matched_rule=host.matched_rule,
        cname_chain=host.cname_chain,
        evidence=_build_evidence(host.evidence),
        ips=tuple(ips),
    )


def build_report(scan: ScanResult) -> ReportModel:
    """Convert a stored ScanResult into a deterministic presentation model."""
    hosts = sorted((_build_host(host) for host in scan.hosts), key=lambda item: item.hostname)
    trackers = tuple(host for host in hosts if host.category is HostCategory.TRACKERS_ADS)

    category_reports: list[CategoryReport] = []
    for category in CATEGORY_ORDER:
        members = tuple(host for host in hosts if host.category is category)
        if members:
            category_reports.append(
                CategoryReport(
                    category=category,
                    label=CATEGORY_LABELS[category],
                    hosts=members,
                )
            )

    passive_candidates = tuple(
        PassiveCandidateReport(
            hostname=host.hostname,
            canonical_key=host.canonical_key,
            category=host.category,
            evidence=host.passive_evidence,
        )
        for host in hosts
        if host.disposition is ExportDisposition.PASSIVE_CANDIDATE
        and host.category is not HostCategory.TRACKERS_ADS
    )

    cdn_hosts: dict[tuple[str, str], set[str]] = {}
    cdn_details: dict[tuple[str, str], tuple[str, tuple[CdnMatch, ...]]] = {}
    for host in hosts:
        for ip in host.ips:
            if not ip.is_shared_cdn or ip.cdn_provider_id is None:
                continue
            key = (ip.address, ip.cdn_provider_id)
            cdn_hosts.setdefault(key, set()).add(host.hostname)
            cdn_details.setdefault(
                key,
                (ip.cdn_provider_name or ip.cdn_provider_id, ip.cdn_matched_by),
            )
    shared_cdn = tuple(
        SharedCdnReport(
            address=address,
            provider_id=provider_id,
            provider_name=cdn_details[(address, provider_id)][0],
            matched_by=cdn_details[(address, provider_id)][1],
            hosts=tuple(sorted(cdn_hosts[(address, provider_id)])),
        )
        for address, provider_id in sorted(
            cdn_hosts,
            key=lambda item: (
                ipaddress.ip_address(item[0]).version,
                ipaddress.ip_address(item[0]).compressed,
                item[1],
            ),
        )
    )

    warnings = tuple(
        ReportWarning(
            code=warning.code,
            message=warning.message,
            severity=warning.severity,
            host=warning.host,
            address=warning.address,
        )
        for warning in sorted(scan.warnings, key=_warning_sort_key)
    )

    public_addresses = {ip.address for host in hosts for ip in host.ips if ip.is_public}

    return ReportModel(
        scan_id=str(scan.scan_id),
        site_key=scan.site_key,
        requested_url=_sanitize_url(scan.requested_url) or scan.requested_url,
        final_url=_sanitize_url(scan.final_url),
        mode=scan.mode,
        started_at=scan.started_at.isoformat(),
        finished_at=scan.finished_at.isoformat(),
        engine_version=scan.engine_version,
        ruleset_version=scan.ruleset_version,
        categories=tuple(category_reports),
        trackers=trackers,
        passive_candidates=passive_candidates,
        shared_cdn=shared_cdn,
        warnings=warnings,
        total_host_count=len(hosts),
        included_host_count=sum(
            1 for host in hosts if host.disposition is ExportDisposition.INCLUDED
        ),
        passive_host_count=sum(
            1 for host in hosts if host.disposition is ExportDisposition.PASSIVE_CANDIDATE
        ),
        tracker_host_count=len(trackers),
        public_ip_count=len(public_addresses),
    )


def _warning_sort_key(warning: ScanWarning) -> tuple[str, str, str, str, str]:
    return (
        warning.code.value,
        warning.host or "",
        warning.address or "",
        warning.severity.value,
        warning.message,
    )
