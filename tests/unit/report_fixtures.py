"""Shared rich scan fixtures for report tests."""

from __future__ import annotations

from ip_finder.contracts import (
    CdnMatch,
    DnsTransport,
    EvidenceKind,
    EvidenceSource,
    ExportDisposition,
    HostCategory,
    HostRecord,
    IpScope,
    ScanResult,
    ScanWarning,
    ScanWarningCode,
    WarningSeverity,
)
from tests.unit.factories import (
    make_cdn_info,
    make_dns_source,
    make_host_record,
    make_ip_record,
    make_observed_evidence,
    make_passive_evidence,
    make_scan_result,
)


def make_report_scan(*, warnings: tuple[ScanWarning, ...] | None = None) -> ScanResult:
    cdn_info = make_cdn_info(
        "cloudflare",
        "Cloudflare",
        (CdnMatch.ASN, CdnMatch.HOST_SUFFIX),
    )
    core_host = make_host_record(
        "www.example.com",
        canonical_key="example.com",
        evidence=(
            make_observed_evidence(
                "https://www.example.com/app.js",
                kind=EvidenceKind.SCRIPT,
                seen_count=2,
            ),
            make_passive_evidence(
                EvidenceSource.CSP,
                detail="default-src https://cdn.example.com",
            ),
        ),
        cname_chain=("edge.cdn.example.net",),
        ips=(
            make_ip_record(
                "93.184.216.34",
                asn=15133,
                asn_name="Example Edge",
                bgp_prefix="93.184.216.0/24",
                sources=(make_dns_source(),),
                cdn=cdn_info,
            ),
            make_ip_record(
                "10.0.0.5",
                asn=None,
                asn_name=None,
                is_public=False,
                scope=IpScope.PRIVATE,
            ),
        ),
    )
    media_host = make_host_record(
        "cdn.example.com",
        canonical_key="example.com",
        category=HostCategory.MEDIA_CDN,
        evidence=(
            make_observed_evidence(
                "https://cdn.example.com/app.css",
                kind=EvidenceKind.STYLESHEET,
            ),
        ),
        ips=(
            make_ip_record(
                "93.184.216.35",
                asn=13335,
                asn_name="Cloudflare",
                bgp_prefix="93.184.216.0/24",
                sources=(
                    make_dns_source(),
                    make_dns_source(DnsTransport.SYSTEM, "system"),
                ),
                cdn=cdn_info,
            ),
            make_ip_record(
                "2606:2800:220:1:248:1893:25c8:1946",
                asn=13335,
                asn_name="Cloudflare",
                bgp_prefix="2606:2800:220::/48",
                sources=(make_dns_source(),),
                cdn=cdn_info,
            ),
        ),
    )
    passive_host = make_host_record(
        "passive.example.com",
        canonical_key="example.com",
        category=HostCategory.THIRD_PARTY,
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        evidence=(
            make_passive_evidence(
                EvidenceSource.CSP,
                detail="script-src https://passive.example.com",
            ),
            make_passive_evidence(
                EvidenceSource.SAN,
                detail="DNS:passive.example.com",
            ),
        ),
    )
    tracker_host: HostRecord = make_host_record(
        "tracker.ads-example.net",
        canonical_key="ads-example.net",
        category=HostCategory.TRACKERS_ADS,
        disposition=ExportDisposition.EXCLUDED_TRACKER,
        evidence=(
            make_observed_evidence(
                "https://tracker.ads-example.net/t.js",
                kind=EvidenceKind.SCRIPT,
            ),
        ),
        ips=(
            make_ip_record(
                "93.184.216.77",
                asn=64500,
                asn_name="Ad Network",
            ),
        ),
    )
    default_warnings = (
        ScanWarning(
            code=ScanWarningCode.DOH_FALLBACK_TO_SYSTEM,
            message="DoH lookup failed; used system DNS fallback",
            severity=WarningSeverity.WARNING,
            host="www.example.com",
        ),
        ScanWarning(
            code=ScanWarningCode.SHARED_CDN_DETECTED,
            message="Shared CDN Cloudflare detected",
            severity=WarningSeverity.INFO,
            address="93.184.216.34",
        ),
    )
    return make_scan_result(
        hosts=(core_host, media_host, passive_host, tracker_host),
        warnings=default_warnings if warnings is None else warnings,
        final_url="https://www.example.com/",
    )
