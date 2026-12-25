"""Consumer checks proving contracts support all planned exporters and reports."""

from __future__ import annotations

import ipaddress
import json
from uuid import NAMESPACE_URL, UUID, uuid5

from ip_finder.contracts import (
    BenchmarkError,
    BenchmarkErrorCode,
    BenchmarkResult,
    BenchmarkSiteResult,
    BenchmarkSiteStatus,
    CdnMatch,
    EvidenceKind,
    EvidenceSource,
    ExportBundle,
    ExportDisposition,
    ExportManifest,
    ExportMode,
    ExportOptions,
    ExportWarning,
    ExportWarningCode,
    HostCategory,
    HostRecord,
    IpScope,
    RuleItem,
    RuleKind,
    ScanMode,
    ScanResult,
    ScanWarning,
    ScanWarningCode,
    summarize_benchmark,
)
from tests.unit.factories import (
    FIXED_END,
    FIXED_GENERATED,
    FIXED_START,
    make_bundle,
    make_cdn_info,
    make_host_record,
    make_ip_record,
    make_observed_evidence,
    make_passive_evidence,
    make_pattern_result,
    make_rule_item,
    make_scan_result,
)

EXPORT_ID = uuid5(NAMESPACE_URL, "https://example.com/export")
PREVIOUS_EXPORT_ID = uuid5(NAMESPACE_URL, "https://example.com/export/previous")


def _consumer_bundle() -> ExportBundle:
    items = (
        make_rule_item(
            RuleKind.DOMAIN_SUFFIX,
            "example.com",
            category=HostCategory.CORE,
            origins=("www.example.com",),
        ),
        make_rule_item(
            RuleKind.DOMAIN,
            "login.example.com",
            category=HostCategory.AUTH_CAPTCHA,
            origins=("login.example.com",),
        ),
        make_rule_item(
            RuleKind.IPV4_HOST,
            "93.184.216.34",
            category=HostCategory.CORE,
            origins=("cdn.example.com",),
        ),
        make_rule_item(
            RuleKind.IPV6_HOST,
            "2606:2800:220:1:248:1893:25c8:1946",
            category=HostCategory.CORE,
            origins=("cdn.example.com",),
        ),
        make_rule_item(
            RuleKind.IPV4_CIDR,
            "93.184.216.0/24",
            category=HostCategory.CORE,
            origins=("cdn.example.com",),
            cdn_provider="cloudflare",
        ),
        make_rule_item(
            RuleKind.IPV6_CIDR,
            "2606:2800:220::/48",
            category=HostCategory.CORE,
            origins=("cdn.example.com",),
            cdn_provider="cloudflare",
        ),
    )
    excluded = (
        make_rule_item(
            RuleKind.IPV4_HOST,
            "104.16.1.1",
            category=HostCategory.THIRD_PARTY,
            origins=("cdn.example.com",),
            cdn_provider="cloudflare",
        ),
        make_rule_item(
            RuleKind.IPV4_CIDR,
            "104.16.0.0/12",
            category=HostCategory.THIRD_PARTY,
            origins=("cdn.example.com",),
            cdn_provider="cloudflare",
        ),
    )
    removed = (
        make_rule_item(
            RuleKind.DOMAIN_SUFFIX,
            "old.example.com",
            category=HostCategory.CORE,
            origins=("old.example.com",),
        ),
    )
    return make_bundle(
        mode=ExportMode.DIFF,
        options=ExportOptions(
            include_passive=True,
            include_bgp_prefixes=True,
            force_shared_cdn=True,
        ),
        items=items,
        removed=removed,
        excluded_shared_cdn=excluded,
        warnings=(
            ExportWarning(
                code=ExportWarningCode.SHARED_CDN_EXCLUDED,
                message="Shared CDN rules are excluded by default",
                rule="ipv4_host:104.16.1.1",
            ),
            ExportWarning(
                code=ExportWarningCode.IPV6_UNSUPPORTED,
                message="IPv6 rules are not supported by Keenetic BAT",
            ),
        ),
        previous_export_id=PREVIOUS_EXPORT_ID,
    )


def _render_clash_classical(bundle: ExportBundle) -> str:
    lines: list[str] = []
    for item in sorted(bundle.items, key=lambda rule: rule.key):
        match item.kind:
            case RuleKind.DOMAIN_SUFFIX:
                lines.append(f"DOMAIN-SUFFIX,{item.value}")
            case RuleKind.DOMAIN:
                lines.append(f"DOMAIN,{item.value}")
            case RuleKind.IPV4_HOST:
                lines.append(f"IP-CIDR,{item.value}/32,no-resolve")
            case RuleKind.IPV6_HOST:
                lines.append(f"IP-CIDR6,{item.value}/128,no-resolve")
            case RuleKind.IPV4_CIDR:
                lines.append(f"IP-CIDR,{item.value},no-resolve")
            case RuleKind.IPV6_CIDR:
                lines.append(f"IP-CIDR6,{item.value},no-resolve")
    return "payload:\n" + "\n".join(f"  - {line}" for line in lines)


def test_clash_rule_provider_consumer() -> None:
    bundle = _consumer_bundle()

    rendered = _render_clash_classical(bundle)

    expected_rules = {
        "DOMAIN,login.example.com",
        "DOMAIN-SUFFIX,example.com",
        "IP-CIDR,93.184.216.34/32,no-resolve",
        "IP-CIDR6,2606:2800:220:1:248:1893:25c8:1946/128,no-resolve",
        "IP-CIDR,93.184.216.0/24,no-resolve",
        "IP-CIDR6,2606:2800:220::/48,no-resolve",
    }
    assert expected_rules == {line.strip()[2:] for line in rendered.splitlines()[1:]}
    assert "old.example.com" not in rendered
    assert "104.16.1.1" not in rendered
    assert "104.16.0.0/12" not in rendered
    assert bundle.removed[0].key == "domain_suffix:old.example.com"
    assert {item.category for item in bundle.items} >= {
        HostCategory.CORE,
        HostCategory.AUTH_CAPTCHA,
    }


def _render_keenetic_bat(bundle: ExportBundle) -> tuple[list[str], list[RuleItem]]:
    lines: list[str] = []
    skipped: list[RuleItem] = []
    for item in sorted(bundle.items, key=lambda rule: rule.key):
        if item.kind is RuleKind.IPV4_HOST:
            network = ipaddress.IPv4Network(f"{item.value}/32")
        elif item.kind is RuleKind.IPV4_CIDR:
            network = ipaddress.IPv4Network(item.value)
        else:
            skipped.append(item)
            continue
        lines.append(f"route ADD {network.network_address} MASK {network.netmask} 0.0.0.0")
    return lines, skipped


def test_keenetic_bat_consumer_skips_ipv6_and_reports_warning() -> None:
    bundle = _consumer_bundle()

    lines, skipped = _render_keenetic_bat(bundle)

    assert lines == [
        "route ADD 93.184.216.0 MASK 255.255.255.0 0.0.0.0",
        "route ADD 93.184.216.34 MASK 255.255.255.255 0.0.0.0",
    ]
    assert {item.kind for item in skipped} == {
        RuleKind.DOMAIN,
        RuleKind.DOMAIN_SUFFIX,
        RuleKind.IPV6_HOST,
        RuleKind.IPV6_CIDR,
    }
    assert any(warning.code is ExportWarningCode.IPV6_UNSUPPORTED for warning in bundle.warnings)


def _render_plain_lists(bundle: ExportBundle) -> dict[str, list[str]]:
    domains: list[str] = []
    cidrs: list[str] = []
    for item in bundle.items:
        if item.kind in {RuleKind.DOMAIN_SUFFIX, RuleKind.DOMAIN}:
            domains.append(item.value)
        elif item.kind is RuleKind.IPV4_HOST:
            cidrs.append(f"{item.value}/32")
        elif item.kind is RuleKind.IPV6_HOST:
            cidrs.append(f"{item.value}/128")
        else:
            cidrs.append(item.value)
    return {"domains": sorted(domains), "cidrs": sorted(cidrs)}


def test_plain_lists_consumer() -> None:
    bundle = _consumer_bundle()

    plain = _render_plain_lists(bundle)

    assert plain == {
        "domains": ["example.com", "login.example.com"],
        "cidrs": sorted(
            [
                "93.184.216.34/32",
                "2606:2800:220:1:248:1893:25c8:1946/128",
                "93.184.216.0/24",
                "2606:2800:220::/48",
            ]
        ),
    }
    assert "old.example.com" not in plain["domains"]
    assert all("?" not in value and "#" not in value for value in plain["domains"])


def _report_scan() -> ScanResult:
    shared_ip = make_ip_record(
        "93.184.216.34",
        bgp_prefix="93.184.216.0/24",
        cdn=make_cdn_info(matched_by=(CdnMatch.ASN, CdnMatch.HOST_SUFFIX)),
    )
    plain_ip = make_ip_record(
        "2606:2800:220:1:248:1893:25c8:1946",
        bgp_prefix="2606:2800:220::/48",
        asn=15133,
        asn_name="Edgecast",
    )
    www = make_host_record(
        "www.example.com",
        category=HostCategory.CORE,
        evidence=(
            make_observed_evidence(
                "https://www.example.com/",
                kind=EvidenceKind.DOCUMENT,
            ),
        ),
        ips=(shared_ip, plain_ip),
    )
    media = make_host_record(
        "cdn.example.com",
        category=HostCategory.MEDIA_CDN,
        evidence=(
            make_observed_evidence(
                "https://cdn.example.com/app.js",
                kind=EvidenceKind.SCRIPT,
                resource_type="script",
                seen_count=2,
            ),
        ),
    )
    tracker = HostRecord(
        hostname="www.google-analytics.com",
        canonical_key="google-analytics.com",
        category=HostCategory.TRACKERS_ADS,
        disposition=ExportDisposition.EXCLUDED_TRACKER,
        evidence=(make_observed_evidence("https://www.google-analytics.com/analytics.js"),),
        matched_rule="google-analytics",
    )
    passive = HostRecord(
        hostname="api.example.com",
        canonical_key="example.com",
        category=HostCategory.THIRD_PARTY,
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        evidence=(
            make_passive_evidence(EvidenceSource.CSP, detail="connect-src https://api.example.com"),
            make_passive_evidence(
                EvidenceSource.CNAME, detail="api.example.com -> edge.example.net"
            ),
        ),
    )
    warnings = (
        ScanWarning(
            code=ScanWarningCode.DOH_FALLBACK_TO_SYSTEM,
            message="DoH failed, system DNS used",
            host="www.example.com",
        ),
        ScanWarning(
            code=ScanWarningCode.SHARED_CDN_DETECTED,
            message="Shared CDN detected",
            host="www.example.com",
            address="93.184.216.34",
        ),
    )
    return make_scan_result(
        hosts=(www, media, tracker, passive),
        warnings=warnings,
        mode=ScanMode.HEADLESS,
    )


def test_terminal_and_html_report_consumer() -> None:
    scan = _report_scan()
    bundle = _consumer_bundle()

    included_hosts = [host for host in scan.hosts if host.disposition is ExportDisposition.INCLUDED]
    trackers = [
        host for host in scan.hosts if host.disposition is ExportDisposition.EXCLUDED_TRACKER
    ]
    passive_candidates = [
        host for host in scan.hosts if host.disposition is ExportDisposition.PASSIVE_CANDIDATE
    ]
    assert [host.hostname for host in included_hosts] == ["www.example.com", "cdn.example.com"]
    assert [host.hostname for host in trackers] == ["www.google-analytics.com"]
    assert trackers[0].category is HostCategory.TRACKERS_ADS
    assert trackers[0].matched_rule == "google-analytics"
    assert {host.hostname for host in passive_candidates} == {"api.example.com"}
    assert {item.source for item in passive_candidates[0].evidence} == {
        EvidenceSource.CSP,
        EvidenceSource.CNAME,
    }
    assert passive_candidates[0].evidence[0].detail is not None

    ips = [ip for host in included_hosts for ip in host.ips]
    assert {ip.address for ip in ips} == {
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    }
    shared = next(ip for ip in ips if ip.is_shared_cdn)
    assert shared.cdn is not None
    assert shared.cdn.provider_id == "cloudflare"
    assert shared.cdn.matched_by == (CdnMatch.ASN, CdnMatch.HOST_SUFFIX)
    assert {ip.asn for ip in ips} == {15133}
    assert all(ip.bgp_prefix is not None for ip in ips)
    assert all(ip.scope is IpScope.PUBLIC for ip in ips)

    assert {warning.code for warning in scan.warnings} == {
        ScanWarningCode.DOH_FALLBACK_TO_SYSTEM,
        ScanWarningCode.SHARED_CDN_DETECTED,
    }
    assert all(
        "?" not in (evidence.url or "") and "#" not in (evidence.url or "")
        for host in scan.hosts
        for evidence in host.evidence
    )

    scan_json = scan.model_dump(mode="json")
    bundle_json = bundle.model_dump(mode="json")
    assert json.loads(json.dumps(scan_json))["hosts"]
    assert json.loads(json.dumps(bundle_json))["removed"][0]["value"] == "old.example.com"
    assert {item["value"] for item in bundle_json["excluded_shared_cdn"]} == {
        "104.16.1.1",
        "104.16.0.0/12",
    }
    assert scan_json["warnings"][0]["code"] == "doh_fallback_to_system"


def test_benchmark_summary_consumer_is_json_ready() -> None:
    scan = make_scan_result(
        hosts=(
            make_host_record("cdn.example.com", ips=()),
            make_host_record(
                "api.example.com",
                disposition=ExportDisposition.PASSIVE_CANDIDATE,
            ),
        )
    )
    completed = BenchmarkSiteResult(
        site_id="example",
        name="Example",
        url="https://example.com/",
        status=BenchmarkSiteStatus.COMPLETED,
        scan=scan,
        pattern_results=(
            make_pattern_result("example.com", ("cdn.example.com",)),
            make_pattern_result("*.example.com", ("cdn.example.com",), required=False),
        ),
    )
    failed = BenchmarkSiteResult(
        site_id="failed",
        name="Failed",
        url="https://failed.example.com/",
        status=BenchmarkSiteStatus.FAILED,
        pattern_results=(make_pattern_result("failed.example.com"),),
        errors=(
            BenchmarkError(
                code=BenchmarkErrorCode.INVALID_IP,
                message="Resolver returned an invalid IP",
                host="failed.example.com",
                address="not-an-ip",
            ),
        ),
    )
    result = BenchmarkResult(
        started_at=FIXED_START,
        finished_at=FIXED_END,
        sites=(completed, failed),
    )

    summary = summarize_benchmark(result)
    payload = json.loads(summary.model_dump_json())

    assert payload["generated_at"] == "2026-01-02T03:04:10Z"
    assert payload["sites_total"] == 2
    assert payload["coverage_percent"] == 50.0
    assert payload["sites"][0]["patterns"][0]["matched_hosts"] == ["cdn.example.com"]
    assert payload["sites"][0]["observed_hosts"] == 1
    assert payload["sites"][1]["errors"][0]["code"] == "invalid_ip"
    assert payload["sites"][1]["errors"][0]["address"] == "not-an-ip"


def test_export_manifest_supports_diff_cursor_and_removed_sidecar() -> None:
    bundle = _consumer_bundle()
    manifest = ExportManifest(
        export_id=EXPORT_ID,
        mode=bundle.mode,
        exporter="plain",
        sites=bundle.sites,
        options=bundle.options,
        previous_export_id=bundle.previous_export_id,
        exported_at=FIXED_GENERATED,
        artifacts=("domains.txt", "cidrs.txt"),
        removed_artifact="routes.removed.txt",
        item_count=len(bundle.items),
        removed_count=len(bundle.removed),
    )

    assert manifest.exporter == "plain"
    assert manifest.sites == bundle.sites == ("example.com",)
    assert manifest.previous_export_id == PREVIOUS_EXPORT_ID
    assert manifest.removed_artifact == "routes.removed.txt"
    assert manifest.item_count == 6
    assert manifest.removed_count == 1
    removed_payload = "\n".join(item.key for item in bundle.removed)
    assert removed_payload == "domain_suffix:old.example.com"
    assert ExportManifest.model_validate_json(manifest.model_dump_json()) == manifest


def test_export_bundle_previous_export_id_type_is_uuid() -> None:
    bundle = _consumer_bundle()
    assert isinstance(bundle.previous_export_id, UUID)
    assert bundle.previous_export_id == PREVIOUS_EXPORT_ID
