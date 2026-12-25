"""Tests for scan, host, DNS and capture contracts."""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import SecretStr, ValidationError

from ip_finder.contracts import (
    CaptureOptions,
    CdnInfo,
    CdnMatch,
    DnsSource,
    DnsTransport,
    Evidence,
    EvidenceKind,
    EvidenceSource,
    ExportDisposition,
    HostCategory,
    HostRecord,
    IpRecord,
    IpScope,
    ProxyConfig,
    ScanMode,
    ScanRequest,
    ScanResult,
    ScanWarning,
    ScanWarningCode,
)
from tests.unit.factories import (
    FIXED_END,
    FIXED_START,
    make_cdn_info,
    make_dns_source,
    make_host_record,
    make_ip_record,
    make_observed_evidence,
    make_passive_evidence,
    make_scan_result,
)


def test_capture_options_defaults() -> None:
    options = CaptureOptions()

    assert options.navigation_timeout_s == 45.0
    assert options.settle_timeout_s == 5.0
    assert options.scroll_steps == 6
    assert options.scroll_pause_s == 0.5
    assert options.max_scan_s == 90.0


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("navigation_timeout_s", 0),
        ("navigation_timeout_s", 601),
        ("settle_timeout_s", -1),
        ("settle_timeout_s", 121),
        ("scroll_steps", -1),
        ("scroll_steps", 101),
        ("scroll_pause_s", -0.1),
        ("scroll_pause_s", 31),
        ("max_scan_s", 0.5),
        ("max_scan_s", 3601),
    ],
)
def test_capture_options_reject_out_of_range_values(field: str, value: float) -> None:
    with pytest.raises(ValidationError):
        CaptureOptions.model_validate({field: value})


def test_proxy_config_stores_credentials_separately_and_masks_password() -> None:
    proxy = ProxyConfig(
        server="socks5://127.0.0.1:1080",
        username="user",
        password=SecretStr("p@ss:word"),
    )

    assert proxy.server == "socks5://127.0.0.1:1080"
    assert proxy.username == "user"
    assert proxy.password is not None
    assert proxy.password.get_secret_value() == "p@ss:word"
    assert "p@ss:word" not in proxy.model_dump_json()
    assert "p@ss:word" not in repr(proxy)
    assert '"password":"**********"' in proxy.model_dump_json()

    username_only = ProxyConfig(server="http://proxy.example.com:8080", username="user")
    assert username_only.password is None

    ipv6_proxy = ProxyConfig(server="socks5://[2001:db8::1]:1080")
    assert ipv6_proxy.server == "socks5://[2001:db8::1]:1080"


def test_proxy_config_requires_username_for_password() -> None:
    with pytest.raises(ValidationError, match="proxy password requires a username"):
        ProxyConfig(server="socks5://127.0.0.1:1080", password=SecretStr("secret"))


@pytest.mark.parametrize(
    ("server", "message"),
    [
        ("", "must not be empty"),
        ("socks5://127.0.0.1", "explicit port"),
        ("ftp://127.0.0.1:21", "scheme must be http, https or socks5"),
        ("socks5://user:pass@127.0.0.1:1080", "credentials via username/password"),
        ("http://Proxy.example.com:8080", "host must be lowercase"),
        ("SOCKS5://127.0.0.1:1080", "scheme must be lowercase"),
        ("socks5://127.0.0.1:1080/path", "must not contain a path"),
        ("http:///proxy", "must not contain a path"),
        ("http://:8080", "must contain a host"),
        ("socks5://127.0.0.1:notaport", "invalid port"),
    ],
)
def test_proxy_config_rejects_invalid_servers(server: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        ProxyConfig(server=server)


def test_scan_request_defaults_and_round_trip() -> None:
    request = ScanRequest(url="https://example.com/")
    assert request.mode.value == "headless"
    assert request.profile_dir is None
    assert request.proxy is None
    assert request.capture == CaptureOptions()

    explicit = ScanRequest(
        url="https://example.com/path",
        mode=ScanMode.INTERACTIVE,
        profile_dir="profiles/example",
        proxy=ProxyConfig(server="http://127.0.0.1:3128"),
        capture=CaptureOptions(scroll_steps=0, settle_timeout_s=0),
    )
    assert explicit.mode.value == "interactive"
    assert explicit.profile_dir == "profiles/example"
    assert explicit.capture.scroll_steps == 0
    assert explicit.capture.settle_timeout_s == 0

    dumped = explicit.model_dump(mode="json")
    assert dumped["mode"] == "interactive"
    assert dumped["proxy"] == {
        "server": "http://127.0.0.1:3128",
        "username": None,
        "password": None,
    }
    assert ScanRequest.model_validate(dumped) == explicit


def test_scan_request_rejects_query_and_blank_profile_dir() -> None:
    with pytest.raises(ValidationError, match="query string or fragment"):
        ScanRequest(url="https://example.com/?q=1")
    with pytest.raises(ValidationError, match="at least 1 character"):
        ScanRequest(url="https://example.com/", profile_dir="")


def test_dns_source_validates_provider_and_serializes_transport() -> None:
    source = DnsSource(transport=DnsTransport.DOH, provider="cloudflare")

    assert source.model_dump(mode="json") == {"transport": "doh", "provider": "cloudflare"}
    with pytest.raises(ValidationError):
        DnsSource(transport=DnsTransport.SYSTEM, provider="Bad Provider")


def test_cdn_info_normalizes_match_reasons() -> None:
    info = CdnInfo(
        provider_id="cloudflare",
        provider_name="Cloudflare",
        matched_by=(CdnMatch.HOST_SUFFIX, CdnMatch.ASN, CdnMatch.HOST_SUFFIX),
    )

    assert info.matched_by == (CdnMatch.ASN, CdnMatch.HOST_SUFFIX)
    with pytest.raises(ValidationError):
        CdnInfo(provider_id="cloudflare", provider_name="Cloudflare", matched_by=())


def test_ip_record_canonicalizes_and_sorts_sources() -> None:
    record = make_ip_record(
        "93.184.216.34",
        sources=(
            make_dns_source(DnsTransport.SYSTEM, "system"),
            make_dns_source(DnsTransport.DOH, "google"),
            make_dns_source(DnsTransport.DOH, "cloudflare"),
            make_dns_source(DnsTransport.DOH, "cloudflare"),
        ),
    )

    assert record.address == "93.184.216.34"
    assert record.version == 4
    assert record.sources == (
        DnsSource(transport=DnsTransport.DOH, provider="cloudflare"),
        DnsSource(transport=DnsTransport.DOH, provider="google"),
        DnsSource(transport=DnsTransport.SYSTEM, provider="system"),
    )

    ipv6 = make_ip_record(
        "2001:0DB8:0000:0000:0000:0000:0000:0001",
        asn=None,
        asn_name=None,
    )
    assert ipv6.address == "2001:db8::1"
    assert ipv6.version == 6


def test_ip_record_validates_consistency() -> None:
    with pytest.raises(ValidationError, match="address family does not match"):
        make_ip_record("93.184.216.34", version=6)

    record = make_ip_record(bgp_prefix="93.184.216.0/24")
    assert record.bgp_prefix == "93.184.216.0/24"

    with pytest.raises(ValidationError, match="BGP prefix must cover"):
        make_ip_record(bgp_prefix="93.184.217.0/24")
    with pytest.raises(ValidationError, match="BGP prefix must include a CIDR prefix length"):
        make_ip_record(bgp_prefix="93.184.216.0")
    with pytest.raises(ValidationError, match="invalid canonical BGP prefix"):
        make_ip_record(bgp_prefix="93.184.216.1/24")
    with pytest.raises(ValidationError, match="asn_name requires asn"):
        make_ip_record(asn=None, asn_name="Orphan ASN")
    with pytest.raises(ValidationError):
        make_ip_record(asn=0)
    with pytest.raises(ValidationError, match="is_public must be true only for public scope"):
        make_ip_record(scope=IpScope.PRIVATE, is_public=True, asn=None, asn_name=None)
    with pytest.raises(ValidationError, match="is_public must be true only for public scope"):
        make_ip_record(scope=IpScope.PUBLIC, is_public=False)

    private_record = make_ip_record(
        "10.0.0.5",
        scope=IpScope.PRIVATE,
        asn=None,
        asn_name=None,
    )
    assert private_record.is_public is False
    assert private_record.scope is IpScope.PRIVATE


def test_ip_record_validates_shared_cdn_flags() -> None:
    cdn = make_cdn_info()
    shared = make_ip_record(cdn=cdn)
    assert shared.is_shared_cdn is True
    assert shared.cdn == cdn

    with pytest.raises(ValidationError, match="shared CDN can only be marked on a public IP"):
        make_ip_record(
            "10.0.0.5",
            scope=IpScope.PRIVATE,
            asn=None,
            asn_name=None,
            cdn=cdn,
        )

    with pytest.raises(ValidationError, match="is_shared_cdn must match presence of cdn"):
        IpRecord(
            address="93.184.216.34",
            version=4,
            sources=(make_dns_source(),),
            is_public=True,
            scope=IpScope.PUBLIC,
            is_shared_cdn=True,
            cdn=None,
        )


def test_evidence_validates_source_and_kind() -> None:
    observed = make_observed_evidence()
    assert observed.source is EvidenceSource.OBSERVED
    assert observed.kind is EvidenceKind.SCRIPT
    assert observed.url == "https://cdn.example.com/app.js"

    with pytest.raises(ValidationError, match="observed evidence requires a sanitized URL"):
        Evidence(source=EvidenceSource.OBSERVED, kind=EvidenceKind.SCRIPT)
    with pytest.raises(ValidationError, match="observed evidence requires an observed"):
        Evidence(
            source=EvidenceSource.OBSERVED,
            kind=EvidenceKind.CSP,
            url="https://cdn.example.com/",
        )
    with pytest.raises(ValidationError, match="passive evidence kind must match"):
        Evidence(source=EvidenceSource.CSP, kind=EvidenceKind.SCRIPT)
    with pytest.raises(ValidationError, match="query string or fragment"):
        Evidence(
            source=EvidenceSource.OBSERVED,
            kind=EvidenceKind.XHR,
            url="https://cdn.example.com/api?token=secret",
        )
    with pytest.raises(ValidationError):
        make_observed_evidence(seen_count=0)

    for source in (EvidenceSource.CSP, EvidenceSource.SAN, EvidenceSource.CNAME):
        evidence = make_passive_evidence(source)
        assert evidence.source is source
        assert evidence.url is None


def test_host_record_validates_canonical_key() -> None:
    same = make_host_record("example.com", canonical_key="example.com")
    assert same.canonical_key == "example.com"

    subdomain = make_host_record("cdn.example.com", canonical_key="example.com")
    assert subdomain.canonical_key == "example.com"

    with pytest.raises(ValidationError, match="canonical_key must equal"):
        make_host_record("cdn.example.com", canonical_key="ample.com")
    with pytest.raises(ValidationError, match="canonical_key must equal"):
        make_host_record("cdn.example.com", canonical_key="other.com")


def test_host_record_validates_disposition_and_evidence() -> None:
    tracker = HostRecord(
        hostname="tracker.example.com",
        canonical_key="example.com",
        category=HostCategory.TRACKERS_ADS,
        disposition=ExportDisposition.EXCLUDED_TRACKER,
        evidence=(make_observed_evidence(url="https://tracker.example.com/t.js"),),
    )
    assert tracker.disposition is ExportDisposition.EXCLUDED_TRACKER

    with pytest.raises(ValidationError, match="trackers_ads and excluded_tracker"):
        make_host_record(category=HostCategory.TRACKERS_ADS)
    with pytest.raises(ValidationError, match="trackers_ads and excluded_tracker"):
        make_host_record(disposition=ExportDisposition.EXCLUDED_TRACKER)
    with pytest.raises(ValidationError, match="included hosts must have at least one observed"):
        make_host_record(evidence=(make_passive_evidence(),))
    with pytest.raises(ValidationError, match="passive candidates must not have observed"):
        make_host_record(
            disposition=ExportDisposition.PASSIVE_CANDIDATE,
            evidence=(make_observed_evidence(), make_passive_evidence()),
        )

    passive = make_host_record(disposition=ExportDisposition.PASSIVE_CANDIDATE)
    assert passive.evidence[0].source is EvidenceSource.CSP


def test_host_record_validates_chain_ips_and_rule_id() -> None:
    with pytest.raises(ValidationError, match="must not contain duplicate hosts"):
        make_host_record(cname_chain=("a.example.com", "a.example.com"))
    with pytest.raises(ValidationError, match="IP records must be unique per host"):
        make_host_record(
            ips=(
                make_ip_record("93.184.216.34"),
                make_ip_record("93.184.216.34", asn=None, asn_name=None),
            )
        )
    with pytest.raises(ValidationError):
        make_host_record(matched_rule="Invalid Rule")

    record = make_host_record(
        cname_chain=("edge.example.com", "origin.example.com"),
        ips=(
            make_ip_record("93.184.216.34"),
            make_ip_record("2001:db8::1", asn=None, asn_name=None),
        ),
        matched_rule="example-rule",
    )
    assert len(record.ips) == 2
    assert record.cname_chain == ("edge.example.com", "origin.example.com")


def test_scan_result_validates_timestamps_and_unique_hosts() -> None:
    with pytest.raises(ValidationError, match="finished_at must not precede started_at"):
        make_scan_result(finished_at=FIXED_START - timedelta(seconds=1))

    host = make_host_record()
    with pytest.raises(ValidationError, match="unique by hostname"):
        make_scan_result(hosts=(host, host))

    no_final = make_scan_result(final_url=None)
    assert no_final.final_url is None


def test_scan_warning_canonicalizes_address() -> None:
    warning = ScanWarning(
        code=ScanWarningCode.SHARED_CDN_DETECTED,
        message="Shared CDN detected",
        host="cdn.example.com",
        address="2001:0DB8::1",
    )

    assert warning.address == "2001:db8::1"
    assert warning.severity.value == "warning"

    with pytest.raises(ValidationError):
        ScanWarning(code=ScanWarningCode.PAGE_ERROR, message="")


def test_complex_scan_result_round_trips_through_json() -> None:
    cdn = make_cdn_info(matched_by=(CdnMatch.ASN, CdnMatch.HOST_SUFFIX))
    core_host = make_host_record(
        "cdn.example.com",
        ips=(
            make_ip_record(
                "93.184.216.34",
                bgp_prefix="93.184.216.0/24",
                cdn=cdn,
            ),
        ),
    )
    tracker = make_host_record(
        "tracker.example.com",
        category=HostCategory.TRACKERS_ADS,
        disposition=ExportDisposition.EXCLUDED_TRACKER,
    )
    passive = make_host_record(
        "api.example.com",
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        evidence=(make_passive_evidence(EvidenceSource.SAN),),
    )
    warning = ScanWarning(
        code=ScanWarningCode.SHARED_CDN_DETECTED,
        message="Shared CDN detected",
        host="cdn.example.com",
        address="93.184.216.34",
    )
    result = make_scan_result(hosts=(core_host, tracker, passive), warnings=(warning,))

    restored = ScanResult.model_validate_json(result.model_dump_json())

    assert restored == result
    assert restored.finished_at == FIXED_END
    assert restored.hosts[0].ips[0].cdn == cdn
