"""Offline orchestration tests for DNS, ASN/BGP, CDN enrichment and caching."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

from ip_finder.contracts import (
    CdnInfo,
    CdnMatch,
    DnsSource,
    DnsTransport,
    Evidence,
    EvidenceSource,
    ExportDisposition,
    HostCategory,
    HostRecord,
    IpScope,
    RulesBundle,
    ScanResult,
    ScanWarning,
    ScanWarningCode,
)
from ip_finder.core import (
    AsnLookupError,
    AsnLookupResult,
    DnsLookupResult,
    DohEndpoint,
    EnrichmentOptions,
    MemoryEnrichmentCache,
    ResolvedAddress,
    asn_cache_key,
    enrich_scan_result,
)
from tests.unit.factories import (
    make_host_record,
    make_passive_evidence,
    make_scan_result,
)

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
DnsOutcome = DnsLookupResult | Exception
AsnOutcome = AsnLookupResult | Exception
AsnHandler = Callable[[str, int], AsnOutcome]
_RECORD_TYPES = {"CNAME": 5, "A": 1, "AAAA": 28, "TXT": 16}


class FakeDnsResolver:
    def __init__(self, outcomes: dict[str, DnsOutcome]) -> None:
        self._outcomes = outcomes
        self.calls: list[str] = []

    async def resolve(self, hostname: str) -> DnsLookupResult:
        self.calls.append(hostname)
        outcome = self._outcomes[hostname]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class FakeAsnClient:
    def __init__(self, handler: AsnHandler) -> None:
        self._handler = handler
        self.calls: list[str] = []

    async def lookup(self, address: str) -> AsnLookupResult:
        self.calls.append(address)
        outcome = self._handler(address, len(self.calls))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class MutableClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current


def _constant_asn(outcome: AsnOutcome) -> AsnHandler:
    def handler(_address: str, _call: int) -> AsnOutcome:
        return outcome

    return handler


def _resolved(
    address: str,
    provider: str = "cloudflare",
    transport: DnsTransport = DnsTransport.DOH,
) -> ResolvedAddress:
    return ResolvedAddress(
        address=address,
        source=DnsSource(transport=transport, provider=provider),
    )


def _dns_result(
    hostname: str,
    addresses: tuple[ResolvedAddress, ...] = (),
    chain: tuple[str, ...] = (),
    warnings: tuple[ScanWarning, ...] = (),
) -> DnsLookupResult:
    return DnsLookupResult(
        hostname=hostname,
        addresses=addresses,
        cname_chain=chain,
        warnings=warnings,
    )


def _host(
    hostname: str,
    *,
    canonical_key: str = "example.com",
    category: HostCategory = HostCategory.CORE,
    disposition: ExportDisposition = ExportDisposition.INCLUDED,
    evidence: tuple[Evidence, ...] | None = None,
    cname_chain: tuple[str, ...] = (),
) -> HostRecord:
    return make_host_record(
        hostname,
        canonical_key=canonical_key,
        category=category,
        disposition=disposition,
        evidence=evidence,
        cname_chain=cname_chain,
    )


def _scan(*hosts: HostRecord, warnings: tuple[ScanWarning, ...] = ()) -> ScanResult:
    return make_scan_result(hosts=hosts, warnings=warnings)


def _asn_result(
    address: str,
    *,
    asn: int = 15133,
    name: str | None = "EDGECAST - Inc.",
    prefix: str | None = "93.184.216.0/24",
) -> AsnLookupResult:
    return AsnLookupResult(
        address=address,
        asn=asn,
        asn_name=name,
        bgp_prefix=prefix,
    )


def _json_answer(name: str, record_type: str, data: str) -> dict[str, object]:
    return {
        "name": name,
        "type": _RECORD_TYPES[record_type],
        "TTL": 300,
        "data": data,
    }


def _json_ok(*answers: dict[str, object]) -> httpx.Response:
    return httpx.Response(200, json={"Status": 0, "Answer": list(answers)})


@pytest.mark.asyncio
async def test_enrich_scan_result_populates_ips_asn_bgp_and_shared_cdn_warning(
    bundled_rules: RulesBundle,
) -> None:
    input_host = _host("www.example.com")
    input_scan = _scan(input_host)
    dns = FakeDnsResolver(
        {
            "www.example.com": _dns_result(
                "www.example.com",
                addresses=(
                    _resolved("2606:2800:220:1:248:1893:25c8:1946"),
                    _resolved("93.184.216.34", "cloudflare"),
                    _resolved("93.184.216.34", "google"),
                ),
                chain=("edge.cdn.cloudflare.net",),
            )
        }
    )

    def asn_handler(address: str, _call: int) -> AsnOutcome:
        if address == "93.184.216.34":
            return _asn_result(address, prefix="93.184.216.0/24")
        assert address == "2606:2800:220:1:248:1893:25c8:1946"
        return _asn_result(address, prefix="2606:2800:220::/48")

    asn = FakeAsnClient(asn_handler)

    enriched = await enrich_scan_result(
        input_scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )

    assert enriched is not input_scan
    assert enriched.schema_version == input_scan.schema_version
    assert enriched.scan_id == input_scan.scan_id
    assert enriched.site_key == input_scan.site_key
    assert enriched.requested_url == input_scan.requested_url
    assert enriched.final_url == input_scan.final_url
    assert enriched.mode == input_scan.mode
    assert enriched.started_at == input_scan.started_at
    assert enriched.finished_at == input_scan.finished_at
    assert enriched.engine_version == input_scan.engine_version
    assert enriched.ruleset_version == input_scan.ruleset_version
    assert len(enriched.hosts) == 1

    host = enriched.hosts[0]
    assert host.hostname == "www.example.com"
    assert host.cname_chain == ("edge.cdn.cloudflare.net",)
    assert host.evidence == input_host.evidence
    assert [record.address for record in host.ips] == [
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    ]

    ipv4, ipv6 = host.ips
    assert ipv4.version == 4
    assert ipv4.sources == (
        DnsSource(transport=DnsTransport.DOH, provider="cloudflare"),
        DnsSource(transport=DnsTransport.DOH, provider="google"),
    )
    assert ipv4.asn == 15133
    assert ipv4.asn_name == "EDGECAST - Inc."
    assert ipv4.bgp_prefix == "93.184.216.0/24"
    assert ipv4.is_public is True
    assert ipv4.scope is IpScope.PUBLIC
    expected_cdn = CdnInfo(
        provider_id="cloudflare",
        provider_name="Cloudflare",
        matched_by=(CdnMatch.CNAME_SUFFIX,),
    )
    assert ipv4.is_shared_cdn is True
    assert ipv4.cdn == expected_cdn

    assert ipv6.version == 6
    assert ipv6.sources == (DnsSource(transport=DnsTransport.DOH, provider="cloudflare"),)
    assert ipv6.asn == 15133
    assert ipv6.asn_name == "EDGECAST - Inc."
    assert ipv6.bgp_prefix == "2606:2800:220::/48"
    assert ipv6.is_public is True
    assert ipv6.scope is IpScope.PUBLIC
    assert ipv6.is_shared_cdn is True
    assert ipv6.cdn == expected_cdn

    assert [warning.code for warning in enriched.warnings] == [
        ScanWarningCode.SHARED_CDN_DETECTED,
        ScanWarningCode.SHARED_CDN_DETECTED,
    ]
    assert [warning.address for warning in enriched.warnings] == [
        "2606:2800:220:1:248:1893:25c8:1946",
        "93.184.216.34",
    ]
    assert all(warning.host == "www.example.com" for warning in enriched.warnings)
    assert all("Cloudflare" in warning.message for warning in enriched.warnings)
    assert asn.calls == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
    assert input_host.ips == ()
    assert input_host.cname_chain == ()
    assert input_host.evidence == host.evidence
    assert input_scan.warnings == ()


@pytest.mark.asyncio
async def test_enrich_scan_result_supports_ipv6_only_hosts(
    bundled_rules: RulesBundle,
) -> None:
    input_host = _host("ipv6only.example.com")
    input_scan = _scan(input_host)
    ipv6_address = "2606:2800:220:1:248:1893:25c8:1946"
    dns = FakeDnsResolver(
        {
            "ipv6only.example.com": _dns_result(
                "ipv6only.example.com",
                addresses=(_resolved(ipv6_address),),
            )
        }
    )

    def asn_handler(address: str, _call: int) -> AsnOutcome:
        assert address == ipv6_address
        return _asn_result(address, asn=64500, name="Example IPv6", prefix="2606:2800:220::/48")

    asn = FakeAsnClient(asn_handler)

    enriched = await enrich_scan_result(
        input_scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )

    host = enriched.hosts[0]
    assert [record.address for record in host.ips] == [ipv6_address]
    record = host.ips[0]
    assert record.version == 6
    assert record.asn == 64500
    assert record.asn_name == "Example IPv6"
    assert record.bgp_prefix == "2606:2800:220::/48"
    assert record.is_public is True
    assert record.scope is IpScope.PUBLIC
    assert enriched.warnings == ()


@pytest.mark.asyncio
async def test_enrich_scan_result_skips_passive_only_hosts_by_default(
    bundled_rules: RulesBundle,
) -> None:
    assert EnrichmentOptions().enrich_passive is False

    active = _host("www.example.com")
    active_tracker = _host(
        "tracker.example.com",
        category=HostCategory.TRACKERS_ADS,
        disposition=ExportDisposition.EXCLUDED_TRACKER,
    )
    passive_csp = _host(
        "api.example.com",
        category=HostCategory.THIRD_PARTY,
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        evidence=(
            make_passive_evidence(
                EvidenceSource.CSP,
                detail="connect-src https://api.example.com",
            ),
        ),
    )
    passive_san = _host(
        "san.example.com",
        category=HostCategory.THIRD_PARTY,
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        evidence=(
            make_passive_evidence(
                EvidenceSource.SAN,
                detail="certificate SAN san.example.com",
            ),
        ),
    )
    input_scan = _scan(active, passive_csp, active_tracker, passive_san)
    dns = FakeDnsResolver(
        {
            "www.example.com": _dns_result(
                "www.example.com",
                addresses=(_resolved("93.184.216.34"),),
            ),
            "tracker.example.com": _dns_result(
                "tracker.example.com",
                addresses=(_resolved("93.184.216.35"),),
            ),
            "api.example.com": _dns_result(
                "api.example.com",
                addresses=(_resolved("93.184.216.36"),),
            ),
            "san.example.com": _dns_result(
                "san.example.com",
                addresses=(_resolved("93.184.216.37"),),
            ),
        }
    )
    asn = FakeAsnClient(lambda address, _call: _asn_result(address, prefix="93.184.216.0/24"))

    enriched = await enrich_scan_result(
        input_scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )

    assert dns.calls == ["www.example.com", "tracker.example.com"]
    assert asn.calls == ["93.184.216.34", "93.184.216.35"]
    assert [record.address for record in enriched.hosts[0].ips] == ["93.184.216.34"]
    assert [record.address for record in enriched.hosts[2].ips] == ["93.184.216.35"]
    assert enriched.hosts[1] == passive_csp
    assert enriched.hosts[3] == passive_san
    assert all(host.cname_chain == () for host in enriched.hosts)
    assert enriched.warnings == ()
    assert input_scan.hosts == (active, passive_csp, active_tracker, passive_san)


@pytest.mark.asyncio
async def test_passive_candidate_gets_cname_provenance_without_becoming_observed(
    bundled_rules: RulesBundle,
) -> None:
    csp_evidence = make_passive_evidence(
        EvidenceSource.CSP,
        detail="connect-src https://api.example.com",
    )
    input_host = _host(
        "api.example.com",
        category=HostCategory.THIRD_PARTY,
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        evidence=(csp_evidence,),
    )
    input_scan = _scan(input_host)
    dns = FakeDnsResolver(
        {
            "api.example.com": _dns_result(
                "api.example.com",
                addresses=(_resolved("93.184.216.34"),),
                chain=(
                    "EDGE.Example.NET.",
                    "edge.example.net",
                    "bad target",
                    "api.cdn.example.org",
                ),
            )
        }
    )
    asn = FakeAsnClient(
        _constant_asn(
            _asn_result(
                "93.184.216.34",
                asn=64500,
                name="Example Network",
            )
        )
    )

    options = EnrichmentOptions(enrich_passive=True)
    enriched = await enrich_scan_result(
        input_scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
        options=options,
    )
    host = enriched.hosts[0]

    assert dns.calls == ["api.example.com"]
    assert asn.calls == ["93.184.216.34"]
    assert [record.address for record in host.ips] == ["93.184.216.34"]
    assert host.cname_chain == ("edge.example.net", "api.cdn.example.org")
    assert host.category is HostCategory.THIRD_PARTY
    assert host.disposition is ExportDisposition.PASSIVE_CANDIDATE
    assert len(host.evidence) == 2
    assert host.evidence[0] == csp_evidence
    provenance = host.evidence[1]
    assert provenance.source is EvidenceSource.CNAME
    assert provenance.kind.value == "cname"
    assert provenance.detail == "DNS CNAME chain: edge.example.net -> api.cdn.example.org"
    assert all(item.source is not EvidenceSource.OBSERVED for item in host.evidence)
    assert enriched.warnings == ()
    assert input_host.evidence == (csp_evidence,)

    repeated = await enrich_scan_result(
        enriched,
        rules=bundled_rules,
        dns_resolver=FakeDnsResolver(
            {
                "api.example.com": _dns_result(
                    "api.example.com",
                    addresses=(_resolved("93.184.216.34"),),
                    chain=("edge.example.net", "api.cdn.example.org"),
                )
            }
        ),
        asn_resolver=FakeAsnClient(
            _constant_asn(
                _asn_result(
                    "93.184.216.34",
                    asn=64500,
                    name="Example Network",
                )
            )
        ),
        options=options,
    )
    assert repeated.hosts[0].evidence == host.evidence


@pytest.mark.asyncio
async def test_non_public_and_fake_ips_stay_in_snapshot_with_warnings_and_skip_asn(
    bundled_rules: RulesBundle,
) -> None:
    expected_scopes = {
        "0.0.0.0": IpScope.UNSPECIFIED,
        "10.0.0.1": IpScope.PRIVATE,
        "100.64.0.1": IpScope.CGNAT,
        "127.0.0.1": IpScope.LOOPBACK,
        "169.254.169.254": IpScope.LINK_LOCAL,
        "192.0.2.1": IpScope.DOCUMENTATION,
        "198.18.0.1": IpScope.BENCHMARKING,
        "224.0.0.1": IpScope.MULTICAST,
        "240.0.0.1": IpScope.RESERVED,
        "::1": IpScope.LOOPBACK,
    }
    raw_entries = [
        ("10.0.0.1", "alpha"),
        ("::ffff:10.0.0.1", "beta"),
        ("198.18.0.1", "alpha"),
        ("100.64.0.1", "alpha"),
        ("127.0.0.1", "alpha"),
        ("169.254.169.254", "alpha"),
        ("224.0.0.1", "alpha"),
        ("192.0.2.1", "alpha"),
        ("240.0.0.1", "alpha"),
        ("0.0.0.0", "alpha"),
        ("::1", "alpha"),
    ]
    dns = FakeDnsResolver(
        {
            "mixed.example.com": _dns_result(
                "mixed.example.com",
                addresses=tuple(_resolved(address, provider) for address, provider in raw_entries),
            )
        }
    )

    def unexpected_handler(address: str, _call: int) -> AsnOutcome:
        raise AssertionError(f"ASN lookup must not run for non-public IP {address}")

    asn = FakeAsnClient(unexpected_handler)
    input_scan = _scan(_host("mixed.example.com"))

    enriched = await enrich_scan_result(
        input_scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )
    host = enriched.hosts[0]

    expected_addresses = [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "192.0.2.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
    ]
    assert [record.address for record in host.ips] == expected_addresses
    for record in host.ips:
        assert record.scope is expected_scopes[record.address]
        assert record.is_public is False
        assert record.asn is None
        assert record.asn_name is None
        assert record.bgp_prefix is None
        assert record.is_shared_cdn is False
        assert record.cdn is None

    private_record = host.ips[1]
    assert private_record.address == "10.0.0.1"
    assert private_record.sources == (
        DnsSource(transport=DnsTransport.DOH, provider="alpha"),
        DnsSource(transport=DnsTransport.DOH, provider="beta"),
    )
    assert [record.address for record in host.ips].count("10.0.0.1") == 1

    assert [warning.code for warning in enriched.warnings] == [ScanWarningCode.NON_PUBLIC_IP] * len(
        expected_addresses
    )
    assert [warning.address for warning in enriched.warnings] == sorted(expected_addresses)
    for warning in enriched.warnings:
        assert warning.host == "mixed.example.com"
        assert warning.address is not None
        assert f"({expected_scopes[warning.address].value})" in warning.message
    assert asn.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome",
    [
        AsnLookupError("asn source failed"),
        RuntimeError("unexpected ASN failure"),
        AsnLookupResult(address="93.184.216.34", asn=None),
    ],
)
async def test_asn_failure_keeps_public_ip_and_emits_typed_warning(
    bundled_rules: RulesBundle,
    outcome: AsnOutcome,
) -> None:
    input_scan = _scan(_host("failure.example.com"))
    dns = FakeDnsResolver(
        {
            "failure.example.com": _dns_result(
                "failure.example.com",
                addresses=(_resolved("93.184.216.34"),),
            )
        }
    )
    asn = FakeAsnClient(_constant_asn(outcome))

    enriched = await enrich_scan_result(
        input_scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )
    record = enriched.hosts[0].ips[0]

    assert record.address == "93.184.216.34"
    assert record.is_public is True
    assert record.scope is IpScope.PUBLIC
    assert record.asn is None
    assert record.asn_name is None
    assert record.bgp_prefix is None
    assert record.is_shared_cdn is False
    assert record.cdn is None
    assert [(warning.code, warning.host, warning.address) for warning in enriched.warnings] == [
        (
            ScanWarningCode.ASN_LOOKUP_FAILED,
            "failure.example.com",
            "93.184.216.34",
        )
    ]
    assert asn.calls == ["93.184.216.34"]


@pytest.mark.asyncio
async def test_bgp_prefix_unavailable_warns_while_valid_prefix_is_canonicalized(
    bundled_rules: RulesBundle,
) -> None:
    outcomes = {
        "93.184.216.34": _asn_result("93.184.216.34", prefix=None),
        "93.184.216.35": _asn_result(
            "93.184.216.35",
            prefix="2606:4700:4700::/48",
        ),
        "93.184.216.36": _asn_result("93.184.216.36", prefix="10.0.0.0/8"),
        "93.184.216.37": _asn_result("93.184.216.37", prefix="93.184.216.37/24"),
        "93.184.216.38": _asn_result(
            "93.184.216.38",
            name="  Whitespace Name  ",
            prefix="93.184.216.0/24",
        ),
    }

    def handler(address: str, _call: int) -> AsnOutcome:
        return outcomes[address]

    addresses = tuple(_resolved(address) for address in outcomes)
    dns = FakeDnsResolver(
        {
            "bgp.example.com": _dns_result(
                "bgp.example.com",
                addresses=addresses,
            )
        }
    )
    asn = FakeAsnClient(handler)
    input_scan = _scan(_host("bgp.example.com"))

    enriched = await enrich_scan_result(
        input_scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )
    records = {record.address: record for record in enriched.hosts[0].ips}

    for address in ("93.184.216.34", "93.184.216.35", "93.184.216.36"):
        assert records[address].asn == 15133
        assert records[address].asn_name == "EDGECAST - Inc."
        assert records[address].bgp_prefix is None
    assert records["93.184.216.37"].bgp_prefix == "93.184.216.0/24"
    assert records["93.184.216.38"].bgp_prefix == "93.184.216.0/24"
    assert records["93.184.216.38"].asn_name == "Whitespace Name"

    assert [(warning.code, warning.address) for warning in enriched.warnings] == [
        (ScanWarningCode.BGP_PREFIX_UNAVAILABLE, "93.184.216.34"),
        (ScanWarningCode.BGP_PREFIX_UNAVAILABLE, "93.184.216.35"),
        (ScanWarningCode.BGP_PREFIX_UNAVAILABLE, "93.184.216.36"),
    ]


@pytest.mark.asyncio
async def test_shared_cdn_can_match_by_asn_or_host_suffix_and_keeps_ip_in_snapshot(
    bundled_rules: RulesBundle,
) -> None:
    hosts = (
        _host("assets.example.com"),
        _host(
            "rr1---sn.googlevideo.com",
            canonical_key="googlevideo.com",
            category=HostCategory.THIRD_PARTY,
        ),
    )
    dns = FakeDnsResolver(
        {
            "assets.example.com": _dns_result(
                "assets.example.com",
                addresses=(_resolved("93.184.216.34"),),
            ),
            "rr1---sn.googlevideo.com": _dns_result(
                "rr1---sn.googlevideo.com",
                addresses=(_resolved("8.8.8.8"),),
            ),
        }
    )

    def handler(address: str, _call: int) -> AsnOutcome:
        if address == "93.184.216.34":
            return _asn_result(
                address,
                asn=13335,
                name="CLOUDFLARENET - Cloudflare, Inc.",
                prefix="93.184.216.0/24",
            )
        assert address == "8.8.8.8"
        return _asn_result(
            address,
            asn=64500,
            name="Example Network",
            prefix="8.8.8.0/24",
        )

    asn = FakeAsnClient(handler)

    enriched = await enrich_scan_result(
        _scan(*hosts),
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )

    asn_host, suffix_host = enriched.hosts
    asn_ip = asn_host.ips[0]
    suffix_ip = suffix_host.ips[0]
    assert asn_ip.address == "93.184.216.34"
    assert asn_ip.is_public is True
    assert asn_ip.is_shared_cdn is True
    assert asn_ip.cdn == CdnInfo(
        provider_id="cloudflare",
        provider_name="Cloudflare",
        matched_by=(CdnMatch.ASN,),
    )
    assert suffix_ip.address == "8.8.8.8"
    assert suffix_ip.asn == 64500
    assert suffix_ip.is_shared_cdn is True
    assert suffix_ip.cdn == CdnInfo(
        provider_id="google",
        provider_name="Google Global Cache",
        matched_by=(CdnMatch.HOST_SUFFIX,),
    )

    assert [(warning.host, warning.address) for warning in enriched.warnings] == [
        ("assets.example.com", "93.184.216.34"),
        ("rr1---sn.googlevideo.com", "8.8.8.8"),
    ]
    assert all(warning.code is ScanWarningCode.SHARED_CDN_DETECTED for warning in enriched.warnings)
    assert "Cloudflare" in enriched.warnings[0].message
    assert "Google Global Cache" in enriched.warnings[1].message


@pytest.mark.asyncio
async def test_enrichment_uses_and_overrides_preexisting_cname_chain(
    bundled_rules: RulesBundle,
) -> None:
    keep_host = _host(
        "keep.example.com",
        cname_chain=("existing.cdn.cloudflare.net",),
    )
    replace_host = _host(
        "replace.example.com",
        cname_chain=("stale.example.net",),
    )
    dns = FakeDnsResolver(
        {
            "keep.example.com": _dns_result(
                "keep.example.com",
                addresses=(_resolved("93.184.216.34"),),
            ),
            "replace.example.com": _dns_result(
                "replace.example.com",
                addresses=(_resolved("93.184.216.35"),),
                chain=("fresh.akamaiedge.net",),
            ),
        }
    )
    asn = FakeAsnClient(
        _constant_asn(
            _asn_result(
                "93.184.216.34",
                asn=64500,
                name="Example Network",
                prefix="93.184.216.0/24",
            )
        )
    )

    enriched = await enrich_scan_result(
        _scan(keep_host, replace_host),
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )

    kept, replaced = enriched.hosts
    assert kept.cname_chain == ("existing.cdn.cloudflare.net",)
    assert replaced.cname_chain == ("fresh.akamaiedge.net",)
    assert kept.ips[0].cdn is not None
    assert kept.ips[0].cdn.provider_id == "cloudflare"
    assert replaced.ips[0].cdn is not None
    assert replaced.ips[0].cdn.provider_id == "akamai"


@pytest.mark.asyncio
async def test_success_asn_cache_is_shared_across_hosts_and_expires_after_ttl(
    bundled_rules: RulesBundle,
) -> None:
    scan = _scan(_host("a.example.com"), _host("b.example.com"))
    dns = FakeDnsResolver(
        {
            "a.example.com": _dns_result(
                "a.example.com",
                addresses=(_resolved("93.184.216.34"),),
            ),
            "b.example.com": _dns_result(
                "b.example.com",
                addresses=(_resolved("93.184.216.34"),),
            ),
        }
    )
    success = _asn_result("93.184.216.34")
    asn = FakeAsnClient(_constant_asn(success))
    cache = MemoryEnrichmentCache()
    clock = MutableClock(NOW)

    first = await enrich_scan_result(
        scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
        asn_cache=cache,
        now=clock,
    )
    assert asn.calls == ["93.184.216.34"]
    assert [host.ips[0].asn for host in first.hosts] == [15133, 15133]
    assert first.warnings == ()

    clock.current = NOW + timedelta(days=29, hours=23)
    second = await enrich_scan_result(
        scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
        asn_cache=cache,
        now=clock,
    )
    assert asn.calls == ["93.184.216.34"]
    assert [host.ips[0].asn for host in second.hosts] == [15133, 15133]

    clock.current = NOW + timedelta(days=30)
    third = await enrich_scan_result(
        scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
        asn_cache=cache,
        now=clock,
    )
    assert asn.calls == ["93.184.216.34", "93.184.216.34"]
    assert [host.ips[0].asn for host in third.hosts] == [15133, 15133]


@pytest.mark.asyncio
async def test_error_asn_cache_is_shared_and_retried_after_error_ttl(
    bundled_rules: RulesBundle,
) -> None:
    scan = _scan(_host("a.example.com"), _host("b.example.com"))
    dns = FakeDnsResolver(
        {
            "a.example.com": _dns_result(
                "a.example.com",
                addresses=(_resolved("93.184.216.34"),),
            ),
            "b.example.com": _dns_result(
                "b.example.com",
                addresses=(_resolved("93.184.216.34"),),
            ),
        }
    )
    asn = FakeAsnClient(_constant_asn(AsnLookupError("asn down")))
    cache = MemoryEnrichmentCache()
    clock = MutableClock(NOW)

    first = await enrich_scan_result(
        scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
        asn_cache=cache,
        now=clock,
    )
    assert asn.calls == ["93.184.216.34"]
    assert [host.ips[0].asn for host in first.hosts] == [None, None]
    assert [(warning.host, warning.code) for warning in first.warnings] == [
        ("a.example.com", ScanWarningCode.ASN_LOOKUP_FAILED),
        ("b.example.com", ScanWarningCode.ASN_LOOKUP_FAILED),
    ]
    key = asn_cache_key("93.184.216.34")
    error_entry = cache.get(key, now=NOW)
    assert error_entry is not None
    assert error_entry.is_error is True
    assert error_entry.asn is None
    assert error_entry.asn_name is None
    assert error_entry.bgp_prefix is None
    assert error_entry.expires_at == NOW + timedelta(hours=1)

    clock.current = NOW + timedelta(minutes=59)
    second = await enrich_scan_result(
        scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
        asn_cache=cache,
        now=clock,
    )
    assert asn.calls == ["93.184.216.34"]
    assert [warning.code for warning in second.warnings] == [
        ScanWarningCode.ASN_LOOKUP_FAILED,
        ScanWarningCode.ASN_LOOKUP_FAILED,
    ]

    clock.current = NOW + timedelta(hours=1)
    third = await enrich_scan_result(
        scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
        asn_cache=cache,
        now=clock,
    )
    assert asn.calls == ["93.184.216.34", "93.184.216.34"]
    assert [warning.code for warning in third.warnings] == [
        ScanWarningCode.ASN_LOOKUP_FAILED,
        ScanWarningCode.ASN_LOOKUP_FAILED,
    ]


@pytest.mark.asyncio
async def test_dns_failures_do_not_abort_scan_and_warnings_are_merged_deterministically(
    bundled_rules: RulesBundle,
) -> None:
    empty_warning = ScanWarning(
        code=ScanWarningCode.DOH_LOOKUP_FAILED,
        message="empty DNS answer",
        host="empty.example.com",
    )
    capture_warning = ScanWarning(
        code=ScanWarningCode.CAPTURE_TIMEOUT,
        message="capture timed out",
        host="good.example.com",
    )
    hosts = (
        _host("broken.example.com"),
        _host("empty.example.com"),
        _host("good.example.com"),
    )
    scan = _scan(*hosts, warnings=(capture_warning, empty_warning))
    dns = FakeDnsResolver(
        {
            "broken.example.com": RuntimeError("resolver crashed"),
            "empty.example.com": _dns_result("empty.example.com", warnings=(empty_warning,)),
            "good.example.com": _dns_result(
                "good.example.com",
                addresses=(_resolved("8.8.8.8"),),
            ),
        }
    )
    asn = FakeAsnClient(
        _constant_asn(
            _asn_result(
                "8.8.8.8",
                asn=64500,
                name="Example Network",
                prefix="8.8.8.0/24",
            )
        )
    )

    enriched = await enrich_scan_result(
        scan,
        rules=bundled_rules,
        dns_resolver=dns,
        asn_resolver=asn,
    )

    assert [host.hostname for host in enriched.hosts] == [
        "broken.example.com",
        "empty.example.com",
        "good.example.com",
    ]
    broken, empty, good = enriched.hosts
    assert broken.ips == ()
    assert empty.ips == ()
    assert len(good.ips) == 1
    assert good.ips[0].address == "8.8.8.8"
    assert good.ips[0].asn == 64500
    assert good.ips[0].bgp_prefix == "8.8.8.0/24"

    assert [(warning.host, warning.code) for warning in enriched.warnings] == [
        ("broken.example.com", ScanWarningCode.DOH_LOOKUP_FAILED),
        ("empty.example.com", ScanWarningCode.DOH_LOOKUP_FAILED),
        ("good.example.com", ScanWarningCode.CAPTURE_TIMEOUT),
    ]
    assert [warning.message for warning in enriched.warnings] == [
        "DNS resolution failed",
        "empty DNS answer",
        "capture timed out",
    ]
    assert dns.calls == [
        "broken.example.com",
        "empty.example.com",
        "good.example.com",
    ]
    assert asn.calls == ["8.8.8.8"]
    assert scan.warnings == (capture_warning, empty_warning)


@pytest.mark.asyncio
async def test_enrichment_wires_default_doh_and_team_cymru_clients(
    bundled_rules: RulesBundle,
) -> None:
    endpoint = DohEndpoint("test-doh", "https://doh.test/dns-query", "json")
    options = EnrichmentOptions(
        doh_endpoints=(endpoint,),
        ripestat_url="https://ripestat.test/prefix-overview",
        dns_timeout_s=1.5,
        asn_timeout_s=1.5,
        system_fallback=False,
    )
    observed: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.params.get("name", "")
        qtype = request.url.params.get("type", "")
        observed.append((name, qtype))
        if (name, qtype) == ("site.example.com", "CNAME"):
            return _json_ok()
        if (name, qtype) == ("site.example.com", "A"):
            return _json_ok(_json_answer(name, qtype, "93.184.216.34"))
        if (name, qtype) == ("site.example.com", "AAAA"):
            return _json_ok()
        if (name, qtype) == ("34.216.184.93.origin.asn.cymru.com", "TXT"):
            return _json_ok(
                _json_answer(
                    name,
                    qtype,
                    '"15133 | 93.184.216.0/24 | US | arin | 2013-03-11"',
                )
            )
        if (name, qtype) == ("AS15133.asn.cymru.com", "TXT"):
            return _json_ok(
                _json_answer(
                    name,
                    qtype,
                    '"15133 | US | arin | 2000-03-30 | EDGECAST - Inc."',
                )
            )
        raise AssertionError(f"unexpected DoH query: {name} {qtype}")

    scan = _scan(_host("site.example.com"))
    async with httpx.AsyncClient() as client:
        with respx.mock(assert_all_called=False) as router:
            route = router.get(endpoint.url).mock(side_effect=handler)
            enriched = await enrich_scan_result(
                scan,
                rules=bundled_rules,
                options=options,
                http_client=client,
            )

    assert route.call_count == 5
    assert observed == [
        ("site.example.com", "CNAME"),
        ("site.example.com", "A"),
        ("site.example.com", "AAAA"),
        ("34.216.184.93.origin.asn.cymru.com", "TXT"),
        ("AS15133.asn.cymru.com", "TXT"),
    ]
    record = enriched.hosts[0].ips[0]
    assert record.address == "93.184.216.34"
    assert record.sources == (DnsSource(transport=DnsTransport.DOH, provider="test-doh"),)
    assert record.asn == 15133
    assert record.asn_name == "EDGECAST - Inc."
    assert record.bgp_prefix == "93.184.216.0/24"
    assert record.is_public is True
    assert enriched.warnings == ()


@pytest.mark.asyncio
async def test_enrichment_falls_back_to_ripestat_when_team_cymru_fails(
    bundled_rules: RulesBundle,
) -> None:
    endpoint = DohEndpoint("test-doh", "https://doh.test/dns-query", "json")
    ripestat_url = "https://ripestat.test/prefix-overview"
    options = EnrichmentOptions(
        doh_endpoints=(endpoint,),
        ripestat_url=ripestat_url,
        dns_timeout_s=1.5,
        asn_timeout_s=1.5,
        system_fallback=False,
    )
    observed: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.params.get("name", "")
        qtype = request.url.params.get("type", "")
        observed.append((name, qtype))
        if (name, qtype) == ("site.example.com", "CNAME"):
            return _json_ok()
        if (name, qtype) == ("site.example.com", "A"):
            return _json_ok(_json_answer(name, qtype, "93.184.216.34"))
        if (name, qtype) == ("site.example.com", "AAAA"):
            return _json_ok()
        if (name, qtype) == ("34.216.184.93.origin.asn.cymru.com", "TXT"):
            return _json_ok()
        return httpx.Response(500)

    scan = _scan(_host("site.example.com"))
    async with httpx.AsyncClient() as client:
        with respx.mock(assert_all_called=False) as router:
            doh_route = router.get(endpoint.url).mock(side_effect=handler)
            ripestat_route = router.get(ripestat_url).mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "status": "ok",
                        "data": {
                            "prefix": "93.184.216.0/24",
                            "asns": [
                                {
                                    "asn": "15133",
                                    "holder": "RIPEstat Holder",
                                }
                            ],
                        },
                    },
                )
            )
            enriched = await enrich_scan_result(
                scan,
                rules=bundled_rules,
                options=options,
                http_client=client,
            )

    assert doh_route.call_count == 4
    assert ripestat_route.call_count == 1
    assert ripestat_route.calls[0].request.url.params["resource"] == "93.184.216.34"
    assert ("AS15133.asn.cymru.com", "TXT") not in observed
    record = enriched.hosts[0].ips[0]
    assert record.asn == 15133
    assert record.asn_name == "RIPEstat Holder"
    assert record.bgp_prefix == "93.184.216.0/24"
    assert enriched.warnings == ()
