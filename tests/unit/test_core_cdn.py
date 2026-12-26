"""Offline tests for deterministic shared-CDN matching against rulesets."""

from __future__ import annotations

import pytest

from ip_finder.contracts import (
    CdnInfo,
    CdnMatch,
    CdnProviderRule,
    CdnRules,
    RulesBundle,
)
from ip_finder.core import match_shared_cdn


def _rules(*providers: CdnProviderRule) -> CdnRules:
    return CdnRules(version="test-cdn", providers=providers)


def test_matches_shared_cdn_by_asn() -> None:
    rules = _rules(CdnProviderRule(id="cloudflare", name="Cloudflare", asns=(13335,)))

    info = match_shared_cdn("www.example.com", asn=13335, cdn_rules=rules)

    assert info == CdnInfo(
        provider_id="cloudflare",
        provider_name="Cloudflare",
        matched_by=(CdnMatch.ASN,),
    )
    assert match_shared_cdn("www.example.com", asn=13336, cdn_rules=rules) is None
    assert match_shared_cdn("www.example.com", asn=None, cdn_rules=rules) is None


def test_matches_shared_cdn_by_cname_suffix_on_label_boundaries() -> None:
    rules = _rules(
        CdnProviderRule(
            id="cloudflare",
            name="Cloudflare",
            cname_suffixes=("cdn.cloudflare.net",),
        )
    )

    info = match_shared_cdn(
        "www.example.com",
        asn=None,
        cname_chain=("edge.cdn.cloudflare.net",),
        cdn_rules=rules,
    )
    exact = match_shared_cdn(
        "www.example.com",
        asn=None,
        cname_chain=("cdn.cloudflare.net",),
        cdn_rules=rules,
    )

    expected = CdnInfo(
        provider_id="cloudflare",
        provider_name="Cloudflare",
        matched_by=(CdnMatch.CNAME_SUFFIX,),
    )
    assert info == expected
    assert exact == expected
    assert (
        match_shared_cdn(
            "www.example.com",
            asn=None,
            cname_chain=("evilcdn.cloudflare.net",),
            cdn_rules=rules,
        )
        is None
    )
    assert (
        match_shared_cdn(
            "www.example.com",
            asn=None,
            cname_chain=("cdn.cloudflare.net.evil.com",),
            cdn_rules=rules,
        )
        is None
    )


def test_matches_shared_cdn_by_host_suffix_on_label_boundaries() -> None:
    rules = _rules(
        CdnProviderRule(
            id="google",
            name="Google Global Cache",
            host_suffixes=("googlevideo.com", "ytimg.com"),
        )
    )

    expected = CdnInfo(
        provider_id="google",
        provider_name="Google Global Cache",
        matched_by=(CdnMatch.HOST_SUFFIX,),
    )
    assert (
        match_shared_cdn(
            "rr1---sn.googlevideo.com",
            asn=None,
            cdn_rules=rules,
        )
        == expected
    )
    assert match_shared_cdn("ytimg.com", asn=None, cdn_rules=rules) == expected
    assert match_shared_cdn("notgooglevideo.com", asn=None, cdn_rules=rules) is None
    assert match_shared_cdn("googlevideo.com.evil.com", asn=None, cdn_rules=rules) is None


def test_normalizes_hostname_and_cname_targets_and_skips_invalid_targets() -> None:
    rules = _rules(
        CdnProviderRule(
            id="cloudflare",
            name="Cloudflare",
            cname_suffixes=("cdn.cloudflare.net",),
        ),
        CdnProviderRule(
            id="google",
            name="Google Global Cache",
            host_suffixes=("googlevideo.com",),
        ),
    )

    cname_match = match_shared_cdn(
        "WWW.Example.COM.",
        asn=None,
        cname_chain=("bad target", "EDGE.CDN.Cloudflare.NET.", "edge.cdn.cloudflare.net"),
        cdn_rules=rules,
    )
    host_match = match_shared_cdn(
        "RR1.Googlevideo.COM.",
        asn=None,
        cdn_rules=rules,
    )

    assert cname_match is not None
    assert cname_match.provider_id == "cloudflare"
    assert cname_match.matched_by == (CdnMatch.CNAME_SUFFIX,)
    assert host_match is not None
    assert host_match.provider_id == "google"
    assert host_match.matched_by == (CdnMatch.HOST_SUFFIX,)


def test_combines_all_match_reasons_for_one_provider() -> None:
    rules = _rules(
        CdnProviderRule(
            id="cloudflare",
            name="Cloudflare",
            asns=(13335,),
            cname_suffixes=("cdn.cloudflare.net",),
            host_suffixes=("cloudflare.com",),
        )
    )

    info = match_shared_cdn(
        "www.cloudflare.com",
        asn=13335,
        cname_chain=("edge.cdn.cloudflare.net",),
        cdn_rules=rules,
    )

    assert info == CdnInfo(
        provider_id="cloudflare",
        provider_name="Cloudflare",
        matched_by=(CdnMatch.ASN, CdnMatch.CNAME_SUFFIX, CdnMatch.HOST_SUFFIX),
    )


def test_provider_conflict_prefers_asn_then_cname_then_host() -> None:
    asn_vs_cname = _rules(
        CdnProviderRule(
            id="alpha-cname",
            name="Alpha CNAME",
            cname_suffixes=("akamaiedge.net",),
        ),
        CdnProviderRule(id="zeta-asn", name="Zeta ASN", asns=(13335,)),
    )
    by_asn = match_shared_cdn(
        "www.example.com",
        asn=13335,
        cname_chain=("edge.akamaiedge.net",),
        cdn_rules=asn_vs_cname,
    )

    cname_vs_host = _rules(
        CdnProviderRule(id="alpha-cname", name="Alpha CNAME", cname_suffixes=("fastly.net",)),
        CdnProviderRule(id="zeta-host", name="Zeta Host", host_suffixes=("example.com",)),
    )
    by_cname = match_shared_cdn(
        "www.example.com",
        asn=None,
        cname_chain=("edge.fastly.net",),
        cdn_rules=cname_vs_host,
    )

    assert by_asn is not None
    assert by_asn.provider_id == "zeta-asn"
    assert by_asn.matched_by == (CdnMatch.ASN,)
    assert by_cname is not None
    assert by_cname.provider_id == "alpha-cname"
    assert by_cname.matched_by == (CdnMatch.CNAME_SUFFIX,)


def test_provider_conflict_tie_breaks_by_reason_count_then_provider_id() -> None:
    reason_count = _rules(
        CdnProviderRule(
            id="alpha-single",
            name="Alpha Single",
            cname_suffixes=("cloudflare.net",),
        ),
        CdnProviderRule(
            id="zeta-double",
            name="Zeta Double",
            cname_suffixes=("cdn.cloudflare.net",),
            host_suffixes=("example.com",),
        ),
    )
    by_reason_count = match_shared_cdn(
        "www.example.com",
        asn=None,
        cname_chain=("edge.cdn.cloudflare.net",),
        cdn_rules=reason_count,
    )

    provider_id = _rules(
        CdnProviderRule(
            id="beta-host",
            name="Beta Host",
            host_suffixes=("example.com",),
        ),
        CdnProviderRule(
            id="alpha-host",
            name="Alpha Host",
            host_suffixes=("cdn.example.com",),
        ),
    )
    by_provider_id = match_shared_cdn(
        "cdn.example.com",
        asn=None,
        cdn_rules=provider_id,
    )

    assert by_reason_count is not None
    assert by_reason_count.provider_id == "zeta-double"
    assert by_reason_count.matched_by == (CdnMatch.CNAME_SUFFIX, CdnMatch.HOST_SUFFIX)
    assert by_provider_id is not None
    assert by_provider_id.provider_id == "alpha-host"
    assert by_provider_id.matched_by == (CdnMatch.HOST_SUFFIX,)


def test_no_matching_provider_returns_none() -> None:
    rules = _rules(CdnProviderRule(id="cloudflare", name="Cloudflare", asns=(13335,)))

    assert match_shared_cdn("www.example.com", asn=15133, cdn_rules=rules) is None
    assert match_shared_cdn("www.example.com", asn=None, cdn_rules=rules) is None
    assert (
        match_shared_cdn("www.example.com", asn=None, cdn_rules=CdnRules(version="empty")) is None
    )


@pytest.mark.parametrize(
    ("hostname", "asn", "chain", "provider_id", "matched_by"),
    [
        ("www.example.com", 13335, (), "cloudflare", (CdnMatch.ASN,)),
        (
            "www.example.com",
            15133,
            ("e1234.akamaiedge.net",),
            "akamai",
            (CdnMatch.CNAME_SUFFIX,),
        ),
        (
            "d111111abcdef8.cloudfront.net",
            None,
            (),
            "aws-cloudfront",
            (CdnMatch.HOST_SUFFIX,),
        ),
    ],
)
def test_starter_cdn_rules_match_each_reason_type(
    bundled_rules: RulesBundle,
    hostname: str,
    asn: int | None,
    chain: tuple[str, ...],
    provider_id: str,
    matched_by: tuple[CdnMatch, ...],
) -> None:
    info = match_shared_cdn(
        hostname,
        asn=asn,
        cname_chain=chain,
        cdn_rules=bundled_rules.cdn,
    )

    assert info is not None
    assert info.provider_id == provider_id
    assert info.matched_by == matched_by
