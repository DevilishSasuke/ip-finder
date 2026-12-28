"""Tests for ruleset contracts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ip_finder.contracts import (
    CategoriesOverlay,
    CategoryRule,
    CategoryRules,
    CdnOverlay,
    CdnProviderRule,
    CdnRules,
    CollapseException,
    CollapseOverlay,
    CollapseRules,
    HostCategory,
    PslSnapshotInfo,
    RulesBundle,
    TrackerRule,
    TrackerRules,
    TrackersOverlay,
)

PSL_SHA = "0" * 64
PSL_COMMIT = "a" * 40


def _psl() -> PslSnapshotInfo:
    return PslSnapshotInfo(
        version="2025-04-07_15-51-09_UTC",
        commit=PSL_COMMIT,
        source="https://publicsuffix.org/list/public_suffix_list.dat",
        license="MPL-2.0",
        sha256=PSL_SHA,
    )


def test_psl_snapshot_info_validates_formats() -> None:
    info = _psl()
    assert info.version == "2025-04-07_15-51-09_UTC"
    assert info.sha256 == PSL_SHA

    base = info.model_dump(mode="json")
    with pytest.raises(ValidationError, match="40-character"):
        PslSnapshotInfo.model_validate({**base, "commit": "abc"})
    with pytest.raises(ValidationError, match="64-character"):
        PslSnapshotInfo.model_validate({**base, "sha256": "abc"})
    with pytest.raises(ValidationError, match="64-character"):
        PslSnapshotInfo.model_validate({**base, "sha256": "A" * 64})
    with pytest.raises(ValidationError, match="must use https"):
        PslSnapshotInfo.model_validate({**base, "source": "http://publicsuffix.org/list/"})
    with pytest.raises(ValidationError):
        PslSnapshotInfo.model_validate({**base, "license": ""})


def test_tracker_rules_and_overlay_validation() -> None:
    rules = TrackerRules(
        version="2026.12.1",
        rules=(
            TrackerRule(id="google-analytics", domain="google-analytics.com"),
            TrackerRule(id="yandex-metrika", domain="mc.yandex.ru", note="Metrica"),
        ),
    )
    assert len(rules.rules) == 2

    with pytest.raises(ValidationError, match="duplicate tracker rule identifier"):
        TrackerRules(
            version="1",
            rules=(
                TrackerRule(id="same", domain="one.example.com"),
                TrackerRule(id="same", domain="two.example.com"),
            ),
        )
    with pytest.raises(ValidationError):
        TrackerRule(id="bad-domain", domain="Example.com")

    overlay = TrackersOverlay(
        rules=(TrackerRule(id="local-ads", domain="ads.example.com"),),
        disabled=("hotjar",),
    )
    assert overlay.disabled == ("hotjar",)

    with pytest.raises(ValidationError, match="cannot be both added/replaced and disabled"):
        TrackersOverlay(
            rules=(TrackerRule(id="local-ads", domain="ads.example.com"),),
            disabled=("local-ads",),
        )
    with pytest.raises(ValidationError, match="duplicate tracker overlay rule identifier"):
        TrackersOverlay(
            rules=(
                TrackerRule(id="local-ads", domain="ads.example.com"),
                TrackerRule(id="local-ads", domain="ads2.example.com"),
            )
        )
    with pytest.raises(ValidationError):
        TrackersOverlay(disabled=("Bad Id",))


@pytest.mark.parametrize(
    "category",
    [HostCategory.MEDIA_CDN, HostCategory.AUTH_CAPTCHA, HostCategory.THIRD_PARTY],
)
def test_category_rule_allows_non_core_categories(category: HostCategory) -> None:
    rule = CategoryRule(id="rule", domain="cdn.example.com", category=category, note="note")
    assert rule.category is category


@pytest.mark.parametrize("category", [HostCategory.CORE, HostCategory.TRACKERS_ADS])
def test_category_rule_rejects_core_and_tracker_categories(category: HostCategory) -> None:
    with pytest.raises(ValidationError, match="category rules may assign"):
        CategoryRule(id="rule", domain="cdn.example.com", category=category)


def test_category_rules_and_overlay_validation() -> None:
    rules = CategoryRules(
        version="1",
        rules=(CategoryRule(id="yt", domain="ytimg.com", category=HostCategory.MEDIA_CDN),),
    )
    assert rules.rules[0].category is HostCategory.MEDIA_CDN

    with pytest.raises(ValidationError, match="duplicate category rule identifier"):
        CategoryRules(
            version="1",
            rules=(
                CategoryRule(id="same", domain="a.example.com", category=HostCategory.MEDIA_CDN),
                CategoryRule(id="same", domain="b.example.com", category=HostCategory.THIRD_PARTY),
            ),
        )
    with pytest.raises(ValidationError, match="cannot be both added/replaced and disabled"):
        CategoriesOverlay(
            rules=(
                CategoryRule(
                    id="local", domain="local.example.com", category=HostCategory.THIRD_PARTY
                ),
            ),
            disabled=("local",),
        )


def test_collapse_rules_and_overlay_validation() -> None:
    exception = CollapseException(base="cloudfront.net", keep_labels=1, note="CloudFront")
    assert exception.keep_labels == 1

    with pytest.raises(ValidationError):
        CollapseException(base="cloudfront.net", keep_labels=0)
    with pytest.raises(ValidationError):
        CollapseException(base="cloudfront.net", keep_labels=6)
    with pytest.raises(ValidationError, match="duplicate collapse exception identifier"):
        CollapseRules(
            version="1",
            exceptions=(
                CollapseException(base="cloudfront.net"),
                CollapseException(base="cloudfront.net", keep_labels=2),
            ),
        )
    with pytest.raises(ValidationError, match="cannot be both added/replaced and disabled"):
        CollapseOverlay(
            exceptions=(CollapseException(base="cloudfront.net"),),
            disabled=("cloudfront.net",),
        )


def test_cdn_provider_rule_normalizes_and_requires_matcher() -> None:
    provider = CdnProviderRule(
        id="example-cdn",
        name="Example CDN",
        asns=(64500, 64501, 64500),
        cname_suffixes=("b.cdn.example.com", "a.cdn.example.com", "b.cdn.example.com"),
        host_suffixes=("cdn.example.com", "cdn.example.com"),
    )
    assert provider.asns == (64500, 64501)
    assert provider.cname_suffixes == ("a.cdn.example.com", "b.cdn.example.com")
    assert provider.host_suffixes == ("cdn.example.com",)

    with pytest.raises(ValidationError, match="at least one ASN or suffix matcher"):
        CdnProviderRule(id="empty", name="Empty CDN", asns=(), cname_suffixes=(), host_suffixes=())
    with pytest.raises(ValidationError, match="must not be blank"):
        CdnProviderRule(id="blank", name="   ", asns=(64500,))
    with pytest.raises(ValidationError):
        CdnProviderRule(id="bad-asn", name="Bad", asns=(0,))
    with pytest.raises(ValidationError):
        CdnProviderRule(id="bad-domain", name="Bad", cname_suffixes=("Bad.example.com",))


def test_cdn_rules_reject_duplicate_ids_and_matcher_claims() -> None:
    with pytest.raises(ValidationError, match="duplicate CDN provider identifier"):
        CdnRules(
            version="1",
            providers=(
                CdnProviderRule(id="same", name="One", asns=(64500,)),
                CdnProviderRule(id="same", name="Two", asns=(64501,)),
            ),
        )

    with pytest.raises(ValidationError, match="ASN 64500 is claimed by both one and two"):
        CdnRules(
            version="1",
            providers=(
                CdnProviderRule(id="one", name="One", asns=(64500,)),
                CdnProviderRule(id="two", name="Two", asns=(64500,)),
            ),
        )
    with pytest.raises(ValidationError, match="CNAME suffix 'edge.example.com' is claimed"):
        CdnRules(
            version="1",
            providers=(
                CdnProviderRule(id="one", name="One", cname_suffixes=("edge.example.com",)),
                CdnProviderRule(id="two", name="Two", cname_suffixes=("edge.example.com",)),
            ),
        )
    with pytest.raises(ValidationError, match="host suffix 'cdn.example.com' is claimed"):
        CdnRules(
            version="1",
            providers=(
                CdnProviderRule(id="one", name="One", host_suffixes=("cdn.example.com",)),
                CdnProviderRule(id="two", name="Two", host_suffixes=("cdn.example.com",)),
            ),
        )


def test_cdn_overlay_validation() -> None:
    overlay = CdnOverlay(
        providers=(CdnProviderRule(id="local", name="Local", asns=(64500,)),),
        disabled=("google",),
    )
    assert overlay.disabled == ("google",)

    with pytest.raises(ValidationError, match="duplicate CDN overlay provider identifier"):
        CdnOverlay(
            providers=(
                CdnProviderRule(id="local", name="Local", asns=(64500,)),
                CdnProviderRule(id="local", name="Local 2", asns=(64501,)),
            )
        )
    with pytest.raises(ValidationError, match="cannot be both added/replaced and disabled"):
        CdnOverlay(
            providers=(CdnProviderRule(id="local", name="Local", asns=(64500,)),),
            disabled=("local",),
        )


def test_rules_bundle_version_label() -> None:
    psl = _psl()
    bundle = RulesBundle(
        psl=psl,
        trackers=TrackerRules(version="t1"),
        categories=CategoryRules(version="c1"),
        collapse=CollapseRules(version="k1"),
        cdn=CdnRules(version="d1"),
    )
    assert bundle.schema_version == 2
    assert bundle.overlay_files == ()
    assert bundle.version_label == (
        "psl=2025-04-07_15-51-09_UTC;trackers=t1;categories=c1;collapse=k1;cdn=d1"
    )

    with_overlays = RulesBundle.model_validate(
        {
            **bundle.model_dump(mode="json"),
            "overlay_files": ["trackers.yaml", "cdn.yaml", "trackers.yaml"],
        }
    )
    assert with_overlays.overlay_files == ("cdn.yaml", "trackers.yaml")
    assert with_overlays.version_label.endswith(";overlays=cdn.yaml,trackers.yaml")

    restored = RulesBundle.model_validate_json(bundle.model_dump_json())
    assert restored == bundle
