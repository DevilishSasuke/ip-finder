"""Tests for domain matching and host category classification."""

from __future__ import annotations

import pytest

from ip_finder.contracts import (
    CategoryRule,
    CategoryRules,
    HostCategory,
    RulesBundle,
    TrackerRule,
    TrackerRules,
)
from ip_finder.core import (
    NormalizationError,
    classify_host,
    domain_matches,
    match_category_rule,
    match_tracker_rule,
)


def _bundle_with(
    base: RulesBundle,
    *,
    trackers: TrackerRules | None = None,
    categories: CategoryRules | None = None,
) -> RulesBundle:
    return RulesBundle(
        psl=base.psl,
        trackers=base.trackers if trackers is None else trackers,
        categories=base.categories if categories is None else categories,
        collapse=base.collapse,
        cdn=base.cdn,
    )


@pytest.mark.parametrize(
    ("hostname", "suffix", "expected"),
    [
        ("example.com", "example.com", True),
        ("cdn.example.com", "example.com", True),
        ("a.b.example.com", "example.com", True),
        ("notexample.com", "example.com", False),
        ("example.com", "www.example.com", False),
        ("example.com", "ample.com", False),
    ],
)
def test_domain_matches_on_label_boundaries(hostname: str, suffix: str, expected: bool) -> None:
    assert domain_matches(hostname, suffix) is expected


def test_match_tracker_rule_for_bundled_rules(bundled_rules: RulesBundle) -> None:
    assert match_tracker_rule("google-analytics.com", bundled_rules.trackers) == TrackerRule(
        id="google-analytics",
        domain="google-analytics.com",
        note="Google Analytics / GA4",
    )
    assert match_tracker_rule("www.google-analytics.com", bundled_rules.trackers) is not None
    assert match_tracker_rule("WWW.GOOGLE-ANALYTICS.COM.", bundled_rules.trackers) is not None
    assert match_tracker_rule("mc.yandex.ru", bundled_rules.trackers) is not None
    assert match_tracker_rule("yandex.ru", bundled_rules.trackers) is None
    assert match_tracker_rule("notgoogle-analytics.com", bundled_rules.trackers) is None
    assert match_tracker_rule("example.com", bundled_rules.trackers) is None


def test_match_tracker_rule_prefers_specific_domain_then_rule_id() -> None:
    rules = TrackerRules(
        version="test",
        rules=(
            TrackerRule(id="parent", domain="example.com"),
            TrackerRule(id="child", domain="ads.example.com"),
        ),
    )
    assert match_tracker_rule("cdn.ads.example.com", rules) == TrackerRule(
        id="child", domain="ads.example.com"
    )

    reversed_rules = TrackerRules(version="test", rules=tuple(reversed(rules.rules)))
    assert match_tracker_rule("cdn.ads.example.com", reversed_rules) == TrackerRule(
        id="child", domain="ads.example.com"
    )

    tied = TrackerRules(
        version="test",
        rules=(
            TrackerRule(id="b-rule", domain="tracker.example.com"),
            TrackerRule(id="a-rule", domain="tracker.example.com"),
        ),
    )
    assert match_tracker_rule("x.tracker.example.com", tied) == TrackerRule(
        id="a-rule", domain="tracker.example.com"
    )


def test_match_category_rule_for_bundled_rules(bundled_rules: RulesBundle) -> None:
    ytimg = match_category_rule("i.ytimg.com", bundled_rules.categories)
    assert ytimg is not None
    assert ytimg.id == "youtube-images"
    assert ytimg.category is HostCategory.MEDIA_CDN

    accounts = match_category_rule("accounts.google.com", bundled_rules.categories)
    assert accounts is not None
    assert accounts.id == "google-accounts"
    assert accounts.category is HostCategory.AUTH_CAPTCHA

    assert match_category_rule("example.com", bundled_rules.categories) is None
    assert match_category_rule("notytimg.com", bundled_rules.categories) is None


def test_match_category_rule_prefers_longest_suffix_independent_of_order() -> None:
    rules = CategoryRules(
        version="test",
        rules=(
            CategoryRule(
                id="parent",
                domain="example.com",
                category=HostCategory.THIRD_PARTY,
            ),
            CategoryRule(
                id="child",
                domain="accounts.example.com",
                category=HostCategory.AUTH_CAPTCHA,
            ),
        ),
    )
    expected = CategoryRule(
        id="child",
        domain="accounts.example.com",
        category=HostCategory.AUTH_CAPTCHA,
    )
    assert match_category_rule("login.accounts.example.com", rules) == expected

    reversed_rules = CategoryRules(version="test", rules=tuple(reversed(rules.rules)))
    assert match_category_rule("login.accounts.example.com", reversed_rules) == expected


def test_classify_host_priority_and_first_party_fallback(bundled_rules: RulesBundle) -> None:
    assert classify_host("www.example.com", bundled_rules, site_canonical_key="example.com") == (
        HostCategory.CORE,
        None,
    )
    assert classify_host("cdn.example.com", bundled_rules, site_canonical_key="example.com") == (
        HostCategory.CORE,
        None,
    )
    assert classify_host("example.com", bundled_rules, site_canonical_key="example.com") == (
        HostCategory.CORE,
        None,
    )
    assert classify_host(
        "www.other-example.com", bundled_rules, site_canonical_key="example.com"
    ) == (HostCategory.THIRD_PARTY, None)

    assert classify_host("i.ytimg.com", bundled_rules, site_canonical_key="example.com") == (
        HostCategory.MEDIA_CDN,
        "youtube-images",
    )
    assert classify_host(
        "accounts.google.com", bundled_rules, site_canonical_key="example.com"
    ) == (HostCategory.AUTH_CAPTCHA, "google-accounts")
    assert classify_host(
        "www.google-analytics.com", bundled_rules, site_canonical_key="example.com"
    ) == (HostCategory.TRACKERS_ADS, "google-analytics")


def test_classify_host_tracker_rules_win_over_more_specific_category_rules(
    bundled_rules: RulesBundle,
) -> None:
    rules = _bundle_with(
        bundled_rules,
        trackers=TrackerRules(
            version="test",
            rules=(TrackerRule(id="tracker-parent", domain="example.com"),),
        ),
        categories=CategoryRules(
            version="test",
            rules=(
                CategoryRule(
                    id="specific-auth",
                    domain="accounts.example.com",
                    category=HostCategory.AUTH_CAPTCHA,
                ),
            ),
        ),
    )

    assert classify_host("accounts.example.com", rules, site_canonical_key="example.com") == (
        HostCategory.TRACKERS_ADS,
        "tracker-parent",
    )


def test_classify_host_category_rule_can_override_first_party_fallback(
    bundled_rules: RulesBundle,
) -> None:
    rules = _bundle_with(
        bundled_rules,
        categories=CategoryRules(
            version="test",
            rules=(
                CategoryRule(
                    id="explicit-third-party",
                    domain="api.example.com",
                    category=HostCategory.THIRD_PARTY,
                ),
            ),
        ),
    )

    assert classify_host("api.example.com", rules, site_canonical_key="example.com") == (
        HostCategory.THIRD_PARTY,
        "explicit-third-party",
    )


def test_classify_host_respects_private_platform_site_keys(bundled_rules: RulesBundle) -> None:
    assert classify_host(
        "sub.foo.github.io", bundled_rules, site_canonical_key="foo.github.io"
    ) == (HostCategory.CORE, None)
    assert classify_host("foo.github.io", bundled_rules, site_canonical_key="foo.github.io") == (
        HostCategory.CORE,
        None,
    )
    assert classify_host("bar.github.io", bundled_rules, site_canonical_key="foo.github.io") == (
        HostCategory.THIRD_PARTY,
        None,
    )


def test_classify_host_normalizes_host_and_site_key(bundled_rules: RulesBundle) -> None:
    assert classify_host("WWW.Example.COM.", bundled_rules, site_canonical_key="EXAMPLE.com.") == (
        HostCategory.CORE,
        None,
    )
    assert classify_host(
        "www.google-analytics.com.", bundled_rules, site_canonical_key="example.com"
    ) == (HostCategory.TRACKERS_ADS, "google-analytics")


def test_classify_host_rejects_invalid_hostname_or_site_key(
    bundled_rules: RulesBundle,
) -> None:
    with pytest.raises(NormalizationError):
        classify_host("bad_host.example.com", bundled_rules, site_canonical_key="example.com")
    with pytest.raises(NormalizationError):
        classify_host("www.example.com", bundled_rules, site_canonical_key="192.0.2.1")
