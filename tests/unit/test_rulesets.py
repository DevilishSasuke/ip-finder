"""Tests for bundled rulesets, PSL snapshot and user overlays."""

from __future__ import annotations

import hashlib
from importlib import resources
from pathlib import Path

import pytest
from tldextract import TLDExtract

from ip_finder.contracts import HostCategory
from ip_finder.services import rulesets as rulesets_module
from ip_finder.services.rulesets import RulesetError, load_psl_info, load_rulesets

RULESET_VERSION = "2026.12.1"


def _write_overlay(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.write_text(text, encoding="utf-8")
    return path


def test_load_psl_info_matches_bundled_snapshot() -> None:
    info = load_psl_info()
    snapshot = resources.files("ip_finder.rulesets").joinpath("public_suffix_list.dat").read_bytes()

    assert info.version == "2025-04-07_15-51-09_UTC"
    assert info.commit == "5fc8d12c1624ddbc56a80e944aca151a8ee466a1"
    assert info.source == "https://publicsuffix.org/list/public_suffix_list.dat"
    assert info.license == "MPL-2.0"
    assert hashlib.sha256(snapshot).hexdigest() == info.sha256
    header = snapshot[:4096].decode("utf-8")
    assert f"// VERSION: {info.version}" in header
    assert f"// COMMIT: {info.commit}" in header


def test_load_psl_info_rejects_tampered_snapshot(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_snapshot(filename: str) -> bytes:
        assert filename == "public_suffix_list.dat"
        return b"// VERSION: wrong"

    monkeypatch.setattr(rulesets_module, "_read_builtin_bytes", fake_snapshot)

    with pytest.raises(RulesetError, match="sha256 mismatch"):
        load_psl_info()


def test_bundled_rulesets_load_with_expected_content() -> None:
    bundle = load_rulesets()

    assert bundle.psl == load_psl_info()
    assert bundle.trackers.version == RULESET_VERSION
    assert bundle.categories.version == RULESET_VERSION
    assert bundle.collapse.version == RULESET_VERSION
    assert bundle.cdn.version == RULESET_VERSION
    assert bundle.overlay_files == ()
    assert bundle.version_label == (
        f"psl={bundle.psl.version};trackers={bundle.trackers.version};"
        f"categories={bundle.categories.version};collapse={bundle.collapse.version};"
        f"cdn={bundle.cdn.version}"
    )

    tracker_domains = {rule.domain for rule in bundle.trackers.rules}
    assert {
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "mc.yandex.ru",
        "connect.facebook.net",
    } <= tracker_domains

    category_by_domain = {rule.domain: rule.category for rule in bundle.categories.rules}
    assert category_by_domain["ytimg.com"] is HostCategory.MEDIA_CDN
    assert category_by_domain["googlevideo.com"] is HostCategory.MEDIA_CDN
    assert category_by_domain["recaptcha.net"] is HostCategory.AUTH_CAPTCHA
    assert category_by_domain["accounts.google.com"] is HostCategory.AUTH_CAPTCHA
    assert all(
        rule.category
        in {HostCategory.MEDIA_CDN, HostCategory.AUTH_CAPTCHA, HostCategory.THIRD_PARTY}
        for rule in bundle.categories.rules
    )

    collapse_bases = {rule.base for rule in bundle.collapse.exceptions}
    assert {
        "cloudfront.net",
        "amazonaws.com",
        "workers.dev",
        "pages.dev",
        "github.io",
        "herokuapp.com",
    } <= collapse_bases
    assert all(rule.keep_labels == 1 for rule in bundle.collapse.exceptions)

    providers = {provider.id: provider for provider in bundle.cdn.providers}
    assert set(providers) == {"akamai", "aws-cloudfront", "cloudflare", "fastly", "google"}
    assert providers["cloudflare"].asns == (13335,)
    assert "cdn.cloudflare.net" in providers["cloudflare"].cname_suffixes
    assert "cloudfront.net" in providers["aws-cloudfront"].cname_suffixes
    assert "cloudfront.net" in providers["aws-cloudfront"].host_suffixes
    assert "googlevideo.com" in providers["google"].host_suffixes

    assert load_rulesets() == bundle


def test_bundled_psl_works_with_tldextract_without_network() -> None:
    snapshot = resources.files("ip_finder.rulesets").joinpath("public_suffix_list.dat")
    expected = {
        "sun9-42.userapi.com": "userapi.com",
        "rr1---sn-abc.googlevideo.com": "googlevideo.com",
        "foo.github.io": "foo.github.io",
        "d111.cloudfront.net": "d111.cloudfront.net",
        "foo.s3.amazonaws.com": "foo.s3.amazonaws.com",
        "x.s3.eu-west-1.amazonaws.com": "x.s3.eu-west-1.amazonaws.com",
        "a.b.herokuapp.com": "b.herokuapp.com",
        "www.example.co.uk": "example.co.uk",
    }

    with resources.as_file(snapshot) as psl_path:
        extractor = TLDExtract(
            cache_dir=None,
            suffix_list_urls=(psl_path.as_uri(),),
            fallback_to_snapshot=False,
            include_psl_private_domains=True,
        )
        for host, registrable in expected.items():
            result = extractor(host)
            assert result.top_domain_under_public_suffix == registrable


def test_overlay_merges_adds_replaces_and_disables(tmp_path: Path) -> None:
    _write_overlay(
        tmp_path,
        "trackers.yaml",
        """
rules:
  - id: google-analytics
    domain: analytics.example.com
    note: Replaced locally
  - id: local-ads
    domain: ads.example.com
disabled:
  - hotjar
""",
    )
    _write_overlay(
        tmp_path,
        "categories.yaml",
        """
rules:
  - id: local-auth
    domain: auth.example.com
    category: auth_captcha
disabled:
  - github-assets
""",
    )
    _write_overlay(
        tmp_path,
        "collapse.yaml",
        """
exceptions:
  - base: example-cdn.net
    keep_labels: 2
disabled:
  - onrender.com
""",
    )
    _write_overlay(
        tmp_path,
        "cdn.yaml",
        """
providers:
  - id: local-cdn
    name: Local CDN
    asns: [64500]
    cname_suffixes: [edge.local-cdn.example]
disabled:
  - google
""",
    )

    bundle = load_rulesets(tmp_path)

    trackers = {rule.id: rule for rule in bundle.trackers.rules}
    assert trackers["google-analytics"].domain == "analytics.example.com"
    assert trackers["local-ads"].domain == "ads.example.com"
    assert "hotjar" not in trackers
    assert bundle.trackers.version == RULESET_VERSION

    categories = {rule.id: rule for rule in bundle.categories.rules}
    assert categories["local-auth"].category is HostCategory.AUTH_CAPTCHA
    assert "github-assets" not in categories

    collapse = {rule.base: rule for rule in bundle.collapse.exceptions}
    assert collapse["example-cdn.net"].keep_labels == 2
    assert "onrender.com" not in collapse
    assert "cloudfront.net" in collapse

    providers = {provider.id: provider for provider in bundle.cdn.providers}
    assert providers["local-cdn"].asns == (64500,)
    assert providers["local-cdn"].cname_suffixes == ("edge.local-cdn.example",)
    assert "google" not in providers
    assert "cloudflare" in providers

    assert bundle.overlay_files == (
        "categories.yaml",
        "cdn.yaml",
        "collapse.yaml",
        "trackers.yaml",
    )
    assert bundle.version_label.endswith(
        ";overlays=categories.yaml,cdn.yaml,collapse.yaml,trackers.yaml"
    )

    bundled = load_rulesets()
    assert any(rule.id == "hotjar" for rule in bundled.trackers.rules)
    assert any(provider.id == "google" for provider in bundled.cdn.providers)


def test_overlay_with_only_one_file_lists_only_that_file(tmp_path: Path) -> None:
    _write_overlay(
        tmp_path,
        "trackers.yaml",
        "rules:\n  - id: local-ads\n    domain: ads.example.com\n",
    )

    bundle = load_rulesets(tmp_path)

    assert bundle.overlay_files == ("trackers.yaml",)
    assert any(rule.id == "local-ads" for rule in bundle.trackers.rules)


def test_empty_overlay_directory_returns_bundled_data(tmp_path: Path) -> None:
    assert load_rulesets(tmp_path) == load_rulesets()


def test_overlay_accepts_utf8_bom_and_replaces_category_rule(tmp_path: Path) -> None:
    path = tmp_path / "categories.yaml"
    path.write_bytes(
        b"\xef\xbb\xbf"
        + (
            b"rules:\n"
            b"  - id: twitch-video\n"
            b"    domain: video.example.com\n"
            b"    category: media_cdn\n"
        )
    )

    bundle = load_rulesets(tmp_path)

    categories = {rule.id: rule for rule in bundle.categories.rules}
    assert categories["twitch-video"].domain == "video.example.com"
    assert len(bundle.categories.rules) == len(load_rulesets().categories.rules)


def test_overlay_rejects_missing_or_non_directory_path(tmp_path: Path) -> None:
    with pytest.raises(RulesetError, match="does not exist"):
        load_rulesets(tmp_path / "missing")

    file_path = tmp_path / "not-a-dir.txt"
    file_path.write_text("data", encoding="utf-8")
    with pytest.raises(RulesetError, match="not a directory"):
        load_rulesets(file_path)


def test_overlay_rejects_unknown_entries(tmp_path: Path) -> None:
    _write_overlay(tmp_path, "notes.txt", "unexpected")
    with pytest.raises(RulesetError, match="Unknown files.*notes.txt"):
        load_rulesets(tmp_path)


def test_overlay_rejects_malformed_and_invalid_yaml(tmp_path: Path) -> None:
    _write_overlay(tmp_path, "trackers.yaml", "rules: [unclosed\n")
    with pytest.raises(RulesetError, match="Invalid YAML in"):
        load_rulesets(tmp_path)

    bad = tmp_path / "bad"
    bad.mkdir()
    _write_overlay(bad, "trackers.yaml", "unexpected: true\n")
    with pytest.raises(RulesetError, match="Invalid ruleset"):
        load_rulesets(bad)

    bad_category = tmp_path / "bad-category"
    bad_category.mkdir()
    _write_overlay(
        bad_category,
        "categories.yaml",
        ("rules:\n  - id: bad\n    domain: ads.example.com\n    category: trackers_ads\n"),
    )
    with pytest.raises(RulesetError, match="Invalid ruleset"):
        load_rulesets(bad_category)


def test_overlay_rejects_invalid_operations(tmp_path: Path) -> None:
    unknown_disable = tmp_path / "unknown-disable"
    unknown_disable.mkdir()
    _write_overlay(unknown_disable, "trackers.yaml", "disabled: [does-not-exist]\n")
    with pytest.raises(RulesetError, match="Cannot disable unknown tracker rule 'does-not-exist'"):
        load_rulesets(unknown_disable)

    conflicting = tmp_path / "conflicting"
    conflicting.mkdir()
    _write_overlay(
        conflicting,
        "trackers.yaml",
        ("rules:\n  - id: local-ads\n    domain: ads.example.com\ndisabled:\n  - local-ads\n"),
    )
    with pytest.raises(RulesetError, match="cannot be both added/replaced and disabled"):
        load_rulesets(conflicting)

    duplicate = tmp_path / "duplicate"
    duplicate.mkdir()
    _write_overlay(
        duplicate,
        "trackers.yaml",
        (
            "rules:\n"
            "  - id: local-ads\n"
            "    domain: ads.example.com\n"
            "  - id: local-ads\n"
            "    domain: ads2.example.com\n"
        ),
    )
    with pytest.raises(RulesetError, match="duplicate tracker overlay rule identifier"):
        load_rulesets(duplicate)


def test_overlay_cdn_conflict_is_detected_after_merge(tmp_path: Path) -> None:
    _write_overlay(
        tmp_path,
        "cdn.yaml",
        ("providers:\n  - id: local-cdn\n    name: Local CDN\n    asns: [13335]\n"),
    )

    with pytest.raises(RulesetError, match="claimed by both cloudflare and local-cdn"):
        load_rulesets(tmp_path)


def test_overlay_unreadable_allowed_file_raises_ruleset_error(tmp_path: Path) -> None:
    (tmp_path / "trackers.yaml").mkdir()

    with pytest.raises(RulesetError, match="Cannot read ruleset overlay"):
        load_rulesets(tmp_path)
