"""Tests for export policy, diff and artifact contracts."""

from __future__ import annotations

from uuid import NAMESPACE_URL, uuid5

import pytest
from pydantic import ValidationError

from ip_finder.contracts import (
    DiffResult,
    ExportArtifact,
    ExportBundle,
    ExportLayout,
    ExportManifest,
    ExportMode,
    ExportOptions,
    ExportPolicy,
    ExportWarning,
    ExportWarningCode,
    HostCategory,
    LibraryExport,
    LibrarySiteRecord,
    OverlapStrategy,
    RuleItem,
    RuleKind,
    SitePolicy,
    WarningSeverity,
)
from tests.unit.factories import (
    FIXED_GENERATED,
    SCAN_ID,
    make_bundle,
    make_rule_item,
)

EXPORT_ID = uuid5(NAMESPACE_URL, "https://example.com/export")


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        (RuleKind.DOMAIN_SUFFIX, "example.com", "example.com"),
        (RuleKind.DOMAIN, "login.example.com", "login.example.com"),
        (RuleKind.IPV4_HOST, "93.184.216.34", "93.184.216.34"),
        (RuleKind.IPV6_HOST, "2001:0DB8:0000::1", "2001:db8::1"),
        (RuleKind.IPV4_CIDR, "93.184.216.0/24", "93.184.216.0/24"),
        (RuleKind.IPV6_CIDR, "2001:0DB8::/32", "2001:db8::/32"),
    ],
)
def test_rule_item_canonicalizes_values_by_kind(kind: RuleKind, value: str, expected: str) -> None:
    item = make_rule_item(kind, value)

    assert item.value == expected
    assert item.key == f"{kind.value}:{expected}"


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        (RuleKind.DOMAIN_SUFFIX, "Example.com"),
        (RuleKind.DOMAIN, "localhost"),
        (RuleKind.DOMAIN, "93.184.216.34"),
        (RuleKind.IPV4_HOST, "2001:db8::1"),
        (RuleKind.IPV6_HOST, "93.184.216.34"),
        (RuleKind.IPV4_CIDR, "93.184.216.1/24"),
        (RuleKind.IPV4_CIDR, "2001:db8::/32"),
        (RuleKind.IPV6_CIDR, "93.184.216.0/24"),
        (RuleKind.IPV6_HOST, "not-an-ip"),
    ],
)
def test_rule_item_rejects_invalid_kind_value_pairs(kind: RuleKind, value: str) -> None:
    with pytest.raises(ValidationError):
        make_rule_item(kind, value)


def test_rule_item_normalizes_sites_and_origins() -> None:
    item = make_rule_item(
        RuleKind.DOMAIN_SUFFIX,
        "example.com",
        sites=("b.example.com", "a.example.com", "b.example.com"),
        origins=("z.example.com", "y.example.com", "z.example.com"),
    )

    assert item.sites == ("a.example.com", "b.example.com")
    assert item.origins == ("y.example.com", "z.example.com")


def test_rule_item_cdn_flag_must_match_provider() -> None:
    shared = make_rule_item(cdn_provider="cloudflare")
    assert shared.is_shared_cdn is True
    assert shared.cdn_provider == "cloudflare"

    with pytest.raises(ValidationError, match="is_shared_cdn must match presence of cdn_provider"):
        RuleItem(
            kind=RuleKind.DOMAIN_SUFFIX,
            value="example.com",
            sites=("example.com",),
            category=HostCategory.CORE,
            origins=("example.com",),
            is_shared_cdn=False,
            cdn_provider="cloudflare",
        )

    with pytest.raises(ValidationError, match="is_shared_cdn must match presence of cdn_provider"):
        RuleItem(
            kind=RuleKind.DOMAIN_SUFFIX,
            value="example.com",
            sites=("example.com",),
            category=HostCategory.CORE,
            origins=("example.com",),
            is_shared_cdn=True,
            cdn_provider=None,
        )


def test_export_options_defaults_and_flags() -> None:
    defaults = ExportOptions()
    assert defaults.include_passive is False
    assert defaults.include_bgp_prefixes is False
    assert defaults.force_shared_cdn is False

    enabled = ExportOptions(include_passive=True, include_bgp_prefixes=True, force_shared_cdn=True)
    assert enabled.include_passive is True
    assert enabled.include_bgp_prefixes is True
    assert enabled.force_shared_cdn is True


def test_export_bundle_defaults_and_round_trip() -> None:
    bundle = make_bundle(
        sites=("b.example.com", "a.example.com", "a.example.com"),
        warnings=(
            ExportWarning(
                code=ExportWarningCode.SHARED_CDN_EXCLUDED,
                message="Shared CDN routes were excluded",
                rule="ipv4_host:93.184.216.34",
            ),
        ),
    )

    assert bundle.mode is ExportMode.ALL
    assert bundle.sites == ("a.example.com", "b.example.com")
    assert bundle.items == (make_rule_item(),)
    assert bundle.removed == ()
    assert bundle.warnings[0].severity is WarningSeverity.WARNING
    assert bundle.generated_at == FIXED_GENERATED

    restored = ExportBundle.model_validate_json(bundle.model_dump_json())
    assert restored == bundle


def test_export_bundle_rejects_duplicate_and_overlapping_rules() -> None:
    item = make_rule_item(RuleKind.DOMAIN, "example.com")

    with pytest.raises(ValidationError, match="items must not contain duplicate rule keys"):
        make_bundle(items=(item, item))

    removed = make_rule_item(RuleKind.DOMAIN, "old.example.com")
    with pytest.raises(ValidationError, match="removed must not contain duplicate rule keys"):
        make_bundle(
            mode=ExportMode.DIFF,
            items=(),
            removed=(removed, removed),
            previous_export_id=EXPORT_ID,
        )

    with pytest.raises(
        ValidationError, match="items, removed and excluded_shared_cdn must be disjoint"
    ):
        make_bundle(
            mode=ExportMode.DIFF,
            items=(item,),
            removed=(item,),
            previous_export_id=EXPORT_ID,
        )

    shared = make_rule_item(RuleKind.IPV4_HOST, "93.184.216.34", cdn_provider="cloudflare")
    with pytest.raises(
        ValidationError, match="items, removed and excluded_shared_cdn must be disjoint"
    ):
        make_bundle(
            options=ExportOptions(force_shared_cdn=True),
            items=(shared,),
            excluded_shared_cdn=(shared,),
        )


def test_export_bundle_mode_diff_and_removed_rules() -> None:
    current = make_rule_item(RuleKind.DOMAIN_SUFFIX, "example.com")
    removed = make_rule_item(RuleKind.DOMAIN_SUFFIX, "old.example.com")

    with pytest.raises(ValidationError, match="removed rules are only valid in diff mode"):
        make_bundle(mode=ExportMode.ALL, items=(current,), removed=(removed,))

    bundle = make_bundle(
        mode=ExportMode.DIFF,
        items=(current,),
        removed=(removed,),
        previous_export_id=EXPORT_ID,
    )
    assert bundle.mode is ExportMode.DIFF
    assert bundle.previous_export_id == EXPORT_ID
    assert bundle.removed == (removed,)


def test_export_bundle_never_contains_tracker_rules() -> None:
    tracker = make_rule_item(
        RuleKind.DOMAIN_SUFFIX, "google-analytics.com", category=HostCategory.TRACKERS_ADS
    )
    with pytest.raises(
        ValidationError, match="tracker/ads rules must never be present in export items"
    ):
        make_bundle(items=(tracker,))

    tracker_shared = make_rule_item(
        RuleKind.IPV4_HOST,
        "93.184.216.34",
        category=HostCategory.TRACKERS_ADS,
        cdn_provider="cloudflare",
    )
    with pytest.raises(ValidationError, match="excluded_shared_cdn cannot contain tracker rules"):
        make_bundle(
            options=ExportOptions(force_shared_cdn=True),
            items=(),
            excluded_shared_cdn=(tracker_shared,),
        )


def test_export_bundle_excluded_shared_cdn_entries_must_be_shared() -> None:
    plain = make_rule_item(RuleKind.IPV4_HOST, "93.184.216.34")

    with pytest.raises(
        ValidationError, match="excluded_shared_cdn entries must carry the shared CDN flag"
    ):
        make_bundle(items=(), excluded_shared_cdn=(plain,))


def test_export_bundle_shared_cdn_policy() -> None:
    shared = make_rule_item(RuleKind.IPV4_HOST, "93.184.216.34", cdn_provider="cloudflare")

    with pytest.raises(ValidationError, match="shared CDN rules require force_shared_cdn"):
        make_bundle(items=(shared,))

    bundle = make_bundle(
        options=ExportOptions(force_shared_cdn=True),
        items=(shared,),
    )
    assert bundle.items == (shared,)


def test_export_bundle_passive_only_rules_require_include_passive() -> None:
    passive = make_rule_item(
        RuleKind.DOMAIN_SUFFIX,
        "passive.example.com",
        passive_only=True,
    )

    with pytest.raises(ValidationError, match="passive-only rules require include_passive"):
        make_bundle(items=(passive,))

    bundle = make_bundle(
        options=ExportOptions(include_passive=True),
        items=(passive,),
    )
    assert bundle.items[0].passive_only is True
    assert make_rule_item().passive_only is False


def test_export_bundle_cidr_rules_require_bgp_prefixes_flag() -> None:
    cidr = make_rule_item(RuleKind.IPV4_CIDR, "93.184.216.0/24")
    with pytest.raises(ValidationError, match="CIDR rules require include_bgp_prefixes"):
        make_bundle(items=(cidr,))

    enabled = make_bundle(
        options=ExportOptions(include_bgp_prefixes=True),
        items=(cidr,),
    )
    assert enabled.items == (cidr,)

    excluded_cidr = make_rule_item(
        RuleKind.IPV6_CIDR,
        "2001:db8::/32",
        cdn_provider="cloudflare",
    )
    with pytest.raises(ValidationError, match="CIDR rules require include_bgp_prefixes"):
        make_bundle(items=(), excluded_shared_cdn=(excluded_cidr,))

    excluded = make_bundle(
        options=ExportOptions(include_bgp_prefixes=True),
        items=(),
        excluded_shared_cdn=(excluded_cidr,),
    )
    assert excluded.excluded_shared_cdn == (excluded_cidr,)


@pytest.mark.parametrize("name", ["rules.yaml", "dir/rules.yaml", "nested/path/file.txt"])
def test_export_artifact_accepts_relative_posix_paths(name: str) -> None:
    artifact = ExportArtifact(relative_name=name, content="payload\n")

    assert artifact.relative_name == name
    assert artifact.content == "payload\n"


@pytest.mark.parametrize(
    "name",
    [
        "",
        "/abs.txt",
        "a\\b.txt",
        "a//b",
        "./a",
        "a/../b",
        "a/b/",
        "a/b:c",
        "a/b?",
        "a/b ",
        "a/b.",
        "a/\x01b",
    ],
)
def test_export_artifact_rejects_unsafe_paths(name: str) -> None:
    with pytest.raises(ValidationError):
        ExportArtifact(relative_name=name, content="payload\n")


def test_diff_result_validates_uniqueness_and_disjointness() -> None:
    added = make_rule_item(RuleKind.DOMAIN, "new.example.com")
    removed = make_rule_item(RuleKind.DOMAIN, "old.example.com")

    result = DiffResult(added=(added,), removed=(removed,), unchanged_count=3)
    assert result.added == (added,)
    assert result.removed == (removed,)
    assert result.unchanged_count == 3

    with pytest.raises(ValidationError, match="added must not contain duplicate rule keys"):
        DiffResult(added=(added, added))
    with pytest.raises(ValidationError, match="added and removed must be disjoint"):
        DiffResult(added=(added,), removed=(added,))
    with pytest.raises(ValidationError):
        DiffResult(unchanged_count=-1)


def test_export_manifest_validates_and_round_trips() -> None:
    manifest = ExportManifest(
        export_id=EXPORT_ID,
        mode=ExportMode.DIFF,
        exporter="clash",
        sites=("b.example.com", "a.example.com", "a.example.com"),
        options=ExportOptions(include_bgp_prefixes=True),
        previous_export_id=SCAN_ID,
        exported_at=FIXED_GENERATED,
        artifacts=("rules/domains.yaml", "rules/cidrs.yaml"),
        removed_artifact="rules/removed.txt",
        item_count=2,
        removed_count=1,
    )

    assert manifest.sites == ("a.example.com", "b.example.com")
    assert manifest.schema_version == 2
    assert manifest.cursor_key == ("clash", "proxy", ("a.example.com", "b.example.com"))
    other_options = manifest.model_copy(update={"options": ExportOptions()})
    assert other_options.cursor_key == manifest.cursor_key
    restored = ExportManifest.model_validate_json(manifest.model_dump_json())
    assert restored == manifest


def test_export_manifest_rejects_bad_artifact_metadata() -> None:
    base = {
        "export_id": EXPORT_ID,
        "mode": ExportMode.ALL,
        "exporter": "clash",
        "sites": ("example.com",),
        "options": ExportOptions(),
        "exported_at": FIXED_GENERATED,
        "artifacts": ("rules.yaml",),
        "item_count": 1,
        "removed_count": 0,
    }

    with pytest.raises(ValidationError, match="relative POSIX path"):
        ExportManifest.model_validate({**base, "artifacts": ("/abs.yaml",)})
    with pytest.raises(ValidationError, match="duplicate paths"):
        ExportManifest.model_validate({**base, "artifacts": ("a.yaml", "a.yaml")})
    with pytest.raises(ValidationError, match="unsafe on Windows"):
        ExportManifest.model_validate({**base, "removed_artifact": "removed?.txt"})
    with pytest.raises(ValidationError):
        ExportManifest.model_validate({**base, "schema_version": 3})
    with pytest.raises(ValidationError, match="exporter"):
        ExportManifest.model_validate({**base, "exporter": "Bad Exporter"})
    with pytest.raises(ValidationError):
        ExportManifest.model_validate({**base, "item_count": -1})


def test_export_policy_options_defaults_and_layout_validation() -> None:
    defaults = ExportOptions()
    assert defaults.policy is ExportPolicy.PROXY
    assert defaults.layout is ExportLayout.SPLIT
    assert defaults.overlap is OverlapStrategy.WARN

    with pytest.raises(ValidationError, match="combined layout requires policy=all"):
        ExportOptions(policy=ExportPolicy.PROXY, layout=ExportLayout.COMBINED)

    combined = ExportOptions(policy=ExportPolicy.ALL, layout=ExportLayout.COMBINED)
    assert combined.policy is ExportPolicy.ALL
    assert combined.layout is ExportLayout.COMBINED


def test_combined_bundle_requires_actions_and_concrete_policy_actions_match() -> None:
    combined_options = ExportOptions(policy=ExportPolicy.ALL, layout=ExportLayout.COMBINED)
    proxy_item = make_rule_item(action=SitePolicy.PROXY)
    with pytest.raises(ValidationError, match="requires an action on every rule"):
        make_bundle(options=combined_options, items=(make_rule_item(),))
    bundle = make_bundle(options=combined_options, items=(proxy_item,))
    assert bundle.items[0].action is SitePolicy.PROXY

    with pytest.raises(ValidationError, match="rule action must match export policy"):
        make_bundle(
            options=ExportOptions(policy=ExportPolicy.PROXY),
            items=(make_rule_item(action=SitePolicy.DIRECT),),
        )
    concrete = make_bundle(
        options=ExportOptions(policy=ExportPolicy.DIRECT),
        items=(make_rule_item(action=SitePolicy.DIRECT),),
    )
    assert concrete.items[0].action is SitePolicy.DIRECT


def test_manifest_policy_is_part_of_cursor_key() -> None:
    base = {
        "export_id": EXPORT_ID,
        "mode": ExportMode.ALL,
        "exporter": "clash",
        "policy": SitePolicy.DIRECT,
        "sites": ("example.com",),
        "options": ExportOptions(policy=ExportPolicy.DIRECT),
        "exported_at": FIXED_GENERATED,
        "artifacts": ("rules.yaml",),
        "item_count": 1,
        "removed_count": 0,
    }
    manifest = ExportManifest.model_validate(base)
    assert manifest.cursor_key == ("clash", "direct", ("example.com",))
    with pytest.raises(ValidationError, match="manifest options policy"):
        ExportManifest.model_validate({**base, "options": ExportOptions(policy=ExportPolicy.PROXY)})


def test_v1_export_manifests_and_rule_items_remain_readable() -> None:
    manifest = ExportManifest.model_validate(
        {
            "schema_version": 1,
            "export_id": str(EXPORT_ID),
            "mode": "all",
            "exporter": "clash",
            "sites": ["example.com"],
            "options": {
                "include_passive": False,
                "include_bgp_prefixes": False,
                "force_shared_cdn": False,
            },
            "exported_at": "2026-01-02T03:04:11Z",
            "artifacts": ["rules.yaml"],
            "item_count": 1,
            "removed_count": 0,
        }
    )
    assert manifest.schema_version == 1
    assert manifest.policy is SitePolicy.PROXY
    assert manifest.options.policy is ExportPolicy.PROXY
    assert manifest.cursor_key == ("clash", "proxy", ("example.com",))

    item = RuleItem.model_validate(
        {
            "kind": "domain_suffix",
            "value": "example.com",
            "sites": ["example.com"],
            "category": "core",
            "origins": ["example.com"],
        }
    )
    assert item.action is None


def test_library_export_contract_validates_urls_policies_and_duplicates() -> None:
    document = LibraryExport(
        sites=(
            LibrarySiteRecord(url="https://example.com/App", policy=SitePolicy.PROXY),
            LibrarySiteRecord(url="https://direct.example/", policy=SitePolicy.DIRECT),
        )
    )
    assert document.schema_version == 2
    assert document.sites[1].policy is SitePolicy.DIRECT
    with pytest.raises(ValidationError, match="duplicate URLs"):
        LibraryExport(
            sites=(
                LibrarySiteRecord(url="https://example.com/"),
                LibrarySiteRecord(url="https://example.com/"),
            )
        )
    with pytest.raises(ValidationError):
        LibrarySiteRecord(url="https://example.com/?token=secret")
    with pytest.raises(ValidationError):
        LibrarySiteRecord.model_validate({"url": "https://example.com/", "policy": "automatic"})
