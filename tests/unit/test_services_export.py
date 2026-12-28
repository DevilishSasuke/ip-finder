from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import yaml

from ip_finder.config import AppConfig, ExportSettings
from ip_finder.contracts import (
    ExportBundle,
    ExportDisposition,
    ExportLayout,
    ExportManifest,
    ExportMode,
    ExportPolicy,
    ExportWarningCode,
    HostCategory,
    HostRecord,
    IpScope,
    OverlapStrategy,
    RuleItem,
    RuleKind,
    SitePolicy,
)
from ip_finder.core import HostCollapser
from ip_finder.services.errors import (
    DatabaseError,
    ExportError,
    ExportValidationError,
    SiteDoesNotExistError,
)
from ip_finder.services.export import ExportResult, ExportService
from ip_finder.storage import (
    Database,
    ExportRepository,
    ScanRepository,
    SiteRepository,
    StorageError,
    diff_rule_snapshots,
)
from tests.unit.factories import (
    FIXED_END,
    FIXED_GENERATED,
    FIXED_START,
    make_cdn_info,
    make_host_record,
    make_ip_record,
    make_rule_item,
    make_scan_result,
)

SiteSpec = tuple[str, SitePolicy, tuple[HostRecord, ...]]


def _seed_db(tmp_path: Path, specs: Iterable[SiteSpec]) -> Path:
    db_path = tmp_path / "export.db"
    with Database(db_path) as database:
        database.migrate()
        sites = SiteRepository(database)
        scans = ScanRepository(database)
        for site_key, policy, hosts in specs:
            sites.add(site_key, f"https://{site_key}/", policy=policy, now=FIXED_START)
            scan = make_scan_result(
                hosts=hosts,
                site_key=site_key,
                requested_url=f"https://{site_key}/",
                final_url=f"https://{site_key}/",
                scan_id=uuid4(),
                started_at=FIXED_START,
                finished_at=FIXED_END,
            )
            scans.save_scan(scan, now=FIXED_START)
    return db_path


def _replace_scan(db_path: Path, site_key: str, hosts: tuple[HostRecord, ...]) -> None:
    with Database(db_path) as database:
        database.migrate()
        scan = make_scan_result(
            hosts=hosts,
            site_key=site_key,
            requested_url=f"https://{site_key}/",
            final_url=f"https://{site_key}/",
            scan_id=uuid4(),
            started_at=FIXED_START,
            finished_at=FIXED_END,
        )
        ScanRepository(database).save_scan(scan, now=FIXED_END)


def _export(
    db_path: Path,
    output: Path,
    *,
    exporter: str = "clash",
    mode: ExportMode = ExportMode.ALL,
    policy: ExportPolicy = ExportPolicy.PROXY,
    layout: ExportLayout = ExportLayout.SPLIT,
    overlap: OverlapStrategy = OverlapStrategy.WARN,
    include_passive: bool = False,
    include_bgp_prefixes: bool = False,
    force_shared_cdn: bool = False,
    proxy_group: str | None = None,
    sites: tuple[str, ...] = (),
    config: AppConfig | None = None,
    collapser: HostCollapser | None = None,
) -> ExportResult:
    with ExportService(
        db_path,
        config=config,
        now=lambda: FIXED_GENERATED,
        collapser=collapser,
    ) as service:
        return service.export(
            output_dir=output,
            exporter=exporter,
            mode=mode,
            policy=policy,
            layout=layout,
            overlap=overlap,
            include_passive=include_passive,
            include_bgp_prefixes=include_bgp_prefixes,
            force_shared_cdn=force_shared_cdn,
            proxy_group=proxy_group,
            sites=sites,
        )


def _keys(items: Iterable[RuleItem]) -> tuple[str, ...]:
    return tuple(item.key for item in items)


def _codes(result: ExportResult) -> set[ExportWarningCode]:
    return {warning.code for warning in result.warnings}


def _manifests(db_path: Path) -> tuple[ExportManifest, ...]:
    with Database(db_path) as database:
        database.migrate()
        return tuple(ExportRepository(database).list_manifests())


def test_export_policy_proxy_all_clash_writes_rules_and_manifest(tmp_path: Path) -> None:
    site = "proxy.example"
    observed = make_host_record(
        "www.proxy.example",
        canonical_key=site,
        ips=(
            make_ip_record("93.184.216.34"),
            make_ip_record("2001:4860:4860::8888"),
            make_ip_record("10.0.0.5", scope=IpScope.PRIVATE),
        ),
    )
    tracker = make_host_record(
        "track.proxy.example",
        canonical_key=site,
        category=HostCategory.TRACKERS_ADS,
        disposition=ExportDisposition.EXCLUDED_TRACKER,
        ips=(make_ip_record("93.184.216.35"),),
    )
    passive = make_host_record(
        "passive.proxy.example",
        canonical_key=site,
        category=HostCategory.THIRD_PARTY,
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
    )
    db_path = _seed_db(tmp_path, [(site, SitePolicy.PROXY, (observed, tracker, passive))])
    output = tmp_path / "out"

    result = _export(db_path, output)

    assert tuple(path.name for path in result.written_paths) == ("rules.yaml",)
    content = (output / "rules.yaml").read_text(encoding="utf-8")
    assert content == (
        "payload:\n"
        "  - DOMAIN-SUFFIX,proxy.example\n"
        "  - IP-CIDR,93.184.216.34/32,no-resolve\n"
        "  - IP-CIDR6,2001:4860:4860::8888/128,no-resolve\n"
    )
    assert "10.0.0.5" not in content
    assert "track" not in content
    assert "passive" not in content
    assert _keys(result.bundles[0].items) == (
        "domain_suffix:proxy.example",
        "ipv4_host:93.184.216.34",
        "ipv6_host:2001:4860:4860::8888",
    )
    assert result.bundles[0].excluded_shared_cdn == ()
    assert ExportWarningCode.TRACKERS_OMITTED in _codes(result)
    assert ExportWarningCode.PASSIVE_CANDIDATES_OMITTED in _codes(result)
    assert ExportWarningCode.FIRST_DIFF_EXPORT not in _codes(result)
    assert ExportWarningCode.EMPTY_EXPORT not in _codes(result)
    assert result.removed == ()

    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        manifests = repository.list_manifests()
        assert len(manifests) == 1
        manifest = manifests[0]
        assert manifest.exporter == "clash"
        assert manifest.policy is SitePolicy.PROXY
        assert manifest.mode is ExportMode.ALL
        assert manifest.options.policy is ExportPolicy.PROXY
        assert manifest.options.layout is ExportLayout.SPLIT
        assert manifest.sites == ("proxy.example",)
        assert manifest.artifacts == ("rules.yaml",)
        assert manifest.removed_artifact is None
        assert manifest.item_count == 3
        assert manifest.removed_count == 0
        assert manifest.previous_export_id is None
        assert repository.get_cursor("clash", ("proxy.example",)) == manifest.export_id
        assert repository.get_rule_snapshot(manifest.export_id) == result.bundles[0].items


def test_export_shared_cdn_bgp_and_force_flags(tmp_path: Path) -> None:
    site = "cdn.example"
    host = make_host_record(
        "www.cdn.example",
        canonical_key=site,
        ips=(
            make_ip_record("93.184.216.34", bgp_prefix="93.184.216.0/24"),
            make_ip_record(
                "104.16.1.1",
                bgp_prefix="104.16.0.0/12",
                cdn=make_cdn_info(),
            ),
            make_ip_record("10.0.0.5", scope=IpScope.PRIVATE),
        ),
    )
    db_path = _seed_db(tmp_path, [(site, SitePolicy.PROXY, (host,))])

    default_result = _export(db_path, tmp_path / "default")
    default_bundle = default_result.bundles[0]
    assert _keys(default_bundle.items) == (
        "domain_suffix:cdn.example",
        "ipv4_host:93.184.216.34",
    )
    assert _keys(default_bundle.excluded_shared_cdn) == ("ipv4_host:104.16.1.1",)
    assert ExportWarningCode.BGP_PREFIXES_OMITTED in _codes(default_result)
    assert ExportWarningCode.SHARED_CDN_EXCLUDED in _codes(default_result)
    default_content = (tmp_path / "default" / "rules.yaml").read_text(encoding="utf-8")
    assert "104.16" not in default_content
    assert "10.0.0.5" not in default_content

    bgp_result = _export(db_path, tmp_path / "bgp", include_bgp_prefixes=True)
    bgp_bundle = bgp_result.bundles[0]
    assert _keys(bgp_bundle.items) == (
        "domain_suffix:cdn.example",
        "ipv4_cidr:93.184.216.0/24",
        "ipv4_host:93.184.216.34",
    )
    assert _keys(bgp_bundle.excluded_shared_cdn) == (
        "ipv4_cidr:104.16.0.0/12",
        "ipv4_host:104.16.1.1",
    )
    assert ExportWarningCode.BGP_PREFIXES_OMITTED not in _codes(bgp_result)
    assert {
        warning.rule
        for warning in bgp_result.warnings
        if warning.code is ExportWarningCode.SHARED_CDN_EXCLUDED
    } == {"ipv4_cidr:104.16.0.0/12", "ipv4_host:104.16.1.1"}

    forced_result = _export(
        db_path,
        tmp_path / "forced",
        include_bgp_prefixes=True,
        force_shared_cdn=True,
    )
    forced_bundle = forced_result.bundles[0]
    assert _keys(forced_bundle.items) == (
        "domain_suffix:cdn.example",
        "ipv4_cidr:104.16.0.0/12",
        "ipv4_cidr:93.184.216.0/24",
        "ipv4_host:104.16.1.1",
        "ipv4_host:93.184.216.34",
    )
    assert forced_bundle.excluded_shared_cdn == ()
    assert all(
        item.is_shared_cdn
        for item in forced_bundle.items
        if item.key in {"ipv4_cidr:104.16.0.0/12", "ipv4_host:104.16.1.1"}
    )
    assert {
        warning.rule
        for warning in forced_result.warnings
        if warning.code is ExportWarningCode.SHARED_CDN_FORCED
    } == {"ipv4_cidr:104.16.0.0/12", "ipv4_host:104.16.1.1"}


def test_export_passive_tracker_and_keenetic_ipv6_warning(tmp_path: Path) -> None:
    site = "passive.example"
    passive = make_host_record(
        "www.passive.example",
        canonical_key=site,
        category=HostCategory.THIRD_PARTY,
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        ips=(make_ip_record("2001:4860:4860::8888"),),
    )
    tracker = make_host_record(
        "track.passive.example",
        canonical_key=site,
        category=HostCategory.TRACKERS_ADS,
        disposition=ExportDisposition.EXCLUDED_TRACKER,
    )
    db_path = _seed_db(tmp_path, [(site, SitePolicy.PROXY, (passive, tracker))])

    empty_result = _export(db_path, tmp_path / "empty", exporter="keenetic_bat")
    empty_bundle = empty_result.bundles[0]
    assert empty_bundle.items == ()
    assert (tmp_path / "empty" / "routes.bat").read_text(encoding="utf-8") == ""
    assert ExportWarningCode.EMPTY_EXPORT in _codes(empty_result)
    assert ExportWarningCode.PASSIVE_CANDIDATES_OMITTED in _codes(empty_result)
    assert ExportWarningCode.TRACKERS_OMITTED in _codes(empty_result)
    assert ExportWarningCode.IPV6_UNSUPPORTED not in _codes(empty_result)

    included_result = _export(
        db_path,
        tmp_path / "included",
        exporter="keenetic_bat",
        include_passive=True,
    )
    included_bundle = included_result.bundles[0]
    assert _keys(included_bundle.items) == (
        "domain_suffix:passive.example",
        "ipv6_host:2001:4860:4860::8888",
    )
    assert all(item.passive_only for item in included_bundle.items)
    assert (tmp_path / "included" / "routes.bat").read_text(encoding="utf-8") == ""
    assert ExportWarningCode.EMPTY_EXPORT not in _codes(included_result)
    assert ExportWarningCode.PASSIVE_CANDIDATES_OMITTED not in _codes(included_result)
    assert ExportWarningCode.TRACKERS_OMITTED in _codes(included_result)
    ipv6_warnings = [
        warning
        for warning in included_result.warnings
        if warning.code is ExportWarningCode.IPV6_UNSUPPORTED
    ]
    assert len(ipv6_warnings) == 1
    assert ipv6_warnings[0].rule == "ipv6_host:2001:4860:4860::8888"
    assert any(
        warning.code is ExportWarningCode.IPV6_UNSUPPORTED for warning in included_bundle.warnings
    )
    assert all(item.category is not HostCategory.TRACKERS_ADS for item in included_bundle.items)


def test_export_ipv6_only_host_uses_128_and_bgp_prefix_with_keenetic_warning(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    site = "ipv6only.example"
    address = "2606:2800:220:1:248:1893:25c8:1946"
    host = make_host_record(
        "www.ipv6only.example",
        canonical_key=site,
        ips=(
            make_ip_record(
                address,
                asn=15133,
                asn_name="Example Edge",
                bgp_prefix="2606:2800:220::/48",
            ),
        ),
    )
    db_path = _seed_db(tmp_path, [(site, SitePolicy.PROXY, (host,))])

    default_clash = _export(
        db_path,
        tmp_path / "clash-default",
        exporter="clash",
        collapser=host_collapser,
    )
    assert set(_keys(default_clash.bundles[0].items)) == {
        "domain_suffix:ipv6only.example",
        f"ipv6_host:{address}",
    }

    bgp_clash = _export(
        db_path,
        tmp_path / "clash-bgp",
        exporter="clash",
        include_bgp_prefixes=True,
        collapser=host_collapser,
    )
    assert set(_keys(bgp_clash.bundles[0].items)) == {
        "domain_suffix:ipv6only.example",
        "ipv6_cidr:2606:2800:220::/48",
        f"ipv6_host:{address}",
    }

    keenetic = _export(
        db_path,
        tmp_path / "keenetic",
        exporter="keenetic_bat",
        include_bgp_prefixes=True,
        collapser=host_collapser,
    )
    ipv6_warnings = [
        warning
        for warning in keenetic.warnings
        if warning.code is ExportWarningCode.IPV6_UNSUPPORTED
    ]
    assert {warning.rule for warning in ipv6_warnings} == {
        f"ipv6_host:{address}",
        "ipv6_cidr:2606:2800:220::/48",
    }
    assert (tmp_path / "keenetic" / "routes.bat").read_text(encoding="utf-8") == ""


@pytest.mark.parametrize(
    ("exporter", "expected_names"),
    [
        ("clash", ("rules.proxy.yaml", "rules.direct.yaml")),
        ("keenetic_bat", ("routes.proxy.bat", "routes.direct.bat")),
        (
            "plain",
            (
                "domains.proxy.txt",
                "cidrs.proxy.txt",
                "domains.direct.txt",
                "cidrs.direct.txt",
            ),
        ),
    ],
)
def test_export_split_all_policies_writes_suffixed_artifacts(
    tmp_path: Path,
    exporter: str,
    expected_names: tuple[str, ...],
) -> None:
    proxy_host = make_host_record(
        "www.a.example",
        canonical_key="a.example",
        ips=(make_ip_record("93.184.216.34"),),
    )
    direct_host = make_host_record(
        "www.b.example",
        canonical_key="b.example",
        ips=(make_ip_record("93.184.216.40"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("a.example", SitePolicy.PROXY, (proxy_host,)),
            ("b.example", SitePolicy.DIRECT, (direct_host,)),
        ],
    )
    output = tmp_path / "out"

    result = _export(
        db_path,
        output,
        exporter=exporter,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
    )

    assert tuple(path.name for path in result.written_paths) == expected_names
    for name in expected_names:
        assert (output / name).is_file()
    assert len(result.bundles) == 2
    assert len(result.policies) == 2
    assert [policy.policy for policy in result.policies] == [
        SitePolicy.PROXY,
        SitePolicy.DIRECT,
    ]
    for bundle, exported in zip(result.bundles, result.policies, strict=True):
        assert bundle.options.policy is ExportPolicy.ALL
        assert bundle.options.layout is ExportLayout.SPLIT
        assert bundle.sites == ("a.example", "b.example")
        assert all(item.action is exported.policy for item in bundle.items)
        assert exported.manifest.policy is exported.policy
        assert exported.manifest.options.policy is ExportPolicy.ALL
        assert exported.manifest.sites == ("a.example", "b.example")
        assert exported.manifest.item_count == 2

    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        assert len(repository.list_manifests()) == 2
        proxy_manifest = next(
            policy.manifest for policy in result.policies if policy.policy is SitePolicy.PROXY
        )
        direct_manifest = next(
            policy.manifest for policy in result.policies if policy.policy is SitePolicy.DIRECT
        )
        assert (
            repository.get_cursor(exporter, ("a.example", "b.example"), policy=SitePolicy.PROXY)
            == proxy_manifest.export_id
        )
        assert (
            repository.get_cursor(exporter, ("a.example", "b.example"), policy=SitePolicy.DIRECT)
            == direct_manifest.export_id
        )
        assert _keys(repository.get_rule_snapshot(proxy_manifest.export_id)) == (
            "domain_suffix:a.example",
            "ipv4_host:93.184.216.34",
        )
        assert _keys(repository.get_rule_snapshot(direct_manifest.export_id)) == (
            "domain_suffix:b.example",
            "ipv4_host:93.184.216.40",
        )

    if exporter == "plain":
        assert (output / "domains.proxy.txt").read_text(encoding="utf-8") == "a.example\n"
        assert (output / "domains.direct.txt").read_text(encoding="utf-8") == "b.example\n"
        assert (output / "cidrs.proxy.txt").read_text(encoding="utf-8") == "93.184.216.34/32\n"
        assert (output / "cidrs.direct.txt").read_text(encoding="utf-8") == "93.184.216.40/32\n"
    elif exporter == "clash":
        assert "DOMAIN-SUFFIX,a.example" in (output / "rules.proxy.yaml").read_text(
            encoding="utf-8"
        )
        assert "DOMAIN-SUFFIX,b.example" in (output / "rules.direct.yaml").read_text(
            encoding="utf-8"
        )
    else:
        assert "93.184.216.34" in (output / "routes.proxy.bat").read_text(encoding="utf-8")
        assert "93.184.216.40" in (output / "routes.direct.bat").read_text(encoding="utf-8")


def test_export_combined_clash_actions_config_group_and_manifests(tmp_path: Path) -> None:
    proxy_host = make_host_record(
        "www.a.example",
        canonical_key="a.example",
        ips=(make_ip_record("93.184.216.34"),),
    )
    direct_host = make_host_record(
        "www.b.example",
        canonical_key="b.example",
        ips=(make_ip_record("93.184.216.40"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("a.example", SitePolicy.PROXY, (proxy_host,)),
            ("b.example", SitePolicy.DIRECT, (direct_host,)),
        ],
    )
    config = AppConfig(export=ExportSettings(clash_proxy_group="VPN"))
    output = tmp_path / "combined"

    result = _export(
        db_path,
        output,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.COMBINED,
        config=config,
    )

    assert tuple(path.name for path in result.written_paths) == ("rules.yaml",)
    parsed = yaml.safe_load((output / "rules.yaml").read_text(encoding="utf-8"))
    assert parsed == {
        "rules": [
            "DOMAIN-SUFFIX,a.example,VPN",
            "DOMAIN-SUFFIX,b.example,DIRECT",
            "IP-CIDR,93.184.216.34/32,VPN,no-resolve",
            "IP-CIDR,93.184.216.40/32,DIRECT,no-resolve",
        ]
    }
    assert len(result.bundles) == 1
    bundle = result.bundles[0]
    assert bundle.options.policy is ExportPolicy.ALL
    assert bundle.options.layout is ExportLayout.COMBINED
    assert {item.action for item in bundle.items} == {SitePolicy.PROXY, SitePolicy.DIRECT}
    assert len(result.policies) == 2
    for exported in result.policies:
        assert exported.manifest.artifacts == ("rules.yaml",)
        assert exported.manifest.options.layout is ExportLayout.COMBINED
        assert exported.manifest.options.policy is ExportPolicy.ALL
        assert exported.manifest.item_count == 2
        assert exported.manifest.removed_count == 0
        assert exported.manifest.sites == ("a.example", "b.example")

    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        assert len(repository.list_manifests()) == 2
        assert {
            repository.get_cursor("clash", ("a.example", "b.example"), policy=SitePolicy.PROXY),
            repository.get_cursor("clash", ("a.example", "b.example"), policy=SitePolicy.DIRECT),
        } == {policy.manifest.export_id for policy in result.policies}
        for exported in result.policies:
            expected = (
                ("domain_suffix:a.example", "ipv4_host:93.184.216.34")
                if exported.policy is SitePolicy.PROXY
                else ("domain_suffix:b.example", "ipv4_host:93.184.216.40")
            )
            assert _keys(repository.get_rule_snapshot(exported.manifest.export_id)) == expected

    override = _export(
        db_path,
        tmp_path / "override",
        policy=ExportPolicy.ALL,
        layout=ExportLayout.COMBINED,
        proxy_group="WG",
        config=config,
    )
    override_content = (tmp_path / "override" / "rules.yaml").read_text(encoding="utf-8")
    assert "DOMAIN-SUFFIX,a.example,WG" in override_content
    assert "DOMAIN-SUFFIX,a.example,VPN" not in override_content
    assert "IP-CIDR,93.184.216.34/32,WG,no-resolve" in override_content
    assert override.bundles[0].warnings == ()


def test_export_combined_is_rejected_for_plain_keenetic_and_invalid_options(
    tmp_path: Path,
) -> None:
    host = make_host_record(
        "www.a.example",
        canonical_key="a.example",
        ips=(make_ip_record("93.184.216.34"),),
    )
    db_path = _seed_db(tmp_path, [("a.example", SitePolicy.PROXY, (host,))])

    for exporter in ("plain", "keenetic_bat"):
        output = tmp_path / f"bad-{exporter}"
        with pytest.raises(ExportValidationError, match="combined"):
            _export(
                db_path,
                output,
                exporter=exporter,
                policy=ExportPolicy.ALL,
                layout=ExportLayout.COMBINED,
            )
        assert not output.exists()

    with pytest.raises(ExportValidationError, match="Invalid export options"):
        _export(
            db_path,
            tmp_path / "bad-policy",
            policy=ExportPolicy.PROXY,
            layout=ExportLayout.COMBINED,
        )
    assert _manifests(db_path) == ()


def test_export_overlap_warn_split_keeps_rules_and_combined_rejects_conflict(
    tmp_path: Path,
) -> None:
    proxy_host = make_host_record(
        "www.example.com",
        canonical_key="example.com",
        ips=(make_ip_record("93.184.216.34"),),
    )
    direct_host = make_host_record(
        "sub.example.com",
        canonical_key="sub.example.com",
        ips=(make_ip_record("93.184.216.34"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("example.com", SitePolicy.PROXY, (proxy_host,)),
            ("sub.example.com", SitePolicy.DIRECT, (direct_host,)),
        ],
    )
    warn_output = tmp_path / "warn"

    warn_result = _export(
        db_path,
        warn_output,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
        overlap=OverlapStrategy.WARN,
    )

    overlap_warnings = [
        warning
        for warning in warn_result.warnings
        if warning.code is ExportWarningCode.POLICY_OVERLAP
    ]
    assert {warning.rule for warning in overlap_warnings} == {
        "domain_suffix:example.com",
        "ipv4_host:93.184.216.34",
    }
    assert ExportWarningCode.POLICY_OVERLAP_RESOLVED not in _codes(warn_result)
    bundles = {bundle.items[0].action: bundle for bundle in warn_result.bundles if bundle.items}
    assert _keys(bundles[SitePolicy.PROXY].items) == (
        "domain_suffix:example.com",
        "ipv4_host:93.184.216.34",
    )
    assert _keys(bundles[SitePolicy.DIRECT].items) == (
        "domain_suffix:sub.example.com",
        "ipv4_host:93.184.216.34",
    )
    policies = {exported.policy: exported for exported in warn_result.policies}
    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        assert _keys(
            repository.get_rule_snapshot(policies[SitePolicy.PROXY].manifest.export_id)
        ) == ("domain_suffix:example.com", "ipv4_host:93.184.216.34")
        assert _keys(
            repository.get_rule_snapshot(policies[SitePolicy.DIRECT].manifest.export_id)
        ) == ("domain_suffix:sub.example.com", "ipv4_host:93.184.216.34")

    bad_output = tmp_path / "combined-warn"
    with pytest.raises(ExportValidationError, match="prefer-direct"):
        _export(
            db_path,
            bad_output,
            policy=ExportPolicy.ALL,
            layout=ExportLayout.COMBINED,
            overlap=OverlapStrategy.WARN,
        )
    assert not bad_output.exists()
    assert len(_manifests(db_path)) == 2


def test_export_prefer_direct_suppresses_proxy_in_snapshot_and_diff(tmp_path: Path) -> None:
    proxy_host = make_host_record(
        "www.example.com",
        canonical_key="example.com",
        ips=(make_ip_record("93.184.216.34"),),
    )
    direct_host = make_host_record(
        "sub.example.com",
        canonical_key="sub.example.com",
        ips=(make_ip_record("93.184.216.34"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("example.com", SitePolicy.PROXY, (proxy_host,)),
            ("sub.example.com", SitePolicy.DIRECT, (direct_host,)),
        ],
    )
    first_output = tmp_path / "first"
    first = _export(
        db_path,
        first_output,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
        overlap=OverlapStrategy.WARN,
    )
    assert ExportWarningCode.FIRST_DIFF_EXPORT in _codes(first)
    first_ids = {exported.policy: exported.manifest.export_id for exported in first.policies}

    second_output = tmp_path / "second"
    second = _export(
        db_path,
        second_output,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
        overlap=OverlapStrategy.PREFER_DIRECT,
    )

    assert {
        warning.rule
        for warning in second.warnings
        if warning.code is ExportWarningCode.POLICY_OVERLAP_RESOLVED
    } == {"domain_suffix:example.com", "ipv4_host:93.184.216.34"}
    assert ExportWarningCode.REMOVED_RULES_PRESENT in _codes(second)
    bundles = {
        exported.policy: bundle
        for bundle, exported in zip(second.bundles, second.policies, strict=True)
    }
    proxy_bundle = bundles[SitePolicy.PROXY]
    direct_bundle = bundles[SitePolicy.DIRECT]
    assert proxy_bundle.items == ()
    assert _keys(proxy_bundle.removed) == (
        "domain_suffix:example.com",
        "ipv4_host:93.184.216.34",
    )
    assert direct_bundle.items == ()
    assert direct_bundle.removed == ()
    sidecar = second_output / "rules.proxy.yaml.removed.txt"
    assert sidecar.read_text(encoding="utf-8") == (
        "domain_suffix:example.com\nipv4_host:93.184.216.34\n"
    )
    assert not (second_output / "rules.direct.yaml.removed.txt").exists()
    assert (second_output / "rules.proxy.yaml").read_text(encoding="utf-8") == "payload: []\n"
    assert _keys(second.removed) == (
        "domain_suffix:example.com",
        "ipv4_host:93.184.216.34",
    )
    assert {
        exported.policy: exported.manifest.previous_export_id for exported in second.policies
    } == {
        SitePolicy.PROXY: first_ids[SitePolicy.PROXY],
        SitePolicy.DIRECT: first_ids[SitePolicy.DIRECT],
    }

    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        exported = {policy.policy: policy for policy in second.policies}
        assert repository.get_rule_snapshot(exported[SitePolicy.PROXY].manifest.export_id) == ()
        assert _keys(
            repository.get_rule_snapshot(exported[SitePolicy.DIRECT].manifest.export_id)
        ) == ("domain_suffix:sub.example.com", "ipv4_host:93.184.216.34")


@pytest.mark.parametrize(
    ("strategy", "expected_action", "suppressed_rule"),
    [
        (
            OverlapStrategy.PREFER_DIRECT,
            SitePolicy.DIRECT,
            "domain_suffix:example.com",
        ),
        (
            OverlapStrategy.PREFER_PROXY,
            SitePolicy.PROXY,
            "domain_suffix:sub.example.com",
        ),
    ],
)
def test_export_combined_overlap_priority(
    tmp_path: Path,
    strategy: OverlapStrategy,
    expected_action: SitePolicy,
    suppressed_rule: str,
) -> None:
    proxy_host = make_host_record(
        "www.example.com",
        canonical_key="example.com",
    )
    direct_host = make_host_record(
        "sub.example.com",
        canonical_key="sub.example.com",
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("example.com", SitePolicy.PROXY, (proxy_host,)),
            ("sub.example.com", SitePolicy.DIRECT, (direct_host,)),
        ],
    )
    output = tmp_path / "out"

    result = _export(
        db_path,
        output,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.COMBINED,
        overlap=strategy,
    )

    expected_value = "example.com" if expected_action is SitePolicy.PROXY else "sub.example.com"
    expected_target = "PROXY" if expected_action is SitePolicy.PROXY else "DIRECT"
    parsed = yaml.safe_load((output / "rules.yaml").read_text(encoding="utf-8"))
    assert parsed == {"rules": [f"DOMAIN-SUFFIX,{expected_value},{expected_target}"]}
    assert len(result.bundles[0].items) == 1
    assert result.bundles[0].items[0].action is expected_action
    resolved = [
        warning
        for warning in result.warnings
        if warning.code is ExportWarningCode.POLICY_OVERLAP_RESOLVED
    ]
    assert len(resolved) == 1
    assert resolved[0].rule == suppressed_rule
    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        exported = {policy.policy: policy for policy in result.policies}
        assert _keys(
            repository.get_rule_snapshot(exported[expected_action].manifest.export_id)
        ) == (f"domain_suffix:{expected_value}",)
        other = SitePolicy.PROXY if expected_action is SitePolicy.DIRECT else SitePolicy.DIRECT
        assert repository.get_rule_snapshot(exported[other].manifest.export_id) == ()


def test_export_diff_lifecycle_sidecar_and_filter_flag_change(tmp_path: Path) -> None:
    site = "diff.example"
    initial_host = make_host_record(
        "www.diff.example",
        canonical_key=site,
        ips=(make_ip_record("93.184.216.34", bgp_prefix="93.184.216.0/24"),),
    )
    db_path = _seed_db(tmp_path, [(site, SitePolicy.PROXY, (initial_host,))])
    output = tmp_path / "out"

    first = _export(db_path, output, mode=ExportMode.DIFF)
    first_manifest = first.policies[0].manifest
    assert _keys(first.bundles[0].items) == (
        "domain_suffix:diff.example",
        "ipv4_host:93.184.216.34",
    )
    assert first.bundles[0].removed == ()
    assert first.bundles[0].previous_export_id is None
    assert ExportWarningCode.FIRST_DIFF_EXPORT in _codes(first)
    assert not (output / "rules.yaml.removed.txt").exists()
    assert first_manifest.previous_export_id is None
    assert first_manifest.removed_artifact is None
    assert first_manifest.item_count == 2

    second = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        include_bgp_prefixes=True,
    )
    second_manifest = second.policies[0].manifest
    assert _keys(second.bundles[0].items) == ("ipv4_cidr:93.184.216.0/24",)
    assert second.bundles[0].removed == ()
    assert second.bundles[0].previous_export_id == first_manifest.export_id
    assert ExportWarningCode.FIRST_DIFF_EXPORT not in _codes(second)
    assert (output / "rules.yaml").read_text(encoding="utf-8") == (
        "payload:\n  - IP-CIDR,93.184.216.0/24,no-resolve\n"
    )
    assert second_manifest.previous_export_id == first_manifest.export_id
    assert second_manifest.item_count == 1
    assert second_manifest.removed_count == 0

    replaced_host = make_host_record(
        "www.diff.example",
        canonical_key=site,
        ips=(make_ip_record("93.184.216.35"),),
    )
    _replace_scan(db_path, site, (replaced_host,))
    third = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        include_bgp_prefixes=True,
    )
    third_manifest = third.policies[0].manifest
    assert _keys(third.bundles[0].items) == ("ipv4_host:93.184.216.35",)
    assert _keys(third.bundles[0].removed) == (
        "ipv4_cidr:93.184.216.0/24",
        "ipv4_host:93.184.216.34",
    )
    assert _keys(third.removed) == (
        "ipv4_cidr:93.184.216.0/24",
        "ipv4_host:93.184.216.34",
    )
    assert ExportWarningCode.REMOVED_RULES_PRESENT in _codes(third)
    assert (output / "rules.yaml").read_text(encoding="utf-8") == (
        "payload:\n  - IP-CIDR,93.184.216.35/32,no-resolve\n"
    )
    assert (output / "rules.yaml.removed.txt").read_text(encoding="utf-8") == (
        "ipv4_cidr:93.184.216.0/24\nipv4_host:93.184.216.34\n"
    )
    assert third_manifest.previous_export_id == second_manifest.export_id
    assert third_manifest.removed_artifact == "rules.yaml.removed.txt"
    assert third_manifest.item_count == 1
    assert third_manifest.removed_count == 2

    fourth = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        include_bgp_prefixes=True,
    )
    fourth_manifest = fourth.policies[0].manifest
    assert fourth.bundles[0].items == ()
    assert fourth.bundles[0].removed == ()
    assert fourth.removed == ()
    assert ExportWarningCode.REMOVED_RULES_PRESENT not in _codes(fourth)
    assert ExportWarningCode.EMPTY_EXPORT not in _codes(fourth)
    assert (output / "rules.yaml").read_text(encoding="utf-8") == "payload: []\n"
    assert fourth_manifest.removed_artifact is None
    assert fourth_manifest.previous_export_id == third_manifest.export_id


def test_export_split_all_diff_writes_separate_policy_sidecars(tmp_path: Path) -> None:
    proxy_host = make_host_record(
        "www.proxy.example",
        canonical_key="proxy.example",
        ips=(make_ip_record("93.184.216.34"),),
    )
    direct_host = make_host_record(
        "www.direct.example",
        canonical_key="direct.example",
        ips=(make_ip_record("93.184.216.40"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("proxy.example", SitePolicy.PROXY, (proxy_host,)),
            ("direct.example", SitePolicy.DIRECT, (direct_host,)),
        ],
    )
    output = tmp_path / "out"
    _export(db_path, output, policy=ExportPolicy.ALL, layout=ExportLayout.SPLIT)

    _replace_scan(
        db_path,
        "proxy.example",
        (
            make_host_record(
                "www.proxy.example",
                canonical_key="proxy.example",
                ips=(make_ip_record("93.184.216.35"),),
            ),
        ),
    )
    _replace_scan(
        db_path,
        "direct.example",
        (
            make_host_record(
                "www.direct.example",
                canonical_key="direct.example",
                ips=(make_ip_record("93.184.216.41"),),
            ),
        ),
    )

    result = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
    )

    assert (output / "rules.proxy.yaml").read_text(encoding="utf-8") == (
        "payload:\n  - IP-CIDR,93.184.216.35/32,no-resolve\n"
    )
    assert (output / "rules.direct.yaml").read_text(encoding="utf-8") == (
        "payload:\n  - IP-CIDR,93.184.216.41/32,no-resolve\n"
    )
    assert (output / "rules.proxy.yaml.removed.txt").read_text(encoding="utf-8") == (
        "ipv4_host:93.184.216.34\n"
    )
    assert (output / "rules.direct.yaml.removed.txt").read_text(encoding="utf-8") == (
        "ipv4_host:93.184.216.40\n"
    )
    assert _keys(result.removed) == (
        "ipv4_host:93.184.216.34",
        "ipv4_host:93.184.216.40",
    )
    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        for exported in result.policies:
            manifest = exported.manifest
            assert manifest.removed_artifact is not None
            assert manifest.removed_count == 1
            assert manifest.item_count == 1
            assert (
                repository.get_cursor(
                    "clash",
                    ("direct.example", "proxy.example"),
                    policy=exported.policy,
                )
                == manifest.export_id
            )
            expected = (
                ("domain_suffix:direct.example", "ipv4_host:93.184.216.41")
                if exported.policy is SitePolicy.DIRECT
                else ("domain_suffix:proxy.example", "ipv4_host:93.184.216.35")
            )
            assert _keys(repository.get_rule_snapshot(manifest.export_id)) == expected


def test_export_combined_diff_has_single_sidecar_and_per_policy_manifests(
    tmp_path: Path,
) -> None:
    proxy_host = make_host_record(
        "www.proxy.example",
        canonical_key="proxy.example",
        ips=(make_ip_record("93.184.216.34"),),
    )
    direct_host = make_host_record(
        "www.direct.example",
        canonical_key="direct.example",
        ips=(make_ip_record("93.184.216.40"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("proxy.example", SitePolicy.PROXY, (proxy_host,)),
            ("direct.example", SitePolicy.DIRECT, (direct_host,)),
        ],
    )
    output = tmp_path / "out"
    first = _export(
        db_path,
        output,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.COMBINED,
    )
    first_ids = {policy.policy: policy.manifest.export_id for policy in first.policies}
    _replace_scan(
        db_path,
        "proxy.example",
        (
            make_host_record(
                "www.proxy.example",
                canonical_key="proxy.example",
                ips=(make_ip_record("93.184.216.35"),),
            ),
        ),
    )
    _replace_scan(
        db_path,
        "direct.example",
        (
            make_host_record(
                "www.direct.example",
                canonical_key="direct.example",
                ips=(make_ip_record("93.184.216.41"),),
            ),
        ),
    )

    second = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.COMBINED,
    )

    parsed = yaml.safe_load((output / "rules.yaml").read_text(encoding="utf-8"))
    assert parsed == {
        "rules": [
            "IP-CIDR,93.184.216.35/32,PROXY,no-resolve",
            "IP-CIDR,93.184.216.41/32,DIRECT,no-resolve",
        ]
    }
    assert (output / "rules.yaml.removed.txt").read_text(encoding="utf-8") == (
        "ipv4_host:93.184.216.34\nipv4_host:93.184.216.40\n"
    )
    assert len(second.bundles) == 1
    assert _keys(second.bundles[0].items) == (
        "ipv4_host:93.184.216.35",
        "ipv4_host:93.184.216.41",
    )
    assert _keys(second.bundles[0].removed) == (
        "ipv4_host:93.184.216.34",
        "ipv4_host:93.184.216.40",
    )
    for exported in second.policies:
        assert exported.manifest.previous_export_id == first_ids[exported.policy]
        assert exported.manifest.removed_artifact == "rules.yaml.removed.txt"
        assert exported.manifest.item_count == 1
        assert exported.manifest.removed_count == 1


def test_export_cursor_is_isolated_by_format_policy_and_site_set(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    def host(site_key: str) -> HostRecord:
        return make_host_record(
            f"www.{site_key}",
            canonical_key=site_key,
            ips=(make_ip_record("93.184.216.34"),),
        )

    db_path = _seed_db(
        tmp_path,
        [
            ("a.example", SitePolicy.PROXY, (host("a.example"),)),
            ("b.example", SitePolicy.DIRECT, (host("b.example"),)),
            ("c.example", SitePolicy.PROXY, (host("c.example"),)),
        ],
    )
    output = tmp_path / "out"

    first = _export(db_path, output, mode=ExportMode.DIFF, policy=ExportPolicy.PROXY)
    assert ExportWarningCode.FIRST_DIFF_EXPORT in _codes(first)

    again = _export(db_path, output, mode=ExportMode.DIFF, policy=ExportPolicy.PROXY)
    assert ExportWarningCode.FIRST_DIFF_EXPORT not in _codes(again)

    direct = _export(db_path, output, mode=ExportMode.DIFF, policy=ExportPolicy.DIRECT)
    assert ExportWarningCode.FIRST_DIFF_EXPORT in _codes(direct)

    proxy_again = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.PROXY,
    )
    assert ExportWarningCode.FIRST_DIFF_EXPORT not in _codes(proxy_again)

    plain = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        exporter="plain",
        policy=ExportPolicy.PROXY,
    )
    assert ExportWarningCode.FIRST_DIFF_EXPORT in _codes(plain)

    subset = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.PROXY,
        sites=("a.example",),
        collapser=host_collapser,
    )
    assert ExportWarningCode.FIRST_DIFF_EXPORT in _codes(subset)
    assert subset.bundles[0].sites == ("a.example",)
    subset_again = _export(
        db_path,
        output,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.PROXY,
        sites=("a.example",),
        collapser=host_collapser,
    )
    assert ExportWarningCode.FIRST_DIFF_EXPORT not in _codes(subset_again)


def test_export_request_selection_and_validation_errors(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    host = make_host_record(
        "www.a.example",
        canonical_key="a.example",
        ips=(make_ip_record("93.184.216.34"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("a.example", SitePolicy.PROXY, (host,)),
            ("b.example", SitePolicy.DIRECT, ()),
        ],
    )
    output = tmp_path / "out"

    selected = _export(
        db_path,
        output,
        policy=ExportPolicy.PROXY,
        sites=("www.a.example",),
        collapser=host_collapser,
    )
    assert selected.bundles[0].sites == ("a.example",)
    assert selected.policies[0].manifest.sites == ("a.example",)

    with pytest.raises(SiteDoesNotExistError, match="missing.example"):
        _export(
            db_path,
            output,
            sites=("missing.example",),
            collapser=host_collapser,
        )

    with pytest.raises(ExportValidationError, match="No selected sites have policy direct"):
        _export(
            db_path,
            output,
            policy=ExportPolicy.DIRECT,
            sites=("a.example",),
            collapser=host_collapser,
        )

    with pytest.raises(ExportValidationError, match="Unknown export format"):
        _export(db_path, output, exporter="wireguard")

    with pytest.raises(ExportValidationError, match="proxy group"):
        _export(
            db_path,
            output,
            policy=ExportPolicy.ALL,
            layout=ExportLayout.COMBINED,
            proxy_group="bad,group",
        )

    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        assert len(repository.list_manifests()) == 1
        assert repository.get_cursor("clash", ("b.example",), policy=SitePolicy.DIRECT) is None


def test_export_empty_library_raises_clean_error(tmp_path: Path) -> None:
    db_path = _seed_db(tmp_path, [])
    with pytest.raises(ExportError, match="No library sites selected"):
        _export(db_path, tmp_path / "out")


def test_export_write_failure_restores_files_and_does_not_advance_cursor(
    tmp_path: Path,
) -> None:
    site = "atomic.example"
    host = make_host_record(
        "www.atomic.example",
        canonical_key=site,
        ips=(make_ip_record("93.184.216.34"),),
    )
    db_path = _seed_db(tmp_path, [(site, SitePolicy.PROXY, (host,))])
    output = tmp_path / "out"
    first = _export(db_path, output, exporter="plain")
    first_manifest = first.policies[0].manifest
    original_domains = (output / "domains.txt").read_bytes()
    assert original_domains == b"atomic.example\n"

    _replace_scan(
        db_path,
        site,
        (
            make_host_record(
                "www.atomic.example",
                canonical_key=site,
                ips=(make_ip_record("93.184.216.34"),),
            ),
            make_host_record(
                "www.second.example",
                canonical_key="second.example",
                ips=(make_ip_record("93.184.216.35"),),
            ),
        ),
    )
    cidrs_path = output / "cidrs.txt"
    cidrs_path.unlink()
    cidrs_path.mkdir()

    with pytest.raises(ExportError, match="atomically"):
        _export(db_path, output, exporter="plain")

    assert (output / "domains.txt").read_bytes() == original_domains
    assert cidrs_path.is_dir()
    assert not list(output.glob("*.tmp"))
    assert _manifests(db_path) == (first_manifest,)
    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        assert (
            repository.get_cursor("plain", ("atomic.example",), policy=SitePolicy.PROXY)
            == first_manifest.export_id
        )
        assert repository.get_rule_snapshot(first_manifest.export_id) == first.bundles[0].items

    cidrs_path.rmdir()
    retry = _export(db_path, output, exporter="plain")
    assert retry.policies[0].manifest.item_count == 4
    assert (output / "domains.txt").read_text(encoding="utf-8") == (
        "atomic.example\nsecond.example\n"
    )
    assert len(_manifests(db_path)) == 2
    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        assert (
            repository.get_cursor("plain", ("atomic.example",), policy=SitePolicy.PROXY)
            == retry.policies[0].manifest.export_id
        )


def test_export_database_failure_rolls_back_both_policy_cursors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy_host = make_host_record(
        "www.proxy.example",
        canonical_key="proxy.example",
        ips=(make_ip_record("93.184.216.34"),),
    )
    direct_host = make_host_record(
        "www.direct.example",
        canonical_key="direct.example",
        ips=(make_ip_record("93.184.216.40"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("proxy.example", SitePolicy.PROXY, (proxy_host,)),
            ("direct.example", SitePolicy.DIRECT, (direct_host,)),
        ],
    )
    original_set_cursor = ExportRepository.set_cursor

    def failing_set_cursor(
        self: ExportRepository,
        exporter: str,
        sites: Iterable[str],
        export_id: UUID | str,
        *,
        policy: SitePolicy = SitePolicy.PROXY,
        updated_at: datetime | None = None,
    ) -> None:
        if policy is SitePolicy.DIRECT:
            raise StorageError("simulated cursor failure")
        original_set_cursor(
            self,
            exporter,
            sites,
            export_id,
            policy=policy,
            updated_at=updated_at,
        )

    monkeypatch.setattr(ExportRepository, "set_cursor", failing_set_cursor)
    output = tmp_path / "out"
    with pytest.raises(DatabaseError, match="simulated cursor failure"):
        _export(
            db_path,
            output,
            policy=ExportPolicy.ALL,
            layout=ExportLayout.SPLIT,
        )

    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        assert repository.list_manifests() == ()
        assert repository.get_cursor("clash", ("direct.example", "proxy.example")) is None
        assert (
            repository.get_cursor(
                "clash",
                ("direct.example", "proxy.example"),
                policy=SitePolicy.DIRECT,
            )
            is None
        )

    monkeypatch.setattr(ExportRepository, "set_cursor", original_set_cursor)
    retry = _export(
        db_path,
        output,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
    )
    assert len(_manifests(db_path)) == 2
    with Database(db_path) as database:
        database.migrate()
        repository = ExportRepository(database)
        for exported in retry.policies:
            assert (
                repository.get_cursor(
                    "clash",
                    ("direct.example", "proxy.example"),
                    policy=exported.policy,
                )
                == exported.manifest.export_id
            )


@pytest.mark.parametrize(
    ("proxy_ip", "direct_ip", "prefix", "proxy_key"),
    [
        (
            "93.184.216.34",
            "93.184.216.40",
            "93.184.216.0/24",
            "ipv4_host:93.184.216.34",
        ),
        (
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "2001:4860:4860::/48",
            "ipv6_host:2001:4860:4860::8888",
        ),
    ],
)
def test_export_overlap_detects_ip_cidr_containment(
    tmp_path: Path,
    proxy_ip: str,
    direct_ip: str,
    prefix: str,
    proxy_key: str,
) -> None:
    proxy_host = make_host_record(
        "www.proxy.example",
        canonical_key="proxy.example",
        ips=(make_ip_record(proxy_ip),),
    )
    direct_host = make_host_record(
        "www.direct.example",
        canonical_key="direct.example",
        ips=(make_ip_record(direct_ip, bgp_prefix=prefix),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("proxy.example", SitePolicy.PROXY, (proxy_host,)),
            ("direct.example", SitePolicy.DIRECT, (direct_host,)),
        ],
    )

    result = _export(
        db_path,
        tmp_path / "out",
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
        overlap=OverlapStrategy.WARN,
        include_bgp_prefixes=True,
    )

    overlap_warnings = [
        warning for warning in result.warnings if warning.code is ExportWarningCode.POLICY_OVERLAP
    ]
    assert [warning.rule for warning in overlap_warnings] == [proxy_key]
    version = "ipv4" if ":" not in proxy_ip else "ipv6"
    assert _keys(result.bundles[0].items) == (
        "domain_suffix:proxy.example",
        proxy_key,
    )
    assert f"{version}_cidr:{prefix}" in _keys(result.bundles[1].items)


def test_export_deduplicates_rules_and_merges_metadata(tmp_path: Path) -> None:
    first = make_host_record(
        "a.cdn.example",
        canonical_key="cdn.example",
        category=HostCategory.THIRD_PARTY,
        ips=(make_ip_record("93.184.216.34"),),
    )
    second = make_host_record(
        "b.cdn.example",
        canonical_key="cdn.example",
        category=HostCategory.CORE,
        ips=(make_ip_record("93.184.216.34"),),
    )
    db_path = _seed_db(
        tmp_path,
        [
            ("a.example", SitePolicy.PROXY, (first,)),
            ("b.example", SitePolicy.PROXY, (second,)),
        ],
    )

    result = _export(db_path, tmp_path / "out")
    bundle = result.bundles[0]

    assert _keys(bundle.items) == (
        "domain_suffix:cdn.example",
        "ipv4_host:93.184.216.34",
    )
    for item in bundle.items:
        assert item.sites == ("a.example", "b.example")
        assert item.origins == ("a.cdn.example", "b.cdn.example")
        assert item.category is HostCategory.CORE
    assert bundle.items[0].value == "cdn.example"
    assert bundle.items[1].value == "93.184.216.34"
    assert result.warnings == ()


def test_diff_rule_snapshots_is_pure_and_key_based() -> None:
    unchanged_old = make_rule_item(
        RuleKind.DOMAIN_SUFFIX,
        "same.example",
        sites=("a.example",),
    )
    unchanged_new = make_rule_item(
        RuleKind.DOMAIN_SUFFIX,
        "same.example",
        sites=("b.example",),
    )
    removed = make_rule_item(RuleKind.IPV4_HOST, "93.184.216.34")
    added = make_rule_item(RuleKind.IPV4_HOST, "93.184.216.35")
    previous = (unchanged_old, removed)
    current = (added, unchanged_new)

    result = diff_rule_snapshots(previous, current)

    assert result.added == (added,)
    assert result.removed == (removed,)
    assert result.unchanged_count == 1
    assert _keys(result.added) == ("ipv4_host:93.184.216.35",)
    assert _keys(result.removed) == ("ipv4_host:93.184.216.34",)
    assert previous == (unchanged_old, removed)
    assert current == (added, unchanged_new)


def test_export_bundle_round_trips_contract_json(tmp_path: Path) -> None:
    host = make_host_record(
        "www.a.example",
        canonical_key="a.example",
        ips=(make_ip_record("93.184.216.34"),),
    )
    db_path = _seed_db(tmp_path, [("a.example", SitePolicy.PROXY, (host,))])
    result = _export(db_path, tmp_path / "out")
    bundle = result.bundles[0]
    assert ExportBundle.model_validate_json(bundle.model_dump_json()) == bundle
