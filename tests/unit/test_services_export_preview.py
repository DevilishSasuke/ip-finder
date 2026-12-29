from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from ip_finder.config import AppConfig, ExportSettings
from ip_finder.contracts import (
    ExportDisposition,
    ExportLayout,
    ExportMode,
    ExportPolicy,
    ExportWarningCode,
    HostCategory,
    HostRecord,
    IpScope,
    OverlapStrategy,
    SitePolicy,
)
from ip_finder.core import HostCollapser
from ip_finder.services.errors import ExportError, ExportValidationError, SiteDoesNotExistError
from ip_finder.services.export import ExportPreview, ExportService
from ip_finder.storage import (
    Database,
    ExportRepository,
    ScanRepository,
    SiteRepository,
)
from tests.unit.factories import (
    FIXED_END,
    FIXED_GENERATED,
    FIXED_START,
    make_cdn_info,
    make_host_record,
    make_ip_record,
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


def _snapshot_database(path: Path) -> dict[str, list[tuple[object, ...]]]:
    connection = sqlite3.connect(path)
    try:
        tables = [
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            )
        ]
        return {
            table: sorted(
                connection.execute(f'SELECT * FROM "{table}"').fetchall(),
                key=repr,
            )
            for table in tables
        }
    finally:
        connection.close()


def _snapshot_files(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _preview(
    db_path: Path,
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
    now: Callable[[], datetime] | None = None,
) -> ExportPreview:
    with ExportService(
        db_path,
        config=config,
        now=lambda: FIXED_GENERATED if now is None else now(),
        collapser=collapser,
    ) as service:
        return service.preview_export(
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


def _seed_rich_library(tmp_path: Path) -> Path:
    proxy_host = make_host_record(
        "www.proxy.example",
        canonical_key="proxy.example",
        ips=(
            make_ip_record("93.184.216.34", bgp_prefix="93.184.216.0/24"),
            make_ip_record("2001:4860:4860::8888", bgp_prefix="2001:4860:4860::/48"),
            make_ip_record(
                "104.16.1.1",
                bgp_prefix="104.16.0.0/12",
                cdn=make_cdn_info(),
            ),
            make_ip_record("10.0.0.5", scope=IpScope.PRIVATE),
        ),
    )
    proxy_passive = make_host_record(
        "passive.proxy.example",
        canonical_key="proxy.example",
        category=HostCategory.THIRD_PARTY,
        disposition=ExportDisposition.PASSIVE_CANDIDATE,
        ips=(make_ip_record("93.184.216.40"),),
    )
    proxy_tracker = make_host_record(
        "track.proxy.example",
        canonical_key="proxy.example",
        category=HostCategory.TRACKERS_ADS,
        disposition=ExportDisposition.EXCLUDED_TRACKER,
        ips=(make_ip_record("93.184.216.39"),),
    )
    direct_host = make_host_record(
        "www.direct.example",
        canonical_key="direct.example",
        ips=(make_ip_record("93.184.216.50", bgp_prefix="93.184.216.0/24"),),
    )
    return _seed_db(
        tmp_path,
        [
            ("proxy.example", SitePolicy.PROXY, (proxy_host, proxy_passive, proxy_tracker)),
            ("direct.example", SitePolicy.DIRECT, (direct_host,)),
        ],
    )


@pytest.mark.parametrize(
    ("exporter", "mode", "policy", "layout", "overlap", "flags"),
    [
        (
            "clash",
            ExportMode.ALL,
            ExportPolicy.PROXY,
            ExportLayout.SPLIT,
            OverlapStrategy.WARN,
            (False, False, False),
        ),
        (
            "clash",
            ExportMode.DIFF,
            ExportPolicy.PROXY,
            ExportLayout.SPLIT,
            OverlapStrategy.WARN,
            (True, True, True),
        ),
        (
            "keenetic_bat",
            ExportMode.ALL,
            ExportPolicy.PROXY,
            ExportLayout.SPLIT,
            OverlapStrategy.WARN,
            (False, True, False),
        ),
        (
            "plain",
            ExportMode.ALL,
            ExportPolicy.DIRECT,
            ExportLayout.SPLIT,
            OverlapStrategy.WARN,
            (True, False, False),
        ),
        (
            "clash",
            ExportMode.ALL,
            ExportPolicy.ALL,
            ExportLayout.SPLIT,
            OverlapStrategy.WARN,
            (False, False, False),
        ),
        (
            "clash",
            ExportMode.DIFF,
            ExportPolicy.ALL,
            ExportLayout.SPLIT,
            OverlapStrategy.WARN,
            (True, True, True),
        ),
        (
            "clash",
            ExportMode.ALL,
            ExportPolicy.ALL,
            ExportLayout.COMBINED,
            OverlapStrategy.PREFER_DIRECT,
            (False, False, False),
        ),
        (
            "clash",
            ExportMode.DIFF,
            ExportPolicy.ALL,
            ExportLayout.COMBINED,
            OverlapStrategy.PREFER_PROXY,
            (True, True, True),
        ),
        (
            "plain",
            ExportMode.DIFF,
            ExportPolicy.ALL,
            ExportLayout.SPLIT,
            OverlapStrategy.WARN,
            (True, True, False),
        ),
        (
            "keenetic_bat",
            ExportMode.ALL,
            ExportPolicy.ALL,
            ExportLayout.SPLIT,
            OverlapStrategy.WARN,
            (True, True, True),
        ),
    ],
)
def test_preview_matches_export_and_leaves_database_and_files_unchanged(
    tmp_path: Path,
    exporter: str,
    mode: ExportMode,
    policy: ExportPolicy,
    layout: ExportLayout,
    overlap: OverlapStrategy,
    flags: tuple[bool, bool, bool],
) -> None:
    include_passive, include_bgp_prefixes, force_shared_cdn = flags
    db_path = _seed_rich_library(tmp_path)
    output = tmp_path / "out"
    before_db = _snapshot_database(db_path)
    before_files = _snapshot_files(tmp_path)

    preview = _preview(
        db_path,
        exporter=exporter,
        mode=mode,
        policy=policy,
        layout=layout,
        overlap=overlap,
        include_passive=include_passive,
        include_bgp_prefixes=include_bgp_prefixes,
        force_shared_cdn=force_shared_cdn,
    )

    assert _snapshot_database(db_path) == before_db
    assert _snapshot_files(tmp_path) == before_files
    assert not output.exists()
    assert preview.artifacts
    assert preview.fingerprint

    with ExportService(db_path, now=lambda: FIXED_GENERATED) as service:
        result = service.export(
            output_dir=output,
            exporter=exporter,
            mode=mode,
            policy=policy,
            layout=layout,
            overlap=overlap,
            include_passive=include_passive,
            include_bgp_prefixes=include_bgp_prefixes,
            force_shared_cdn=force_shared_cdn,
        )

    assert tuple(artifact.relative_name for artifact in preview.artifacts) == tuple(
        path.name for path in result.written_paths
    )
    assert tuple(artifact.content for artifact in preview.artifacts) == tuple(
        path.read_text(encoding="utf-8") for path in result.written_paths
    )
    assert preview.warnings == result.warnings
    assert preview.removed == result.removed
    assert sorted(path.name for path in output.iterdir()) == sorted(
        artifact.relative_name for artifact in preview.artifacts
    )


def test_preview_never_calls_write_persistence_or_cursor_methods(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _seed_rich_library(tmp_path)
    before_db = _snapshot_database(db_path)
    before_files = _snapshot_files(tmp_path)

    def fail(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise AssertionError("preview must stay read-only")

    monkeypatch.setattr("ip_finder.services.export.atomic_write_many", fail)
    monkeypatch.setattr("ip_finder.services.atomic.atomic_write_many", fail)
    monkeypatch.setattr(ExportRepository, "save_manifest", fail)
    monkeypatch.setattr(ExportRepository, "save_rule_snapshot", fail)
    monkeypatch.setattr(ExportRepository, "set_cursor", fail)

    preview = _preview(
        db_path,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.COMBINED,
        overlap=OverlapStrategy.PREFER_DIRECT,
        include_bgp_prefixes=True,
    )

    assert preview.artifacts
    assert _snapshot_database(db_path) == before_db
    assert _snapshot_files(tmp_path) == before_files


def test_preview_does_not_create_missing_database_or_output(tmp_path: Path) -> None:
    db_path = tmp_path / "missing" / "export.db"
    with (
        ExportService(db_path, now=lambda: FIXED_GENERATED) as service,
        pytest.raises(ExportError, match="No library sites selected"),
    ):
        service.preview_export()
    assert not db_path.exists()
    assert not db_path.parent.exists()
    assert not list(tmp_path.iterdir())


def test_preview_is_stable_and_fingerprint_tracks_inputs(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = _seed_rich_library(tmp_path)
    change_clock = [FIXED_GENERATED]

    def clock() -> datetime:
        return change_clock[0]

    first = _preview(db_path, include_bgp_prefixes=True, now=clock)
    change_clock[0] = FIXED_GENERATED + timedelta(hours=2)
    second = _preview(db_path, include_bgp_prefixes=True, now=clock)
    assert first == second

    variants = [
        _preview(db_path, include_bgp_prefixes=True, include_passive=True),
        _preview(db_path, include_bgp_prefixes=True, force_shared_cdn=True),
        _preview(db_path, include_bgp_prefixes=True, policy=ExportPolicy.DIRECT),
        _preview(db_path, include_bgp_prefixes=True, policy=ExportPolicy.ALL),
        _preview(db_path, include_bgp_prefixes=True, mode=ExportMode.DIFF),
        _preview(db_path, include_bgp_prefixes=True, exporter="plain"),
        _preview(
            db_path,
            include_bgp_prefixes=True,
            policy=ExportPolicy.ALL,
            sites=("proxy.example",),
            collapser=host_collapser,
        ),
        _preview(
            db_path,
            include_bgp_prefixes=True,
            policy=ExportPolicy.ALL,
            layout=ExportLayout.COMBINED,
            overlap=OverlapStrategy.PREFER_DIRECT,
        ),
        _preview(
            db_path,
            include_bgp_prefixes=True,
            policy=ExportPolicy.ALL,
            layout=ExportLayout.COMBINED,
            overlap=OverlapStrategy.PREFER_DIRECT,
            config=AppConfig(export=ExportSettings(clash_proxy_group="VPN")),
            collapser=host_collapser,
        ),
    ]
    fingerprints = {first.fingerprint}
    for preview in variants:
        assert preview.fingerprint not in fingerprints
        fingerprints.add(preview.fingerprint)

    with Database(db_path) as database:
        database.migrate()
        SiteRepository(database).set_policy("proxy.example", SitePolicy.DIRECT, now=FIXED_END)
    moved = _preview(
        db_path,
        include_bgp_prefixes=True,
        policy=ExportPolicy.DIRECT,
    )
    assert moved.fingerprint not in fingerprints


def test_preview_fingerprint_tracks_scans_and_previous_cursors(
    tmp_path: Path,
) -> None:
    db_path = _seed_rich_library(tmp_path)
    output = tmp_path / "out"
    initial = _preview(
        db_path,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
    )
    repeated = _preview(
        db_path,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
    )
    assert repeated.fingerprint == initial.fingerprint
    assert ExportWarningCode.FIRST_DIFF_EXPORT in {warning.code for warning in repeated.warnings}

    _replace_scan(
        db_path,
        "proxy.example",
        (
            make_host_record(
                "www.proxy.example",
                canonical_key="proxy.example",
                ips=(make_ip_record("93.184.216.60"),),
            ),
        ),
    )
    changed_scan = _preview(
        db_path,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
    )
    assert changed_scan.fingerprint != initial.fingerprint

    with ExportService(db_path, now=lambda: FIXED_GENERATED) as service:
        exported = service.export(
            output_dir=output,
            mode=ExportMode.DIFF,
            policy=ExportPolicy.ALL,
            layout=ExportLayout.SPLIT,
        )
    assert tuple(artifact.content for artifact in changed_scan.artifacts) == tuple(
        path.read_text(encoding="utf-8") for path in exported.written_paths
    )

    after_cursor = _preview(
        db_path,
        mode=ExportMode.DIFF,
        policy=ExportPolicy.ALL,
        layout=ExportLayout.SPLIT,
    )
    assert after_cursor.fingerprint != changed_scan.fingerprint
    assert after_cursor.artifacts
    assert ExportWarningCode.FIRST_DIFF_EXPORT not in {
        warning.code for warning in after_cursor.warnings
    }


def test_preview_diff_after_export_changes_base_and_matches_next_export(
    tmp_path: Path,
) -> None:
    db_path = _seed_rich_library(tmp_path)
    output = tmp_path / "out"
    with ExportService(db_path, now=lambda: FIXED_GENERATED) as service:
        first = service.export(
            output_dir=output,
            mode=ExportMode.DIFF,
            include_bgp_prefixes=True,
        )
    _replace_scan(
        db_path,
        "proxy.example",
        (
            make_host_record(
                "www.proxy.example",
                canonical_key="proxy.example",
                ips=(make_ip_record("93.184.216.70"),),
            ),
        ),
    )
    preview = _preview(
        db_path,
        mode=ExportMode.DIFF,
        include_bgp_prefixes=True,
    )
    assert preview.removed
    assert any(artifact.relative_name.endswith(".removed.txt") for artifact in preview.artifacts)

    with ExportService(db_path, now=lambda: FIXED_GENERATED) as service:
        second = service.export(
            output_dir=output,
            mode=ExportMode.DIFF,
            include_bgp_prefixes=True,
        )
    assert tuple(artifact.content for artifact in preview.artifacts) == tuple(
        path.read_text(encoding="utf-8") for path in second.written_paths
    )
    assert preview.removed == second.removed
    assert preview.warnings == second.warnings
    assert preview.removed != first.removed

    after_second = _preview(
        db_path,
        mode=ExportMode.DIFF,
        include_bgp_prefixes=True,
    )
    assert after_second.fingerprint != preview.fingerprint
    assert after_second.removed == ()


def test_preview_validates_like_export(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = _seed_rich_library(tmp_path)
    with ExportService(
        db_path,
        now=lambda: FIXED_GENERATED,
        collapser=host_collapser,
    ) as service:
        with pytest.raises(ExportValidationError, match="combined"):
            service.preview_export(
                exporter="plain",
                policy=ExportPolicy.ALL,
                layout=ExportLayout.COMBINED,
            )
        with pytest.raises(ExportValidationError, match="Invalid export options"):
            service.preview_export(
                policy=ExportPolicy.PROXY,
                layout=ExportLayout.COMBINED,
            )
        with pytest.raises(ExportValidationError, match="Unknown export format"):
            service.preview_export(exporter="wireguard")
        with pytest.raises(SiteDoesNotExistError, match="missing.example"):
            service.preview_export(sites=("missing.example",))
        with pytest.raises(ExportValidationError, match="prefer-direct"):
            service.preview_export(
                policy=ExportPolicy.ALL,
                layout=ExportLayout.COMBINED,
                overlap=OverlapStrategy.WARN,
                include_bgp_prefixes=True,
            )


def test_preview_removed_rules_match_sidecar_payload(tmp_path: Path) -> None:
    db_path = _seed_rich_library(tmp_path)
    output = tmp_path / "out"
    with ExportService(db_path, now=lambda: FIXED_GENERATED) as service:
        service.export(
            output_dir=output,
            mode=ExportMode.DIFF,
            include_bgp_prefixes=True,
        )
    _replace_scan(
        db_path,
        "proxy.example",
        (
            make_host_record(
                "www.proxy.example",
                canonical_key="proxy.example",
                ips=(make_ip_record("93.184.216.71"),),
            ),
        ),
    )
    preview = _preview(db_path, mode=ExportMode.DIFF, include_bgp_prefixes=True)
    sidecar = next(
        artifact
        for artifact in preview.artifacts
        if artifact.relative_name == "rules.yaml.removed.txt"
    )
    expected_keys = sorted(item.key for item in preview.removed)
    assert sidecar.content == "".join(f"{key}\n" for key in expected_keys)
    assert [item.key for item in preview.removed] == expected_keys
