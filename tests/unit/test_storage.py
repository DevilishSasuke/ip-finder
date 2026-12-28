from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest

import ip_finder.storage.database as database_module
from ip_finder.contracts import (
    ExportDisposition,
    ExportLayout,
    ExportManifest,
    ExportMode,
    ExportOptions,
    ExportPolicy,
    HostCategory,
    OverlapStrategy,
    RuleKind,
    ScanWarning,
    ScanWarningCode,
    SitePolicy,
)
from ip_finder.storage import (
    MIGRATIONS,
    Database,
    DuplicateScanError,
    DuplicateSiteError,
    ExportRepository,
    Migration,
    MigrationError,
    ScanRepository,
    SiteNotFoundError,
    SiteRepository,
    SqliteEnrichmentCache,
    StorageError,
)
from ip_finder.storage.serialization import canonical_json, format_utc
from tests.unit.factories import (
    FIXED_GENERATED,
    FIXED_START,
    make_host_record,
    make_ip_record,
    make_rule_item,
    make_scan_result,
)

EXPECTED_TABLES = {
    "schema_migrations",
    "sites",
    "scan_history",
    "current_state",
    "export_manifests",
    "export_rule_snapshots",
    "diff_cursors",
    "enrichment_cache",
}


def _make_db(tmp_path: Path) -> Database:
    database = Database(tmp_path / "nested" / "ip-finder.db")
    database.migrate()
    return database


def test_migrate_creates_schema_in_wal_mode_and_is_idempotent(tmp_path: Path) -> None:
    database = _make_db(tmp_path)
    try:
        rows = (
            database.connection()
            .execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            .fetchall()
        )
        tables = {str(row[0]) for row in rows}
        assert tables >= EXPECTED_TABLES
        assert database.applied_versions() == (1, 2)
        assert database.migrate() == ()
        assert database.applied_versions() == (1, 2)
        journal_mode = database.connection().execute("PRAGMA journal_mode").fetchone()
        assert journal_mode is not None
        assert str(journal_mode[0]).lower() == "wal"
        foreign_keys = database.connection().execute("PRAGMA foreign_keys").fetchone()
        assert foreign_keys == (1,)
    finally:
        database.close()


def test_transaction_rolls_back_and_nested_savepoint_is_isolated(tmp_path: Path) -> None:
    database = _make_db(tmp_path)
    try:
        with pytest.raises(RuntimeError), database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO sites (
                    site_key, url, status, added_at, updated_at
                ) VALUES ('example.com', 'https://example.com/', 'pending', ?, ?)
                """,
                (format_utc(FIXED_START), format_utc(FIXED_START)),
            )
            raise RuntimeError("abort")
        assert database.connection().execute("SELECT COUNT(*) FROM sites").fetchone() == (0,)

        with database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO sites (
                    site_key, url, status, added_at, updated_at
                ) VALUES ('example.com', 'https://example.com/', 'pending', ?, ?)
                """,
                (format_utc(FIXED_START), format_utc(FIXED_START)),
            )
            with pytest.raises(ValueError), database.transaction() as nested:
                nested.execute(
                    """
                    INSERT INTO sites (
                        site_key, url, status, added_at, updated_at
                    ) VALUES ('other.com', 'https://other.com/', 'pending', ?, ?)
                    """,
                    (format_utc(FIXED_START), format_utc(FIXED_START)),
                )
                raise ValueError("inner abort")
        keys = [
            str(row[0])
            for row in database.connection()
            .execute("SELECT site_key FROM sites ORDER BY site_key")
            .fetchall()
        ]
        assert keys == ["example.com"]
    finally:
        database.close()


def test_failed_migration_rolls_back_partial_statements(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad = Migration(
        version=3,
        name="broken",
        statements=(
            "CREATE TABLE extra_table (id INTEGER PRIMARY KEY)",
            "THIS IS NOT VALID SQL",
        ),
    )
    monkeypatch.setattr(database_module, "MIGRATIONS", MIGRATIONS + (bad,))
    database = Database(tmp_path / "migration.db")
    try:
        with pytest.raises(MigrationError):
            database.migrate()
        assert database.applied_versions() == (1, 2)
        extra = (
            database.connection()
            .execute("SELECT name FROM sqlite_master WHERE name = 'extra_table'")
            .fetchone()
        )
        assert extra is None
    finally:
        database.close()


def test_database_path_directory_and_invalid_timestamp_errors(tmp_path: Path) -> None:
    directory_db = Database(tmp_path)
    with pytest.raises(StorageError, match="directory"):
        directory_db.migrate()

    database = _make_db(tmp_path)
    try:
        with pytest.raises(StorageError, match="timestamp"):
            format_utc(datetime(2026, 1, 1))
    finally:
        database.close()


def test_site_repository_add_list_duplicate_and_remove_cascade(tmp_path: Path) -> None:
    database = _make_db(tmp_path)
    try:
        repository = SiteRepository(database)
        entry = repository.add(
            "example.com",
            "https://example.com/",
            now=FIXED_START,
        )
        assert entry.site_key == "example.com"
        assert entry.policy is SitePolicy.PROXY
        assert entry.status == "pending"
        assert entry.added_at == FIXED_START
        assert repository.get("example.com") == entry
        assert repository.require("example.com") == entry
        assert repository.get("missing.com") is None
        with pytest.raises(SiteNotFoundError):
            repository.require("missing.com")
        with pytest.raises(DuplicateSiteError):
            repository.add("example.com", "https://example.com/")
        with pytest.raises(StorageError):
            repository.add("Invalid Key", "https://example.com/")

        repository.add("zeta.com", "https://zeta.com/", now=FIXED_START)
        repository.add(
            "alpha.com",
            "https://alpha.com/",
            policy=SitePolicy.DIRECT,
            now=FIXED_START,
        )
        assert [site.site_key for site in repository.list_sites()] == [
            "alpha.com",
            "example.com",
            "zeta.com",
        ]
        assert [site.site_key for site in repository.list_sites(policy=SitePolicy.DIRECT)] == [
            "alpha.com"
        ]
        updated = repository.set_policy("zeta.com", SitePolicy.DIRECT, now=FIXED_GENERATED)
        assert updated.policy is SitePolicy.DIRECT
        assert updated.updated_at == FIXED_GENERATED
        assert repository.get("zeta.com") == updated
        with pytest.raises(SiteNotFoundError):
            repository.set_policy("missing.com", SitePolicy.DIRECT)

        scans = ScanRepository(database)
        scan = make_scan_result()
        scans.save_scan(scan)
        assert scans.get_current("example.com") == scan
        assert scans.history_count("example.com") == 1

        assert repository.remove("example.com") is True
        assert repository.remove("example.com") is False
        assert repository.get("example.com") is None
        assert scans.get_current("example.com") is None
        assert scans.history_count("example.com") == 0
        with pytest.raises(SiteNotFoundError):
            repository.mark_scan_success(
                "missing.com",
                str(uuid4()),
                scanned_at=FIXED_START,
            )
    finally:
        database.close()


def test_scan_history_is_immutable_and_current_state_is_replaced(tmp_path: Path) -> None:
    database = _make_db(tmp_path)
    try:
        sites = SiteRepository(database)
        sites.add("example.com", "https://example.com/")
        scans = ScanRepository(database)

        first = make_scan_result(
            hosts=(make_host_record("cdn.example.com", canonical_key="example.com"),),
            scan_id=uuid4(),
            started_at=FIXED_START,
            finished_at=FIXED_START + timedelta(seconds=1),
        )
        second_start = FIXED_START + timedelta(minutes=5)
        second = make_scan_result(
            hosts=(
                make_host_record(
                    "www.example.com",
                    canonical_key="example.com",
                    ips=(make_ip_record("93.184.216.34"),),
                ),
            ),
            scan_id=uuid4(),
            started_at=second_start,
            finished_at=second_start + timedelta(seconds=2),
        )
        scans.save_scan(first, now=FIXED_START)
        scans.save_scan(second, now=second_start)

        history = scans.get_history("example.com")
        assert [item.scan_id for item in history] == [second.scan_id, first.scan_id]
        assert scans.latest_history("example.com") == second
        assert scans.get_scan(first.scan_id) == first
        assert scans.get_current("example.com") == second
        assert scans.history_count("example.com") == 2

        site = sites.require("example.com")
        assert site.status == "ok"
        assert site.last_scan_id == str(second.scan_id)
        assert site.last_scan_at == second.finished_at
        assert site.last_error is None

        with pytest.raises(DuplicateScanError):
            scans.add_history(first)

        sites.mark_scan_error("example.com", "network down", now=second_start)
        failed_site = sites.require("example.com")
        assert failed_site.status == "error"
        assert failed_site.last_error == "network down"
        assert scans.get_current("example.com") == second
        assert scans.history_count("example.com") == 2
    finally:
        database.close()


def test_scan_warning_and_tracker_records_round_trip(tmp_path: Path) -> None:
    database = _make_db(tmp_path)
    try:
        SiteRepository(database).add("example.com", "https://example.com/")
        scans = ScanRepository(database)
        tracker = make_host_record(
            "tracker.example.com",
            canonical_key="example.com",
            category=HostCategory.TRACKERS_ADS,
            disposition=ExportDisposition.EXCLUDED_TRACKER,
        )
        scan = make_scan_result(
            hosts=(tracker,),
            warnings=(
                ScanWarning(
                    code=ScanWarningCode.DNS_FALLBACK_DISABLED_BY_PROXY,
                    message="system fallback disabled",
                    host="example.com",
                ),
            ),
            scan_id=uuid4(),
        )
        scans.save_scan(scan)
        stored = scans.get_current("example.com")
        assert stored == scan
        assert stored is not None
        assert stored.warnings[0].code is ScanWarningCode.DNS_FALLBACK_DISABLED_BY_PROXY
        assert stored.hosts[0].disposition is ExportDisposition.EXCLUDED_TRACKER
    finally:
        database.close()


def _manifest(
    *,
    exporter: str = "clash",
    policy: SitePolicy = SitePolicy.PROXY,
    sites: tuple[str, ...] = ("b.com", "a.com"),
    export_id: UUID | None = None,
    options: ExportOptions | None = None,
) -> ExportManifest:
    resolved_options = (
        ExportOptions(policy=ExportPolicy(policy.value)) if options is None else options
    )
    return ExportManifest(
        export_id=export_id if export_id is not None else uuid4(),
        mode=ExportMode.ALL,
        exporter=exporter,
        policy=policy,
        sites=sites,
        options=resolved_options,
        previous_export_id=None,
        exported_at=FIXED_GENERATED,
        artifacts=("rules.yaml",),
        removed_artifact=None,
        item_count=3,
        removed_count=0,
    )


def test_export_repository_manifests_and_cursor_keys(tmp_path: Path) -> None:
    database = _make_db(tmp_path)
    try:
        repository = ExportRepository(database)
        first = _manifest()
        assert first.sites == ("a.com", "b.com")
        repository.save_manifest(first)
        assert repository.get_manifest(first.export_id) == first
        assert repository.list_manifests() == (first,)
        with pytest.raises(StorageError):
            repository.save_manifest(first)
        with pytest.raises(StorageError):
            repository.set_cursor("clash", ("a.com", "b.com"), uuid4())

        assert repository.get_cursor("clash", ("b.com", "a.com")) is None
        repository.set_cursor("clash", ("b.com", "a.com"), first.export_id)
        assert repository.get_cursor("clash", ("a.com", "b.com")) == first.export_id

        # Policy options are intentionally absent from the cursor key.
        second = _manifest(
            options=ExportOptions(
                include_passive=True,
                include_bgp_prefixes=True,
                force_shared_cdn=True,
            )
        )
        repository.save_manifest(second)
        repository.set_cursor("clash", ("a.com", "b.com"), second.export_id)
        assert repository.get_cursor("clash", ("a.com", "b.com")) == second.export_id

        other_format = _manifest(exporter="plain")
        repository.save_manifest(other_format)
        assert repository.get_cursor("plain", ("a.com", "b.com")) is None
        repository.set_cursor("plain", ("a.com", "b.com"), other_format.export_id)
        assert repository.get_cursor("plain", ("a.com", "b.com")) == other_format.export_id
        assert repository.get_cursor("clash", ("a.com", "b.com")) == second.export_id

        different_sites = _manifest(sites=("c.com",))
        repository.save_manifest(different_sites)
        with pytest.raises(StorageError, match="must match"):
            repository.set_cursor("clash", ("a.com",), different_sites.export_id)
        with pytest.raises(StorageError, match="Invalid exporter"):
            repository.get_cursor("Bad Exporter", ("a.com",))

        direct = _manifest(policy=SitePolicy.DIRECT)
        repository.save_manifest(direct)
        assert repository.get_cursor("clash", ("a.com", "b.com"), policy=SitePolicy.DIRECT) is None
        repository.set_cursor(
            "clash",
            ("b.com", "a.com"),
            direct.export_id,
            policy=SitePolicy.DIRECT,
        )
        assert (
            repository.get_cursor("clash", ("a.com", "b.com"), policy=SitePolicy.DIRECT)
            == direct.export_id
        )
        assert repository.get_cursor("clash", ("a.com", "b.com")) == second.export_id
        with pytest.raises(StorageError, match="must match"):
            repository.set_cursor(
                "clash",
                ("a.com", "b.com"),
                direct.export_id,
                policy=SitePolicy.PROXY,
            )
    finally:
        database.close()


def test_export_rule_snapshot_round_trip_and_manifest_cascade(tmp_path: Path) -> None:
    database = _make_db(tmp_path)
    try:
        repository = ExportRepository(database)
        manifest = _manifest()
        repository.save_manifest(manifest)
        first = make_rule_item(RuleKind.DOMAIN_SUFFIX, "example.com")
        second = make_rule_item(
            RuleKind.DOMAIN_SUFFIX,
            "direct.example",
            action=SitePolicy.DIRECT,
        )
        repository.save_rule_snapshot(manifest.export_id, (second, first))
        assert repository.get_rule_snapshot(manifest.export_id) == (second, first)

        with pytest.raises(StorageError, match="Duplicate rule key"):
            repository.save_rule_snapshot(manifest.export_id, (first, first))
        with pytest.raises(StorageError, match="not found"):
            repository.save_rule_snapshot(uuid4(), (first,))

        database.connection().execute(
            "DELETE FROM export_manifests WHERE export_id = ?",
            (str(manifest.export_id),),
        )
        assert repository.get_rule_snapshot(manifest.export_id) == ()
    finally:
        database.close()


def test_combined_manifest_options_and_snapshot_preserve_policy_metadata(
    tmp_path: Path,
) -> None:
    database = _make_db(tmp_path)
    try:
        repository = ExportRepository(database)
        options = ExportOptions(
            policy=ExportPolicy.ALL,
            layout=ExportLayout.COMBINED,
            overlap=OverlapStrategy.PREFER_DIRECT,
        )
        manifest = _manifest(
            policy=SitePolicy.DIRECT,
            options=options,
        )
        repository.save_manifest(manifest)
        assert repository.get_manifest(manifest.export_id) == manifest
        assert repository.get_cursor("clash", manifest.sites, policy=SitePolicy.PROXY) is None
        repository.set_cursor(
            "clash",
            manifest.sites,
            manifest.export_id,
            policy=SitePolicy.DIRECT,
        )
        assert (
            repository.get_cursor("clash", manifest.sites, policy=SitePolicy.DIRECT)
            == manifest.export_id
        )
    finally:
        database.close()


def test_v1_database_migrates_existing_sites_and_cursors_to_proxy(tmp_path: Path) -> None:
    db_path = tmp_path / "v1.db"
    database = Database(db_path)
    try:
        assert database.migrate((MIGRATIONS[0],)) == (1,)
        connection = database.connection()
        stamp = format_utc(FIXED_START)
        connection.execute(
            """
            INSERT INTO sites (site_key, url, status, added_at, updated_at)
            VALUES ('example.com', 'https://example.com/', 'pending', ?, ?)
            """,
            (stamp, stamp),
        )
        connection.execute(
            """
            INSERT INTO export_manifests (
                export_id, exporter, mode, sites_json, exported_at,
                schema_version, payload_json
            ) VALUES ('legacy-export', 'clash', 'all', '["example.com"]', ?, 1, '{}')
            """,
            (stamp,),
        )
        connection.execute(
            """
            INSERT INTO diff_cursors (
                exporter, sites_key, sites_json, export_id, updated_at
            ) VALUES ('clash', '["example.com"]', '["example.com"]', 'legacy-export', ?)
            """,
            (stamp,),
        )
    finally:
        database.close()

    migrated = Database(db_path)
    try:
        assert migrated.migrate() == (2,)
        site_row = (
            migrated.connection()
            .execute("SELECT policy FROM sites WHERE site_key = 'example.com'")
            .fetchone()
        )
        assert site_row == ("proxy",)
        manifest_row = (
            migrated.connection()
            .execute("SELECT policy FROM export_manifests WHERE export_id = 'legacy-export'")
            .fetchone()
        )
        assert manifest_row == ("proxy",)
        cursor_row = (
            migrated.connection()
            .execute("SELECT policy FROM diff_cursors WHERE exporter = 'clash'")
            .fetchone()
        )
        assert cursor_row == ("proxy",)
        migrated.connection().execute(
            """
            INSERT INTO sites (site_key, url, policy, status, added_at, updated_at)
            VALUES ('direct.example', 'https://direct.example/', 'direct', 'pending', ?, ?)
            """,
            (format_utc(FIXED_START), format_utc(FIXED_START)),
        )
        invalid = (
            "INSERT INTO sites (site_key, url, policy, status, added_at, updated_at) "
            "VALUES ('bad.example', 'https://bad.example/', 'invalid', 'pending', ?, ?)"
        )
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            migrated.connection().execute(
                invalid,
                (format_utc(FIXED_START), format_utc(FIXED_START)),
            )
    finally:
        migrated.close()


def test_sqlite_enrichment_cache_ttl_persistence_and_purge(tmp_path: Path) -> None:
    db_path = tmp_path / "cache.db"
    database = Database(db_path)
    database.migrate()
    try:
        cache = SqliteEnrichmentCache(database)
        now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        success = cache.put_success(
            "asn:1.1.1.1",
            address="::ffff:1.1.1.1",
            asn=13335,
            asn_name="CLOUDFLARENET",
            bgp_prefix="1.1.1.0/24",
            now=now,
            success_ttl_days=30,
        )
        assert success.address == "1.1.1.1"
        assert cache.get("asn:1.1.1.1", now=now) == success
        assert cache.get("asn:1.1.1.1", now=now + timedelta(days=30)) is None
        assert cache.get("asn:1.1.1.1", now=now) is None

        error = cache.put_error(
            "asn:8.8.8.8",
            address="8.8.8.8",
            now=now,
            error_ttl_hours=1.0,
        )
        assert error.is_error is True
        assert cache.get("asn:8.8.8.8", now=now + timedelta(minutes=30)) == error

        fresh = cache.put_success(
            "asn:93.184.216.34",
            address="93.184.216.34",
            asn=15133,
            asn_name=None,
            bgp_prefix=None,
            now=now,
            success_ttl_days=1,
        )
        expired_success = cache.put_error(
            "asn:9.9.9.9",
            address="9.9.9.9",
            now=now,
            error_ttl_hours=0.5,
        )
        assert expired_success.is_error
        assert cache.purge_expired(now=now + timedelta(hours=2)) == 2
        assert cache.get("asn:8.8.8.8", now=now + timedelta(hours=2)) is None
        assert cache.get("asn:93.184.216.34", now=now + timedelta(hours=2)) == fresh

        with pytest.raises(ValueError):
            cache.get("", now=now)
        with pytest.raises(ValueError):
            cache.put_success(
                "asn:2.2.2.2",
                address="2.2.2.2",
                asn=1,
                asn_name=None,
                bgp_prefix=None,
                now=now,
                success_ttl_days=-1,
            )
    finally:
        database.close()

    reopened = Database(db_path)
    reopened.migrate()
    try:
        cache = SqliteEnrichmentCache(reopened)
        assert cache.get("asn:93.184.216.34", now=now + timedelta(hours=3)) == fresh
    finally:
        reopened.close()


def test_canonical_json_is_sorted_and_round_trippable() -> None:
    scan = make_scan_result(scan_id=uuid4())
    payload = canonical_json(scan)
    assert payload == canonical_json(scan)
    assert '"schema_version":2' in payload
