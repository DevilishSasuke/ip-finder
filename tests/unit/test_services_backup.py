from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import SitePolicy
from ip_finder.core import HostCollapser
from ip_finder.services.backup import backup_database, restore_database
from ip_finder.services.errors import BackupError
from ip_finder.services.library import LibraryService
from ip_finder.storage import MIGRATIONS, Database, SiteRepository


def _add(db_path: Path, key: str, collapser: HostCollapser) -> None:
    with LibraryService(db_path, config=AppConfig(), collapser=collapser) as service:
        service.add_site(f"https://{key}/")


def test_backup_is_consistent_and_restore_recovers_library(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    source = tmp_path / "source.db"
    backup = tmp_path / "backups" / "snapshot.db"
    _add(source, "first.example", host_collapser)
    database = Database(source)
    database.migrate()
    SiteRepository(database).set_policy("first.example", SitePolicy.DIRECT)
    # Keep the source connection open with committed WAL content while backing up.
    backup_database(source, backup)
    SiteRepository(database).add(
        "second.example",
        "https://second.example/",
        policy=SitePolicy.PROXY,
    )
    database.close()

    restored = tmp_path / "restored" / "library.db"
    assert restore_database(backup, restored) == restored
    reopened = Database(restored)
    try:
        assert reopened.applied_versions() == (1, 2)
        sites = SiteRepository(reopened).list_sites()
        assert [site.site_key for site in sites] == ["first.example"]
        assert sites[0].policy is SitePolicy.DIRECT
    finally:
        reopened.close()


def test_restore_refuses_overwrite_without_force_and_replaces_with_force(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    source = tmp_path / "source.db"
    target = tmp_path / "target.db"
    backup = tmp_path / "backup.db"
    _add(source, "saved.example", host_collapser)
    backup_database(source, backup)
    _add(target, "old.example", host_collapser)

    with pytest.raises(BackupError, match="already exists"):
        restore_database(backup, target)
    with Database(target) as database:
        assert [site.site_key for site in SiteRepository(database).list_sites()] == ["old.example"]

    restore_database(backup, target, force=True)
    with Database(target) as database:
        assert [site.site_key for site in SiteRepository(database).list_sites()] == [
            "saved.example"
        ]


def test_restore_rejects_corrupt_newer_or_non_ip_finder_database_atomically(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target.db"
    target.write_bytes(b"not a sqlite database")

    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"not a sqlite database")
    with pytest.raises(BackupError):
        restore_database(corrupt, target, force=True)
    assert target.read_bytes() == b"not a sqlite database"

    newer = tmp_path / "newer.db"
    database = Database(newer)
    database.migrate()
    database.connection().execute(
        "INSERT INTO schema_migrations (version, name) VALUES (3, 'future')"
    )
    database.close()
    with pytest.raises(BackupError, match="unsupported"):
        restore_database(newer, target, force=True)
    assert target.read_bytes() == b"not a sqlite database"

    plain = tmp_path / "plain.db"
    connection = sqlite3.connect(plain)
    connection.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
    connection.commit()
    connection.close()
    with pytest.raises(BackupError, match="not an ip-finder database"):
        restore_database(plain, target, force=True)
    assert target.read_bytes() == b"not a sqlite database"


def test_restore_v1_backup_migrates_the_restored_copy(tmp_path: Path) -> None:
    v1 = tmp_path / "v1.db"
    database = Database(v1)
    try:
        assert database.migrate((MIGRATIONS[0],)) == (1,)
        database.connection().execute(
            """
            INSERT INTO sites (site_key, url, status, added_at, updated_at)
            VALUES ('legacy.example', 'https://legacy.example/', 'pending',
                    '2026-01-02T03:04:05.000000+00:00',
                    '2026-01-02T03:04:05.000000+00:00')
            """
        )
    finally:
        database.close()

    restored = tmp_path / "restored.db"
    restore_database(v1, restored)
    reopened = Database(restored)
    try:
        assert reopened.applied_versions() == (1, 2)
        site = SiteRepository(reopened).require("legacy.example")
        assert site.policy is SitePolicy.PROXY
    finally:
        reopened.close()


def test_backup_and_restore_reject_invalid_paths(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "db.sqlite"
    _add(db_path, "example.com", host_collapser)
    with pytest.raises(BackupError, match="not found"):
        backup_database(tmp_path / "missing.db", tmp_path / "out.db")
    with pytest.raises(BackupError, match="must differ"):
        backup_database(db_path, db_path)
    with pytest.raises(BackupError, match="must differ"):
        restore_database(db_path, db_path)
    with pytest.raises(BackupError, match="not found"):
        restore_database(tmp_path / "missing.db", tmp_path / "out.db")
    with pytest.raises(BackupError, match="is a directory"):
        backup_database(db_path, tmp_path)
    with pytest.raises(BackupError, match="is a directory"):
        restore_database(db_path, tmp_path)
