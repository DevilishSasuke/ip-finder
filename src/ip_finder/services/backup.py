"""Consistent SQLite backup and validated atomic restore."""

from __future__ import annotations

import contextlib
import os
import sqlite3
import tempfile
from pathlib import Path

from ip_finder.services.database import open_database
from ip_finder.services.errors import BackupError, DatabaseError
from ip_finder.storage import MIGRATIONS, Database, StorageError

_LATEST_SCHEMA = MIGRATIONS[-1].version
_KNOWN_SCHEMA_VERSIONS = frozenset(migration.version for migration in MIGRATIONS)


def _fsync_file(path: Path) -> None:
    try:
        with path.open("r+b") as handle:
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise BackupError(f"Cannot flush {path}: {exc}") from exc


def _remove_temp(path: Path) -> None:
    for candidate in (
        path,
        Path(f"{path}-wal"),
        Path(f"{path}-shm"),
        Path(f"{path}-journal"),
    ):
        with contextlib.suppress(OSError):
            candidate.unlink(missing_ok=True)


def _same_path(left: Path, right: Path) -> bool:
    return os.path.normcase(str(left.resolve())) == os.path.normcase(str(right.resolve()))


def _create_temp(parent: Path, target_name: str) -> Path:
    try:
        parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=f".{target_name}.", suffix=".tmp", dir=parent)
        os.close(fd)
    except OSError as exc:
        raise BackupError(f"Cannot create temporary database in {parent}: {exc}") from exc
    return Path(name)


def _backup_connection(source: sqlite3.Connection, destination: Path) -> None:
    destination_connection = sqlite3.connect(str(destination))
    try:
        source.backup(destination_connection)
    except sqlite3.Error as exc:
        raise BackupError(f"Cannot copy SQLite database: {exc}") from exc
    finally:
        try:
            destination_connection.close()
        except sqlite3.Error as exc:
            raise BackupError(f"Cannot close temporary SQLite database: {exc}") from exc


def backup_database(
    db_path: str | Path,
    destination: str | Path,
) -> Path:
    """Create a consistent snapshot of a live SQLite database via the backup API."""
    source_path = Path(db_path)
    target = Path(destination)
    if not source_path.is_file():
        raise BackupError(f"Database not found: {source_path}")
    if target.exists() and target.is_dir():
        raise BackupError(f"Backup destination is a directory: {target}")
    if _same_path(source_path, target):
        raise BackupError("Backup destination must differ from the source database")

    temp_path = _create_temp(target.parent, target.name)
    try:
        try:
            database = open_database(source_path)
        except DatabaseError as exc:
            raise BackupError(str(exc)) from exc
        try:
            _backup_connection(database.connection(), temp_path)
        finally:
            try:
                database.close()
            except DatabaseError as exc:
                raise BackupError(str(exc)) from exc
        _fsync_file(temp_path)
        try:
            os.replace(temp_path, target)
        except OSError as exc:
            raise BackupError(f"Cannot replace backup destination {target}: {exc}") from exc
    except BaseException:
        _remove_temp(temp_path)
        raise
    return target


def _validate_restore_copy(source: Path, temp_path: Path) -> None:
    try:
        source_connection = sqlite3.connect(str(source))
    except sqlite3.Error as exc:
        raise BackupError(f"Cannot open backup source {source}: {exc}") from exc
    try:
        try:
            integrity_rows = source_connection.execute("PRAGMA integrity_check").fetchall()
        except sqlite3.Error as exc:
            raise BackupError(f"Cannot inspect backup source {source}: {exc}") from exc
        if [tuple(row) for row in integrity_rows] != [("ok",)]:
            raise BackupError(f"Backup source failed SQLite integrity check: {source}")

        try:
            version_rows = source_connection.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        except sqlite3.Error as exc:
            raise BackupError(
                f"Backup source is not an ip-finder database (no schema_migrations): {exc}"
            ) from exc
        versions = tuple(int(row[0]) for row in version_rows)
        unknown = set(versions) - _KNOWN_SCHEMA_VERSIONS
        if unknown or versions != tuple(range(1, len(versions) + 1)):
            raise BackupError(
                f"Backup source has unsupported or non-contiguous schema versions: {versions}"
            )
        if versions and versions[-1] > _LATEST_SCHEMA:
            raise BackupError(
                f"Backup source schema v{versions[-1]} is newer than supported v{_LATEST_SCHEMA}"
            )
        _backup_connection(source_connection, temp_path)
    finally:
        source_connection.close()

    database = Database(temp_path)
    try:
        database.migrate()
        connection = database.connection()
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.execute("PRAGMA journal_mode = DELETE")
    except (StorageError, sqlite3.Error) as exc:
        raise BackupError(f"Restored database cannot be migrated: {exc}") from exc
    finally:
        with contextlib.suppress(StorageError):
            database.close()


def restore_database(
    source: str | Path,
    target: str | Path,
    *,
    force: bool = False,
) -> Path:
    """Validate a backup, migrate a temporary copy and atomically replace target."""
    source_path = Path(source)
    target_path = Path(target)
    if not source_path.is_file():
        raise BackupError(f"Backup source not found: {source_path}")
    if target_path.exists() and target_path.is_dir():
        raise BackupError(f"Restore target is a directory: {target_path}")
    if _same_path(source_path, target_path):
        raise BackupError("Restore source and target must differ")
    if target_path.exists() and not force:
        raise BackupError(
            f"Restore target already exists: {target_path} (use --force to replace it)"
        )

    temp_path = _create_temp(target_path.parent, target_path.name)
    try:
        _validate_restore_copy(source_path, temp_path)
        _fsync_file(temp_path)
        try:
            os.replace(temp_path, target_path)
        except OSError as exc:
            raise BackupError(f"Cannot replace database {target_path}: {exc}") from exc
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(f"{target_path}{suffix}")
            with contextlib.suppress(OSError):
                sidecar.unlink(missing_ok=True)
    except BaseException:
        _remove_temp(temp_path)
        raise
    return target_path
