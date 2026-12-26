"""SQLite connection management, transactions and migrations."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from types import TracebackType

from ip_finder.storage.errors import MigrationError, StorageError
from ip_finder.storage.migrations import MIGRATIONS, Migration

_SCHEMA_MIGRATIONS_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
)
"""


class Database:
    """Owns one configured SQLite connection and its migration state."""

    def __init__(self, path: str | Path = ":memory:", *, timeout_s: float = 10.0) -> None:
        self.path: str | Path = path
        self._timeout_s = timeout_s
        self._connection: sqlite3.Connection | None = None
        self._savepoint_counter = 0

    def connection(self) -> sqlite3.Connection:
        """Open and configure the SQLite connection lazily."""
        if self._connection is not None:
            return self._connection
        if self.path != ":memory:":
            database_path = Path(self.path)
            if database_path.exists() and database_path.is_dir():
                raise StorageError(f"Database path is a directory: {database_path}")
            try:
                database_path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise StorageError(f"Cannot create database directory: {exc}") from exc
            target = str(database_path)
        else:
            target = ":memory:"
        try:
            connection = sqlite3.connect(
                target,
                timeout=self._timeout_s,
                isolation_level=None,
            )
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(f"PRAGMA busy_timeout = {int(self._timeout_s * 1000)}")
            if target != ":memory:":
                connection.execute("PRAGMA journal_mode = WAL")
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot open database: {exc}") from exc
        self._connection = connection
        return connection

    def close(self) -> None:
        """Close the underlying SQLite connection, if open."""
        connection = self._connection
        self._connection = None
        if connection is not None:
            try:
                connection.close()
            except sqlite3.Error as exc:
                raise StorageError(f"Cannot close database: {exc}") from exc

    def __enter__(self) -> Database:
        self.connection()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run a write transaction, using a savepoint when already nested."""
        connection = self.connection()
        if connection.in_transaction:
            self._savepoint_counter += 1
            name = f"sp_{self._savepoint_counter}"
            try:
                connection.execute(f"SAVEPOINT {name}")
            except sqlite3.Error as exc:
                raise StorageError(f"Cannot start savepoint: {exc}") from exc
            try:
                yield connection
            except BaseException:
                try:
                    connection.execute(f"ROLLBACK TO SAVEPOINT {name}")
                    connection.execute(f"RELEASE SAVEPOINT {name}")
                except sqlite3.Error as rollback_exc:
                    raise StorageError(
                        f"Cannot roll back savepoint: {rollback_exc}"
                    ) from rollback_exc
                raise
            else:
                try:
                    connection.execute(f"RELEASE SAVEPOINT {name}")
                except sqlite3.Error as exc:
                    raise StorageError(f"Cannot release savepoint: {exc}") from exc
            return

        try:
            connection.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot begin transaction: {exc}") from exc
        try:
            yield connection
        except BaseException:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error as rollback_exc:
                raise StorageError(
                    f"Cannot roll back transaction: {rollback_exc}"
                ) from rollback_exc
            raise
        else:
            try:
                connection.execute("COMMIT")
            except sqlite3.Error as exc:
                with suppress(sqlite3.Error):
                    connection.execute("ROLLBACK")
                raise StorageError(f"Cannot commit transaction: {exc}") from exc

    def migrate(
        self,
        migrations: tuple[Migration, ...] | None = None,
    ) -> tuple[int, ...]:
        """Apply all pending migrations atomically and return applied versions."""
        selected = MIGRATIONS if migrations is None else migrations
        connection = self.connection()
        try:
            with self.transaction():
                connection.execute(_SCHEMA_MIGRATIONS_SQL)
        except sqlite3.Error as exc:
            raise MigrationError(f"Cannot initialize migrations table: {exc}") from exc

        ordered = tuple(sorted(selected, key=lambda migration: migration.version))
        versions = [migration.version for migration in ordered]
        if len(set(versions)) != len(versions):
            raise MigrationError("Migration versions must be unique")

        applied: list[int] = []
        for migration in ordered:
            with self.transaction() as tx:
                row = tx.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = ?",
                    (migration.version,),
                ).fetchone()
                if row is not None:
                    continue
                try:
                    for statement in migration.statements:
                        tx.execute(statement)
                    tx.execute(
                        "INSERT INTO schema_migrations (version, name) VALUES (?, ?)",
                        (migration.version, migration.name),
                    )
                except sqlite3.Error as exc:
                    raise MigrationError(
                        f"Migration {migration.version} ({migration.name}) failed: {exc}"
                    ) from exc
            applied.append(migration.version)
        return tuple(applied)

    def applied_versions(self) -> tuple[int, ...]:
        """Return applied migration versions in ascending order."""
        try:
            rows = (
                self.connection()
                .execute("SELECT version FROM schema_migrations ORDER BY version")
                .fetchall()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot read schema migrations: {exc}") from exc
        return tuple(int(row[0]) for row in rows)
