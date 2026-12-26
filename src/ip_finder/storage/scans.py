"""Immutable scan history and replaceable current effective state."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from uuid import UUID

from ip_finder.contracts import ScanResult
from ip_finder.storage.database import Database
from ip_finder.storage.errors import (
    DuplicateScanError,
    SiteNotFoundError,
    StorageError,
)
from ip_finder.storage.serialization import (
    canonical_json,
    format_utc,
    parse_model,
    schema_version_of,
)
from ip_finder.storage.sites import SiteRepository


def _now_utc() -> datetime:
    return datetime.now(UTC)


class ScanRepository:
    """Stores immutable scan snapshots and the current per-site state."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def add_history(self, scan: ScanResult) -> None:
        """Append an immutable scan snapshot without touching current state."""
        payload = canonical_json(scan)
        try:
            with self._database.transaction() as connection:
                self._insert_history(connection, scan, payload)
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot store scan history: {exc}") from exc

    def replace_current(self, scan: ScanResult) -> None:
        """Replace the current effective state for a site inside a transaction."""
        payload = canonical_json(scan)
        stamp = format_utc(scan.finished_at)
        try:
            with self._database.transaction() as connection:
                self._replace_current(connection, scan, payload, stamp)
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot replace current state: {exc}") from exc

    def save_scan(self, scan: ScanResult, *, now: datetime | None = None) -> None:
        """Atomically append history, replace current state and update status."""
        payload = canonical_json(scan)
        stamp = format_utc(scan.finished_at)
        updated_at = _now_utc() if now is None else now
        try:
            with self._database.transaction() as connection:
                site_repo = SiteRepository(self._database)
                site_repo.mark_scan_success(
                    scan.site_key,
                    str(scan.scan_id),
                    scanned_at=scan.finished_at,
                    now=updated_at,
                )
                self._insert_history(connection, scan, payload)
                self._replace_current(connection, scan, payload, stamp)
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot save scan: {exc}") from exc

    def get_history(
        self,
        site_key: str,
        *,
        limit: int | None = None,
    ) -> tuple[ScanResult, ...]:
        """Return scan history newest first."""
        if limit is not None and limit < 1:
            raise StorageError("History limit must be at least 1")
        sql = (
            "SELECT payload_json FROM scan_history "
            "WHERE site_key = ? "
            "ORDER BY started_at DESC, history_id DESC"
        )
        params: tuple[object, ...] = (site_key,)
        if limit is not None:
            sql += " LIMIT ?"
            params = (site_key, limit)
        try:
            rows = self._database.connection().execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot read scan history: {exc}") from exc
        return tuple(parse_model(ScanResult, str(row[0])) for row in rows)

    def latest_history(self, site_key: str) -> ScanResult | None:
        history = self.get_history(site_key, limit=1)
        return history[0] if history else None

    def get_scan(self, scan_id: UUID | str) -> ScanResult | None:
        try:
            row = (
                self._database.connection()
                .execute(
                    "SELECT payload_json FROM scan_history WHERE scan_id = ?",
                    (str(scan_id),),
                )
                .fetchone()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot read scan: {exc}") from exc
        if row is None:
            return None
        return parse_model(ScanResult, str(row[0]))

    def get_current(self, site_key: str) -> ScanResult | None:
        try:
            row = (
                self._database.connection()
                .execute(
                    "SELECT payload_json FROM current_state WHERE site_key = ?",
                    (site_key,),
                )
                .fetchone()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot read current state: {exc}") from exc
        if row is None:
            return None
        return parse_model(ScanResult, str(row[0]))

    def history_count(self, site_key: str) -> int:
        try:
            row = (
                self._database.connection()
                .execute(
                    "SELECT COUNT(*) FROM scan_history WHERE site_key = ?",
                    (site_key,),
                )
                .fetchone()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot count scan history: {exc}") from exc
        return 0 if row is None else int(row[0])

    def _insert_history(
        self,
        connection: sqlite3.Connection,
        scan: ScanResult,
        payload: str,
    ) -> None:
        try:
            connection.execute(
                """
                INSERT INTO scan_history (
                    scan_id, site_key, started_at, finished_at,
                    schema_version, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(scan.scan_id),
                    scan.site_key,
                    format_utc(scan.started_at),
                    format_utc(scan.finished_at),
                    schema_version_of(scan),
                    payload,
                ),
            )
        except sqlite3.IntegrityError as exc:
            message = str(exc)
            if "scan_history.scan_id" in message:
                raise DuplicateScanError(f"Scan already exists: {scan.scan_id}") from exc
            if "FOREIGN KEY" in message:
                raise SiteNotFoundError(f"Site not found: {scan.site_key}") from exc
            raise StorageError(f"Cannot store scan history: {exc}") from exc

    def _replace_current(
        self,
        connection: sqlite3.Connection,
        scan: ScanResult,
        payload: str,
        stamp: str,
    ) -> None:
        try:
            connection.execute(
                "DELETE FROM current_state WHERE site_key = ?",
                (scan.site_key,),
            )
            connection.execute(
                """
                INSERT INTO current_state (
                    site_key, scan_id, updated_at, schema_version, payload_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    scan.site_key,
                    str(scan.scan_id),
                    stamp,
                    schema_version_of(scan),
                    payload,
                ),
            )
        except sqlite3.IntegrityError as exc:
            if "FOREIGN KEY" in str(exc):
                raise SiteNotFoundError(f"Site not found: {scan.site_key}") from exc
            raise StorageError(f"Cannot replace current state: {exc}") from exc
