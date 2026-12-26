"""Persisted export manifests and per-key diff cursors."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from datetime import UTC, datetime
from uuid import UUID

from ip_finder.contracts import (
    ExportManifest,
    validate_domain_name,
    validate_rule_id,
)
from ip_finder.storage.database import Database
from ip_finder.storage.errors import StorageError
from ip_finder.storage.serialization import (
    canonical_json,
    format_utc,
    parse_model,
    schema_version_of,
)


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _normalize_sites(sites: Iterable[str]) -> tuple[str, ...]:
    try:
        validated = [validate_domain_name(site) for site in sites]
    except ValueError as exc:
        raise StorageError(f"Invalid cursor site: {exc}") from exc
    normalized = tuple(sorted(set(validated)))
    if not normalized:
        raise StorageError("At least one site is required for a diff cursor")
    return normalized


def _sites_key(sites: Iterable[str]) -> tuple[tuple[str, ...], str]:
    normalized = _normalize_sites(sites)
    return normalized, json.dumps(list(normalized), ensure_ascii=False, separators=(",", ":"))


def _normalize_exporter(exporter: str) -> str:
    try:
        return validate_rule_id(exporter)
    except ValueError as exc:
        raise StorageError(f"Invalid exporter id: {exc}") from exc


class ExportRepository:
    """Stores successful export metadata and diff cursor pointers."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def save_manifest(self, manifest: ExportManifest) -> None:
        payload = canonical_json(manifest)
        sites_json = json.dumps(list(manifest.sites), ensure_ascii=False, separators=(",", ":"))
        try:
            with self._database.transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO export_manifests (
                        export_id, exporter, mode, sites_json,
                        exported_at, schema_version, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(manifest.export_id),
                        manifest.exporter,
                        manifest.mode.value,
                        sites_json,
                        format_utc(manifest.exported_at),
                        schema_version_of(manifest),
                        payload,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise StorageError(f"Export manifest already exists: {manifest.export_id}") from exc
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot save export manifest: {exc}") from exc

    def get_manifest(self, export_id: UUID | str) -> ExportManifest | None:
        try:
            row = (
                self._database.connection()
                .execute(
                    "SELECT payload_json FROM export_manifests WHERE export_id = ?",
                    (str(export_id),),
                )
                .fetchone()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot read export manifest: {exc}") from exc
        if row is None:
            return None
        return parse_model(ExportManifest, str(row[0]))

    def list_manifests(self) -> tuple[ExportManifest, ...]:
        try:
            rows = (
                self._database.connection()
                .execute(
                    """
                    SELECT payload_json
                    FROM export_manifests
                    ORDER BY exported_at, export_id
                    """
                )
                .fetchall()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot list export manifests: {exc}") from exc
        return tuple(parse_model(ExportManifest, str(row[0])) for row in rows)

    def get_cursor(self, exporter: str, sites: Iterable[str]) -> UUID | None:
        """Return the last export id for (exporter, sorted sites), if any."""
        exporter_id = _normalize_exporter(exporter)
        _, sites_json = _sites_key(sites)
        try:
            row = (
                self._database.connection()
                .execute(
                    """
                    SELECT export_id
                    FROM diff_cursors
                    WHERE exporter = ? AND sites_key = ?
                    """,
                    (exporter_id, sites_json),
                )
                .fetchone()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot read diff cursor: {exc}") from exc
        return None if row is None else UUID(str(row[0]))

    def set_cursor(
        self,
        exporter: str,
        sites: Iterable[str],
        export_id: UUID | str,
        *,
        updated_at: datetime | None = None,
    ) -> None:
        """Point a cursor at an existing manifest for the same exporter and sites."""
        exporter_id = _normalize_exporter(exporter)
        normalized, sites_json = _sites_key(sites)
        manifest = self.get_manifest(export_id)
        if manifest is None:
            raise StorageError(f"Export manifest not found: {export_id}")
        if manifest.exporter != exporter_id or manifest.sites != normalized:
            raise StorageError("Diff cursor must match the manifest exporter and sites")
        stamp = _now_utc() if updated_at is None else updated_at
        try:
            with self._database.transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO diff_cursors (
                        exporter, sites_key, sites_json, export_id, updated_at
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT (exporter, sites_key) DO UPDATE SET
                        sites_json = excluded.sites_json,
                        export_id = excluded.export_id,
                        updated_at = excluded.updated_at
                    """,
                    (
                        exporter_id,
                        sites_json,
                        sites_json,
                        str(export_id),
                        format_utc(stamp),
                    ),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot update diff cursor: {exc}") from exc
