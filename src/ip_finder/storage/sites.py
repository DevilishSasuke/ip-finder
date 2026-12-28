"""Site library repository backed by SQLite."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, cast

from ip_finder.contracts import SitePolicy, validate_domain_name, validate_site_url
from ip_finder.storage.database import Database
from ip_finder.storage.errors import DuplicateSiteError, SiteNotFoundError, StorageError
from ip_finder.storage.serialization import format_utc, parse_utc

SiteStatus = Literal["pending", "ok", "error"]


@dataclass(frozen=True, slots=True)
class SiteEntry:
    """One site in the persistent library."""

    site_key: str
    url: str
    policy: SitePolicy
    status: SiteStatus
    added_at: datetime
    updated_at: datetime
    last_scan_id: str | None
    last_scan_at: datetime | None
    last_error: str | None


def _now_utc() -> datetime:
    return datetime.now(UTC)


class SiteRepository:
    """CRUD operations for library sites; all returned timestamps are UTC."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def add(
        self,
        site_key: str,
        url: str,
        *,
        policy: SitePolicy = SitePolicy.PROXY,
        now: datetime | None = None,
    ) -> SiteEntry:
        try:
            validated_key = validate_domain_name(site_key)
            validated_url = validate_site_url(url)
            validated_policy = SitePolicy(policy)
        except ValueError as exc:
            raise StorageError(f"Invalid site data: {exc}") from exc
        timestamp = _now_utc() if now is None else now
        stamp = format_utc(timestamp)
        entry = SiteEntry(
            site_key=validated_key,
            url=validated_url,
            policy=validated_policy,
            status="pending",
            added_at=timestamp.astimezone(UTC),
            updated_at=timestamp.astimezone(UTC),
            last_scan_id=None,
            last_scan_at=None,
            last_error=None,
        )
        try:
            with self._database.transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO sites (
                        site_key, url, policy, status, added_at, updated_at,
                        last_scan_id, last_scan_at, last_error
                    ) VALUES (?, ?, ?, 'pending', ?, ?, NULL, NULL, NULL)
                    """,
                    (validated_key, validated_url, validated_policy.value, stamp, stamp),
                )
        except sqlite3.IntegrityError as exc:
            raise DuplicateSiteError(f"Site already exists: {validated_key}") from exc
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot add site: {exc}") from exc
        return entry

    def get(self, site_key: str) -> SiteEntry | None:
        try:
            row = (
                self._database.connection()
                .execute(
                    """
                    SELECT site_key, url, status, added_at, updated_at,
                           last_scan_id, last_scan_at, last_error, policy
                    FROM sites
                    WHERE site_key = ?
                    """,
                    (site_key,),
                )
                .fetchone()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot read site: {exc}") from exc
        if row is None:
            return None
        return self._row_to_entry(row)

    def require(self, site_key: str) -> SiteEntry:
        entry = self.get(site_key)
        if entry is None:
            raise SiteNotFoundError(f"Site not found: {site_key}")
        return entry

    def list_sites(self, *, policy: SitePolicy | None = None) -> tuple[SiteEntry, ...]:
        sql = (
            "SELECT site_key, url, status, added_at, updated_at, "
            "last_scan_id, last_scan_at, last_error, policy FROM sites"
        )
        params: tuple[object, ...] = ()
        if policy is not None:
            try:
                policy_value = SitePolicy(policy).value
            except ValueError as exc:
                raise StorageError(f"Invalid site policy: {policy!r}") from exc
            sql += " WHERE policy = ?"
            params = (policy_value,)
        sql += " ORDER BY site_key"
        try:
            rows = self._database.connection().execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot list sites: {exc}") from exc
        return tuple(self._row_to_entry(row) for row in rows)

    def set_policy(
        self,
        site_key: str,
        policy: SitePolicy,
        *,
        now: datetime | None = None,
    ) -> SiteEntry:
        try:
            validated_key = validate_domain_name(site_key)
            validated_policy = SitePolicy(policy)
        except ValueError as exc:
            raise StorageError(f"Invalid site policy update: {exc}") from exc
        updated_at = _now_utc() if now is None else now
        try:
            with self._database.transaction() as connection:
                cursor = connection.execute(
                    "UPDATE sites SET policy = ?, updated_at = ? WHERE site_key = ?",
                    (validated_policy.value, format_utc(updated_at), validated_key),
                )
                if cursor.rowcount == 0:
                    raise SiteNotFoundError(f"Site not found: {validated_key}")
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot update site policy: {exc}") from exc
        return self.require(validated_key)

    def remove(self, site_key: str) -> bool:
        try:
            with self._database.transaction() as connection:
                cursor = connection.execute(
                    "DELETE FROM sites WHERE site_key = ?",
                    (site_key,),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot remove site: {exc}") from exc
        return cursor.rowcount > 0

    def mark_scan_success(
        self,
        site_key: str,
        scan_id: str,
        *,
        scanned_at: datetime,
        now: datetime | None = None,
    ) -> None:
        updated_at = _now_utc() if now is None else now
        try:
            with self._database.transaction() as connection:
                cursor = connection.execute(
                    """
                    UPDATE sites
                    SET status = 'ok',
                        updated_at = ?,
                        last_scan_id = ?,
                        last_scan_at = ?,
                        last_error = NULL
                    WHERE site_key = ?
                    """,
                    (
                        format_utc(updated_at),
                        scan_id,
                        format_utc(scanned_at),
                        site_key,
                    ),
                )
                if cursor.rowcount == 0:
                    raise SiteNotFoundError(f"Site not found: {site_key}")
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot update site status: {exc}") from exc

    def mark_scan_error(
        self,
        site_key: str,
        message: str,
        *,
        now: datetime | None = None,
    ) -> None:
        updated_at = _now_utc() if now is None else now
        error_text = message.strip() or "scan failed"
        try:
            with self._database.transaction() as connection:
                cursor = connection.execute(
                    """
                    UPDATE sites
                    SET status = 'error',
                        updated_at = ?,
                        last_error = ?
                    WHERE site_key = ?
                    """,
                    (format_utc(updated_at), error_text, site_key),
                )
                if cursor.rowcount == 0:
                    raise SiteNotFoundError(f"Site not found: {site_key}")
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot update site status: {exc}") from exc

    @staticmethod
    def _row_to_entry(row: tuple[object, ...]) -> SiteEntry:
        status = str(row[2])
        if status not in {"pending", "ok", "error"}:
            raise StorageError(f"Stored site has invalid status: {status!r}")
        last_scan_at = None if row[6] is None else parse_utc(str(row[6]))
        last_scan_id = None if row[5] is None else str(row[5])
        last_error = None if row[7] is None else str(row[7])
        typed_status = cast(SiteStatus, status)
        try:
            policy = SitePolicy(str(row[8]))
        except ValueError as exc:
            raise StorageError(f"Stored site has invalid policy: {row[8]!r}") from exc
        return SiteEntry(
            site_key=str(row[0]),
            url=str(row[1]),
            policy=policy,
            status=typed_status,
            added_at=parse_utc(str(row[3])),
            updated_at=parse_utc(str(row[4])),
            last_scan_id=last_scan_id,
            last_scan_at=last_scan_at,
            last_error=last_error,
        )
