"""SQLite-backed TTL cache adapter for ASN/BGP enrichment results."""

from __future__ import annotations

import ipaddress
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from ip_finder.contracts import AsnCacheEntry
from ip_finder.storage.database import Database
from ip_finder.storage.errors import StorageError
from ip_finder.storage.serialization import (
    canonical_json,
    format_utc,
    parse_model,
    schema_version_of,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _canonical_address(address: str) -> str:
    parsed = ipaddress.ip_address(address)
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return str(parsed)


class SqliteEnrichmentCache:
    """Implements the core EnrichmentCache protocol using the shared SQLite DB."""

    def __init__(
        self,
        database: Database,
        *,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._database = database
        self._now = _utc_now if now is None else now

    def get(
        self,
        key: str,
        *,
        now: datetime | None = None,
    ) -> AsnCacheEntry | None:
        if not key:
            raise ValueError("cache key must not be empty")
        current = self._current_time(now)
        try:
            row = (
                self._database.connection()
                .execute(
                    "SELECT payload_json FROM enrichment_cache WHERE cache_key = ?",
                    (key,),
                )
                .fetchone()
            )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot read enrichment cache: {exc}") from exc
        if row is None:
            return None
        entry = parse_model(AsnCacheEntry, str(row[0]))
        if current >= entry.expires_at:
            self._delete_key(key)
            return None
        return entry

    def put_success(
        self,
        key: str,
        *,
        address: str,
        asn: int,
        asn_name: str | None,
        bgp_prefix: str | None,
        now: datetime | None = None,
        success_ttl_days: int = 30,
    ) -> AsnCacheEntry:
        if not key:
            raise ValueError("cache key must not be empty")
        if success_ttl_days < 0:
            raise ValueError("success_ttl_days must not be negative")
        current = self._current_time(now)
        canonical = _canonical_address(address)
        entry = AsnCacheEntry(
            address=canonical,
            is_error=False,
            asn=asn,
            asn_name=asn_name,
            bgp_prefix=bgp_prefix,
            stored_at=current,
            expires_at=current + timedelta(days=success_ttl_days),
        )
        self._upsert(key, entry)
        return entry

    def put_error(
        self,
        key: str,
        *,
        address: str,
        now: datetime | None = None,
        error_ttl_hours: float = 1.0,
    ) -> AsnCacheEntry:
        if not key:
            raise ValueError("cache key must not be empty")
        if error_ttl_hours < 0:
            raise ValueError("error_ttl_hours must not be negative")
        current = self._current_time(now)
        canonical = _canonical_address(address)
        entry = AsnCacheEntry(
            address=canonical,
            is_error=True,
            stored_at=current,
            expires_at=current + timedelta(hours=error_ttl_hours),
        )
        self._upsert(key, entry)
        return entry

    def purge_expired(self, *, now: datetime | None = None) -> int:
        """Delete all expired entries and return the number of removed rows."""
        current = self._current_time(now)
        try:
            with self._database.transaction() as connection:
                cursor = connection.execute(
                    "DELETE FROM enrichment_cache WHERE expires_at <= ?",
                    (format_utc(current),),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot purge enrichment cache: {exc}") from exc
        return cursor.rowcount

    def _delete_key(self, key: str) -> None:
        try:
            with self._database.transaction() as connection:
                connection.execute(
                    "DELETE FROM enrichment_cache WHERE cache_key = ?",
                    (key,),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot delete enrichment cache entry: {exc}") from exc

    def _upsert(self, key: str, entry: AsnCacheEntry) -> None:
        payload = canonical_json(entry)
        try:
            with self._database.transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO enrichment_cache (
                        cache_key, schema_version, address, is_error,
                        asn, asn_name, bgp_prefix, stored_at, expires_at,
                        payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (cache_key) DO UPDATE SET
                        schema_version = excluded.schema_version,
                        address = excluded.address,
                        is_error = excluded.is_error,
                        asn = excluded.asn,
                        asn_name = excluded.asn_name,
                        bgp_prefix = excluded.bgp_prefix,
                        stored_at = excluded.stored_at,
                        expires_at = excluded.expires_at,
                        payload_json = excluded.payload_json
                    """,
                    (
                        key,
                        schema_version_of(entry),
                        entry.address,
                        1 if entry.is_error else 0,
                        entry.asn,
                        entry.asn_name,
                        entry.bgp_prefix,
                        format_utc(entry.stored_at),
                        format_utc(entry.expires_at),
                        payload,
                    ),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot write enrichment cache: {exc}") from exc

    def _current_time(self, explicit: datetime | None) -> datetime:
        value = self._now() if explicit is None else explicit
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        return value.astimezone(UTC)
