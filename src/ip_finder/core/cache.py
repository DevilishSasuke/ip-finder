"""TTL-aware enrichment cache protocol and in-memory implementation."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol

from ip_finder.contracts import AsnCacheEntry
from ip_finder.core.ip_scope import canonical_ip


def utc_now() -> datetime:
    return datetime.now(UTC)


def require_aware_utc(value: datetime, label: str = "now") -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{label} must be timezone-aware")
    return value.astimezone(UTC)


def asn_cache_key(address: str) -> str:
    """Build a namespaced canonical cache key for ASN data."""
    return f"asn:{canonical_ip(address)}"


class EnrichmentCache(Protocol):
    """Storage abstraction for cached ASN/BGP lookup outcomes."""

    def get(self, key: str, *, now: datetime) -> AsnCacheEntry | None: ...

    def put_success(
        self,
        key: str,
        *,
        address: str,
        asn: int,
        asn_name: str | None,
        bgp_prefix: str | None,
        now: datetime,
        success_ttl_days: int = 30,
    ) -> AsnCacheEntry: ...

    def put_error(
        self,
        key: str,
        *,
        address: str,
        now: datetime,
        error_ttl_hours: float = 1.0,
    ) -> AsnCacheEntry: ...


class MemoryEnrichmentCache:
    """In-memory cache used by core tests before the SQLite adapter exists."""

    def __init__(self, *, now: Callable[[], datetime] | None = None) -> None:
        self._entries: dict[str, AsnCacheEntry] = {}
        self._now = utc_now if now is None else now

    def get(self, key: str, *, now: datetime | None = None) -> AsnCacheEntry | None:
        if not key:
            raise ValueError("cache key must not be empty")
        current = self._current_time(now)
        entry = self._entries.get(key)
        if entry is None:
            return None
        if current >= entry.expires_at:
            del self._entries[key]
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
        entry = AsnCacheEntry(
            address=canonical_ip(address),
            is_error=False,
            asn=asn,
            asn_name=asn_name,
            bgp_prefix=bgp_prefix,
            stored_at=current,
            expires_at=current + timedelta(days=success_ttl_days),
        )
        self._entries[key] = entry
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
        entry = AsnCacheEntry(
            address=canonical_ip(address),
            is_error=True,
            stored_at=current,
            expires_at=current + timedelta(hours=error_ttl_hours),
        )
        self._entries[key] = entry
        return entry

    def _current_time(self, explicit: datetime | None) -> datetime:
        value = self._now() if explicit is None else explicit
        return require_aware_utc(value)
