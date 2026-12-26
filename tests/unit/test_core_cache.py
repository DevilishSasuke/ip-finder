"""Offline tests for TTL-aware enrichment cache primitives."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from ip_finder.core import (
    MemoryEnrichmentCache,
    asn_cache_key,
    require_aware_utc,
    utc_now,
)

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("93.184.216.34", "asn:93.184.216.34"),
        ("::ffff:93.184.216.34", "asn:93.184.216.34"),
        ("2606:4700:4700:0:0:0:0:1111", "asn:2606:4700:4700::1111"),
    ],
)
def test_asn_cache_key_is_namespaced_and_canonical(address: str, expected: str) -> None:
    assert asn_cache_key(address) == expected


@pytest.mark.parametrize("address", ["", "not-an-ip", "999.1.1.1"])
def test_asn_cache_key_rejects_invalid_addresses(address: str) -> None:
    with pytest.raises(ValueError):
        asn_cache_key(address)


def test_utc_now_and_require_aware_utc() -> None:
    current = utc_now()
    assert current.tzinfo is UTC

    shifted = datetime(2026, 1, 2, 6, 4, 5, tzinfo=timezone(timedelta(hours=3)))
    assert require_aware_utc(shifted) == NOW

    with pytest.raises(ValueError, match="timezone-aware"):
        require_aware_utc(datetime(2026, 1, 2, 3, 4, 5))


def test_memory_cache_success_entry_ttl_and_expiry() -> None:
    cache = MemoryEnrichmentCache(now=lambda: NOW)
    key = asn_cache_key("93.184.216.34")

    entry = cache.put_success(
        key,
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
    )

    assert entry.address == "93.184.216.34"
    assert entry.is_error is False
    assert entry.asn == 15133
    assert entry.asn_name == "EDGECAST - Inc."
    assert entry.bgp_prefix == "93.184.216.0/24"
    assert entry.stored_at == NOW
    assert entry.expires_at == NOW + timedelta(days=30)
    assert cache.get(key) == entry
    assert cache.get(key, now=entry.expires_at - timedelta(seconds=1)) == entry
    assert cache.get(key, now=entry.expires_at) is None
    assert cache.get(key) is None


def test_memory_cache_supports_custom_ttls_and_zero_ttl_boundary() -> None:
    cache = MemoryEnrichmentCache()

    success = cache.put_success(
        "success-key",
        address="93.184.216.34",
        asn=15133,
        asn_name=None,
        bgp_prefix=None,
        now=NOW,
        success_ttl_days=2,
    )
    assert success.expires_at == NOW + timedelta(days=2)
    assert cache.get("success-key", now=NOW + timedelta(days=1)) == success
    assert cache.get("success-key", now=NOW + timedelta(days=2)) is None

    error = cache.put_error(
        "error-key",
        address="93.184.216.34",
        now=NOW,
        error_ttl_hours=0.5,
    )
    assert error.is_error is True
    assert error.asn is None
    assert error.asn_name is None
    assert error.bgp_prefix is None
    assert error.expires_at == NOW + timedelta(minutes=30)
    assert cache.get("error-key", now=NOW + timedelta(minutes=29)) == error
    assert cache.get("error-key", now=NOW + timedelta(minutes=30)) is None

    zero_success = cache.put_success(
        "zero-success",
        address="93.184.216.35",
        asn=15133,
        asn_name=None,
        bgp_prefix=None,
        now=NOW,
        success_ttl_days=0,
    )
    assert zero_success.expires_at == NOW
    assert cache.get("zero-success", now=NOW) is None

    zero_error = cache.put_error(
        "zero-error",
        address="93.184.216.36",
        now=NOW,
        error_ttl_hours=0,
    )
    assert zero_error.expires_at == NOW
    assert cache.get("zero-error", now=NOW) is None


def test_memory_cache_keeps_success_and_error_entries_distinct_and_replaceable() -> None:
    cache = MemoryEnrichmentCache()
    success_key = asn_cache_key("93.184.216.34")
    error_key = asn_cache_key("93.184.216.35")

    success = cache.put_success(
        success_key,
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
        now=NOW,
    )
    error = cache.put_error(error_key, address="93.184.216.35", now=NOW)

    assert cache.get(success_key, now=NOW) == success
    assert cache.get(error_key, now=NOW) == error
    loaded_error = cache.get(error_key, now=NOW)
    assert loaded_error is not None
    assert loaded_error.is_error is True

    replacement = cache.put_error(error_key, address="93.184.216.35", now=NOW)
    assert cache.get(error_key, now=NOW) == replacement
    loaded_replacement = cache.get(error_key, now=NOW)
    assert loaded_replacement is not None
    assert loaded_replacement.asn is None

    after_error = cache.put_success(
        success_key,
        address="93.184.216.34",
        asn=64500,
        asn_name=None,
        bgp_prefix=None,
        now=NOW,
    )
    assert cache.get(success_key, now=NOW) == after_error
    loaded_success = cache.get(success_key, now=NOW)
    assert loaded_success is not None
    assert loaded_success.asn == 64500


def test_memory_cache_canonicalizes_mapped_addresses_and_rejects_invalid_ones() -> None:
    cache = MemoryEnrichmentCache()

    success = cache.put_success(
        "mapped-success",
        address="::ffff:93.184.216.34",
        asn=15133,
        asn_name=None,
        bgp_prefix=None,
        now=NOW,
    )
    error = cache.put_error(
        "mapped-error",
        address="::ffff:93.184.216.35",
        now=NOW,
    )

    assert success.address == "93.184.216.34"
    assert error.address == "93.184.216.35"
    assert cache.get("mapped-success", now=NOW) == success
    assert cache.get("mapped-error", now=NOW) == error

    with pytest.raises(ValueError, match="invalid IP address"):
        cache.put_error("invalid", address="not-an-ip", now=NOW)


def test_memory_cache_validates_keys_ttls_and_utc_timestamps() -> None:
    cache = MemoryEnrichmentCache()

    with pytest.raises(ValueError, match="key must not be empty"):
        cache.get("", now=NOW)
    with pytest.raises(ValueError, match="key must not be empty"):
        cache.put_success(
            "",
            address="93.184.216.34",
            asn=15133,
            asn_name=None,
            bgp_prefix=None,
            now=NOW,
        )
    with pytest.raises(ValueError, match="key must not be empty"):
        cache.put_error("", address="93.184.216.34", now=NOW)

    with pytest.raises(ValueError, match="must not be negative"):
        cache.put_success(
            "negative-success",
            address="93.184.216.34",
            asn=15133,
            asn_name=None,
            bgp_prefix=None,
            now=NOW,
            success_ttl_days=-1,
        )
    with pytest.raises(ValueError, match="must not be negative"):
        cache.put_error(
            "negative-error",
            address="93.184.216.34",
            now=NOW,
            error_ttl_hours=-0.1,
        )

    naive = datetime(2026, 1, 2, 3, 4, 5)
    with pytest.raises(ValueError, match="timezone-aware"):
        cache.get("any", now=naive)
    with pytest.raises(ValueError, match="timezone-aware"):
        cache.put_error("any", address="93.184.216.34", now=naive)
