"""Validation and serialization tests for the ASN cache contract."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from ip_finder.contracts import AsnCacheEntry

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _entry(**overrides: object) -> AsnCacheEntry:
    data: dict[str, object] = {
        "address": "93.184.216.34",
        "is_error": False,
        "asn": 15133,
        "asn_name": "EDGECAST - Inc.",
        "bgp_prefix": "93.184.216.0/24",
        "stored_at": NOW,
        "expires_at": NOW + timedelta(days=30),
    }
    data.update(overrides)
    return AsnCacheEntry.model_validate(data)


def test_success_entry_normalizes_fields_and_round_trips() -> None:
    entry = _entry(
        address="2606:4700:4700:0:0:0:0:1111",
        asn=13335,
        asn_name=None,
        bgp_prefix="2606:4700:4700::/48",
        stored_at=datetime(2026, 1, 2, 6, 4, 5, tzinfo=timezone(timedelta(hours=3))),
    )

    assert entry.address == "2606:4700:4700::1111"
    assert entry.bgp_prefix == "2606:4700:4700::/48"
    assert entry.stored_at == NOW
    assert entry.expires_at == NOW + timedelta(days=30)
    assert entry.asn_name is None
    assert entry.is_error is False

    dumped = entry.model_dump(mode="json")
    assert dumped["address"] == "2606:4700:4700::1111"
    assert dumped["stored_at"] == "2026-01-02T03:04:05Z"
    assert dumped["expires_at"] == "2026-02-01T03:04:05Z"
    assert AsnCacheEntry.model_validate(dumped) == entry


def test_error_entry_carries_no_asn_or_prefix_data() -> None:
    entry = AsnCacheEntry(
        address="93.184.216.34",
        is_error=True,
        stored_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )

    assert entry.address == "93.184.216.34"
    assert entry.asn is None
    assert entry.asn_name is None
    assert entry.bgp_prefix is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"asn": 15133},
        {"asn_name": "EDGECAST - Inc."},
        {"bgp_prefix": "93.184.216.0/24"},
        {
            "asn": 15133,
            "asn_name": "EDGECAST - Inc.",
            "bgp_prefix": "93.184.216.0/24",
        },
    ],
)
def test_error_entry_rejects_asn_or_bgp_payload(overrides: dict[str, object]) -> None:
    data: dict[str, object] = {
        "address": "93.184.216.34",
        "is_error": True,
        "stored_at": NOW,
        "expires_at": NOW + timedelta(hours=1),
    }
    data.update(overrides)

    with pytest.raises(ValidationError, match="error cache entries must not carry"):
        AsnCacheEntry.model_validate(data)


def test_success_entry_requires_asn() -> None:
    with pytest.raises(ValidationError, match="successful ASN cache entries require asn"):
        _entry(asn=None)
    with pytest.raises(ValidationError, match="successful ASN cache entries require asn"):
        _entry(asn=None, asn_name=None, bgp_prefix=None)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"expires_at": NOW - timedelta(seconds=1)}, "must not precede"),
        ({"stored_at": datetime(2026, 1, 2, 3, 4, 5)}, "timezone-aware"),
        ({"expires_at": datetime(2026, 2, 2, 3, 4, 5)}, "timezone-aware"),
        ({"address": "not-an-ip"}, "invalid IP address"),
        ({"asn": 0}, "greater than or equal to 1"),
        ({"asn": 4_294_967_296}, "less than or equal to 4294967295"),
        ({"asn_name": ""}, "at least 1 character"),
        ({"bgp_prefix": "93.184.216.0"}, "CIDR prefix length"),
        ({"bgp_prefix": "93.184.216.34/24"}, "invalid canonical BGP prefix"),
        ({"bgp_prefix": "nonsense/24"}, "invalid canonical BGP prefix"),
        ({"bgp_prefix": "10.0.0.0/8"}, "BGP prefix must cover the cached address"),
        (
            {"bgp_prefix": "2606:4700:4700::/48"},
            "BGP prefix family must match the cached address",
        ),
    ],
)
def test_entry_rejects_invalid_fields(overrides: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        _entry(**overrides)


def test_v6_entry_rejects_v4_prefix_and_allows_zero_length_ttl() -> None:
    with pytest.raises(ValidationError, match="BGP prefix family must match"):
        _entry(
            address="2606:4700:4700::1111",
            bgp_prefix="93.184.216.0/24",
        )

    entry = _entry(expires_at=NOW)
    assert entry.expires_at == entry.stored_at


def test_entry_is_frozen_and_forbids_extra_fields() -> None:
    entry = _entry()
    with pytest.raises(ValidationError):
        entry.asn = 64500

    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        _entry(unexpected=True)
