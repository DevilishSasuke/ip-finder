"""Offline tests for IP scope classification and canonicalization."""

from __future__ import annotations

import pytest

from ip_finder.contracts import IpScope
from ip_finder.core import canonical_ip, classify_ip_scope, is_fake_ip, is_public_ip


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("8.8.8.8", IpScope.PUBLIC),
        ("1.1.1.1", IpScope.PUBLIC),
        ("93.184.216.34", IpScope.PUBLIC),
        ("2606:2800:220:1:248:1893:25c8:1946", IpScope.PUBLIC),
        ("2001:4860:4860::8888", IpScope.PUBLIC),
        ("0.0.0.0", IpScope.UNSPECIFIED),
        ("::", IpScope.UNSPECIFIED),
        ("127.0.0.1", IpScope.LOOPBACK),
        ("127.255.255.254", IpScope.LOOPBACK),
        ("::1", IpScope.LOOPBACK),
        ("169.254.0.1", IpScope.LINK_LOCAL),
        ("169.254.255.254", IpScope.LINK_LOCAL),
        ("fe80::1", IpScope.LINK_LOCAL),
        ("febf::1", IpScope.LINK_LOCAL),
        ("224.0.0.1", IpScope.MULTICAST),
        ("239.255.255.255", IpScope.MULTICAST),
        ("ff02::1", IpScope.MULTICAST),
        ("100.64.0.1", IpScope.CGNAT),
        ("100.127.255.254", IpScope.CGNAT),
        ("192.0.2.1", IpScope.DOCUMENTATION),
        ("198.51.100.1", IpScope.DOCUMENTATION),
        ("203.0.113.1", IpScope.DOCUMENTATION),
        ("2001:db8::1", IpScope.DOCUMENTATION),
        ("3fff::1", IpScope.DOCUMENTATION),
        ("198.18.0.1", IpScope.BENCHMARKING),
        ("198.19.255.254", IpScope.BENCHMARKING),
        ("2001:2::1", IpScope.BENCHMARKING),
        ("10.0.0.1", IpScope.PRIVATE),
        ("172.16.0.1", IpScope.PRIVATE),
        ("172.31.255.255", IpScope.PRIVATE),
        ("192.168.1.1", IpScope.PRIVATE),
        ("fc00::1", IpScope.PRIVATE),
        ("fd12:3456::1", IpScope.PRIVATE),
        ("fec0::1", IpScope.PRIVATE),
        ("0.1.2.3", IpScope.RESERVED),
        ("192.0.0.1", IpScope.RESERVED),
        ("192.88.99.1", IpScope.RESERVED),
        ("240.0.0.1", IpScope.RESERVED),
        ("255.255.255.255", IpScope.RESERVED),
        ("::2", IpScope.RESERVED),
        ("100::1", IpScope.RESERVED),
        ("2001:1::1", IpScope.RESERVED),
        ("5f00::1", IpScope.RESERVED),
    ],
)
def test_classify_ip_scope_for_all_ranges(address: str, expected: IpScope) -> None:
    assert classify_ip_scope(address) is expected
    assert is_public_ip(address) is (expected is IpScope.PUBLIC)


@pytest.mark.parametrize(
    ("mapped", "canonical", "scope"),
    [
        ("::ffff:8.8.8.8", "8.8.8.8", IpScope.PUBLIC),
        ("::ffff:192.168.1.5", "192.168.1.5", IpScope.PRIVATE),
        ("::ffff:127.0.0.1", "127.0.0.1", IpScope.LOOPBACK),
        ("::ffff:100.64.0.1", "100.64.0.1", IpScope.CGNAT),
        ("::ffff:198.18.0.1", "198.18.0.1", IpScope.BENCHMARKING),
        ("::ffff:192.0.2.1", "192.0.2.1", IpScope.DOCUMENTATION),
        ("::ffff:0.0.0.0", "0.0.0.0", IpScope.UNSPECIFIED),
    ],
)
def test_ipv4_mapped_addresses_are_canonicalized_and_classified(
    mapped: str, canonical: str, scope: IpScope
) -> None:
    assert canonical_ip(mapped) == canonical
    assert classify_ip_scope(mapped) is scope


@pytest.mark.parametrize(
    ("address", "fake"),
    [
        ("198.18.0.1", True),
        ("198.19.1.1", True),
        ("::ffff:198.18.0.1", True),
        ("2001:2::1", True),
        ("10.0.0.1", False),
        ("8.8.8.8", False),
        ("2606:4700::1", False),
    ],
)
def test_fake_ip_detection(address: str, fake: bool) -> None:
    assert is_fake_ip(address) is fake
    if fake:
        assert not is_public_ip(address)


@pytest.mark.parametrize("address", ["", "not-an-ip", "256.1.1.1", "2001:db8:::1"])
def test_invalid_ip_is_rejected(address: str) -> None:
    with pytest.raises(ValueError):
        classify_ip_scope(address)
