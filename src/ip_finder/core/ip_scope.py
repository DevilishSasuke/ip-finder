"""Canonical IP address parsing and public/private scope classification."""

from __future__ import annotations

import ipaddress

from ip_finder.contracts import IpScope

_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _networks(*values: str) -> tuple[_IPNetwork, ...]:
    return tuple(ipaddress.ip_network(value, strict=True) for value in values)


_V4_UNSPECIFIED = _networks("0.0.0.0/32")
_V4_LOOPBACK = _networks("127.0.0.0/8")
_V4_LINK_LOCAL = _networks("169.254.0.0/16")
_V4_MULTICAST = _networks("224.0.0.0/4")
_V4_CGNAT = _networks("100.64.0.0/10")
_V4_DOCUMENTATION = _networks("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
_V4_BENCHMARKING = _networks("198.18.0.0/15")
_V4_PRIVATE = _networks("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
_V4_RESERVED = _networks("0.0.0.0/8", "192.0.0.0/24", "192.88.99.0/24", "240.0.0.0/4")

_V6_UNSPECIFIED = _networks("::/128")
_V6_LOOPBACK = _networks("::1/128")
_V6_MULTICAST = _networks("ff00::/8")
_V6_LINK_LOCAL = _networks("fe80::/10")
_V6_DOCUMENTATION = _networks("2001:db8::/32", "3fff::/20")
_V6_BENCHMARKING = _networks("2001:2::/48")
_V6_PRIVATE = _networks("fc00::/7", "fec0::/10")
_V6_RESERVED = _networks("::/8", "100::/64", "2001::/23", "5f00::/16")


def _parse(value: str) -> _IPAddress:
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _in_networks(address: _IPAddress, networks: tuple[_IPNetwork, ...]) -> bool:
    return any(address in network for network in networks)


def canonical_ip(value: str) -> str:
    """Return a canonical address, unwrapping IPv4-mapped IPv6 addresses."""
    return str(_parse(value))


def is_fake_ip(value: str) -> bool:
    """Return true for benchmarking/fake-IP ranges used by tun/tproxy clients."""
    address = _parse(value)
    if address.version == 4:
        return _in_networks(address, _V4_BENCHMARKING)
    return _in_networks(address, _V6_BENCHMARKING)


def classify_ip_scope(value: str) -> IpScope:
    """Classify an IPv4/IPv6 address into its canonical non-overlapping scope."""
    address = _parse(value)
    if address.version == 4:
        return _classify_v4(address)
    return _classify_v6(address)


def _classify_v4(address: _IPAddress) -> IpScope:
    if _in_networks(address, _V4_UNSPECIFIED):
        return IpScope.UNSPECIFIED
    if _in_networks(address, _V4_LOOPBACK):
        return IpScope.LOOPBACK
    if _in_networks(address, _V4_LINK_LOCAL):
        return IpScope.LINK_LOCAL
    if _in_networks(address, _V4_MULTICAST):
        return IpScope.MULTICAST
    if _in_networks(address, _V4_CGNAT):
        return IpScope.CGNAT
    if _in_networks(address, _V4_DOCUMENTATION):
        return IpScope.DOCUMENTATION
    if _in_networks(address, _V4_BENCHMARKING):
        return IpScope.BENCHMARKING
    if _in_networks(address, _V4_PRIVATE):
        return IpScope.PRIVATE
    if _in_networks(address, _V4_RESERVED):
        return IpScope.RESERVED
    return IpScope.PUBLIC


def _classify_v6(address: _IPAddress) -> IpScope:
    if _in_networks(address, _V6_UNSPECIFIED):
        return IpScope.UNSPECIFIED
    if _in_networks(address, _V6_LOOPBACK):
        return IpScope.LOOPBACK
    if _in_networks(address, _V6_MULTICAST):
        return IpScope.MULTICAST
    if _in_networks(address, _V6_LINK_LOCAL):
        return IpScope.LINK_LOCAL
    if _in_networks(address, _V6_DOCUMENTATION):
        return IpScope.DOCUMENTATION
    if _in_networks(address, _V6_BENCHMARKING):
        return IpScope.BENCHMARKING
    if _in_networks(address, _V6_PRIVATE):
        return IpScope.PRIVATE
    if _in_networks(address, _V6_RESERVED):
        return IpScope.RESERVED
    return IpScope.PUBLIC


def is_public_ip(value: str) -> bool:
    """Return true only when the address is globally routable public scope."""
    return classify_ip_scope(value) is IpScope.PUBLIC
