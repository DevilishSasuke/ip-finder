"""Tests for reusable validators and normalized scalar types."""

from __future__ import annotations

import ipaddress

import pytest
from pydantic import TypeAdapter, ValidationError

from ip_finder.contracts import (
    Asn,
    DomainName,
    IpAddress,
    IPv4Cidr,
    IPv4Host,
    IPv6Cidr,
    IPv6Host,
    validate_domain_name,
    validate_https_url,
    validate_rule_id,
    validate_sanitized_url,
    validate_site_url,
)
from ip_finder.contracts.validators import sorted_unique


@pytest.mark.parametrize(
    "domain",
    [
        "example.com",
        "cdn.example.co.uk",
        "a-b.example.com",
        "123.example.com",
        "xn--bcher-kva.example",
    ],
)
def test_valid_domain_names(domain: str) -> None:
    assert validate_domain_name(domain) == domain


@pytest.mark.parametrize(
    "domain",
    [
        "",
        "localhost",
        "Example.com",
        "example.COM",
        "93.184.216.34",
        "example.com.",
        "-bad.example.com",
        "bad-.example.com",
        "under_score.example.com",
        "example.123",
        "a" * 64 + ".com",
        ".".join(["a" * 63] * 5),
    ],
)
def test_invalid_domain_names(domain: str) -> None:
    with pytest.raises(ValueError):
        validate_domain_name(domain)


def test_domain_name_annotation_canonicalizes_in_pydantic() -> None:
    adapter: TypeAdapter[str] = TypeAdapter(DomainName)

    assert adapter.validate_python("example.com") == "example.com"
    with pytest.raises(ValidationError):
        adapter.validate_python("Example.com")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.0.2.1", "192.0.2.1"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ],
)
def test_canonicalize_ip(value: str, expected: str) -> None:
    from ip_finder.contracts import canonicalize_ip

    assert canonicalize_ip(value) == expected


def test_canonicalize_ip_ipv4_mapped_ipv6_is_version_independent() -> None:
    from ip_finder.contracts import canonicalize_ip

    value = "::ffff:192.0.2.1"
    assert canonicalize_ip(value) == ipaddress.ip_address(value).compressed


def test_canonicalize_ip_rejects_invalid_values() -> None:
    from ip_finder.contracts import canonicalize_ip

    with pytest.raises(ValueError, match="invalid IP address"):
        canonicalize_ip("999.1.1.1")


def test_canonicalize_ipv4_and_ipv6_hosts() -> None:
    from ip_finder.contracts import canonicalize_ipv4, canonicalize_ipv6

    assert canonicalize_ipv4("93.184.216.34") == "93.184.216.34"
    assert canonicalize_ipv6("2001:0DB8::1") == "2001:db8::1"
    with pytest.raises(ValueError, match="expected an IPv4 address"):
        canonicalize_ipv4("2001:db8::1")
    with pytest.raises(ValueError, match="expected an IPv6 address"):
        canonicalize_ipv6("93.184.216.34")


@pytest.mark.parametrize(
    ("canonicalizer", "value", "expected"),
    [
        ("canonicalize_ipv4_cidr", "93.184.216.0/24", "93.184.216.0/24"),
        ("canonicalize_ipv6_cidr", "2001:0DB8:0000::/48", "2001:db8::/48"),
    ],
)
def test_canonicalize_cidrs(canonicalizer: str, value: str, expected: str) -> None:
    from ip_finder.contracts import validators as module

    function = getattr(module, canonicalizer)
    assert function(value) == expected


@pytest.mark.parametrize(
    ("function_name", "value", "message"),
    [
        ("canonicalize_ipv4_cidr", "93.184.216.1/24", "invalid canonical IPv4 CIDR"),
        ("canonicalize_ipv4_cidr", "93.184.216.0", "CIDR prefix length is required"),
        ("canonicalize_ipv4_cidr", "2001:db8::/32", "expected an IPv4 CIDR"),
        ("canonicalize_ipv6_cidr", "2001:db8::1/64", "invalid canonical IPv6 CIDR"),
        ("canonicalize_ipv6_cidr", "93.184.216.0/24", "expected an IPv6 CIDR"),
    ],
)
def test_canonicalize_cidrs_rejects_noncanonical_values(
    function_name: str, value: str, message: str
) -> None:
    from ip_finder.contracts import validators as module

    function = getattr(module, function_name)
    with pytest.raises(ValueError, match=message):
        function(value)


def test_annotated_network_types_canonicalize_and_validate() -> None:
    assert TypeAdapter(IpAddress).validate_python("2001:0DB8::1") == "2001:db8::1"
    assert TypeAdapter(IPv4Host).validate_python("93.184.216.34") == "93.184.216.34"
    assert TypeAdapter(IPv6Host).validate_python("2001:0DB8::1") == "2001:db8::1"
    assert TypeAdapter(IPv4Cidr).validate_python("93.184.216.0/24") == "93.184.216.0/24"
    assert TypeAdapter(IPv6Cidr).validate_python("2001:0DB8::/32") == "2001:db8::/32"

    with pytest.raises(ValidationError):
        TypeAdapter(IPv4Host).validate_python("2001:db8::1")
    with pytest.raises(ValidationError):
        TypeAdapter(IPv6Cidr).validate_python("93.184.216.1/24")


def test_asn_bounds() -> None:
    adapter: TypeAdapter[int] = TypeAdapter(Asn)

    assert adapter.validate_python(1) == 1
    assert adapter.validate_python(4_294_967_295) == 4_294_967_295
    with pytest.raises(ValidationError):
        adapter.validate_python(0)
    with pytest.raises(ValidationError):
        adapter.validate_python(4_294_967_296)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "http://sub.example.co.uk:8080/path",
        "https://xn--bcher-kva.example/",
    ],
)
def test_valid_site_urls(url: str) -> None:
    assert validate_site_url(url) == url


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("https://example.com/?x=1", "query string or fragment"),
        ("https://example.com/#top", "query string or fragment"),
        ("https://user:pass@example.com/", "credentials"),
        ("https://Example.com/", "host must be lowercase"),
        ("HTTPS://example.com/", "scheme must be lowercase"),
        ("ftp://example.com/", "scheme must be http or https"),
        ("https://93.184.216.34/", "IP address is not a domain"),
        ("https://localhost/", "at least two labels"),
        ("https://example.com:abc/", "invalid port"),
        ("https://example.com/a b", "whitespace"),
        ("", "must not be empty"),
    ],
)
def test_invalid_site_urls(url: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        validate_site_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://cdn.example.com/app.js",
        "wss://example.com:8443/socket",
        "http://93.184.216.34/",
        "http://[2001:db8::1]/",
    ],
)
def test_valid_sanitized_urls(url: str) -> None:
    assert validate_sanitized_url(url) == url


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("https://cdn.example.com/app.js?v=1", "query string or fragment"),
        ("https://cdn.example.com/app.js#frag", "query string or fragment"),
        ("https://user:pass@cdn.example.com/", "credentials"),
        ("https://CDN.example.com/", "host must be lowercase"),
        ("ftp://cdn.example.com/", "scheme must be http, https, ws or wss"),
        ("https:///path", "must contain a host"),
        ("https://[broken/", "Invalid IPv6 URL"),
    ],
)
def test_invalid_sanitized_urls(url: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        validate_sanitized_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/resolve?name=example.com&type=A",
        "https://stat.ripe.net/data/prefix-overview/data.json",
    ],
)
def test_valid_https_urls(url: str) -> None:
    assert validate_https_url(url) == url


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://dns.google/dns-query", "must use https"),
        ("https://dns.google/dns-query#fragment", "fragment"),
        ("https://user:pass@dns.google/dns-query", "credentials"),
        ("https://dns.google:bad/dns-query", "invalid port"),
        ("https://dns.google/dns query", "whitespace"),
        ("https:///dns-query", "must contain a host"),
    ],
)
def test_invalid_https_urls(url: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        validate_https_url(url)


@pytest.mark.parametrize("value", ["a", "cloudflare", "a_b-9", "x" * 64])
def test_valid_rule_ids(value: str) -> None:
    assert validate_rule_id(value) == value


@pytest.mark.parametrize(
    "value",
    ["", "Upper", "-leading", "_leading", "has.dot", "has space", "x" * 65],
)
def test_invalid_rule_ids(value: str) -> None:
    with pytest.raises(ValueError, match="identifier must match"):
        validate_rule_id(value)


def test_sorted_unique_is_deterministic() -> None:
    assert sorted_unique(("b", "a", "b", "c", "a")) == ("a", "b", "c")
