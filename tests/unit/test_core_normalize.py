"""Tests for hostname, URL and resource-type normalization."""

from __future__ import annotations

import pytest

from ip_finder.contracts import EvidenceKind, validate_sanitized_url, validate_site_url
from ip_finder.core import (
    NormalizationError,
    evidence_kind_for_resource_type,
    normalize_domain_name,
    normalize_hostname,
    normalize_resource_type,
    normalize_site_url,
    sanitize_url,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("Example.COM", "example.com"),
        ("example.com.", "example.com"),
        ("sub.example.co.uk", "sub.example.co.uk"),
        ("пример.рф", "xn--e1afmkfd.xn--p1ai"),
        ("ПРИМЕР.РФ", "xn--e1afmkfd.xn--p1ai"),
        ("192.0.2.1", "192.0.2.1"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("[2001:0DB8::1]", "2001:db8::1"),
    ],
)
def test_normalize_hostname_accepts_domains_and_ips(raw: str, expected: str) -> None:
    assert normalize_hostname(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        " example.com",
        "example.com ",
        "exa mple.com",
        "example.com..",
        "localhost",
        "bad_host.example.com",
        "-bad.example.com",
        "example.123",
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "fe80::1%eth0",
        "[::1",
        "[example.com]",
        "127.0.0.1%lo",
    ],
)
def test_normalize_hostname_rejects_invalid_input(raw: str) -> None:
    with pytest.raises(NormalizationError):
        normalize_hostname(raw)


def test_normalize_domain_name_rejects_ip_addresses() -> None:
    assert normalize_domain_name("WWW.Example.COM.") == "www.example.com"

    with pytest.raises(NormalizationError, match="IP address is not a domain"):
        normalize_domain_name("192.0.2.1")
    with pytest.raises(NormalizationError, match="IP address is not a domain"):
        normalize_domain_name("2001:db8::1")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "https://Example.com/a/b?token=secret#frag",
            "https://example.com/a/b",
        ),
        ("http://example.com:80/x", "http://example.com/x"),
        ("https://example.com:443", "https://example.com/"),
        ("ws://example.com:80/ws", "ws://example.com/ws"),
        ("wss://example.com:443/ws", "wss://example.com/ws"),
        (
            "https://[2001:0DB8::1]:8443/a",
            "https://[2001:db8::1]:8443/a",
        ),
        ("http://93.184.216.34/foo?x=1", "http://93.184.216.34/foo"),
        (
            "https://user:pass@Example.com/private?x=1#y",
            "https://example.com/private",
        ),
        (
            "https://пример.рф/путь с пробелом?q=1",
            "https://xn--e1afmkfd.xn--p1ai/"
            "%D0%BF%D1%83%D1%82%D1%8C%20%D1%81%20%D0%BF%D1%80%D0%BE%D0%B1%D0%B5%D0%BB%D0%BE%D0%BC",
        ),
        ("https://example.com", "https://example.com/"),
        ("https://example.com?x=1", "https://example.com/"),
        ("HTTPS://EXAMPLE.COM/Path", "https://example.com/Path"),
        ("https://example.com./a", "https://example.com/a"),
        ("https://example.com//a", "https://example.com//a"),
        ("https://example.com/a%20b/%2F?q=x", "https://example.com/a%20b/%2F"),
        ("https://example.com/a\\b", "https://example.com/a%5Cb"),
        ("  https://example.com/path  ", "https://example.com/path"),
    ],
)
def test_sanitize_url_produces_contract_valid_safe_urls(raw: str, expected: str) -> None:
    result = sanitize_url(raw)

    assert result == expected
    assert validate_sanitized_url(result) == result
    assert "?" not in result
    assert "#" not in result


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "example.com",
        "//example.com/path",
        "http:///path",
        "ftp://example.com/file",
        "data:text/plain,hi",
        "javascript:alert(1)",
        "https://",
        "https://exa mple.com/",
        "https://example.com:99999/",
        "https://example.com:0/",
        "https://example.com:bad/",
        "https://example.com:443:80/",
        "https://[2001:db8::1/",
        "https://bad_host.example.com/",
        "https://example.com/a\nb",
        "https://example.com/a\x00b",
        "https://example.com\\@evil.com/",
    ],
)
def test_sanitize_url_rejects_malformed_or_unsupported_urls(raw: str) -> None:
    with pytest.raises(NormalizationError):
        sanitize_url(raw)


def test_sanitize_url_never_keeps_credentials_or_query_secrets() -> None:
    result = sanitize_url("https://alice:s3cret@example.com/callback?code=top-secret#access")

    assert result == "https://example.com/callback"
    for secret in ("alice", "s3cret", "top-secret", "access"):
        assert secret not in result


def test_normalize_site_url_accepts_http_and_https() -> None:
    assert normalize_site_url("HTTPS://Example.COM:443/app/?utm=1#top") == (
        "https://example.com/app/"
    )
    assert normalize_site_url("http://example.com:80") == "http://example.com/"
    assert validate_site_url("https://example.com/app/") == "https://example.com/app/"


def test_normalize_site_url_rejects_non_http_and_ip_sites() -> None:
    with pytest.raises(NormalizationError, match="http or https"):
        normalize_site_url("ws://example.com/socket")

    with pytest.raises(NormalizationError, match="not a domain name"):
        normalize_site_url("https://93.184.216.34/")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        (" Script ", "script"),
        ("XHR", "xhr"),
        ("webSocket", "websocket"),
    ],
)
def test_normalize_resource_type(raw: str | None, expected: str | None) -> None:
    assert normalize_resource_type(raw) == expected


@pytest.mark.parametrize("raw", ["bad type", "bad\ttype", "bad\x00type"])
def test_normalize_resource_type_rejects_malformed_tokens(raw: str) -> None:
    with pytest.raises(NormalizationError):
        normalize_resource_type(raw)


@pytest.mark.parametrize(
    ("resource_type", "expected"),
    [
        (None, EvidenceKind.OTHER),
        ("document", EvidenceKind.DOCUMENT),
        ("xhr", EvidenceKind.XHR),
        ("fetch", EvidenceKind.FETCH),
        ("script", EvidenceKind.SCRIPT),
        ("stylesheet", EvidenceKind.STYLESHEET),
        ("image", EvidenceKind.IMAGE),
        ("media", EvidenceKind.MEDIA),
        ("font", EvidenceKind.FONT),
        ("websocket", EvidenceKind.WEBSOCKET),
        ("manifest", EvidenceKind.MANIFEST),
        ("SCRIPT", EvidenceKind.SCRIPT),
        ("eventsource", EvidenceKind.OTHER),
        ("ping", EvidenceKind.OTHER),
    ],
)
def test_evidence_kind_for_resource_type(resource_type: str | None, expected: EvidenceKind) -> None:
    assert evidence_kind_for_resource_type(resource_type) is expected
