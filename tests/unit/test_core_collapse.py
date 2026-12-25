"""Tests for PSL-backed hostname collapsing and shared-platform exceptions."""

from __future__ import annotations

import socket

import pytest

from ip_finder.contracts import CollapseException, CollapseRules
from ip_finder.core import (
    HostCollapser,
    NormalizationError,
    PslResolver,
    TldextractPslResolver,
    normalize_domain_name,
)


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("www.example.com", "example.com"),
        ("a.b.example.co.uk", "example.co.uk"),
        ("sun9-42.userapi.com", "userapi.com"),
        ("rr1---sn-abc.googlevideo.com", "googlevideo.com"),
        ("d111.cloudfront.net", "d111.cloudfront.net"),
        ("a.b.cloudfront.net", "b.cloudfront.net"),
        ("foo.s3.amazonaws.com", "foo.s3.amazonaws.com"),
        ("x.s3.eu-west-1.amazonaws.com", "x.s3.eu-west-1.amazonaws.com"),
        ("foo.github.io", "foo.github.io"),
        ("a.foo.github.io", "foo.github.io"),
        ("a.b.herokuapp.com", "b.herokuapp.com"),
        ("x.vercel.app", "x.vercel.app"),
        ("foo.bar.blogspot.com", "bar.blogspot.com"),
        ("WWW.Example.COM.", "example.com"),
        ("пример.рф", "xn--e1afmkfd.xn--p1ai"),
    ],
)
def test_psl_collapsing_and_shared_platforms(
    host_collapser: HostCollapser,
    hostname: str,
    expected: str,
) -> None:
    collapsed = host_collapser.collapse(hostname)

    assert collapsed == expected
    assert normalize_domain_name(collapsed) == collapsed
    assert host_collapser.collapse(collapsed) == collapsed


def test_unknown_suffix_falls_back_to_last_two_labels(host_collapser: HostCollapser) -> None:
    assert host_collapser.collapse("foo.internal") == "foo.internal"
    assert host_collapser.collapse("a.b.internal") == "b.internal"


@pytest.mark.parametrize(
    "hostname",
    ["", "localhost", "192.0.2.1", "bad_host.example.com", "example.com.."],
)
def test_collapse_rejects_invalid_hostnames(
    host_collapser: HostCollapser,
    hostname: str,
) -> None:
    with pytest.raises(NormalizationError):
        host_collapser.collapse(hostname)


@pytest.mark.parametrize(
    ("hostname", "keep_labels", "expected"),
    [
        ("example-cdn.net", 1, "example-cdn.net"),
        ("foo.example-cdn.net", 1, "foo.example-cdn.net"),
        ("a.b.example-cdn.net", 1, "b.example-cdn.net"),
        ("a.b.example-cdn.net", 2, "a.b.example-cdn.net"),
        ("foo.example-cdn.net", 2, "foo.example-cdn.net"),
    ],
)
def test_collapse_exception_preserves_tenant_labels(
    psl_resolver: PslResolver,
    hostname: str,
    keep_labels: int,
    expected: str,
) -> None:
    collapser = HostCollapser(
        psl_resolver,
        CollapseRules(
            version="test",
            exceptions=(CollapseException(base="example-cdn.net", keep_labels=keep_labels),),
        ),
    )

    assert collapser.collapse(hostname) == expected


def test_nested_exception_uses_longest_base(psl_resolver: PslResolver) -> None:
    collapser = HostCollapser(
        psl_resolver,
        CollapseRules(
            version="test",
            exceptions=(
                CollapseException(base="example-cdn.net", keep_labels=1),
                CollapseException(base="sub.example-cdn.net", keep_labels=2),
            ),
        ),
    )

    assert collapser.collapse("a.b.sub.example-cdn.net") == "a.b.sub.example-cdn.net"
    assert collapser.collapse("x.sub.example-cdn.net") == "x.sub.example-cdn.net"
    assert collapser.collapse("y.other.example-cdn.net") == "other.example-cdn.net"


def test_exception_does_not_override_finer_psl_result(
    psl_resolver: PslResolver,
) -> None:
    collapser = HostCollapser(
        psl_resolver,
        CollapseRules(
            version="test",
            exceptions=(CollapseException(base="amazonaws.com", keep_labels=1),),
        ),
    )

    assert collapser.collapse("foo.s3.amazonaws.com") == "foo.s3.amazonaws.com"
    assert collapser.collapse("a.b.s3.amazonaws.com") == "b.s3.amazonaws.com"


class _StubPsl:
    def __init__(self, result: str | None) -> None:
        self._result = result

    def registrable_domain(self, hostname: str) -> str | None:
        del hostname
        return self._result


def test_psl_none_result_uses_fallback_and_exception() -> None:
    collapser = HostCollapser(
        _StubPsl(None),
        CollapseRules(
            version="test",
            exceptions=(CollapseException(base="example-cdn.net", keep_labels=1),),
        ),
    )

    assert collapser.collapse("foo.internal") == "foo.internal"
    assert collapser.collapse("a.b.internal") == "b.internal"
    assert collapser.collapse("a.b.example-cdn.net") == "b.example-cdn.net"


@pytest.mark.parametrize(
    "bad_result",
    ["not-a-suffix.example", "bad_host.example.com", "other.com", ""],
)
def test_invalid_psl_result_fails_loudly(bad_result: str) -> None:
    resolver_result = bad_result or None
    if bad_result == "":
        # An empty result triggers the explicit unknown-suffix fallback instead.
        collapser = HostCollapser(
            _StubPsl(resolver_result),
            CollapseRules(version="test"),
        )
        assert collapser.collapse("sub.example.com") == "example.com"
        return

    collapser = HostCollapser(
        _StubPsl(resolver_result),
        CollapseRules(version="test"),
    )
    with pytest.raises(NormalizationError):
        collapser.collapse("sub.example.com")


def test_psl_resolver_uses_only_local_file_and_no_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from importlib import resources

    snapshot = resources.files("ip_finder.rulesets").joinpath("public_suffix_list.dat")
    with resources.as_file(snapshot) as snapshot_path:
        resolver = TldextractPslResolver.from_snapshot_uri(snapshot_path.as_uri())

        def fail_socket(*args: object, **kwargs: object) -> object:
            raise AssertionError("offline PSL lookup must not open a socket")

        monkeypatch.setattr(socket, "socket", fail_socket)
        monkeypatch.setattr(socket, "create_connection", fail_socket)

        assert resolver.registrable_domain("www.example.com") == "example.com"
        assert resolver.registrable_domain("foo.cloudfront.net") == "foo.cloudfront.net"


@pytest.mark.parametrize(
    "uri",
    [
        "https://publicsuffix.org/list/public_suffix_list.dat",
        "http://example.com/psl.dat",
        "psl.dat",
    ],
)
def test_psl_resolver_rejects_non_file_uri(uri: str) -> None:
    with pytest.raises(ValueError, match="file://"):
        TldextractPslResolver.from_snapshot_uri(uri)
