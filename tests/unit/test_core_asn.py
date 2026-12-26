"""Offline tests for Team Cymru, RIPEstat, fallback and cached ASN lookup."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

from ip_finder.core import (
    AsnLookupError,
    AsnLookupResult,
    CachedAsnResolver,
    FallbackAsnClient,
    MemoryEnrichmentCache,
    RipestatAsnClient,
    TeamCymruAsnClient,
    asn_cache_key,
    validate_bgp_prefix,
)

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
RIPESTAT_URL = "https://ripestat.example/data/prefix-overview/data.json"

TxtOutcome = tuple[str, ...] | Exception
AsnOutcome = AsnLookupResult | Exception
AsnHandler = Callable[[str, int], AsnOutcome]


class FakeTxtQuery:
    def __init__(self, responses: dict[str, TxtOutcome]) -> None:
        self._responses = responses
        self.calls: list[str] = []

    async def __call__(self, name: str) -> tuple[str, ...]:
        self.calls.append(name)
        outcome = self._responses.get(name, ())
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class StubAsnClient:
    def __init__(self, handler: AsnHandler) -> None:
        self._handler = handler
        self.calls: list[str] = []

    async def lookup(self, address: str) -> AsnLookupResult:
        self.calls.append(address)
        outcome = self._handler(address, len(self.calls))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _constant_asn(outcome: AsnOutcome) -> AsnHandler:
    def handler(_address: str, _call: int) -> AsnOutcome:
        return outcome

    return handler


class MutableClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current


@pytest.mark.asyncio
async def test_team_cymru_ipv4_parses_asn_name_and_bgp_prefix() -> None:
    query = FakeTxtQuery(
        {
            "34.216.184.93.origin.asn.cymru.com": (
                '"15133 | 93.184.216.0/24 | US | arin | 2013-03-11"',
            ),
            "AS15133.asn.cymru.com": ('"15133 | US | arin | 2000-03-30 | EDGECAST - Inc."',),
        }
    )

    result = await TeamCymruAsnClient(query).lookup("93.184.216.34")

    assert result == AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
    )
    assert query.calls == [
        "34.216.184.93.origin.asn.cymru.com",
        "AS15133.asn.cymru.com",
    ]


@pytest.mark.asyncio
async def test_team_cymru_ipv6_uses_nibble_reversed_origin_and_normalizes_prefix() -> None:
    query = FakeTxtQuery(
        {
            "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2."
            "origin6.asn.cymru.com": (
                '"13335 | 2606:4700:4700:0:0:0:0:0/48 | US | arin | 2013-03-11"',
            ),
            "AS13335.asn.cymru.com": (
                '"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc."',
            ),
        }
    )

    result = await TeamCymruAsnClient(query).lookup("2606:4700:4700:0:0:0:0:1111")

    assert result == AsnLookupResult(
        address="2606:4700:4700::1111",
        asn=13335,
        asn_name="CLOUDFLARENET - Cloudflare, Inc.",
        bgp_prefix="2606:4700:4700::/48",
    )
    assert query.calls[0].endswith(".origin6.asn.cymru.com")
    assert query.calls[1] == "AS13335.asn.cymru.com"


@pytest.mark.asyncio
async def test_team_cymru_name_lookup_failure_does_not_fail_asn_lookup() -> None:
    for name_outcome in (
        RuntimeError("name lookup failed"),
        (),
        ('"15133 | US | arin"',),
    ):
        query = FakeTxtQuery(
            {
                "34.216.184.93.origin.asn.cymru.com": (
                    '"15133 | 93.184.216.0/24 | US | arin | 2013-03-11"',
                ),
                "AS15133.asn.cymru.com": name_outcome,
            }
        )

        result = await TeamCymruAsnClient(query).lookup("93.184.216.34")

        assert result.address == "93.184.216.34"
        assert result.asn == 15133
        assert result.asn_name is None
        assert result.bgp_prefix == "93.184.216.0/24"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "responses",
    [
        {"34.216.184.93.origin.asn.cymru.com": RuntimeError("dns down")},
        {"34.216.184.93.origin.asn.cymru.com": ()},
        {"34.216.184.93.origin.asn.cymru.com": ('"malformed"',)},
        {"34.216.184.93.origin.asn.cymru.com": ('"0 | 93.184.216.0/24 | US"',)},
        {"34.216.184.93.origin.asn.cymru.com": ('"AS15133 | 93.184.216.0/24 | US"',)},
        {"34.216.184.93.origin.asn.cymru.com": ('"4294967296 | 93.184.216.0/24 | US"',)},
    ],
)
async def test_team_cymru_origin_errors_raise_typed_error(
    responses: dict[str, TxtOutcome],
) -> None:
    query = FakeTxtQuery(responses)

    with pytest.raises(AsnLookupError):
        await TeamCymruAsnClient(query).lookup("93.184.216.34")


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["", "not-an-ip", "999.1.1.1"])
async def test_team_cymru_invalid_address_raises_typed_error(address: str) -> None:
    query = FakeTxtQuery({})

    with pytest.raises(AsnLookupError, match="invalid IP address"):
        await TeamCymruAsnClient(query).lookup(address)

    assert query.calls == []


@pytest.mark.asyncio
async def test_team_cymru_invalid_prefix_returns_available_asn_without_prefix() -> None:
    query = FakeTxtQuery(
        {
            "34.216.184.93.origin.asn.cymru.com": (
                '"15133 | 10.0.0.0/8 | US | arin | 2013-03-11"',
            ),
            "AS15133.asn.cymru.com": ('"15133 | US | arin | 2000-03-30 | EDGECAST - Inc."',),
        }
    )

    result = await TeamCymruAsnClient(query).lookup("93.184.216.34")

    assert result.asn == 15133
    assert result.asn_name == "EDGECAST - Inc."
    assert result.bgp_prefix is None


@pytest.mark.parametrize(
    ("value", "address", "expected"),
    [
        ("93.184.216.0/24", "93.184.216.34", "93.184.216.0/24"),
        ("93.184.216.34/24", "93.184.216.34", "93.184.216.0/24"),
        ("2606:4700:4700::/48", "2606:4700:4700::1111", "2606:4700:4700::/48"),
        ("0.0.0.0/0", "8.8.8.8", "0.0.0.0/0"),
        ("10.0.0.0/8", "93.184.216.34", None),
        ("2606:4700:4700::/48", "93.184.216.34", None),
        ("93.184.216.34/24", "2606:4700:4700::1111", None),
        ("93.184.216.0", "93.184.216.34", None),
        ("not-a-network", "93.184.216.34", None),
        ("93.184.216.0/24", "not-an-ip", None),
        (None, "93.184.216.34", None),
        (15133, "93.184.216.34", None),
    ],
)
def test_validate_bgp_prefix_checks_coverage_family_and_format(
    value: object, address: str, expected: str | None
) -> None:
    assert validate_bgp_prefix(value, address) == expected


@pytest.mark.asyncio
async def test_ripestat_success_parses_payload_and_sends_expected_request() -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(RIPESTAT_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "status": "ok",
                    "data": {
                        "prefix": "93.184.216.0/24",
                        "asns": [
                            {
                                "asn": "15133",
                                "holder": "EDGECAST - Inc.",
                            }
                        ],
                    },
                },
            )
        )
        result = await RipestatAsnClient(RIPESTAT_URL, timeout_s=2.0).lookup("::ffff:93.184.216.34")

    assert result == AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
    )
    assert route.call_count == 1
    request = route.calls[0].request
    assert request.url.params["resource"] == "93.184.216.34"
    assert request.headers["accept"] == "application/json"


@pytest.mark.asyncio
async def test_ripestat_invalid_prefix_and_control_name_do_not_fail_lookup() -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(RIPESTAT_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "status": "ok",
                    "data": {
                        "prefix": "10.0.0.0/8",
                        "asns": [
                            {
                                "asn": 15133,
                                "holder": "bad\nholder",
                            }
                        ],
                    },
                },
            )
        )
        result = await RipestatAsnClient(RIPESTAT_URL).lookup("93.184.216.34")

    assert result == AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name=None,
        bgp_prefix=None,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500),
        httpx.Response(200, text="not json"),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"status": "error", "data": {}}),
        httpx.Response(200, json={"status": "ok"}),
        httpx.Response(200, json={"status": "ok", "data": {}}),
        httpx.Response(200, json={"status": "ok", "data": {"asns": []}}),
        httpx.Response(200, json={"status": "ok", "data": {"asns": ["bad"]}}),
        httpx.Response(200, json={"status": "ok", "data": {"asns": [{"asn": 0}]}}),
        httpx.Response(200, json={"status": "ok", "data": {"asns": [{"asn": "bad"}]}}),
    ],
)
async def test_ripestat_errors_raise_typed_error(response: httpx.Response) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(RIPESTAT_URL).mock(return_value=response)
        with pytest.raises(AsnLookupError):
            await RipestatAsnClient(RIPESTAT_URL).lookup("93.184.216.34")


@pytest.mark.asyncio
async def test_ripestat_timeout_raises_typed_error() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    with respx.mock(assert_all_called=False) as router:
        router.get(RIPESTAT_URL).mock(side_effect=timeout_handler)
        with pytest.raises(AsnLookupError):
            await RipestatAsnClient(RIPESTAT_URL).lookup("93.184.216.34")


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["", "not-an-ip", "999.1.1.1"])
async def test_ripestat_invalid_address_raises_typed_error(address: str) -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.get(RIPESTAT_URL).mock(return_value=httpx.Response(200, json={}))
        with pytest.raises(AsnLookupError, match="invalid IP address"):
            await RipestatAsnClient(RIPESTAT_URL).lookup(address)

    assert route.call_count == 0


def test_ripestat_validates_url_and_timeout() -> None:
    with pytest.raises(ValueError, match="https"):
        RipestatAsnClient("http://stat.ripe.net/data/prefix-overview/data.json")
    with pytest.raises(ValueError, match="positive"):
        RipestatAsnClient(RIPESTAT_URL, timeout_s=0)


@pytest.mark.asyncio
async def test_fallback_asn_client_uses_primary_then_fallback() -> None:
    primary_result = AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
    )
    fallback_result = AsnLookupResult(
        address="93.184.216.34",
        asn=13335,
        asn_name="CLOUDFLARENET",
        bgp_prefix="93.184.216.0/24",
    )

    primary_ok = StubAsnClient(_constant_asn(primary_result))
    unused_fallback = StubAsnClient(_constant_asn(fallback_result))
    assert await FallbackAsnClient(primary_ok, unused_fallback).lookup("93.184.216.34") == (
        primary_result
    )
    assert primary_ok.calls == ["93.184.216.34"]
    assert unused_fallback.calls == []

    failing_primary = StubAsnClient(_constant_asn(AsnLookupError("primary failed")))
    used_fallback = StubAsnClient(_constant_asn(fallback_result))
    assert await FallbackAsnClient(failing_primary, used_fallback).lookup("93.184.216.34") == (
        fallback_result
    )
    assert failing_primary.calls == ["93.184.216.34"]
    assert used_fallback.calls == ["93.184.216.34"]

    both_fail = FallbackAsnClient(
        StubAsnClient(_constant_asn(AsnLookupError("primary failed"))),
        StubAsnClient(_constant_asn(AsnLookupError("fallback failed"))),
    )
    with pytest.raises(AsnLookupError, match="all ASN lookup sources failed"):
        await both_fail.lookup("93.184.216.34")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "primary_outcome",
    [
        AsnLookupResult(address="93.184.216.34", error=True),
        AsnLookupResult(
            address="93.184.216.34",
            asn=15133,
            error=True,
            bgp_prefix="93.184.216.0/24",
        ),
        AsnLookupResult(address="93.184.216.34", asn=None),
        AsnLookupResult(address="93.184.216.34", asn=0),
        AsnLookupResult(address="93.184.216.34", asn=4_294_967_296),
        RuntimeError("primary crashed"),
    ],
)
async def test_fallback_asn_client_uses_fallback_on_primary_error_result_or_crash(
    primary_outcome: AsnOutcome,
) -> None:
    fallback_result = AsnLookupResult(
        address="93.184.216.34",
        asn=13335,
        asn_name="CLOUDFLARENET",
        bgp_prefix="93.184.216.0/24",
    )
    primary = StubAsnClient(_constant_asn(primary_outcome))
    fallback = StubAsnClient(_constant_asn(fallback_result))

    result = await FallbackAsnClient(primary, fallback).lookup("93.184.216.34")

    assert result == fallback_result
    assert primary.calls == ["93.184.216.34"]
    assert fallback.calls == ["93.184.216.34"]


@pytest.mark.asyncio
async def test_fallback_asn_client_raises_when_both_sources_return_error_results() -> None:
    primary = StubAsnClient(_constant_asn(AsnLookupResult(address="93.184.216.34", error=True)))
    fallback = StubAsnClient(_constant_asn(AsnLookupResult(address="93.184.216.34", asn=None)))

    with pytest.raises(AsnLookupError, match="all ASN lookup sources failed"):
        await FallbackAsnClient(primary, fallback).lookup("93.184.216.34")


@pytest.mark.asyncio
async def test_cached_asn_resolver_hits_cache_and_expires_success_ttl() -> None:
    success = AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
    )
    clock = MutableClock(NOW)
    client = StubAsnClient(_constant_asn(success))
    cache = MemoryEnrichmentCache()
    resolver = CachedAsnResolver(
        client,
        cache,
        success_ttl_days=2,
        error_ttl_hours=1,
        now=clock,
    )

    first = await resolver.lookup("::ffff:93.184.216.34")
    second = await resolver.lookup("93.184.216.34")

    assert first == second == success
    assert client.calls == ["93.184.216.34"]
    key = asn_cache_key("93.184.216.34")
    entry = cache.get(key, now=NOW)
    assert entry is not None
    assert entry.is_error is False
    assert entry.asn == 15133
    assert entry.stored_at == NOW
    assert entry.expires_at == NOW + timedelta(days=2)

    clock.current = NOW + timedelta(days=1, hours=23)
    assert await resolver.lookup("93.184.216.34") == success
    assert client.calls == ["93.184.216.34"]

    clock.current = NOW + timedelta(days=2)
    assert await resolver.lookup("93.184.216.34") == success
    assert client.calls == ["93.184.216.34", "93.184.216.34"]


@pytest.mark.asyncio
async def test_cached_asn_resolver_caches_error_then_retries_after_error_ttl() -> None:
    success = AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
    )

    def handler(_address: str, call: int) -> AsnOutcome:
        if call == 1:
            return AsnLookupError("lookup failed")
        return success

    clock = MutableClock(NOW)
    client = StubAsnClient(handler)
    cache = MemoryEnrichmentCache()
    resolver = CachedAsnResolver(
        client,
        cache,
        success_ttl_days=1,
        error_ttl_hours=0.5,
        now=clock,
    )
    key = asn_cache_key("93.184.216.34")

    first = await resolver.lookup("93.184.216.34")
    assert first == AsnLookupResult(address="93.184.216.34", error=True)
    assert client.calls == ["93.184.216.34"]
    error_entry = cache.get(key, now=NOW)
    assert error_entry is not None
    assert error_entry.is_error is True
    assert error_entry.asn is None
    assert error_entry.asn_name is None
    assert error_entry.bgp_prefix is None
    assert error_entry.expires_at == NOW + timedelta(minutes=30)

    clock.current = NOW + timedelta(minutes=29)
    second = await resolver.lookup("93.184.216.34")
    assert second == AsnLookupResult(address="93.184.216.34", error=True)
    assert client.calls == ["93.184.216.34"]

    clock.current = NOW + timedelta(minutes=30)
    third = await resolver.lookup("93.184.216.34")
    assert third == success
    assert client.calls == ["93.184.216.34", "93.184.216.34"]
    success_entry = cache.get(key, now=clock.current)
    assert success_entry is not None
    assert success_entry.is_error is False
    assert success_entry.asn == 15133
    assert success_entry.expires_at == clock.current + timedelta(days=1)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client_outcome",
    [
        AsnLookupResult(
            address="93.184.216.34",
            asn=15133,
            asn_name="Partial",
            bgp_prefix="93.184.216.0/24",
            error=True,
        ),
        AsnLookupResult(
            address="93.184.216.34",
            asn=None,
            asn_name="Partial",
            bgp_prefix="93.184.216.0/24",
        ),
    ],
)
async def test_cached_asn_resolver_never_caches_error_payload_as_success(
    client_outcome: AsnLookupResult,
) -> None:
    client = StubAsnClient(_constant_asn(client_outcome))
    cache = MemoryEnrichmentCache()
    resolver = CachedAsnResolver(client, cache, now=lambda: NOW)

    first = await resolver.lookup("93.184.216.34")
    second = await resolver.lookup("93.184.216.34")

    expected = AsnLookupResult(address="93.184.216.34", error=True)
    assert first == expected
    assert second == expected
    assert client.calls == ["93.184.216.34"]
    entry = cache.get(asn_cache_key("93.184.216.34"), now=NOW)
    assert entry is not None
    assert entry.is_error is True
    assert entry.asn is None
    assert entry.asn_name is None
    assert entry.bgp_prefix is None


@pytest.mark.asyncio
async def test_cached_asn_resolver_cleans_client_name_and_prefix_before_caching() -> None:
    client = StubAsnClient(
        _constant_asn(
            AsnLookupResult(
                address="::ffff:93.184.216.34",
                asn=15133,
                asn_name="  EDGECAST - Inc.\n",
                bgp_prefix="93.184.216.34/24",
            )
        )
    )
    cache = MemoryEnrichmentCache()
    resolver = CachedAsnResolver(client, cache, now=lambda: NOW)

    first = await resolver.lookup("::ffff:93.184.216.34")
    second = await resolver.lookup("93.184.216.34")

    expected = AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
    )
    assert first == second == expected
    assert client.calls == ["93.184.216.34"]
    entry = cache.get(asn_cache_key("93.184.216.34"), now=NOW)
    assert entry is not None
    assert entry.is_error is False
    assert entry.address == "93.184.216.34"
    assert entry.asn == 15133
    assert entry.asn_name == "EDGECAST - Inc."
    assert entry.bgp_prefix == "93.184.216.0/24"


@pytest.mark.asyncio
async def test_cached_asn_resolver_cleans_valid_client_name_and_drops_foreign_prefix() -> None:
    client = StubAsnClient(
        _constant_asn(
            AsnLookupResult(
                address="93.184.216.34",
                asn=15133,
                asn_name="  EDGECAST - Inc.  ",
                bgp_prefix="10.0.0.0/8",
            )
        )
    )
    resolver = CachedAsnResolver(client, now=lambda: NOW)

    result = await resolver.lookup("93.184.216.34")

    assert result == AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix=None,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("asn", [0, 4_294_967_296])
async def test_cached_asn_resolver_caches_out_of_range_asn_as_error(asn: int) -> None:
    client = StubAsnClient(
        _constant_asn(
            AsnLookupResult(
                address="93.184.216.34",
                asn=asn,
                asn_name="Invalid ASN",
                bgp_prefix="93.184.216.0/24",
            )
        )
    )
    cache = MemoryEnrichmentCache()
    resolver = CachedAsnResolver(client, cache, now=lambda: NOW)

    first = await resolver.lookup("93.184.216.34")
    second = await resolver.lookup("93.184.216.34")

    expected = AsnLookupResult(address="93.184.216.34", error=True)
    assert first == second == expected
    assert client.calls == ["93.184.216.34"]
    entry = cache.get(asn_cache_key("93.184.216.34"), now=NOW)
    assert entry is not None
    assert entry.is_error is True
    assert entry.asn is None
    assert entry.asn_name is None
    assert entry.bgp_prefix is None


@pytest.mark.asyncio
async def test_cached_asn_resolver_cleans_malformed_client_name() -> None:
    client = StubAsnClient(
        _constant_asn(
            AsnLookupResult(
                address="93.184.216.34",
                asn=15133,
                asn_name="bad\nname",
            )
        )
    )
    resolver = CachedAsnResolver(client, now=lambda: NOW)

    result = await resolver.lookup("93.184.216.34")

    assert result == AsnLookupResult(address="93.184.216.34", asn=15133)


@pytest.mark.asyncio
async def test_cached_asn_resolver_caches_unexpected_client_exception_as_error() -> None:
    client = StubAsnClient(_constant_asn(RuntimeError("unexpected failure")))
    cache = MemoryEnrichmentCache()
    resolver = CachedAsnResolver(client, cache, now=lambda: NOW)

    result = await resolver.lookup("2606:4700:4700::1111")

    assert result == AsnLookupResult(address="2606:4700:4700::1111", error=True)
    assert client.calls == ["2606:4700:4700::1111"]
    entry = cache.get(asn_cache_key("2606:4700:4700::1111"), now=NOW)
    assert entry is not None
    assert entry.is_error is True
    assert await resolver.lookup("2606:4700:4700::1111") == result
    assert client.calls == ["2606:4700:4700::1111"]


@pytest.mark.asyncio
async def test_cached_asn_resolver_uses_preexisting_success_and_error_entries() -> None:
    cache = MemoryEnrichmentCache()
    cache.put_success(
        asn_cache_key("93.184.216.34"),
        address="93.184.216.34",
        asn=64500,
        asn_name="Cached Network",
        bgp_prefix="93.184.216.0/24",
        now=NOW,
    )
    cache.put_error(
        asn_cache_key("2606:4700:4700::1111"),
        address="2606:4700:4700::1111",
        now=NOW,
    )
    client = StubAsnClient(
        _constant_asn(
            AsnLookupResult(
                address="93.184.216.34",
                asn=15133,
                asn_name="Fresh",
                bgp_prefix="93.184.216.0/24",
            )
        )
    )
    resolver = CachedAsnResolver(client, cache, now=lambda: NOW)

    success = await resolver.lookup("93.184.216.34")
    error = await resolver.lookup("2606:4700:4700::1111")

    assert success == AsnLookupResult(
        address="93.184.216.34",
        asn=64500,
        asn_name="Cached Network",
        bgp_prefix="93.184.216.0/24",
    )
    assert error == AsnLookupResult(address="2606:4700:4700::1111", error=True)
    assert client.calls == []


@pytest.mark.asyncio
async def test_cached_asn_resolver_without_cache_always_queries_client() -> None:
    success = AsnLookupResult(
        address="93.184.216.34",
        asn=15133,
        asn_name="EDGECAST - Inc.",
        bgp_prefix="93.184.216.0/24",
    )
    client = StubAsnClient(_constant_asn(success))
    resolver = CachedAsnResolver(client, now=lambda: NOW)

    assert await resolver.lookup("93.184.216.34") == success
    assert await resolver.lookup("93.184.216.34") == success
    assert client.calls == ["93.184.216.34", "93.184.216.34"]


def test_cached_asn_resolver_validates_ttls_and_requires_aware_utc_now() -> None:
    client = StubAsnClient(_constant_asn(AsnLookupResult(address="93.184.216.34", asn=15133)))
    with pytest.raises(ValueError, match="success_ttl_days"):
        CachedAsnResolver(client, success_ttl_days=-1)
    with pytest.raises(ValueError, match="error_ttl_hours"):
        CachedAsnResolver(client, error_ttl_hours=-0.1)


@pytest.mark.asyncio
async def test_cached_asn_resolver_rejects_naive_clock() -> None:
    client = StubAsnClient(_constant_asn(AsnLookupResult(address="93.184.216.34", asn=15133)))
    resolver = CachedAsnResolver(client, now=lambda: datetime(2026, 1, 2, 3, 4, 5))

    with pytest.raises(ValueError, match="timezone-aware"):
        await resolver.lookup("93.184.216.34")
