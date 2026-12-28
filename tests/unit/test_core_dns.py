"""Offline DoH resolver tests using respx and fake system DNS lookups."""

from __future__ import annotations

from collections.abc import Callable, Sequence

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx
import pytest
import respx

from ip_finder.config import DohEndpoint as ConfigDohEndpoint
from ip_finder.contracts import DnsSource, DnsTransport, ScanWarningCode
from ip_finder.core import (
    DnsLookupResult,
    DohClient,
    DohEndpoint,
    DohResolver,
)

Handler = Callable[[httpx.Request], httpx.Response]

_TYPE_NUMBERS = {"CNAME": 5, "A": 1, "AAAA": 28, "TXT": 16}
_JSON_ENDPOINT = DohEndpoint("json-ep", "https://doh.example/dns-query", "json")


def _answer(name: str, record_type: str, data: str) -> dict[str, object]:
    return {
        "name": name,
        "type": _TYPE_NUMBERS[record_type],
        "TTL": 300,
        "data": data,
    }


def _json_ok(*answers: dict[str, object], status: int = 0) -> httpx.Response:
    return httpx.Response(200, json={"Status": status, "Answer": list(answers)})


def _json_handler(
    table: dict[tuple[str, str], httpx.Response | Exception],
) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.params.get("name", "")
        qtype = request.url.params.get("type", "")
        action = table.get((name, qtype), _json_ok())
        if isinstance(action, Exception):
            raise action
        return action

    return handler


def _wire_response(
    qname: str,
    qtype: str,
    answers: Sequence[tuple[str, Sequence[str]]] = (),
    *,
    rcode: dns.rcode.Rcode = dns.rcode.NOERROR,
) -> bytes:
    query = dns.message.make_query(qname, dns.rdatatype.from_text(qtype))
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    owner = qname if qname.endswith(".") else f"{qname}."
    for rtype, values in answers:
        response.answer.append(dns.rrset.from_text(owner, 300, "IN", rtype, *values))
    return response.to_wire()


@pytest.mark.asyncio
async def test_doh_json_resolves_cname_chain_a_and_aaaa_with_invalid_record_skipped() -> None:
    table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("www.example.com", "CNAME"): _json_ok(
            _answer("www.example.com", "CNAME", "edge.example.net.")
        ),
        ("edge.example.net", "CNAME"): _json_ok(
            _answer("edge.example.net", "CNAME", "cdn.cloudflare.net.")
        ),
        ("cdn.cloudflare.net", "CNAME"): _json_ok(),
        ("cdn.cloudflare.net", "A"): _json_ok(
            _answer("cdn.cloudflare.net", "A", "104.16.2.2"),
            _answer("cdn.cloudflare.net", "A", "not-an-ip"),
            _answer("cdn.cloudflare.net", "A", "104.16.1.1"),
        ),
        ("cdn.cloudflare.net", "AAAA"): _json_ok(
            _answer("cdn.cloudflare.net", "AAAA", "2606:4700::1")
        ),
    }
    with respx.mock(assert_all_called=False) as router:
        route = router.get(_JSON_ENDPOINT.url).mock(side_effect=_json_handler(table))
        resolver = DohResolver((_JSON_ENDPOINT,), system_fallback=False)
        result = await resolver.resolve("WWW.Example.COM.")

    assert [item.address for item in result.addresses] == [
        "104.16.1.1",
        "104.16.2.2",
        "2606:4700::1",
    ]
    expected_source = DnsSource(transport=DnsTransport.DOH, provider="json-ep")
    assert all(item.source == expected_source for item in result.addresses)
    assert result.cname_chain == ("edge.example.net", "cdn.cloudflare.net")
    assert result.warnings == ()
    assert result.hostname == "www.example.com"
    assert route.call_count == 5


@pytest.mark.asyncio
async def test_doh_json_resolves_ipv6_only_host_without_warnings() -> None:
    table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("ipv6only.example.com", "CNAME"): _json_ok(),
        ("ipv6only.example.com", "A"): _json_ok(),
        ("ipv6only.example.com", "AAAA"): _json_ok(
            _answer("ipv6only.example.com", "AAAA", "2606:4700::1")
        ),
    }
    with respx.mock(assert_all_called=False) as router:
        router.get(_JSON_ENDPOINT.url).mock(side_effect=_json_handler(table))
        resolver = DohResolver((_JSON_ENDPOINT,), system_fallback=False)
        result = await resolver.resolve("ipv6only.example.com")

    assert [item.address for item in result.addresses] == ["2606:4700::1"]
    assert result.addresses[0].source == DnsSource(
        transport=DnsTransport.DOH,
        provider="json-ep",
    )
    assert result.cname_chain == ()
    assert result.warnings == ()


@pytest.mark.asyncio
async def test_doh_wire_format_parses_rfc8484_requests_and_responses() -> None:
    wire_endpoint = ConfigDohEndpoint(
        name="wire-ep",
        url="https://wire.example/dns-query",
        format="wire",
    )
    captured: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        query = dns.message.from_wire(request.content)
        question = query.question[0]
        qname = question.name.to_text().rstrip(".")
        qtype = dns.rdatatype.to_text(question.rdtype)
        captured.append((qname, qtype, request.headers["content-type"]))
        if (qname, qtype) == ("wire.example.com", "CNAME"):
            body = _wire_response(
                qname,
                qtype,
                [("CNAME", ("wire.edge.example.net.",))],
            )
        elif (qname, qtype) == ("wire.edge.example.net", "CNAME"):
            body = _wire_response(qname, qtype)
        elif (qname, qtype) == ("wire.edge.example.net", "A"):
            body = _wire_response(qname, qtype, [("A", ("93.184.216.34",))])
        else:
            body = _wire_response(qname, qtype)
        return httpx.Response(
            200,
            content=body,
            headers={"content-type": "application/dns-message"},
        )

    with respx.mock(assert_all_called=False) as router:
        route = router.post(wire_endpoint.url).mock(side_effect=handler)
        resolver = DohResolver((wire_endpoint,), system_fallback=False)
        result = await resolver.resolve("wire.example.com")

    assert result.cname_chain == ("wire.edge.example.net",)
    assert [item.address for item in result.addresses] == ["93.184.216.34"]
    source = result.addresses[0].source
    assert source.transport is DnsTransport.DOH
    assert source.provider == "wire-ep"
    assert result.warnings == ()
    assert route.call_count == 4
    assert captured
    assert {content_type for _, _, content_type in captured} == {"application/dns-message"}
    assert ("wire.example.com", "CNAME", "application/dns-message") in captured


@pytest.mark.asyncio
async def test_doh_wire_error_fails_over_to_json_endpoint() -> None:
    wire_endpoint = DohEndpoint("wire-ep", "https://wire.example/dns-query", "wire")
    json_endpoint = DohEndpoint("json-ep", "https://json.example/dns-query", "json")
    json_table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("failover.example.com", "CNAME"): _json_ok(),
        ("failover.example.com", "A"): _json_ok(
            _answer("failover.example.com", "A", "93.184.216.34")
        ),
        ("failover.example.com", "AAAA"): _json_ok(),
    }

    def wire_handler(request: httpx.Request) -> httpx.Response:
        query = dns.message.from_wire(request.content)
        question = query.question[0]
        qname = question.name.to_text().rstrip(".")
        qtype = dns.rdatatype.to_text(question.rdtype)
        body = _wire_response(qname, qtype, rcode=dns.rcode.SERVFAIL)
        return httpx.Response(200, content=body)

    with respx.mock(assert_all_called=False) as router:
        router.post(wire_endpoint.url).mock(side_effect=wire_handler)
        router.get(json_endpoint.url).mock(side_effect=_json_handler(json_table))
        resolver = DohResolver(
            (wire_endpoint, json_endpoint),
            system_fallback=False,
        )
        result = await resolver.resolve("failover.example.com")

    assert [item.address for item in result.addresses] == ["93.184.216.34"]
    assert result.addresses[0].source.provider == "json-ep"
    assert result.warnings == ()


@pytest.mark.asyncio
async def test_doh_endpoint_failover_handles_timeout_5xx_and_invalid_ip() -> None:
    ep_timeout = DohEndpoint("timeout", "https://timeout.example/dns", "json")
    ep_invalid = DohEndpoint("invalid", "https://invalid.example/dns", "json")
    ep_error = DohEndpoint("error", "https://error.example/dns", "json")
    ep_good = DohEndpoint("good", "https://good.example/dns", "json")

    invalid_table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("host.example.com", "CNAME"): _json_ok(),
        ("host.example.com", "A"): _json_ok(_answer("host.example.com", "A", "999.1.1.1")),
        ("host.example.com", "AAAA"): _json_ok(),
    }
    good_table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("host.example.com", "CNAME"): _json_ok(),
        ("host.example.com", "A"): _json_ok(_answer("host.example.com", "A", "93.184.216.34")),
        ("host.example.com", "AAAA"): _json_ok(),
    }

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    with respx.mock(assert_all_called=False) as router:
        router.get(ep_timeout.url).mock(side_effect=timeout_handler)
        router.get(ep_invalid.url).mock(side_effect=_json_handler(invalid_table))
        router.get(ep_error.url).mock(side_effect=error_handler)
        route_good = router.get(ep_good.url).mock(side_effect=_json_handler(good_table))
        resolver = DohResolver(
            (ep_timeout, ep_invalid, ep_error, ep_good),
            system_fallback=False,
        )
        result = await resolver.resolve("host.example.com")

    assert [item.address for item in result.addresses] == ["93.184.216.34"]
    assert result.addresses[0].source.provider == "good"
    assert result.warnings == ()
    assert route_good.call_count == 3


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "action",
    [
        "empty",
        "invalid",
        "nxdomain",
    ],
)
async def test_doh_empty_invalid_or_error_answers_become_typed_warning(
    action: str,
) -> None:
    endpoint = DohEndpoint("only", "https://only.example/dns", "json")
    if action == "empty":
        handler = _json_handler({})
    elif action == "invalid":
        handler = _json_handler(
            {
                ("none.example.com", "A"): _json_ok(_answer("none.example.com", "A", "not-an-ip")),
                ("none.example.com", "AAAA"): _json_ok(
                    _answer("none.example.com", "AAAA", "also-bad")
                ),
            }
        )
    else:
        handler = _json_handler(
            {
                ("none.example.com", "CNAME"): _json_ok(status=3),
            }
        )
    with respx.mock(assert_all_called=False) as router:
        router.get(endpoint.url).mock(side_effect=handler)
        resolver = DohResolver((endpoint,), system_fallback=False)
        result = await resolver.resolve("none.example.com")

    assert result.addresses == ()
    assert result.cname_chain == ()
    assert [warning.code for warning in result.warnings] == [ScanWarningCode.DOH_LOOKUP_FAILED]
    assert result.warnings[0].host == "none.example.com"


@pytest.mark.asyncio
async def test_system_fallback_policy_and_sources() -> None:
    endpoint = DohEndpoint("broken", "https://broken.example/dns", "json")
    system_calls: list[str] = []

    async def system_lookup(hostname: str) -> Sequence[str]:
        system_calls.append(hostname)
        return (
            "2606:2800:220:1:248:1893:25c8:1946",
            "93.184.216.34",
            "not-an-ip",
        )

    with respx.mock(assert_all_called=False) as router:
        router.get(endpoint.url).mock(return_value=httpx.Response(500))

        fallback_resolver = DohResolver(
            (endpoint,),
            system_fallback=True,
            proxy_configured=False,
            system_lookup=system_lookup,
        )
        fallback = await fallback_resolver.resolve("fallback.example.com")
        assert [item.address for item in fallback.addresses] == [
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ]
        assert all(
            item.source == DnsSource(transport=DnsTransport.SYSTEM, provider="system")
            for item in fallback.addresses
        )
        assert [warning.code for warning in fallback.warnings] == [
            ScanWarningCode.DOH_FALLBACK_TO_SYSTEM
        ]
        assert system_calls == ["fallback.example.com"]

        proxy_resolver = DohResolver(
            (endpoint,),
            system_fallback=True,
            proxy_configured=True,
            system_lookup=system_lookup,
        )
        proxy_result = await proxy_resolver.resolve("proxy.example.com")
        assert proxy_result.addresses == ()
        assert [warning.code for warning in proxy_result.warnings] == [
            ScanWarningCode.DNS_FALLBACK_DISABLED_BY_PROXY
        ]

        disabled_resolver = DohResolver(
            (endpoint,),
            system_fallback=False,
            proxy_configured=False,
            system_lookup=system_lookup,
        )
        disabled = await disabled_resolver.resolve("disabled.example.com")
        assert disabled.addresses == ()
        assert [warning.code for warning in disabled.warnings] == [
            ScanWarningCode.DOH_LOOKUP_FAILED
        ]

        async def empty_system_lookup(hostname: str) -> Sequence[str]:
            system_calls.append(hostname)
            return ()

        empty_resolver = DohResolver(
            (endpoint,),
            system_fallback=True,
            system_lookup=empty_system_lookup,
        )
        empty_result = await empty_resolver.resolve("empty.example.com")
        assert empty_result.addresses == ()
        assert [warning.code for warning in empty_result.warnings] == [
            ScanWarningCode.DOH_FALLBACK_TO_SYSTEM,
            ScanWarningCode.DOH_LOOKUP_FAILED,
        ]

    assert system_calls == ["fallback.example.com", "empty.example.com"]


@pytest.mark.asyncio
async def test_cname_cycle_is_detected_without_blocking_addresses() -> None:
    table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("loop.example.com", "CNAME"): _json_ok(
            _answer("loop.example.com", "CNAME", "b.example.com.")
        ),
        ("b.example.com", "CNAME"): _json_ok(
            _answer("b.example.com", "CNAME", "loop.example.com.")
        ),
        ("b.example.com", "A"): _json_ok(_answer("b.example.com", "A", "93.184.216.34")),
        ("b.example.com", "AAAA"): _json_ok(),
    }
    with respx.mock(assert_all_called=False) as router:
        router.get(_JSON_ENDPOINT.url).mock(side_effect=_json_handler(table))
        resolver = DohResolver((_JSON_ENDPOINT,), system_fallback=False)
        result = await resolver.resolve("loop.example.com")

    assert result.cname_chain == ("b.example.com",)
    assert [item.address for item in result.addresses] == ["93.184.216.34"]
    assert [warning.code for warning in result.warnings] == [ScanWarningCode.CNAME_LOOKUP_FAILED]
    assert "cycle" in result.warnings[0].message


@pytest.mark.asyncio
async def test_cname_depth_limit_is_enforced() -> None:
    table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("a.example.com", "CNAME"): _json_ok(_answer("a.example.com", "CNAME", "b.example.com.")),
        ("b.example.com", "CNAME"): _json_ok(_answer("b.example.com", "CNAME", "c.example.com.")),
        ("c.example.com", "CNAME"): _json_ok(_answer("c.example.com", "CNAME", "d.example.com.")),
        ("c.example.com", "A"): _json_ok(_answer("c.example.com", "A", "93.184.216.34")),
        ("c.example.com", "AAAA"): _json_ok(),
    }
    with respx.mock(assert_all_called=False) as router:
        router.get(_JSON_ENDPOINT.url).mock(side_effect=_json_handler(table))
        resolver = DohResolver(
            (_JSON_ENDPOINT,),
            system_fallback=False,
            max_cname_depth=2,
        )
        result = await resolver.resolve("a.example.com")

    assert result.cname_chain == ("b.example.com", "c.example.com")
    assert [item.address for item in result.addresses] == ["93.184.216.34"]
    assert [warning.code for warning in result.warnings] == [ScanWarningCode.CNAME_LOOKUP_FAILED]
    assert "depth" in result.warnings[0].message


@pytest.mark.asyncio
async def test_cname_query_failure_warns_while_a_record_still_resolves() -> None:
    table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("cnamefail.example.com", "CNAME"): httpx.Response(500),
        ("cnamefail.example.com", "A"): _json_ok(
            _answer("cnamefail.example.com", "A", "93.184.216.34")
        ),
        ("cnamefail.example.com", "AAAA"): _json_ok(),
    }
    with respx.mock(assert_all_called=False) as router:
        router.get(_JSON_ENDPOINT.url).mock(side_effect=_json_handler(table))
        resolver = DohResolver((_JSON_ENDPOINT,), system_fallback=False)
        result = await resolver.resolve("cnamefail.example.com")

    assert [item.address for item in result.addresses] == ["93.184.216.34"]
    assert result.cname_chain == ()
    assert [warning.code for warning in result.warnings] == [ScanWarningCode.CNAME_LOOKUP_FAILED]


@pytest.mark.asyncio
async def test_partial_family_failure_returns_addresses_with_warning() -> None:
    table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("partial.example.com", "CNAME"): _json_ok(),
        ("partial.example.com", "A"): _json_ok(
            _answer("partial.example.com", "A", "93.184.216.34")
        ),
        ("partial.example.com", "AAAA"): httpx.Response(503),
    }
    with respx.mock(assert_all_called=False) as router:
        router.get(_JSON_ENDPOINT.url).mock(side_effect=_json_handler(table))
        resolver = DohResolver((_JSON_ENDPOINT,), system_fallback=False)
        result = await resolver.resolve("partial.example.com")

    assert [item.address for item in result.addresses] == ["93.184.216.34"]
    assert [warning.code for warning in result.warnings] == [ScanWarningCode.DOH_LOOKUP_FAILED]
    assert "Partial" in result.warnings[0].message


@pytest.mark.asyncio
async def test_doh_client_query_txt_cleans_quoted_json_data() -> None:
    endpoint = DohEndpoint("txt-ep", "https://txt.example/dns-query", "json")
    table: dict[tuple[str, str], httpx.Response | Exception] = {
        ("34.216.184.93.origin.asn.cymru.com", "TXT"): _json_ok(
            _answer(
                "34.216.184.93.origin.asn.cymru.com",
                "TXT",
                '"15133 | 93.184.216.0/24 | US | arin | 2013-03-11"',
            )
        )
    }
    with respx.mock(assert_all_called=False) as router:
        router.get(endpoint.url).mock(side_effect=_json_handler(table))
        client = DohClient((endpoint,), timeout_s=2.0)
        output = await client.query_txt("34.216.184.93.origin.asn.cymru.com")

    assert output == ("15133 | 93.184.216.0/24 | US | arin | 2013-03-11",)
    assert isinstance(DnsLookupResult(hostname="example.com"), DnsLookupResult)
