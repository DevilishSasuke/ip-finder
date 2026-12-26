"""Asynchronous DoH client and hostname resolver with system fallback policy."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import httpx

from ip_finder.contracts import (
    DnsSource,
    DnsTransport,
    ScanWarning,
    ScanWarningCode,
)
from ip_finder.core.ip_scope import canonical_ip
from ip_finder.core.normalize import NormalizationError, normalize_domain_name
from ip_finder.core.warnings import make_warning, merge_warnings

DohFormat = Literal["json", "wire"]

_RECORD_TYPE_NUMBERS: dict[str, int] = {"A": 1, "CNAME": 5, "TXT": 16, "AAAA": 28}
_SYSTEM_PROVIDER = "system"


class DohQueryError(Exception):
    """Raised when all applicable attempts of one DoH query fail."""


@dataclass(frozen=True, slots=True)
class DohEndpoint:
    """Core-side DoH endpoint description independent of config imports."""

    name: str
    url: str
    format: DohFormat = "json"


class DohEndpointLike(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def url(self) -> str: ...


DEFAULT_DOH_ENDPOINTS: tuple[DohEndpoint, ...] = (
    DohEndpoint(name="cloudflare", url="https://cloudflare-dns.com/dns-query"),
    DohEndpoint(name="google", url="https://dns.google/dns-query"),
)


@dataclass(frozen=True, slots=True)
class ResolvedAddress:
    address: str
    source: DnsSource


@dataclass(frozen=True, slots=True)
class DnsLookupResult:
    hostname: str
    addresses: tuple[ResolvedAddress, ...] = ()
    cname_chain: tuple[str, ...] = ()
    warnings: tuple[ScanWarning, ...] = ()


class DnsResolver(Protocol):
    async def resolve(self, hostname: str) -> DnsLookupResult: ...


SystemLookup = Callable[[str], Awaitable[Sequence[str]]]


def _normalize_endpoint(endpoint: DohEndpointLike) -> DohEndpoint:
    raw_format = getattr(endpoint, "format", "json")
    if raw_format not in {"json", "wire"}:
        raise ValueError(f"unsupported DoH endpoint format: {raw_format!r}")
    normalized_format: DohFormat = "wire" if raw_format == "wire" else "json"
    return DohEndpoint(name=endpoint.name, url=endpoint.url, format=normalized_format)


def _clean_record_data(record_type: str, data: str) -> str:
    value = data.strip()
    if record_type == "TXT" and len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return value


class DohClient:
    """Minimal DoH client supporting JSON and RFC 8484 wire endpoints."""

    def __init__(
        self,
        endpoints: Iterable[DohEndpointLike] = DEFAULT_DOH_ENDPOINTS,
        *,
        timeout_s: float = 5.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        normalized = tuple(_normalize_endpoint(endpoint) for endpoint in endpoints)
        if not normalized:
            raise ValueError("at least one DoH endpoint is required")
        if timeout_s <= 0:
            raise ValueError("DoH timeout must be positive")
        self._endpoints = normalized
        self._timeout_s = timeout_s
        self._http_client = http_client

    @property
    def endpoints(self) -> tuple[DohEndpoint, ...]:
        return self._endpoints

    @contextlib.asynccontextmanager
    async def session(self) -> AsyncIterator[httpx.AsyncClient]:
        """Yield the injected HTTP client or a short-lived default client."""
        if self._http_client is not None:
            yield self._http_client
            return
        async with httpx.AsyncClient(timeout=httpx.Timeout(self._timeout_s)) as client:
            yield client

    async def query_raw(
        self,
        endpoint: DohEndpoint,
        name: str,
        record_type: str,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> tuple[str, ...]:
        if client is None:
            async with self.session() as session_client:
                return await self.query_raw(endpoint, name, record_type, client=session_client)
        qtype = record_type.upper()
        if qtype not in _RECORD_TYPE_NUMBERS:
            raise DohQueryError(f"unsupported DNS record type: {record_type}")
        if endpoint.format == "wire":
            return await self._query_wire(client, endpoint, name, qtype)
        return await self._query_json(client, endpoint, name, qtype)

    async def query(self, name: str, record_type: str) -> tuple[str, ...]:
        """Query endpoints sequentially and return the first successful answer."""
        async with self.session() as client:
            for endpoint in self._endpoints:
                try:
                    return await self.query_raw(endpoint, name, record_type, client=client)
                except DohQueryError:
                    continue
        raise DohQueryError("all DoH endpoints failed")

    async def query_txt(self, name: str) -> tuple[str, ...]:
        return await self.query(name, "TXT")

    async def _query_json(
        self,
        client: httpx.AsyncClient,
        endpoint: DohEndpoint,
        name: str,
        qtype: str,
    ) -> tuple[str, ...]:
        try:
            response = await client.get(
                endpoint.url,
                params={"name": name, "type": qtype},
                headers={"Accept": "application/dns-json"},
                timeout=self._timeout_s,
            )
        except httpx.HTTPError as exc:
            raise DohQueryError("DoH JSON request failed") from exc
        if response.status_code != 200:
            raise DohQueryError(f"DoH endpoint returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise DohQueryError("DoH JSON response is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise DohQueryError("DoH JSON response must be an object")
        status = payload.get("Status", 0)
        if not isinstance(status, int) or status != 0:
            raise DohQueryError("DoH JSON response has a DNS error status")
        answers = payload.get("Answer", [])
        if answers is None:
            answers = []
        if not isinstance(answers, list):
            raise DohQueryError("DoH JSON Answer must be a list")
        expected_number = _RECORD_TYPE_NUMBERS[qtype]
        results: list[str] = []
        for item in answers:
            if not isinstance(item, dict):
                raise DohQueryError("DoH JSON answer entry must be an object")
            record_number = item.get("type")
            data = item.get("data")
            if record_number not in (expected_number, qtype):
                continue
            if not isinstance(data, str):
                raise DohQueryError("DoH JSON answer data must be a string")
            results.append(_clean_record_data(qtype, data))
        return tuple(results)

    async def _query_wire(
        self,
        client: httpx.AsyncClient,
        endpoint: DohEndpoint,
        name: str,
        qtype: str,
    ) -> tuple[str, ...]:
        try:
            wire_query = dns.message.make_query(name, dns.rdatatype.from_text(qtype)).to_wire()
        except (ValueError, dns.exception.DNSException) as exc:
            raise DohQueryError("cannot build DoH wire query") from exc
        try:
            response = await client.post(
                endpoint.url,
                content=wire_query,
                headers={
                    "Accept": "application/dns-message",
                    "Content-Type": "application/dns-message",
                },
                timeout=self._timeout_s,
            )
        except httpx.HTTPError as exc:
            raise DohQueryError("DoH wire request failed") from exc
        if response.status_code != 200:
            raise DohQueryError(f"DoH endpoint returned HTTP {response.status_code}")
        try:
            message = dns.message.from_wire(response.content)
        except dns.exception.DNSException as exc:
            raise DohQueryError("DoH wire response is invalid") from exc
        if message.rcode() != dns.rcode.NOERROR:
            raise DohQueryError("DoH wire response has a DNS error rcode")
        expected_type = dns.rdatatype.from_text(qtype)
        results: list[str] = []
        for rrset in message.answer:
            if rrset.rdtype != expected_type:
                continue
            for rdata in rrset:
                results.append(_clean_record_data(qtype, rdata.to_text()))
        return tuple(results)


def _address_sort_key(address: str) -> tuple[int, int]:
    parsed = ipaddress.ip_address(address)
    return (parsed.version, int(parsed))


def _valid_canonical_addresses(
    values: Iterable[str], *, expected_version: int | None = None
) -> tuple[str, ...]:
    unique: set[str] = set()
    for raw in values:
        if not isinstance(raw, str):
            continue
        try:
            canonical = canonical_ip(raw.strip())
            parsed = ipaddress.ip_address(canonical)
        except ValueError:
            continue
        if expected_version is not None and parsed.version != expected_version:
            continue
        unique.add(canonical)
    return tuple(sorted(unique, key=_address_sort_key))


class DohResolver:
    """Resolve one hostname over DoH with CNAME chain and fallback policy.

    ``proxy_configured`` and ``system_fallback`` are explicit core parameters;
    this layer never imports configuration. System DNS is used only when DoH
    yields no addresses, ``system_fallback`` is true, and no proxy is configured.
    """

    def __init__(
        self,
        endpoints: Iterable[DohEndpointLike] = DEFAULT_DOH_ENDPOINTS,
        *,
        timeout_s: float = 5.0,
        system_fallback: bool = True,
        proxy_configured: bool = False,
        max_cname_depth: int = 8,
        http_client: httpx.AsyncClient | None = None,
        system_lookup: SystemLookup | None = None,
        doh_client: DohClient | None = None,
    ) -> None:
        if max_cname_depth < 1:
            raise ValueError("max_cname_depth must be at least 1")
        self._doh_client = (
            doh_client
            if doh_client is not None
            else DohClient(endpoints, timeout_s=timeout_s, http_client=http_client)
        )
        self._timeout_s = timeout_s
        self._system_fallback = system_fallback
        self._proxy_configured = proxy_configured
        self._max_cname_depth = max_cname_depth
        self._system_lookup: SystemLookup = (
            _default_system_lookup if system_lookup is None else system_lookup
        )

    @property
    def endpoints(self) -> tuple[DohEndpoint, ...]:
        return self._doh_client.endpoints

    async def query_txt(self, name: str) -> tuple[str, ...]:
        return await self._doh_client.query_txt(name)

    async def resolve(self, hostname: str) -> DnsLookupResult:
        normalized = normalize_domain_name(hostname)
        async with self._doh_client.session() as client:
            for endpoint in self._doh_client.endpoints:
                result = await self._resolve_via_endpoint(endpoint, normalized, client)
                if result is not None:
                    return result
        return await self._fallback_or_failure(normalized)

    async def _resolve_via_endpoint(
        self,
        endpoint: DohEndpoint,
        hostname: str,
        client: httpx.AsyncClient,
    ) -> DnsLookupResult | None:
        cname_warnings: list[ScanWarning] = []
        chain: list[str] = []
        visited = {hostname}
        current = hostname
        while True:
            try:
                cname_records = await self._doh_client.query_raw(
                    endpoint, current, "CNAME", client=client
                )
            except DohQueryError:
                cname_warnings.append(
                    make_warning(
                        ScanWarningCode.CNAME_LOOKUP_FAILED,
                        "CNAME lookup failed",
                        host=hostname,
                    )
                )
                break
            if not cname_records:
                break
            try:
                target = normalize_domain_name(cname_records[0])
            except NormalizationError:
                cname_warnings.append(
                    make_warning(
                        ScanWarningCode.CNAME_LOOKUP_FAILED,
                        "CNAME target is invalid",
                        host=hostname,
                    )
                )
                break
            if target in visited:
                cname_warnings.append(
                    make_warning(
                        ScanWarningCode.CNAME_LOOKUP_FAILED,
                        "CNAME cycle detected",
                        host=hostname,
                    )
                )
                break
            if len(chain) >= self._max_cname_depth:
                cname_warnings.append(
                    make_warning(
                        ScanWarningCode.CNAME_LOOKUP_FAILED,
                        "CNAME chain exceeds the maximum depth",
                        host=hostname,
                    )
                )
                break
            chain.append(target)
            visited.add(target)
            current = target

        addresses: list[str] = []
        failed_families: list[str] = []
        for record_type, version in (("A", 4), ("AAAA", 6)):
            try:
                records = await self._doh_client.query_raw(
                    endpoint, current, record_type, client=client
                )
            except DohQueryError:
                failed_families.append(record_type)
                continue
            addresses.extend(_valid_canonical_addresses(records, expected_version=version))
        if not addresses:
            return None
        if failed_families:
            cname_warnings.append(
                make_warning(
                    ScanWarningCode.DOH_LOOKUP_FAILED,
                    f"Partial DoH lookup: {'/'.join(failed_families)} query failed",
                    host=hostname,
                )
            )
        source = DnsSource(transport=DnsTransport.DOH, provider=endpoint.name)
        resolved = tuple(
            ResolvedAddress(address=address, source=source)
            for address in sorted(set(addresses), key=_address_sort_key)
        )
        return DnsLookupResult(
            hostname=hostname,
            addresses=resolved,
            cname_chain=tuple(chain),
            warnings=merge_warnings(cname_warnings),
        )

    async def _fallback_or_failure(self, hostname: str) -> DnsLookupResult:
        if self._proxy_configured:
            return DnsLookupResult(
                hostname=hostname,
                warnings=(
                    make_warning(
                        ScanWarningCode.DNS_FALLBACK_DISABLED_BY_PROXY,
                        "System DNS fallback is disabled while a proxy is configured",
                        host=hostname,
                    ),
                ),
            )
        if not self._system_fallback:
            return DnsLookupResult(
                hostname=hostname,
                warnings=(
                    make_warning(
                        ScanWarningCode.DOH_LOOKUP_FAILED,
                        "DoH lookup failed and system DNS fallback is disabled",
                        host=hostname,
                    ),
                ),
            )
        try:
            raw_addresses = await self._system_lookup(hostname)
        except Exception:
            raw_addresses = ()
        addresses = _valid_canonical_addresses(raw_addresses)
        if not addresses:
            return DnsLookupResult(
                hostname=hostname,
                warnings=merge_warnings(
                    (
                        make_warning(
                            ScanWarningCode.DOH_FALLBACK_TO_SYSTEM,
                            "DoH lookup failed; attempted system DNS fallback",
                            host=hostname,
                        ),
                        make_warning(
                            ScanWarningCode.DOH_LOOKUP_FAILED,
                            "DoH and system DNS lookups failed",
                            host=hostname,
                        ),
                    )
                ),
            )
        source = DnsSource(transport=DnsTransport.SYSTEM, provider=_SYSTEM_PROVIDER)
        return DnsLookupResult(
            hostname=hostname,
            addresses=tuple(
                ResolvedAddress(address=address, source=source)
                for address in sorted(set(addresses), key=_address_sort_key)
            ),
            warnings=(
                make_warning(
                    ScanWarningCode.DOH_FALLBACK_TO_SYSTEM,
                    "DoH lookup failed; using system DNS fallback",
                    host=hostname,
                ),
            ),
        )


async def _default_system_lookup(hostname: str) -> tuple[str, ...]:
    return await asyncio.to_thread(_system_addrinfo, hostname)


def _system_addrinfo(hostname: str) -> tuple[str, ...]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return ()
    results: list[str] = []
    for info in infos:
        address = info[4][0]
        if isinstance(address, str):
            results.append(address)
    return tuple(results)
