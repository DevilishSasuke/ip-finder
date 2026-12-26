"""ASN/BGP lookup clients, Team Cymru/RIPEstat parsing and cached resolution."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

import httpx

from ip_finder.contracts import AsnCacheEntry
from ip_finder.core.cache import (
    EnrichmentCache,
    asn_cache_key,
    require_aware_utc,
    utc_now,
)
from ip_finder.core.ip_scope import canonical_ip

DEFAULT_RIPESTAT_URL = "https://stat.ripe.net/data/prefix-overview/data.json"
_TEAM_CYMRU_ORIGIN_V4 = "origin.asn.cymru.com"
_TEAM_CYMRU_ORIGIN_V6 = "origin6.asn.cymru.com"
_TEAM_CYMRU_ASN = "asn.cymru.com"
_ASN_SPLIT_RE = re.compile(r"[\s,]+")
_MAX_ASN = 4_294_967_295


class AsnLookupError(Exception):
    """Raised when an ASN lookup source fails or returns unusable data."""


@dataclass(frozen=True, slots=True)
class AsnLookupResult:
    address: str
    asn: int | None = None
    asn_name: str | None = None
    bgp_prefix: str | None = None
    error: bool = False


class AsnClient(Protocol):
    async def lookup(self, address: str) -> AsnLookupResult: ...


class TxtQuery(Protocol):
    async def __call__(self, name: str) -> Sequence[str]: ...


def validate_bgp_prefix(value: object, address: str) -> str | None:
    """Return a canonical covering prefix or ``None`` when unavailable/invalid."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or "/" not in text:
        return None
    try:
        parsed_address = ipaddress.ip_address(canonical_ip(address))
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if network.version != parsed_address.version:
        return None
    if parsed_address not in network:
        return None
    return str(network)


def _parse_asn(value: object) -> int:
    if isinstance(value, bool):
        raise AsnLookupError("invalid ASN value")
    if isinstance(value, int):
        asn = value
    elif isinstance(value, str):
        parts = [part for part in _ASN_SPLIT_RE.split(value.strip()) if part]
        if not parts or not parts[0].isdigit():
            raise AsnLookupError("invalid ASN value")
        asn = int(parts[0])
    else:
        raise AsnLookupError("invalid ASN value")
    if not 1 <= asn <= _MAX_ASN:
        raise AsnLookupError("ASN out of range")
    return asn


def _clean_asn_name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or any(ord(char) < 32 for char in text):
        return None
    return text


def _first_txt(outputs: Sequence[str]) -> str | None:
    for raw in outputs:
        if not isinstance(raw, str):
            continue
        text = raw.strip()
        if len(text) >= 2 and text[0] == text[-1] == '"':
            text = text[1:-1]
        if text:
            return text
    return None


def _team_cymru_origin_name(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(address, ipaddress.IPv4Address):
        reversed_host = ".".join(reversed(address.exploded.split(".")))
        return f"{reversed_host}.{_TEAM_CYMRU_ORIGIN_V4}"
    nibbles = reversed(address.exploded.replace(":", ""))
    return f"{'.'.join(nibbles)}.{_TEAM_CYMRU_ORIGIN_V6}"


class TeamCymruAsnClient:
    """Team Cymru DNS TXT lookup (primary, no API key)."""

    def __init__(self, txt_query: TxtQuery) -> None:
        self._txt_query = txt_query

    async def lookup(self, address: str) -> AsnLookupResult:
        try:
            canonical = canonical_ip(address)
        except ValueError as exc:
            raise AsnLookupError("invalid IP address for ASN lookup") from exc
        parsed = ipaddress.ip_address(canonical)
        origin_name = _team_cymru_origin_name(parsed)
        try:
            outputs = await self._txt_query(origin_name)
        except Exception as exc:
            raise AsnLookupError("Team Cymru origin query failed") from exc
        origin_text = _first_txt(outputs)
        if origin_text is None:
            raise AsnLookupError("Team Cymru origin response is empty")
        fields = [part.strip() for part in origin_text.split("|")]
        if len(fields) < 2:
            raise AsnLookupError("Team Cymru origin response is malformed")
        asn = _parse_asn(fields[0])
        prefix = validate_bgp_prefix(fields[1], canonical)
        asn_name = await self._lookup_asn_name(asn)
        return AsnLookupResult(
            address=canonical,
            asn=asn,
            asn_name=asn_name,
            bgp_prefix=prefix,
        )

    async def _lookup_asn_name(self, asn: int) -> str | None:
        try:
            outputs = await self._txt_query(f"AS{asn}.{_TEAM_CYMRU_ASN}")
        except Exception:
            return None
        text = _first_txt(outputs)
        if text is None:
            return None
        fields = [part.strip() for part in text.split("|")]
        if len(fields) < 5:
            return None
        return _clean_asn_name(fields[4])


class RipestatAsnClient:
    """RIPEstat prefix-overview HTTP JSON fallback (no API key)."""

    def __init__(
        self,
        url: str = DEFAULT_RIPESTAT_URL,
        *,
        timeout_s: float = 5.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not url.startswith("https://"):
            raise ValueError("RIPEstat URL must use https")
        if timeout_s <= 0:
            raise ValueError("RIPEstat timeout must be positive")
        self._url = url
        self._timeout_s = timeout_s
        self._http_client = http_client

    async def lookup(self, address: str) -> AsnLookupResult:
        try:
            canonical = canonical_ip(address)
        except ValueError as exc:
            raise AsnLookupError("invalid IP address for ASN lookup") from exc
        if self._http_client is not None:
            payload = await self._fetch(self._http_client, canonical)
        else:
            async with httpx.AsyncClient(timeout=httpx.Timeout(self._timeout_s)) as client:
                payload = await self._fetch(client, canonical)
        return _parse_ripestat_payload(payload, canonical)

    async def _fetch(self, client: httpx.AsyncClient, canonical: str) -> object:
        try:
            response = await client.get(
                self._url,
                params={"resource": canonical},
                headers={"Accept": "application/json"},
                timeout=self._timeout_s,
            )
        except httpx.HTTPError as exc:
            raise AsnLookupError("RIPEstat request failed") from exc
        if response.status_code != 200:
            raise AsnLookupError(f"RIPEstat returned HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as exc:
            raise AsnLookupError("RIPEstat response is not valid JSON") from exc


def _parse_ripestat_payload(payload: object, canonical: str) -> AsnLookupResult:
    if not isinstance(payload, dict):
        raise AsnLookupError("RIPEstat response must be an object")
    if payload.get("status") != "ok":
        raise AsnLookupError("RIPEstat returned a non-ok status")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise AsnLookupError("RIPEstat data is missing")
    asns = data.get("asns")
    if not isinstance(asns, list) or not asns:
        raise AsnLookupError("RIPEstat response has no ASN")
    selected: dict[str, object] | None = None
    for item in asns:
        if isinstance(item, dict):
            selected = item
            break
    if selected is None:
        raise AsnLookupError("RIPEstat ASN entry is malformed")
    asn = _parse_asn(selected.get("asn"))
    name = _clean_asn_name(selected.get("holder"))
    prefix = validate_bgp_prefix(data.get("prefix"), canonical)
    return AsnLookupResult(
        address=canonical,
        asn=asn,
        asn_name=name,
        bgp_prefix=prefix,
    )


class FallbackAsnClient:
    """Try the primary ASN source, then the fallback source."""

    def __init__(self, primary: AsnClient, fallback: AsnClient) -> None:
        self._primary = primary
        self._fallback = fallback

    async def lookup(self, address: str) -> AsnLookupResult:
        last_error: Exception | None = None
        for client in (self._primary, self._fallback):
            try:
                result = await client.lookup(address)
            except Exception as exc:
                last_error = exc
                continue
            if result.error or result.asn is None or not 1 <= result.asn <= _MAX_ASN:
                last_error = AsnLookupError("ASN source returned an error result")
                continue
            return result
        raise AsnLookupError("all ASN lookup sources failed") from last_error


class CachedAsnResolver:
    """Resolve ASN/BGP data with success/error caching and typed error results."""

    def __init__(
        self,
        client: AsnClient,
        cache: EnrichmentCache | None = None,
        *,
        success_ttl_days: int = 30,
        error_ttl_hours: float = 1.0,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if success_ttl_days < 0:
            raise ValueError("success_ttl_days must not be negative")
        if error_ttl_hours < 0:
            raise ValueError("error_ttl_hours must not be negative")
        self._client = client
        self._cache = cache
        self._success_ttl_days = success_ttl_days
        self._error_ttl_hours = error_ttl_hours
        self._now = utc_now if now is None else now

    async def lookup(self, address: str) -> AsnLookupResult:
        canonical = canonical_ip(address)
        current = require_aware_utc(self._now())
        key = asn_cache_key(canonical)
        if self._cache is not None:
            entry = self._cache.get(key, now=current)
            if entry is not None:
                return _result_from_entry(entry)
        try:
            result = await self._client.lookup(canonical)
        except Exception:
            result = AsnLookupResult(address=canonical, error=True)
        if result.error or result.asn is None or not 1 <= result.asn <= _MAX_ASN:
            normalized = AsnLookupResult(address=canonical, error=True)
        else:
            normalized = AsnLookupResult(
                address=canonical,
                asn=result.asn,
                asn_name=_clean_asn_name(result.asn_name),
                bgp_prefix=validate_bgp_prefix(result.bgp_prefix, canonical),
                error=False,
            )
        if self._cache is not None:
            if normalized.error:
                self._cache.put_error(
                    key,
                    address=canonical,
                    now=current,
                    error_ttl_hours=self._error_ttl_hours,
                )
            else:
                assert normalized.asn is not None
                self._cache.put_success(
                    key,
                    address=canonical,
                    asn=normalized.asn,
                    asn_name=normalized.asn_name,
                    bgp_prefix=normalized.bgp_prefix,
                    now=current,
                    success_ttl_days=self._success_ttl_days,
                )
        return normalized


def _result_from_entry(entry: AsnCacheEntry) -> AsnLookupResult:
    if entry.is_error:
        return AsnLookupResult(address=entry.address, error=True)
    if entry.asn is None:
        return AsnLookupResult(address=entry.address, error=True)
    return AsnLookupResult(
        address=entry.address,
        asn=entry.asn,
        asn_name=entry.asn_name,
        bgp_prefix=entry.bgp_prefix,
        error=False,
    )
