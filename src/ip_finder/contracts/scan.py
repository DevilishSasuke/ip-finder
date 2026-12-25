"""Contracts produced by the collection core."""

from __future__ import annotations

import ipaddress
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import Field, SecretStr, field_validator, model_validator

from ip_finder.contracts.base import SCHEMA_VERSION, ContractModel, UtcDatetime
from ip_finder.contracts.enums import (
    CdnMatch,
    DnsTransport,
    EvidenceKind,
    EvidenceSource,
    ExportDisposition,
    HostCategory,
    IpScope,
    ScanMode,
    ScanWarningCode,
    WarningSeverity,
)
from ip_finder.contracts.validators import (
    DomainName,
    IpAddress,
    RuleId,
    SanitizedUrl,
    SiteUrl,
    validate_domain_name,
)

_PROXY_SCHEMES = frozenset({"http", "https", "socks5"})
_OBSERVED_KINDS = frozenset(EvidenceKind) - {
    EvidenceKind.CSP,
    EvidenceKind.SAN,
    EvidenceKind.CNAME,
}
_PASSIVE_KIND = {
    EvidenceSource.CSP: EvidenceKind.CSP,
    EvidenceSource.SAN: EvidenceKind.SAN,
    EvidenceSource.CNAME: EvidenceKind.CNAME,
}


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class ProxyConfig(ContractModel):
    """Optional HTTP(S) or SOCKS5 proxy. Credentials stay masked in logs/JSON."""

    server: str
    username: str | None = Field(default=None, min_length=1)
    password: SecretStr | None = None

    @field_validator("server")
    @classmethod
    def _validate_server(cls, value: str) -> str:
        if not value or any(char.isspace() or ord(char) < 32 for char in value):
            raise ValueError("proxy server must not be empty or contain whitespace")
        raw_scheme, _, _ = value.partition(":")
        if raw_scheme != raw_scheme.lower():
            raise ValueError("proxy scheme must be lowercase")
        parts = urlsplit(value)
        if parts.scheme not in _PROXY_SCHEMES:
            raise ValueError("proxy scheme must be http, https or socks5")
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise ValueError("proxy server must not contain a path, query or fragment")
        if parts.username is not None or parts.password is not None:
            raise ValueError("pass proxy credentials via username/password fields")
        if parts.netloc != parts.netloc.lower():
            raise ValueError("proxy host must be lowercase")
        hostname = parts.hostname
        if hostname is None:
            raise ValueError("proxy server must contain a host")
        if not _is_ip_literal(hostname):
            validate_domain_name(hostname)
        try:
            port = parts.port
        except ValueError as exc:
            raise ValueError("proxy server has an invalid port") from exc
        if port is None:
            raise ValueError("proxy server must include an explicit port")
        return value

    @model_validator(mode="after")
    def _password_requires_username(self) -> ProxyConfig:
        if self.password is not None and self.username is None:
            raise ValueError("proxy password requires a username")
        return self


class CaptureOptions(ContractModel):
    navigation_timeout_s: float = Field(default=45.0, gt=0, le=600)
    settle_timeout_s: float = Field(default=5.0, ge=0, le=120)
    scroll_steps: int = Field(default=6, ge=0, le=100)
    scroll_pause_s: float = Field(default=0.5, ge=0, le=30)
    max_scan_s: float = Field(default=90.0, ge=1, le=3600)


class ScanRequest(ContractModel):
    url: SiteUrl
    mode: ScanMode = ScanMode.HEADLESS
    profile_dir: str | None = Field(default=None, min_length=1)
    proxy: ProxyConfig | None = None
    capture: CaptureOptions = Field(default_factory=CaptureOptions)


class DnsSource(ContractModel):
    transport: DnsTransport
    provider: RuleId


class CdnInfo(ContractModel):
    provider_id: RuleId
    provider_name: str = Field(min_length=1)
    matched_by: tuple[CdnMatch, ...] = Field(min_length=1)

    @field_validator("matched_by")
    @classmethod
    def _normalize_matches(cls, value: tuple[CdnMatch, ...]) -> tuple[CdnMatch, ...]:
        ordered = tuple(sorted(set(value), key=str))
        if not ordered:
            raise ValueError("at least one CDN match reason is required")
        return ordered


class IpRecord(ContractModel):
    address: IpAddress
    version: Literal[4, 6]
    sources: tuple[DnsSource, ...] = Field(min_length=1)
    asn: int | None = Field(default=None, ge=1, le=4_294_967_295)
    asn_name: str | None = Field(default=None, min_length=1)
    bgp_prefix: str | None = None
    is_public: bool
    scope: IpScope
    is_shared_cdn: bool = False
    cdn: CdnInfo | None = None

    @field_validator("sources")
    @classmethod
    def _normalize_sources(cls, value: tuple[DnsSource, ...]) -> tuple[DnsSource, ...]:
        return tuple(sorted(set(value), key=lambda item: (item.transport.value, item.provider)))

    @field_validator("bgp_prefix")
    @classmethod
    def _normalize_bgp_prefix(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "/" not in value:
            raise ValueError("BGP prefix must include a CIDR prefix length")
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ValueError(f"invalid canonical BGP prefix: {value!r}") from exc
        return str(network)

    @model_validator(mode="after")
    def _check_consistency(self) -> IpRecord:
        address = ipaddress.ip_address(self.address)
        if address.version != self.version:
            raise ValueError("address family does not match declared version")
        if self.bgp_prefix is not None:
            network = ipaddress.ip_network(self.bgp_prefix)
            if network.version != address.version or address not in network:
                raise ValueError("BGP prefix must cover the IP address")
        if self.asn_name is not None and self.asn is None:
            raise ValueError("asn_name requires asn")
        if self.is_public != (self.scope is IpScope.PUBLIC):
            raise ValueError("is_public must be true only for public scope")
        if (self.cdn is not None) != self.is_shared_cdn:
            raise ValueError("is_shared_cdn must match presence of cdn details")
        if self.scope is not IpScope.PUBLIC and self.is_shared_cdn:
            raise ValueError("shared CDN can only be marked on a public IP")
        return self


class Evidence(ContractModel):
    source: EvidenceSource
    kind: EvidenceKind
    resource_type: str | None = Field(default=None, min_length=1)
    url: SanitizedUrl | None = None
    detail: str | None = Field(default=None, min_length=1)
    seen_count: int = Field(default=1, ge=1)

    @model_validator(mode="after")
    def _check_source_kind(self) -> Evidence:
        if self.source is EvidenceSource.OBSERVED:
            if self.kind not in _OBSERVED_KINDS:
                raise ValueError("observed evidence requires an observed network kind")
            if self.url is None:
                raise ValueError("observed evidence requires a sanitized URL")
        else:
            if self.kind is not _PASSIVE_KIND[self.source]:
                raise ValueError("passive evidence kind must match its source")
        return self


class HostRecord(ContractModel):
    hostname: DomainName
    canonical_key: DomainName
    category: HostCategory
    disposition: ExportDisposition
    evidence: tuple[Evidence, ...] = Field(min_length=1)
    matched_rule: RuleId | None = None
    cname_chain: tuple[DomainName, ...] = ()
    ips: tuple[IpRecord, ...] = ()

    @field_validator("cname_chain")
    @classmethod
    def _check_cname_chain(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(value)) != len(value):
            raise ValueError("CNAME chain must not contain duplicate hosts")
        return value

    @field_validator("ips")
    @classmethod
    def _check_unique_ips(cls, value: tuple[IpRecord, ...]) -> tuple[IpRecord, ...]:
        addresses = [record.address for record in value]
        if len(set(addresses)) != len(addresses):
            raise ValueError("IP records must be unique per host")
        return value

    @model_validator(mode="after")
    def _check_policy_and_key(self) -> HostRecord:
        if self.hostname != self.canonical_key and not self.hostname.endswith(
            f".{self.canonical_key}"
        ):
            raise ValueError("canonical_key must equal the hostname or be its parent suffix")

        has_observed = any(item.source is EvidenceSource.OBSERVED for item in self.evidence)
        is_tracker = self.category is HostCategory.TRACKERS_ADS
        if is_tracker != (self.disposition is ExportDisposition.EXCLUDED_TRACKER):
            raise ValueError("trackers_ads and excluded_tracker must be used together")
        if self.disposition is ExportDisposition.INCLUDED and not has_observed:
            raise ValueError("included hosts must have at least one observed request")
        if self.disposition is ExportDisposition.PASSIVE_CANDIDATE and has_observed:
            raise ValueError("passive candidates must not have observed requests")
        return self


class ScanWarning(ContractModel):
    code: ScanWarningCode
    message: str = Field(min_length=1)
    severity: WarningSeverity = WarningSeverity.WARNING
    host: DomainName | None = None
    address: IpAddress | None = None


class ScanResult(ContractModel):
    schema_version: int = Field(default=SCHEMA_VERSION, ge=1, le=SCHEMA_VERSION)
    scan_id: UUID
    site_key: DomainName
    requested_url: SiteUrl
    final_url: SiteUrl | None = None
    mode: ScanMode
    started_at: UtcDatetime
    finished_at: UtcDatetime
    engine_version: str = Field(min_length=1)
    ruleset_version: str = Field(min_length=1)
    hosts: tuple[HostRecord, ...] = ()
    warnings: tuple[ScanWarning, ...] = ()

    @model_validator(mode="after")
    def _check_result(self) -> ScanResult:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not precede started_at")
        hostnames = [host.hostname for host in self.hosts]
        if len(set(hostnames)) != len(hostnames):
            raise ValueError("ScanResult hosts must be unique by hostname")
        return self
