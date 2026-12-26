"""Contracts for cached enrichment data shared with storage adapters."""

from __future__ import annotations

import ipaddress

from pydantic import Field, field_validator, model_validator

from ip_finder.contracts.base import ContractModel, UtcDatetime
from ip_finder.contracts.validators import Asn, IpAddress


class AsnCacheEntry(ContractModel):
    """Cached successful or failed ASN/BGP lookup keyed by canonical address.

    Successful entries always carry an ASN; failed entries never carry partial
    ASN/BGP data so success and error payloads cannot be mixed.
    """

    address: IpAddress
    is_error: bool = False
    asn: Asn | None = None
    asn_name: str | None = Field(default=None, min_length=1)
    bgp_prefix: str | None = None
    stored_at: UtcDatetime
    expires_at: UtcDatetime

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
    def _check_consistency(self) -> AsnCacheEntry:
        if self.expires_at < self.stored_at:
            raise ValueError("expires_at must not precede stored_at")
        if self.is_error:
            if self.asn is not None or self.asn_name is not None or self.bgp_prefix is not None:
                raise ValueError("error cache entries must not carry ASN or BGP data")
            return self
        if self.asn is None:
            raise ValueError("successful ASN cache entries require asn")
        if self.bgp_prefix is not None:
            address = ipaddress.ip_address(self.address)
            network = ipaddress.ip_network(self.bgp_prefix)
            if network.version != address.version:
                raise ValueError("BGP prefix family must match the cached address")
            if address not in network:
                raise ValueError("BGP prefix must cover the cached address")
        return self
