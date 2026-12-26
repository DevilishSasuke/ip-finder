"""Shared CDN detection by ASN, CNAME target suffix and hostname suffix."""

from __future__ import annotations

from collections.abc import Iterable

from ip_finder.contracts import CdnInfo, CdnMatch, CdnRules
from ip_finder.core.classify import domain_matches
from ip_finder.core.normalize import NormalizationError, normalize_domain_name

# Lower number wins when different providers match the same IP. This makes the
# conflict rule deterministic: ASN (network ownership) beats a CNAME target,
# which beats an own-hostname suffix. Ties prefer more match reasons for one
# provider, then the lexicographically smallest provider id.
_MATCH_PRIORITY: dict[CdnMatch, int] = {
    CdnMatch.ASN: 0,
    CdnMatch.CNAME_SUFFIX: 1,
    CdnMatch.HOST_SUFFIX: 2,
}


def match_shared_cdn(
    hostname: str,
    *,
    asn: int | None,
    cname_chain: Iterable[str] = (),
    cdn_rules: CdnRules,
) -> CdnInfo | None:
    """Return shared CDN details for a host/IP pair, or ``None`` if none match.

    All match reasons from one provider are merged. If different providers match
    (for example an ASN provider and a hostname-suffix provider), selection is
    deterministic by reason priority ``ASN > CNAME_SUFFIX > HOST_SUFFIX``,
    then number of matched reasons, then provider id.
    """
    normalized_host = normalize_domain_name(hostname)
    chain: list[str] = []
    for raw_target in cname_chain:
        try:
            target = normalize_domain_name(raw_target)
        except NormalizationError:
            continue
        if target not in chain:
            chain.append(target)

    candidates: list[tuple[tuple[int, int, str], CdnInfo]] = []
    for provider in cdn_rules.providers:
        reasons: set[CdnMatch] = set()
        if asn is not None and asn in provider.asns:
            reasons.add(CdnMatch.ASN)
        if provider.cname_suffixes and any(
            domain_matches(target, suffix) for target in chain for suffix in provider.cname_suffixes
        ):
            reasons.add(CdnMatch.CNAME_SUFFIX)
        if provider.host_suffixes and any(
            domain_matches(normalized_host, suffix) for suffix in provider.host_suffixes
        ):
            reasons.add(CdnMatch.HOST_SUFFIX)
        if not reasons:
            continue
        info = CdnInfo(
            provider_id=provider.id,
            provider_name=provider.name,
            matched_by=tuple(reasons),
        )
        priority = min(_MATCH_PRIORITY[reason] for reason in reasons)
        candidates.append(((priority, -len(reasons), provider.id), info))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[0][1]
