"""Host record policy and tracker filtering built on canonical contracts."""

from __future__ import annotations

from collections.abc import Iterable

from ip_finder.contracts import (
    Evidence,
    EvidenceSource,
    ExportDisposition,
    HostCategory,
    HostRecord,
    RulesBundle,
    ScanResult,
)
from ip_finder.core.classify import classify_host
from ip_finder.core.collapse import HostCollapser
from ip_finder.core.normalize import normalize_domain_name


class HostPolicyError(ValueError):
    """Raised when host-record policy input is incomplete or inconsistent."""


def _normalize_cname_chain(cname_chain: Iterable[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    seen: set[str] = set()
    for raw_host in cname_chain:
        host = normalize_domain_name(raw_host)
        if host not in seen:
            seen.add(host)
            normalized.append(host)
    return tuple(normalized)


def build_host_record(
    hostname: str,
    evidence: Iterable[Evidence],
    *,
    site_key: str,
    rules: RulesBundle,
    collapser: HostCollapser,
    cname_chain: Iterable[str] = (),
) -> HostRecord:
    """Create a policy-applied ``HostRecord`` for one hostname.

    The record already carries the collapsed canonical key, category, matched
    tracker/category rule and export disposition. DNS/IP enrichment is added later
    by the resolution stage.
    """
    items = tuple(evidence)
    if not items:
        raise HostPolicyError("host record requires at least one evidence item")

    normalized_host = normalize_domain_name(hostname)
    site_canonical_key = collapser.collapse(site_key)
    canonical_key = collapser.collapse(normalized_host)
    category, matched_rule = classify_host(
        normalized_host,
        rules,
        site_canonical_key=site_canonical_key,
    )

    has_observed = any(item.source is EvidenceSource.OBSERVED for item in items)
    if category is HostCategory.TRACKERS_ADS:
        disposition = ExportDisposition.EXCLUDED_TRACKER
    elif has_observed:
        disposition = ExportDisposition.INCLUDED
    else:
        disposition = ExportDisposition.PASSIVE_CANDIDATE

    return HostRecord(
        hostname=normalized_host,
        canonical_key=canonical_key,
        category=category,
        disposition=disposition,
        evidence=items,
        matched_rule=matched_rule,
        cname_chain=_normalize_cname_chain(cname_chain),
    )


def filter_exportable_hosts(
    hosts: Iterable[HostRecord],
    *,
    include_passive: bool = False,
) -> tuple[HostRecord, ...]:
    """Return exportable hosts, always omitting trackers/ads.

    Observed, non-tracker hosts are included by default. Passive candidates are
    appended only when ``include_passive`` is true. Input order is preserved.
    """
    selected: list[HostRecord] = []
    for host in hosts:
        if host.category is HostCategory.TRACKERS_ADS:
            continue
        if host.disposition is ExportDisposition.INCLUDED or (
            include_passive and host.disposition is ExportDisposition.PASSIVE_CANDIDATE
        ):
            selected.append(host)
    return tuple(selected)


def select_exportable_hosts(
    scan: ScanResult,
    *,
    include_passive: bool = False,
) -> tuple[HostRecord, ...]:
    """Apply export selection policy to a scan snapshot without mutating it."""
    return filter_exportable_hosts(scan.hosts, include_passive=include_passive)
