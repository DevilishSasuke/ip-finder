"""Tests for host-record policy and tracker-aware export filtering."""

from __future__ import annotations

from urllib.parse import urlsplit

import pytest

from ip_finder.contracts import (
    Evidence,
    EvidenceKind,
    EvidenceSource,
    ExportDisposition,
    HostCategory,
    HostRecord,
    RulesBundle,
    ScanResult,
)
from ip_finder.core import (
    HostCollapser,
    HostPolicyError,
    NormalizationError,
    build_host_record,
    evidence_kind_for_resource_type,
    filter_exportable_hosts,
    sanitize_url,
    select_exportable_hosts,
)
from tests.unit.factories import (
    make_observed_evidence,
    make_passive_evidence,
    make_scan_result,
)


def _record(
    hostname: str,
    evidence: tuple[Evidence, ...] | None = None,
    *,
    site_key: str = "example.com",
    rules: RulesBundle,
    collapser: HostCollapser,
    cname_chain: tuple[str, ...] = (),
) -> HostRecord:
    items = (make_observed_evidence(),) if evidence is None else evidence
    return build_host_record(
        hostname,
        items,
        site_key=site_key,
        rules=rules,
        collapser=collapser,
        cname_chain=cname_chain,
    )


def test_build_host_record_for_observed_core_host(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    record = _record("CDN.Example.COM.", rules=bundled_rules, collapser=host_collapser)

    assert record.hostname == "cdn.example.com"
    assert record.canonical_key == "example.com"
    assert record.category is HostCategory.CORE
    assert record.disposition is ExportDisposition.INCLUDED
    assert record.matched_rule is None
    assert record.evidence[0].source is EvidenceSource.OBSERVED


def test_build_host_record_for_observed_tracker_is_excluded(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    record = _record(
        "www.google-analytics.com",
        rules=bundled_rules,
        collapser=host_collapser,
    )

    assert record.canonical_key == "google-analytics.com"
    assert record.category is HostCategory.TRACKERS_ADS
    assert record.disposition is ExportDisposition.EXCLUDED_TRACKER
    assert record.matched_rule == "google-analytics"


def test_build_host_record_for_passive_candidate(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    evidence = (
        make_passive_evidence(
            EvidenceSource.CSP,
            detail="connect-src https://api.example.com",
        ),
    )
    record = _record(
        "api.example.com",
        evidence,
        rules=bundled_rules,
        collapser=host_collapser,
    )

    assert record.canonical_key == "example.com"
    assert record.category is HostCategory.CORE
    assert record.disposition is ExportDisposition.PASSIVE_CANDIDATE
    assert record.evidence[0].detail == "connect-src https://api.example.com"


def test_build_host_record_for_passive_tracker_stays_excluded(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    record = _record(
        "www.hotjar.com",
        (make_passive_evidence(EvidenceSource.SAN, detail="DNS SAN www.hotjar.com"),),
        rules=bundled_rules,
        collapser=host_collapser,
    )

    assert record.category is HostCategory.TRACKERS_ADS
    assert record.disposition is ExportDisposition.EXCLUDED_TRACKER
    assert record.matched_rule == "hotjar"


def test_build_host_record_for_rule_category_and_unknown_external(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    media = _record("i.ytimg.com", rules=bundled_rules, collapser=host_collapser)
    assert media.category is HostCategory.MEDIA_CDN
    assert media.disposition is ExportDisposition.INCLUDED
    assert media.matched_rule == "youtube-images"

    external = _record("widgets.other.example", rules=bundled_rules, collapser=host_collapser)
    assert external.category is HostCategory.THIRD_PARTY
    assert external.disposition is ExportDisposition.INCLUDED
    assert external.matched_rule is None


def test_build_host_record_collapses_site_key_and_normalizes_cname_chain(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    record = build_host_record(
        "cdn.example.com",
        (make_observed_evidence(),),
        site_key="WWW.Example.COM.",
        rules=bundled_rules,
        collapser=host_collapser,
        cname_chain=("Edge.Example.NET.", "edge.example.net", "пример.рф"),
    )

    assert record.category is HostCategory.CORE
    assert record.cname_chain == (
        "edge.example.net",
        "xn--e1afmkfd.xn--p1ai",
    )


def test_build_host_record_mixed_evidence_counts_as_observed(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    record = _record(
        "cdn.example.com",
        (
            make_passive_evidence(),
            make_observed_evidence("https://cdn.example.com/app.js"),
        ),
        rules=bundled_rules,
        collapser=host_collapser,
    )

    assert record.disposition is ExportDisposition.INCLUDED


def test_build_host_record_requires_evidence_and_valid_cname(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    with pytest.raises(HostPolicyError, match="at least one evidence"):
        build_host_record(
            "cdn.example.com",
            (),
            site_key="example.com",
            rules=bundled_rules,
            collapser=host_collapser,
        )
    with pytest.raises(NormalizationError):
        _record(
            "cdn.example.com",
            rules=bundled_rules,
            collapser=host_collapser,
            cname_chain=("bad_host.example.net",),
        )
    with pytest.raises(NormalizationError):
        _record("bad_host.example.com", rules=bundled_rules, collapser=host_collapser)


def test_export_filter_excludes_trackers_and_optional_passive_candidates(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    core_observed = _record("cdn.example.com", rules=bundled_rules, collapser=host_collapser)
    media_observed = _record("i.ytimg.com", rules=bundled_rules, collapser=host_collapser)
    external_observed = _record(
        "widgets.other.example", rules=bundled_rules, collapser=host_collapser
    )
    tracker_observed = _record(
        "www.google-analytics.com", rules=bundled_rules, collapser=host_collapser
    )
    passive = _record(
        "api.example.com",
        (make_passive_evidence(),),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    passive_tracker = _record(
        "www.hotjar.com",
        (make_passive_evidence(EvidenceSource.SAN, detail="DNS SAN www.hotjar.com"),),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    hosts = (
        core_observed,
        tracker_observed,
        passive,
        media_observed,
        passive_tracker,
        external_observed,
    )
    scan = make_scan_result(hosts=hosts)

    default_selection = select_exportable_hosts(scan)
    assert [host.hostname for host in default_selection] == [
        "cdn.example.com",
        "i.ytimg.com",
        "widgets.other.example",
    ]
    assert all(host.category is not HostCategory.TRACKERS_ADS for host in default_selection)

    with_passive = select_exportable_hosts(scan, include_passive=True)
    assert [host.hostname for host in with_passive] == [
        "cdn.example.com",
        "api.example.com",
        "i.ytimg.com",
        "widgets.other.example",
    ]
    assert {host.disposition for host in with_passive} == {
        ExportDisposition.INCLUDED,
        ExportDisposition.PASSIVE_CANDIDATE,
    }
    assert not any(host.category is HostCategory.TRACKERS_ADS for host in with_passive)

    # Filtering never mutates the scan snapshot; trackers remain available to reports.
    assert [host.hostname for host in scan.hosts] == [
        "cdn.example.com",
        "www.google-analytics.com",
        "api.example.com",
        "i.ytimg.com",
        "www.hotjar.com",
        "widgets.other.example",
    ]
    assert [host.hostname for host in filter_exportable_hosts(scan.hosts)] == [
        "cdn.example.com",
        "i.ytimg.com",
        "widgets.other.example",
    ]


def test_observed_urls_flow_through_normalization_into_host_records(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    raw_url = "HTTPS://CDN.Example.COM:443/assets/app.js?token=secret#frag"
    sanitized = sanitize_url(raw_url)
    parsed_host = urlsplit(sanitized).hostname
    assert parsed_host == "cdn.example.com"
    assert "secret" not in sanitized

    kind = evidence_kind_for_resource_type(" Script ")
    evidence = Evidence(
        source=EvidenceSource.OBSERVED,
        kind=kind,
        resource_type="script",
        url=sanitized,
    )
    record = build_host_record(
        parsed_host,
        (evidence,),
        site_key="example.com",
        rules=bundled_rules,
        collapser=host_collapser,
    )
    scan = ScanResult.model_validate(
        {
            **make_scan_result(hosts=(record,)).model_dump(mode="json"),
        }
    )

    assert kind is EvidenceKind.SCRIPT
    assert record.evidence[0].url == "https://cdn.example.com/assets/app.js"
    assert select_exportable_hosts(scan) == (record,)
    assert scan.hosts[0].canonical_key == "example.com"
