"""Offline collection core: normalization, collapsing, classification and policy."""

from ip_finder.core.classify import (
    classify_host,
    domain_matches,
    match_category_rule,
    match_tracker_rule,
)
from ip_finder.core.collapse import (
    HostCollapser,
    PslResolver,
    TldextractPslResolver,
)
from ip_finder.core.normalize import (
    NormalizationError,
    evidence_kind_for_resource_type,
    normalize_domain_name,
    normalize_hostname,
    normalize_resource_type,
    normalize_site_url,
    sanitize_url,
)
from ip_finder.core.policy import (
    HostPolicyError,
    build_host_record,
    filter_exportable_hosts,
    select_exportable_hosts,
)

__all__ = [
    "HostCollapser",
    "HostPolicyError",
    "NormalizationError",
    "PslResolver",
    "TldextractPslResolver",
    "build_host_record",
    "classify_host",
    "domain_matches",
    "evidence_kind_for_resource_type",
    "filter_exportable_hosts",
    "match_category_rule",
    "match_tracker_rule",
    "normalize_domain_name",
    "normalize_hostname",
    "normalize_resource_type",
    "normalize_site_url",
    "sanitize_url",
    "select_exportable_hosts",
]
