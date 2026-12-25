"""Hostname classification using trackers, category rules and first-party context."""

from __future__ import annotations

from ip_finder.contracts import (
    CategoryRule,
    CategoryRules,
    HostCategory,
    RulesBundle,
    TrackerRule,
    TrackerRules,
)
from ip_finder.core.normalize import normalize_domain_name


def domain_matches(hostname: str, suffix: str) -> bool:
    """Match a normalized hostname against a domain suffix on label boundaries."""
    return hostname == suffix or hostname.endswith(f".{suffix}")


def _match_tracker(hostname: str, rules: TrackerRules) -> TrackerRule | None:
    best: TrackerRule | None = None
    best_key: tuple[int, str] | None = None
    for rule in rules.rules:
        if not domain_matches(hostname, rule.domain):
            continue
        key = (-len(rule.domain), rule.id)
        if best_key is None or key < best_key:
            best = rule
            best_key = key
    return best


def _match_category(hostname: str, rules: CategoryRules) -> CategoryRule | None:
    best: CategoryRule | None = None
    best_key: tuple[int, str] | None = None
    for rule in rules.rules:
        if not domain_matches(hostname, rule.domain):
            continue
        key = (-len(rule.domain), rule.id)
        if best_key is None or key < best_key:
            best = rule
            best_key = key
    return best


def match_tracker_rule(hostname: str, rules: TrackerRules) -> TrackerRule | None:
    """Return the most specific tracker rule for a host, if any.

    More specific (longer) domains win; equal domains are tie-broken by rule id.
    """
    normalized = normalize_domain_name(hostname)
    return _match_tracker(normalized, rules)


def match_category_rule(hostname: str, rules: CategoryRules) -> CategoryRule | None:
    """Return the most specific category rule for a host, if any.

    More specific (longer) domains win; equal domains are tie-broken by rule id.
    """
    normalized = normalize_domain_name(hostname)
    return _match_category(normalized, rules)


def classify_host(
    hostname: str,
    rules: RulesBundle,
    *,
    site_canonical_key: str,
) -> tuple[HostCategory, str | None]:
    """Classify a host as ``(category, matched_rule_id)``.

    Priority: tracker rules, category rules, first-party fallback (the host is the
    canonical site key or its subdomain) -> ``core``, and everything else ->
    ``third_party``. Tracker rules always win so ads cannot be exported by accident.
    """
    normalized = normalize_domain_name(hostname)
    site_key = normalize_domain_name(site_canonical_key)

    tracker = _match_tracker(normalized, rules.trackers)
    if tracker is not None:
        return HostCategory.TRACKERS_ADS, tracker.id

    category = _match_category(normalized, rules.categories)
    if category is not None:
        return category.category, category.id

    if domain_matches(normalized, site_key):
        return HostCategory.CORE, None
    return HostCategory.THIRD_PARTY, None
