"""JSON serializers and request parsing for the library, site and report API."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from ip_finder.contracts import (
    Evidence,
    ExportDisposition,
    HostRecord,
    IpRecord,
    ScanResult,
    ScanWarning,
    SitePolicy,
)
from ip_finder.services.library import (
    SiteDetails,
    SiteOverview,
    SiteUrlCheck,
)
from ip_finder.web.errors import InvalidSiteRequestError


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def serialize_site_entry(site: Any) -> dict[str, Any]:
    """Serialize a stored library site entry without exposing storage objects."""
    return {
        "site_key": site.site_key,
        "url": site.url,
        "policy": site.policy.value,
        "status": site.status,
        "added_at": _iso(site.added_at),
        "updated_at": _iso(site.updated_at),
        "last_scan_id": site.last_scan_id,
        "last_scan_at": _iso(site.last_scan_at),
        "last_error": site.last_error,
        "last_attempt_failed": site.status == "error",
    }


def serialize_site_overview(overview: SiteOverview) -> dict[str, Any]:
    """Serialize one compact library overview row."""
    return {
        "site_key": overview.site_key,
        "url": overview.url,
        "policy": overview.policy.value,
        "status": overview.status,
        "last_scan_at": _iso(overview.last_scan_at),
        "last_error": overview.last_error,
        "last_attempt_failed": overview.status == "error",
        "included_host_count": overview.included_host_count,
        "public_ip_count": overview.public_ip_count,
        "warning_count": overview.warning_count,
    }


def serialize_url_check(check: SiteUrlCheck) -> dict[str, Any]:
    """Serialize the read-only URL check result."""
    return {
        "normalized_url": check.normalized_url,
        "site_key": check.site_key,
        "exists": check.exists,
        "existing_policy": None if check.existing_policy is None else check.existing_policy.value,
    }


def serialize_evidence(evidence: Evidence) -> dict[str, Any]:
    return {
        "source": evidence.source.value,
        "kind": evidence.kind.value,
        "resource_type": evidence.resource_type,
        "url": None if evidence.url is None else str(evidence.url),
        "detail": evidence.detail,
        "seen_count": evidence.seen_count,
    }


def serialize_ip(record: IpRecord) -> dict[str, Any]:
    cdn: dict[str, Any] | None = None
    if record.cdn is not None:
        cdn = {
            "provider_id": record.cdn.provider_id,
            "provider_name": record.cdn.provider_name,
            "matched_by": [match.value for match in record.cdn.matched_by],
        }
    return {
        "address": record.address,
        "version": record.version,
        "asn": record.asn,
        "asn_name": record.asn_name,
        "bgp_prefix": record.bgp_prefix,
        "is_public": record.is_public,
        "scope": record.scope.value,
        "is_shared_cdn": record.is_shared_cdn,
        "cdn": cdn,
    }


def serialize_host(host: HostRecord) -> dict[str, Any]:
    return {
        "hostname": host.hostname,
        "canonical_key": host.canonical_key,
        "category": host.category.value,
        "disposition": host.disposition.value,
        "matched_rule": host.matched_rule,
        "evidence": [serialize_evidence(item) for item in host.evidence],
        "cname_chain": list(host.cname_chain),
        "ips": [serialize_ip(item) for item in host.ips],
    }


def serialize_warning(warning: ScanWarning) -> dict[str, Any]:
    return {
        "code": warning.code.value,
        "message": warning.message,
        "severity": warning.severity.value,
        "host": warning.host,
        "address": warning.address,
    }


def _serialize_scan_ips(hosts: tuple[HostRecord, ...]) -> list[dict[str, Any]]:
    by_address: dict[str, dict[str, Any]] = {}
    for host in hosts:
        for record in host.ips:
            entry = by_address.get(record.address)
            if entry is None:
                entry = serialize_ip(record)
                entry["hostnames"] = []
                by_address[record.address] = entry
            hostnames: list[str] = entry["hostnames"]
            if host.hostname not in hostnames:
                hostnames.append(host.hostname)
    return [by_address[address] for address in sorted(by_address)]


def _serialize_shared_cdn(hosts: tuple[HostRecord, ...]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for host in hosts:
        for record in host.ips:
            if not record.is_shared_cdn or record.cdn is None:
                continue
            entries.append(
                {
                    "hostname": host.hostname,
                    "address": record.address,
                    "provider_id": record.cdn.provider_id,
                    "provider_name": record.cdn.provider_name,
                    "matched_by": [match.value for match in record.cdn.matched_by],
                }
            )
    return entries


def serialize_scan(scan: ScanResult) -> dict[str, Any]:
    """Serialize a completed scan for the site details view."""
    included_hosts = tuple(
        host for host in scan.hosts if host.disposition is ExportDisposition.INCLUDED
    )
    trackers = tuple(
        host for host in scan.hosts if host.disposition is ExportDisposition.EXCLUDED_TRACKER
    )
    passive = tuple(
        host for host in scan.hosts if host.disposition is ExportDisposition.PASSIVE_CANDIDATE
    )
    return {
        "scan_id": str(scan.scan_id),
        "site_key": scan.site_key,
        "requested_url": scan.requested_url,
        "final_url": scan.final_url,
        "mode": scan.mode.value,
        "started_at": _iso(scan.started_at),
        "finished_at": _iso(scan.finished_at),
        "engine_version": scan.engine_version,
        "ruleset_version": scan.ruleset_version,
        "included_hosts": [serialize_host(host) for host in included_hosts],
        "ips": _serialize_scan_ips(included_hosts),
        "shared_cdn": _serialize_shared_cdn(included_hosts),
        "filtered_noise": [serialize_host(host) for host in trackers],
        "passive_candidates": [serialize_host(host) for host in passive],
        "warnings": [serialize_warning(warning) for warning in scan.warnings],
    }


def serialize_site_details(details: SiteDetails) -> dict[str, Any]:
    """Serialize site entry, latest completed scan and last attempt failure flag."""
    scan = details.latest_scan if details.latest_scan is not None else details.current_scan
    return {
        "site": serialize_site_entry(details.site),
        "last_attempt_failed": details.site.status == "error",
        "latest_scan": None if scan is None else serialize_scan(scan),
    }


def _parse_policy_value(raw: Any) -> SitePolicy:
    if not isinstance(raw, str):
        raise InvalidSiteRequestError("policy must be a string.")
    try:
        return SitePolicy(raw.strip().lower())
    except ValueError as exc:
        raise InvalidSiteRequestError("policy must be proxy or direct.") from exc


def parse_policy_query(raw: str | None) -> SitePolicy | None:
    """Validate the optional policy filter query parameter."""
    if raw is None:
        return None
    return _parse_policy_value(raw)


def _reject_extra_fields(payload: dict[str, Any], allowed: set[str]) -> None:
    if set(payload) - allowed:
        raise InvalidSiteRequestError("Request contains unexpected fields.")


def parse_url_check_payload(payload: dict[str, Any]) -> str:
    """Validate the read-only URL check payload."""
    if set(payload) != {"url"}:
        raise InvalidSiteRequestError("Request must contain only url.")
    raw = payload["url"]
    if not isinstance(raw, str):
        raise InvalidSiteRequestError("url must be a string.")
    return raw


def parse_add_site_payload(payload: dict[str, Any]) -> tuple[str, SitePolicy]:
    """Validate the add-site payload and return the URL and selected policy."""
    if "url" not in payload:
        raise InvalidSiteRequestError("Request must contain url.")
    _reject_extra_fields(payload, {"url", "policy"})
    raw_url = payload["url"]
    if not isinstance(raw_url, str):
        raise InvalidSiteRequestError("url must be a string.")
    policy = _parse_policy_value(payload["policy"]) if "policy" in payload else SitePolicy.PROXY
    return raw_url, policy


def parse_policy_payload(payload: dict[str, Any]) -> SitePolicy:
    """Validate the set-policy payload."""
    if set(payload) != {"policy"}:
        raise InvalidSiteRequestError("Request must contain only policy.")
    return _parse_policy_value(payload["policy"])
