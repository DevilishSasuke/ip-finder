"""Enumerations shared by the canonical contracts."""

from __future__ import annotations

from enum import StrEnum


class ScanMode(StrEnum):
    HEADLESS = "headless"
    INTERACTIVE = "interactive"


class EvidenceSource(StrEnum):
    OBSERVED = "observed"
    CSP = "csp"
    SAN = "san"
    CNAME = "cname"


class EvidenceKind(StrEnum):
    DOCUMENT = "document"
    XHR = "xhr"
    FETCH = "fetch"
    SCRIPT = "script"
    STYLESHEET = "stylesheet"
    IMAGE = "image"
    MEDIA = "media"
    FONT = "font"
    WEBSOCKET = "websocket"
    IFRAME = "iframe"
    MANIFEST = "manifest"
    OTHER = "other"
    CSP = "csp"
    SAN = "san"
    CNAME = "cname"


class HostCategory(StrEnum):
    CORE = "core"
    MEDIA_CDN = "media_cdn"
    AUTH_CAPTCHA = "auth_captcha"
    THIRD_PARTY = "third_party"
    TRACKERS_ADS = "trackers_ads"


class ExportDisposition(StrEnum):
    INCLUDED = "included"
    EXCLUDED_TRACKER = "excluded_tracker"
    PASSIVE_CANDIDATE = "passive_candidate"


class DnsTransport(StrEnum):
    DOH = "doh"
    SYSTEM = "system"


class IpScope(StrEnum):
    PUBLIC = "public"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link_local"
    CGNAT = "cgnat"
    DOCUMENTATION = "documentation"
    BENCHMARKING = "benchmarking"
    RESERVED = "reserved"
    MULTICAST = "multicast"
    UNSPECIFIED = "unspecified"


class CdnMatch(StrEnum):
    ASN = "asn"
    CNAME_SUFFIX = "cname_suffix"
    HOST_SUFFIX = "host_suffix"


class WarningSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class ScanWarningCode(StrEnum):
    DOH_FALLBACK_TO_SYSTEM = "doh_fallback_to_system"
    DOH_LOOKUP_FAILED = "doh_lookup_failed"
    DNS_FALLBACK_DISABLED_BY_PROXY = "dns_fallback_disabled_by_proxy"
    CNAME_LOOKUP_FAILED = "cname_lookup_failed"
    ASN_LOOKUP_FAILED = "asn_lookup_failed"
    BGP_PREFIX_UNAVAILABLE = "bgp_prefix_unavailable"
    NON_PUBLIC_IP = "non_public_ip"
    SHARED_CDN_DETECTED = "shared_cdn_detected"
    CERTIFICATE_UNAVAILABLE = "certificate_unavailable"
    CSP_HEADER_INVALID = "csp_header_invalid"
    CAPTURE_TIMEOUT = "capture_timeout"
    PAGE_ERROR = "page_error"
    NO_REQUESTS_CAPTURED = "no_requests_captured"


class RuleKind(StrEnum):
    DOMAIN_SUFFIX = "domain_suffix"
    DOMAIN = "domain"
    IPV4_HOST = "ipv4_host"
    IPV6_HOST = "ipv6_host"
    IPV4_CIDR = "ipv4_cidr"
    IPV6_CIDR = "ipv6_cidr"


class SitePolicy(StrEnum):
    PROXY = "proxy"
    DIRECT = "direct"


class ExportPolicy(StrEnum):
    PROXY = "proxy"
    DIRECT = "direct"
    ALL = "all"


class ExportLayout(StrEnum):
    SPLIT = "split"
    COMBINED = "combined"


class OverlapStrategy(StrEnum):
    WARN = "warn"
    PREFER_DIRECT = "prefer-direct"
    PREFER_PROXY = "prefer-proxy"


class ExportMode(StrEnum):
    ALL = "all"
    DIFF = "diff"


class ExportWarningCode(StrEnum):
    SHARED_CDN_EXCLUDED = "shared_cdn_excluded"
    SHARED_CDN_FORCED = "shared_cdn_forced"
    IPV6_UNSUPPORTED = "ipv6_unsupported"
    BGP_PREFIXES_OMITTED = "bgp_prefixes_omitted"
    PASSIVE_CANDIDATES_OMITTED = "passive_candidates_omitted"
    TRACKERS_OMITTED = "trackers_omitted"
    EMPTY_EXPORT = "empty_export"
    REMOVED_RULES_PRESENT = "removed_rules_present"
    FIRST_DIFF_EXPORT = "first_diff_export"
    POLICY_OVERLAP = "policy_overlap"
    POLICY_OVERLAP_RESOLVED = "policy_overlap_resolved"


class BenchmarkSiteStatus(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"


class BenchmarkErrorCode(StrEnum):
    SCAN_FAILED = "scan_failed"
    NETWORK_ERROR = "network_error"
    NAVIGATION_TIMEOUT = "navigation_timeout"
    DNS_LOOKUP_FAILED = "dns_lookup_failed"
    NO_IPS_RESOLVED = "no_ips_resolved"
    INVALID_IP = "invalid_ip"
    NON_PUBLIC_IP = "non_public_ip"
    ASN_LOOKUP_FAILED = "asn_lookup_failed"
    BGP_PREFIX_UNAVAILABLE = "bgp_prefix_unavailable"
    UNEXPECTED_ERROR = "unexpected_error"
