"""Registrable-domain collapsing powered by a pinned, offline PSL snapshot."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

from tldextract import TLDExtract

from ip_finder.contracts import CollapseRules, validate_domain_name
from ip_finder.core.normalize import NormalizationError, normalize_domain_name


class PslResolver(Protocol):
    """Minimal public-suffix lookup used by ``HostCollapser``."""

    def registrable_domain(self, hostname: str) -> str | None:
        """Return the registrable domain (private suffixes included) or ``None``."""


@dataclass(frozen=True, slots=True)
class TldextractPslResolver:
    """Offline ``tldextract`` resolver backed by a local ``file://`` snapshot."""

    extractor: TLDExtract

    @classmethod
    def from_snapshot_uri(cls, snapshot_uri: str) -> TldextractPslResolver:
        """Build a resolver that never fetches remote PSL data or writes a cache."""
        if urlsplit(snapshot_uri).scheme != "file":
            raise ValueError("PSL snapshot URI must use the file:// scheme to stay offline")
        extractor = TLDExtract(
            cache_dir=None,
            suffix_list_urls=(snapshot_uri,),
            fallback_to_snapshot=False,
            include_psl_private_domains=True,
        )
        return cls(extractor=extractor)

    def registrable_domain(self, hostname: str) -> str | None:
        result = self.extractor.extract_str(hostname)
        top_domain = result.top_domain_under_public_suffix
        return top_domain or None


class HostCollapser:
    """Collapse hostnames to registrable keys while preserving shared-platform tenants."""

    def __init__(self, psl: PslResolver, collapse_rules: CollapseRules) -> None:
        self._psl = psl
        # Longer exception bases win for nested rules; ties cannot occur because
        # CollapseRules rejects duplicate bases.
        self._exceptions = tuple(
            sorted(
                ((item.base, item.keep_labels) for item in collapse_rules.exceptions),
                key=lambda item: (-item[0].count("."), item[0]),
            )
        )

    def collapse(self, hostname: str) -> str:
        """Return the canonical key used for grouping one host's records."""
        normalized = normalize_domain_name(hostname)
        labels = normalized.split(".")
        result = self._psl.registrable_domain(normalized)
        if result is not None:
            result = self._validate_psl_result(normalized, result)

        for base, keep_labels in self._exceptions:
            if normalized != base and not normalized.endswith(f".{base}"):
                continue
            # Only act as a safety net when the PSL lookup stopped at the platform
            # or above it. A finer PSL answer (for example a bucket subdomain) wins.
            if result is not None and result != base and not base.endswith(f".{result}"):
                break
            if normalized == base:
                result = base
            else:
                base_label_count = len(base.split("."))
                prefix = labels[:-base_label_count]
                result = ".".join((*prefix[-keep_labels:], base))
            break

        if result is None:
            if len(labels) < 2:
                raise NormalizationError(
                    f"cannot collapse single-label hostname {hostname!r} to a domain"
                )
            result = ".".join(labels[-2:])

        try:
            return validate_domain_name(result)
        except ValueError as exc:
            raise NormalizationError(
                f"collapsed key for {hostname!r} is not a valid domain: {exc}"
            ) from exc

    @staticmethod
    def _validate_psl_result(hostname: str, result: str) -> str:
        try:
            validated = validate_domain_name(result)
        except ValueError as exc:
            raise NormalizationError(
                f"PSL resolver returned an invalid domain {result!r} for {hostname!r}: {exc}"
            ) from exc
        if validated != hostname and not hostname.endswith(f".{validated}"):
            raise NormalizationError(
                f"PSL resolver returned {result!r}, which is not a suffix of {hostname!r}"
            )
        return validated
