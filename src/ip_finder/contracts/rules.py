"""Validated rulesets loaded from package data and optional user overlays."""

from __future__ import annotations

import re
from collections.abc import Hashable, Iterable
from typing import TypeVar

from pydantic import Field, field_validator, model_validator

from ip_finder.contracts.base import SCHEMA_VERSION, ContractModel
from ip_finder.contracts.enums import HostCategory
from ip_finder.contracts.validators import (
    Asn,
    DomainName,
    HttpsUrl,
    RuleId,
    sorted_unique,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HashableT = TypeVar("_HashableT", bound=Hashable)
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_ALLOWED_CATEGORY_RULE_CATEGORIES = frozenset(
    {HostCategory.MEDIA_CDN, HostCategory.AUTH_CAPTCHA, HostCategory.THIRD_PARTY}
)


class PslSnapshotInfo(ContractModel):
    version: str = Field(min_length=1)
    commit: str
    source: HttpsUrl
    license: str = Field(min_length=1)
    sha256: str

    @field_validator("commit")
    @classmethod
    def _validate_commit(cls, value: str) -> str:
        if not _COMMIT_RE.fullmatch(value):
            raise ValueError("PSL commit must be a 40-character lowercase hex SHA")
        return value

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        if not _SHA256_RE.fullmatch(value):
            raise ValueError("sha256 must be a 64-character lowercase hex digest")
        return value


class TrackerRule(ContractModel):
    id: RuleId
    domain: DomainName
    note: str | None = None


class TrackerRules(ContractModel):
    version: str = Field(min_length=1)
    rules: tuple[TrackerRule, ...] = ()

    @model_validator(mode="after")
    def _check_unique_ids(self) -> TrackerRules:
        _ensure_unique_ids((rule.id for rule in self.rules), "tracker rule")
        return self


class TrackersOverlay(ContractModel):
    rules: tuple[TrackerRule, ...] = ()
    disabled: tuple[RuleId, ...] = ()

    @model_validator(mode="after")
    def _check_overlay(self) -> TrackersOverlay:
        new_ids = _ensure_unique_ids((rule.id for rule in self.rules), "tracker overlay rule")
        disabled = _ensure_unique_ids(self.disabled, "disabled tracker rule")
        if new_ids & disabled:
            raise ValueError("a tracker rule cannot be both added/replaced and disabled")
        return self


class CategoryRule(ContractModel):
    id: RuleId
    domain: DomainName
    category: HostCategory
    note: str | None = None

    @field_validator("category")
    @classmethod
    def _validate_category(cls, value: HostCategory) -> HostCategory:
        if value not in _ALLOWED_CATEGORY_RULE_CATEGORIES:
            raise ValueError(
                "category rules may assign media_cdn, auth_captcha or third_party only"
            )
        return value


class CategoryRules(ContractModel):
    version: str = Field(min_length=1)
    rules: tuple[CategoryRule, ...] = ()

    @model_validator(mode="after")
    def _check_unique_ids(self) -> CategoryRules:
        _ensure_unique_ids((rule.id for rule in self.rules), "category rule")
        return self


class CategoriesOverlay(ContractModel):
    rules: tuple[CategoryRule, ...] = ()
    disabled: tuple[RuleId, ...] = ()

    @model_validator(mode="after")
    def _check_overlay(self) -> CategoriesOverlay:
        new_ids = _ensure_unique_ids((rule.id for rule in self.rules), "category overlay rule")
        disabled = _ensure_unique_ids(self.disabled, "disabled category rule")
        if new_ids & disabled:
            raise ValueError("a category rule cannot be both added/replaced and disabled")
        return self


class CollapseException(ContractModel):
    base: DomainName
    keep_labels: int = Field(default=1, ge=1, le=5)
    note: str | None = None


class CollapseRules(ContractModel):
    version: str = Field(min_length=1)
    exceptions: tuple[CollapseException, ...] = ()

    @model_validator(mode="after")
    def _check_unique_bases(self) -> CollapseRules:
        _ensure_unique_ids((rule.base for rule in self.exceptions), "collapse exception")
        return self


class CollapseOverlay(ContractModel):
    exceptions: tuple[CollapseException, ...] = ()
    disabled: tuple[DomainName, ...] = ()

    @model_validator(mode="after")
    def _check_overlay(self) -> CollapseOverlay:
        bases = _ensure_unique_ids((rule.base for rule in self.exceptions), "collapse overlay")
        disabled = _ensure_unique_ids(self.disabled, "disabled collapse exception")
        if bases & disabled:
            raise ValueError("a collapse exception cannot be both added/replaced and disabled")
        return self


class CdnProviderRule(ContractModel):
    id: RuleId
    name: str = Field(min_length=1)
    asns: tuple[Asn, ...] = ()
    cname_suffixes: tuple[DomainName, ...] = ()
    host_suffixes: tuple[DomainName, ...] = ()

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("CDN provider name must not be blank")
        return value

    @field_validator("asns")
    @classmethod
    def _normalize_asns(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        return tuple(sorted(set(value)))

    @field_validator("cname_suffixes", "host_suffixes")
    @classmethod
    def _normalize_suffixes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return sorted_unique(value)

    @model_validator(mode="after")
    def _require_any_matcher(self) -> CdnProviderRule:
        if not (self.asns or self.cname_suffixes or self.host_suffixes):
            raise ValueError("CDN provider must define at least one ASN or suffix matcher")
        return self


class CdnRules(ContractModel):
    version: str = Field(min_length=1)
    providers: tuple[CdnProviderRule, ...] = ()

    @model_validator(mode="after")
    def _check_unique_matchers(self) -> CdnRules:
        _ensure_unique_ids((provider.id for provider in self.providers), "CDN provider")
        seen_asns: dict[int, str] = {}
        seen_cnames: dict[str, str] = {}
        seen_hosts: dict[str, str] = {}
        for provider in self.providers:
            for asn in provider.asns:
                _claim(seen_asns, asn, provider.id, "ASN")
            for suffix in provider.cname_suffixes:
                _claim(seen_cnames, suffix, provider.id, "CNAME suffix")
            for suffix in provider.host_suffixes:
                _claim(seen_hosts, suffix, provider.id, "host suffix")
        return self


class CdnOverlay(ContractModel):
    providers: tuple[CdnProviderRule, ...] = ()
    disabled: tuple[RuleId, ...] = ()

    @model_validator(mode="after")
    def _check_overlay(self) -> CdnOverlay:
        _ensure_unique_ids((provider.id for provider in self.providers), "CDN overlay provider")
        disabled = _ensure_unique_ids(self.disabled, "disabled CDN provider")
        if {provider.id for provider in self.providers} & disabled:
            raise ValueError("a CDN provider cannot be both added/replaced and disabled")
        return self


class RulesBundle(ContractModel):
    schema_version: int = Field(default=SCHEMA_VERSION, ge=1, le=SCHEMA_VERSION)
    psl: PslSnapshotInfo
    trackers: TrackerRules
    categories: CategoryRules
    collapse: CollapseRules
    cdn: CdnRules
    overlay_files: tuple[str, ...] = ()

    @field_validator("overlay_files")
    @classmethod
    def _normalize_overlays(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return sorted_unique(value)

    @property
    def version_label(self) -> str:
        """Compact reproducible label stored with scan results."""
        parts = [
            f"psl={self.psl.version}",
            f"trackers={self.trackers.version}",
            f"categories={self.categories.version}",
            f"collapse={self.collapse.version}",
            f"cdn={self.cdn.version}",
        ]
        if self.overlay_files:
            parts.append(f"overlays={','.join(self.overlay_files)}")
        return ";".join(parts)


def _ensure_unique_ids(values: Iterable[str], label: str) -> set[str]:
    items = list(values)
    seen = set(items)
    if len(seen) != len(items):
        raise ValueError(f"duplicate {label} identifier")
    return seen


def _claim(seen: dict[_HashableT, str], value: _HashableT, provider_id: str, label: str) -> None:
    previous = seen.get(value)
    if previous is not None:
        raise ValueError(f"{label} {value!r} is claimed by both {previous} and {provider_id}")
    seen[value] = provider_id
