"""Contracts for export planning, diffing and rendered artifacts."""

from __future__ import annotations

from uuid import UUID

from pydantic import Field, ValidationInfo, field_validator, model_validator

from ip_finder.contracts.base import SCHEMA_VERSION, ContractModel, UtcDatetime
from ip_finder.contracts.enums import (
    ExportLayout,
    ExportMode,
    ExportPolicy,
    ExportWarningCode,
    HostCategory,
    OverlapStrategy,
    RuleKind,
    SitePolicy,
    WarningSeverity,
)
from ip_finder.contracts.validators import (
    DomainName,
    RuleId,
    canonicalize_ipv4,
    canonicalize_ipv4_cidr,
    canonicalize_ipv6,
    canonicalize_ipv6_cidr,
    sorted_unique,
    validate_domain_name,
)

_CIDR_KINDS = frozenset({RuleKind.IPV4_CIDR, RuleKind.IPV6_CIDR})


def _canonical_rule_value(kind: RuleKind, value: str) -> str:
    if kind in {RuleKind.DOMAIN_SUFFIX, RuleKind.DOMAIN}:
        return validate_domain_name(value)
    if kind is RuleKind.IPV4_HOST:
        return canonicalize_ipv4(value)
    if kind is RuleKind.IPV6_HOST:
        return canonicalize_ipv6(value)
    if kind is RuleKind.IPV4_CIDR:
        return canonicalize_ipv4_cidr(value)
    return canonicalize_ipv6_cidr(value)


def _rule_keys(items: tuple[RuleItem, ...]) -> list[str]:
    return [item.key for item in items]


def _ensure_unique(items: tuple[RuleItem, ...], field_name: str) -> list[str]:
    keys = _rule_keys(items)
    if len(set(keys)) != len(keys):
        raise ValueError(f"{field_name} must not contain duplicate rule keys")
    return keys


def _validate_artifact_path(value: str) -> str:
    if not value or value.startswith("/") or "\\" in value:
        raise ValueError("artifact name must be a relative POSIX path")
    parts = value.split("/")
    for part in parts:
        if part in {"", ".", ".."}:
            raise ValueError("artifact path must not contain empty, '.' or '..' segments")
        if any(char in '<>:"|?*' or ord(char) < 32 for char in part):
            raise ValueError("artifact path contains characters unsafe on Windows")
        if part.endswith((" ", ".")):
            raise ValueError("artifact path segments must not end with a space or dot")
    return value


class ExportOptions(ContractModel):
    include_passive: bool = False
    include_bgp_prefixes: bool = False
    force_shared_cdn: bool = False
    policy: ExportPolicy = ExportPolicy.PROXY
    layout: ExportLayout = ExportLayout.SPLIT
    overlap: OverlapStrategy = OverlapStrategy.WARN

    @model_validator(mode="after")
    def _check_layout(self) -> ExportOptions:
        if self.layout == ExportLayout.COMBINED and self.policy != ExportPolicy.ALL:
            raise ValueError("combined layout requires policy=all")
        return self


class RuleItem(ContractModel):
    kind: RuleKind
    value: str
    sites: tuple[DomainName, ...] = Field(min_length=1)
    category: HostCategory
    origins: tuple[DomainName, ...] = Field(min_length=1)
    is_shared_cdn: bool = False
    cdn_provider: RuleId | None = None
    passive_only: bool = False
    action: SitePolicy | None = None

    @field_validator("value")
    @classmethod
    def _validate_value(cls, value: str, info: ValidationInfo) -> str:
        kind = info.data.get("kind")
        if not isinstance(kind, RuleKind):
            return value
        return _canonical_rule_value(kind, value)

    @field_validator("sites", "origins")
    @classmethod
    def _normalize_domains(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return sorted_unique(value)

    @model_validator(mode="after")
    def _check_cdn(self) -> RuleItem:
        if self.is_shared_cdn != (self.cdn_provider is not None):
            raise ValueError("is_shared_cdn must match presence of cdn_provider")
        return self

    @property
    def key(self) -> str:
        """Stable identity used for deduplication, snapshots and diffing."""
        return f"{self.kind.value}:{self.value}"


class ExportWarning(ContractModel):
    code: ExportWarningCode
    message: str = Field(min_length=1)
    severity: WarningSeverity = WarningSeverity.WARNING
    rule: str | None = Field(default=None, min_length=1)


class ExportBundle(ContractModel):
    mode: ExportMode
    options: ExportOptions
    sites: tuple[DomainName, ...] = Field(min_length=1)
    items: tuple[RuleItem, ...] = ()
    removed: tuple[RuleItem, ...] = ()
    excluded_shared_cdn: tuple[RuleItem, ...] = ()
    warnings: tuple[ExportWarning, ...] = ()
    previous_export_id: UUID | None = None
    generated_at: UtcDatetime

    @field_validator("sites")
    @classmethod
    def _normalize_sites(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return sorted_unique(value)

    @model_validator(mode="after")
    def _check_policy(self) -> ExportBundle:
        item_keys = _ensure_unique(self.items, "items")
        removed_keys = _ensure_unique(self.removed, "removed")
        excluded_keys = _ensure_unique(self.excluded_shared_cdn, "excluded_shared_cdn")

        sets = (set(item_keys), set(removed_keys), set(excluded_keys))
        if sets[0] & sets[1] or sets[0] & sets[2] or sets[1] & sets[2]:
            raise ValueError("items, removed and excluded_shared_cdn must be disjoint")

        if self.mode is ExportMode.ALL and self.removed:
            raise ValueError("removed rules are only valid in diff mode")

        if any(item.category is HostCategory.TRACKERS_ADS for item in self.items):
            raise ValueError("tracker/ads rules must never be present in export items")
        if any(not item.is_shared_cdn for item in self.excluded_shared_cdn):
            raise ValueError("excluded_shared_cdn entries must carry the shared CDN flag")
        if any(item.category is HostCategory.TRACKERS_ADS for item in self.excluded_shared_cdn):
            raise ValueError("excluded_shared_cdn cannot contain tracker rules")

        if not self.options.force_shared_cdn and any(item.is_shared_cdn for item in self.items):
            raise ValueError("shared CDN rules require force_shared_cdn")

        if not self.options.include_passive and any(item.passive_only for item in self.items):
            raise ValueError("passive-only rules require include_passive")

        current = (*self.items, *self.excluded_shared_cdn)
        if not self.options.include_bgp_prefixes and any(
            item.kind in _CIDR_KINDS for item in current
        ):
            raise ValueError("CIDR rules require include_bgp_prefixes")

        all_items = (*self.items, *self.removed)
        if self.options.policy == ExportPolicy.ALL:
            if any(item.action is None for item in all_items):
                raise ValueError("policy=all requires an action on every rule")
        else:
            concrete_policy = SitePolicy(self.options.policy.value)
            if any(
                item.action is not None and item.action != concrete_policy for item in all_items
            ):
                raise ValueError("rule action must match export policy")
        return self


class ExportArtifact(ContractModel):
    relative_name: str
    content: str

    @field_validator("relative_name")
    @classmethod
    def _validate_relative_name(cls, value: str) -> str:
        return _validate_artifact_path(value)


class DiffResult(ContractModel):
    added: tuple[RuleItem, ...] = ()
    removed: tuple[RuleItem, ...] = ()
    unchanged_count: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _check_diff(self) -> DiffResult:
        added_keys = _ensure_unique(self.added, "added")
        removed_keys = _ensure_unique(self.removed, "removed")
        if set(added_keys) & set(removed_keys):
            raise ValueError("added and removed must be disjoint")
        return self


class ExportManifest(ContractModel):
    """Persisted metadata of one successful export; the diff cursor points to it."""

    schema_version: int = Field(default=SCHEMA_VERSION, ge=1, le=SCHEMA_VERSION)
    export_id: UUID
    mode: ExportMode
    exporter: RuleId
    policy: SitePolicy = SitePolicy.PROXY
    sites: tuple[DomainName, ...] = Field(min_length=1)
    options: ExportOptions
    previous_export_id: UUID | None = None
    exported_at: UtcDatetime
    artifacts: tuple[str, ...] = ()
    removed_artifact: str | None = None
    item_count: int = Field(ge=0)
    removed_count: int = Field(ge=0)

    @field_validator("sites")
    @classmethod
    def _normalize_sites(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return sorted_unique(value)

    @field_validator("artifacts")
    @classmethod
    def _validate_artifacts(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        validated = tuple(_validate_artifact_path(item) for item in value)
        if len(set(validated)) != len(validated):
            raise ValueError("artifacts must not contain duplicate paths")
        return validated

    @field_validator("removed_artifact")
    @classmethod
    def _validate_removed_artifact(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_artifact_path(value)

    @model_validator(mode="after")
    def _check_policy(self) -> ExportManifest:
        if self.options.policy not in (
            ExportPolicy.ALL,
            ExportPolicy(self.policy.value),
        ):
            raise ValueError("manifest options policy must match its concrete policy")
        return self

    @property
    def cursor_key(self) -> tuple[str, str, tuple[str, ...]]:
        """Diff cursor identity by exporter, concrete policy and sorted site set."""
        return (self.exporter, self.policy.value, self.sites)
