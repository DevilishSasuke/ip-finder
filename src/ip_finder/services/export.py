"""Export scenario: build effective rules, resolve overlaps, render and persist."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from uuid import UUID, uuid4

from pydantic import BaseModel, ValidationError

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    ExportArtifact,
    ExportBundle,
    ExportDisposition,
    ExportLayout,
    ExportManifest,
    ExportMode,
    ExportOptions,
    ExportPolicy,
    ExportWarning,
    ExportWarningCode,
    HostCategory,
    HostRecord,
    IpRecord,
    IpScope,
    OverlapStrategy,
    RuleItem,
    RuleKind,
    ScanResult,
    SitePolicy,
)
from ip_finder.core import HostCollapser, select_exportable_hosts
from ip_finder.exporters import (
    Exporter,
    ExporterError,
    ExportRenderResult,
    UnknownExporterError,
    get_exporter,
)
from ip_finder.services.atomic import AtomicWriteError, atomic_write_many
from ip_finder.services.database import open_database
from ip_finder.services.errors import (
    DatabaseError,
    ExportError,
    ExportValidationError,
    SiteDoesNotExistError,
)
from ip_finder.services.library import collapser_context, normalize_site_key
from ip_finder.storage import (
    Database,
    ExportRepository,
    ScanRepository,
    SiteEntry,
    SiteRepository,
    StorageError,
    diff_rule_snapshots,
)

_CATEGORY_PRIORITY: dict[HostCategory, int] = {
    HostCategory.CORE: 0,
    HostCategory.AUTH_CAPTCHA: 1,
    HostCategory.MEDIA_CDN: 2,
    HostCategory.THIRD_PARTY: 3,
    HostCategory.TRACKERS_ADS: 4,
}


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class _PolicyBuild:
    policy: SitePolicy
    items: tuple[RuleItem, ...]
    excluded: tuple[RuleItem, ...]
    warnings: tuple[ExportWarning, ...]


@dataclass(frozen=True, slots=True)
class _PolicyDiff:
    policy: SitePolicy
    build: _PolicyBuild
    payload: tuple[RuleItem, ...]
    removed: tuple[RuleItem, ...]
    previous_export_id: UUID | None
    first_diff: bool
    previous_items: tuple[RuleItem, ...] = ()


@dataclass(frozen=True, slots=True)
class ExportedPolicy:
    """Rendered payload and manifest for one concrete policy."""

    policy: SitePolicy
    manifest: ExportManifest
    artifacts: tuple[ExportArtifact, ...]
    removed_artifact: ExportArtifact | None


@dataclass(frozen=True, slots=True)
class ExportResult:
    """Result of one successful export, including rendered warnings and removals."""

    exporter: str
    output_dir: Path
    mode: ExportMode
    options: ExportOptions
    bundles: tuple[ExportBundle, ...]
    policies: tuple[ExportedPolicy, ...]
    written_paths: tuple[Path, ...]
    removed: tuple[RuleItem, ...]
    warnings: tuple[ExportWarning, ...]


@dataclass(frozen=True, slots=True)
class ExportPreview:
    """Read-only in-memory export artifacts and stable source-state fingerprint."""

    artifacts: tuple[ExportArtifact, ...]
    warnings: tuple[ExportWarning, ...]
    removed: tuple[RuleItem, ...]
    fingerprint: str


@dataclass(frozen=True, slots=True)
class _PlannedPolicy:
    policy: SitePolicy
    artifacts: tuple[ExportArtifact, ...]
    removed_artifact: ExportArtifact | None
    effective_items: tuple[RuleItem, ...]
    previous_export_id: UUID | None
    item_count: int
    removed_count: int


@dataclass(frozen=True, slots=True)
class _ExportPlan:
    exporter: str
    mode: ExportMode
    options: ExportOptions
    sites: tuple[str, ...]
    bundles: tuple[ExportBundle, ...]
    policies: tuple[_PlannedPolicy, ...]
    artifacts: tuple[ExportArtifact, ...]
    removed: tuple[RuleItem, ...]
    warnings: tuple[ExportWarning, ...]
    fingerprint: str
    generated_at: datetime


def _merge_warnings(*groups: Iterable[ExportWarning]) -> tuple[ExportWarning, ...]:
    unique: dict[tuple[str, str, str, str], ExportWarning] = {}
    for group in groups:
        for warning in group:
            key = (
                warning.code.value,
                warning.message,
                warning.severity.value,
                warning.rule or "",
            )
            unique[key] = warning
    return tuple(
        sorted(
            unique.values(),
            key=lambda warning: (
                warning.code.value,
                warning.rule or "",
                warning.message,
            ),
        )
    )


def _choose_category(current: HostCategory, incoming: HostCategory) -> HostCategory:
    current_key = (_CATEGORY_PRIORITY[current], current.value)
    incoming_key = (_CATEGORY_PRIORITY[incoming], incoming.value)
    return current if current_key <= incoming_key else incoming


def _merge_rule_item(existing: RuleItem, incoming: RuleItem) -> RuleItem:
    cdn_provider = existing.cdn_provider or incoming.cdn_provider
    return RuleItem(
        kind=existing.kind,
        value=existing.value,
        sites=existing.sites + incoming.sites,
        category=_choose_category(existing.category, incoming.category),
        origins=existing.origins + incoming.origins,
        is_shared_cdn=cdn_provider is not None,
        cdn_provider=cdn_provider,
        passive_only=existing.passive_only and incoming.passive_only,
        action=existing.action if existing.action is not None else incoming.action,
    )


def _merge_rule_maps(
    target: dict[str, RuleItem],
    items: Iterable[RuleItem],
) -> None:
    for item in items:
        existing = target.get(item.key)
        target[item.key] = item if existing is None else _merge_rule_item(existing, item)


def _sorted_items(items: Iterable[RuleItem]) -> tuple[RuleItem, ...]:
    return tuple(sorted(items, key=lambda item: item.key))


def _ip_host_rule(
    ip: IpRecord,
    host: HostRecord,
    *,
    site_key: str,
    policy: SitePolicy,
    passive_only: bool,
) -> RuleItem:
    kind = RuleKind.IPV4_HOST if ip.version == 4 else RuleKind.IPV6_HOST
    provider = ip.cdn.provider_id if ip.cdn is not None else None
    return RuleItem(
        kind=kind,
        value=ip.address,
        sites=(site_key,),
        category=host.category,
        origins=(host.hostname,),
        is_shared_cdn=ip.is_shared_cdn,
        cdn_provider=provider,
        passive_only=passive_only,
        action=policy,
    )


def _ip_cidr_rule(
    ip: IpRecord,
    prefix: str,
    host: HostRecord,
    *,
    site_key: str,
    policy: SitePolicy,
    passive_only: bool,
) -> RuleItem:
    kind = RuleKind.IPV4_CIDR if ip.version == 4 else RuleKind.IPV6_CIDR
    provider = ip.cdn.provider_id if ip.cdn is not None else None
    return RuleItem(
        kind=kind,
        value=prefix,
        sites=(site_key,),
        category=host.category,
        origins=(host.hostname,),
        is_shared_cdn=ip.is_shared_cdn,
        cdn_provider=provider,
        passive_only=passive_only,
        action=policy,
    )


def _domain_rule(
    host: HostRecord,
    *,
    site_key: str,
    policy: SitePolicy,
    passive_only: bool,
) -> RuleItem:
    return RuleItem(
        kind=RuleKind.DOMAIN_SUFFIX,
        value=host.canonical_key,
        sites=(site_key,),
        category=host.category,
        origins=(host.hostname,),
        passive_only=passive_only,
        action=policy,
    )


def _build_policy_effective(
    entries: Iterable[SiteEntry],
    scans: dict[str, ScanResult | None],
    options: ExportOptions,
    policy: SitePolicy,
) -> _PolicyBuild:
    items: dict[str, RuleItem] = {}
    excluded: dict[str, RuleItem] = {}
    warnings: list[ExportWarning] = []
    tracker_count = 0
    passive_omitted = 0
    bgp_omitted: set[str] = set()

    for entry in sorted(entries, key=lambda item: item.site_key):
        scan = scans.get(entry.site_key)
        if scan is None:
            continue
        for host in scan.hosts:
            if host.category is HostCategory.TRACKERS_ADS:
                tracker_count += 1
            elif (
                host.disposition is ExportDisposition.PASSIVE_CANDIDATE
                and not options.include_passive
            ):
                passive_omitted += 1

        selected_hosts = select_exportable_hosts(
            scan,
            include_passive=options.include_passive,
        )
        for host in selected_hosts:
            passive_only = host.disposition is ExportDisposition.PASSIVE_CANDIDATE
            _merge_rule_maps(
                items,
                (
                    _domain_rule(
                        host,
                        site_key=scan.site_key,
                        policy=policy,
                        passive_only=passive_only,
                    ),
                ),
            )
            for ip in host.ips:
                if not ip.is_public or ip.scope is not IpScope.PUBLIC:
                    continue
                host_rule = _ip_host_rule(
                    ip,
                    host,
                    site_key=scan.site_key,
                    policy=policy,
                    passive_only=passive_only,
                )
                if ip.is_shared_cdn and not options.force_shared_cdn:
                    _merge_rule_maps(excluded, (host_rule,))
                    warnings.append(
                        ExportWarning(
                            code=ExportWarningCode.SHARED_CDN_EXCLUDED,
                            message=(f"Shared CDN rule {host_rule.key} was excluded by default"),
                            rule=host_rule.key,
                        )
                    )
                else:
                    _merge_rule_maps(items, (host_rule,))

                if ip.bgp_prefix:
                    if not options.include_bgp_prefixes:
                        bgp_omitted.add(ip.bgp_prefix)
                    else:
                        cidr_rule = _ip_cidr_rule(
                            ip,
                            ip.bgp_prefix,
                            host,
                            site_key=scan.site_key,
                            policy=policy,
                            passive_only=passive_only,
                        )
                        if ip.is_shared_cdn and not options.force_shared_cdn:
                            _merge_rule_maps(excluded, (cidr_rule,))
                            warnings.append(
                                ExportWarning(
                                    code=ExportWarningCode.SHARED_CDN_EXCLUDED,
                                    message=(
                                        f"Shared CDN rule {cidr_rule.key} was excluded by default"
                                    ),
                                    rule=cidr_rule.key,
                                )
                            )
                        else:
                            _merge_rule_maps(items, (cidr_rule,))

    if tracker_count:
        warnings.append(
            ExportWarning(
                code=ExportWarningCode.TRACKERS_OMITTED,
                message=f"{tracker_count} tracker/ad host(s) were omitted from export",
            )
        )
    if passive_omitted:
        warnings.append(
            ExportWarning(
                code=ExportWarningCode.PASSIVE_CANDIDATES_OMITTED,
                message=(
                    f"{passive_omitted} passive-only candidate(s) were omitted; "
                    "use --include-passive to include them"
                ),
            )
        )
    if bgp_omitted:
        warnings.append(
            ExportWarning(
                code=ExportWarningCode.BGP_PREFIXES_OMITTED,
                message=(
                    f"{len(bgp_omitted)} BGP prefix(es) were omitted; "
                    "use --include-bgp-prefixes to include them"
                ),
            )
        )
    if options.force_shared_cdn:
        for item in items.values():
            if item.is_shared_cdn:
                warnings.append(
                    ExportWarning(
                        code=ExportWarningCode.SHARED_CDN_FORCED,
                        message=f"Shared CDN rule {item.key} was included by --force-shared-cdn",
                        rule=item.key,
                    )
                )
    return _PolicyBuild(
        policy=policy,
        items=_sorted_items(items.values()),
        excluded=_sorted_items(excluded.values()),
        warnings=_merge_warnings(warnings),
    )


def _domain_intersects(first: RuleItem, second: RuleItem) -> bool:
    first_domain = first.kind in {RuleKind.DOMAIN, RuleKind.DOMAIN_SUFFIX}
    second_domain = second.kind in {RuleKind.DOMAIN, RuleKind.DOMAIN_SUFFIX}
    if not (first_domain and second_domain):
        return False
    if first.kind is RuleKind.DOMAIN and second.kind is RuleKind.DOMAIN:
        return first.value == second.value
    if first.kind is RuleKind.DOMAIN_SUFFIX and second.kind is RuleKind.DOMAIN_SUFFIX:
        return (
            first.value == second.value
            or first.value.endswith(f".{second.value}")
            or second.value.endswith(f".{first.value}")
        )
    if first.kind is RuleKind.DOMAIN_SUFFIX:
        return second.value == first.value or second.value.endswith(f".{first.value}")
    return first.value == second.value or first.value.endswith(f".{second.value}")


def _rule_network(item: RuleItem) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if item.kind is RuleKind.IPV4_HOST:
        return ipaddress.IPv4Network(f"{item.value}/32")
    if item.kind is RuleKind.IPV6_HOST:
        return ipaddress.IPv6Network(f"{item.value}/128")
    if item.kind is RuleKind.IPV4_CIDR:
        return ipaddress.IPv4Network(item.value)
    if item.kind is RuleKind.IPV6_CIDR:
        return ipaddress.IPv6Network(item.value)
    return None


def _rules_overlap(first: RuleItem, second: RuleItem) -> bool:
    if first.kind in {RuleKind.DOMAIN, RuleKind.DOMAIN_SUFFIX} or second.kind in {
        RuleKind.DOMAIN,
        RuleKind.DOMAIN_SUFFIX,
    }:
        return _domain_intersects(first, second)
    first_network = _rule_network(first)
    second_network = _rule_network(second)
    if first_network is None or second_network is None:
        return False
    if first_network.version != second_network.version:
        return False
    return first_network.overlaps(second_network)


def _resolve_overlaps(
    proxy_items: tuple[RuleItem, ...],
    direct_items: tuple[RuleItem, ...],
    *,
    strategy: OverlapStrategy,
    combined: bool,
) -> tuple[
    tuple[RuleItem, ...],
    tuple[RuleItem, ...],
    tuple[ExportWarning, ...],
]:
    pairs: list[tuple[RuleItem, RuleItem]] = []
    for proxy_item in proxy_items:
        for direct_item in direct_items:
            if _rules_overlap(proxy_item, direct_item):
                pairs.append((proxy_item, direct_item))
    if not pairs:
        return proxy_items, direct_items, ()

    overlap_warnings = tuple(
        ExportWarning(
            code=ExportWarningCode.POLICY_OVERLAP,
            message=(f"Proxy rule {proxy_item.key} overlaps direct rule {direct_item.key}"),
            rule=proxy_item.key,
        )
        for proxy_item, direct_item in pairs
    )
    if strategy is OverlapStrategy.WARN:
        if combined:
            raise ExportValidationError(
                "Combined layout with conflicting proxy/direct rules requires "
                "--overlap prefer-direct or prefer-proxy"
            )
        return proxy_items, direct_items, overlap_warnings

    if strategy is OverlapStrategy.PREFER_DIRECT:
        suppressed = {proxy_item.key: proxy_item for proxy_item, _ in pairs}
        resolved_warnings = tuple(
            ExportWarning(
                code=ExportWarningCode.POLICY_OVERLAP_RESOLVED,
                message=(f"Suppressed proxy rule {item.key} in favor of overlapping direct rules"),
                rule=item.key,
            )
            for item in sorted(suppressed.values(), key=lambda rule: rule.key)
        )
        kept_proxy = tuple(item for item in proxy_items if item.key not in suppressed)
        return (
            kept_proxy,
            direct_items,
            _merge_warnings(overlap_warnings, resolved_warnings),
        )

    suppressed_direct = {direct_item.key: direct_item for _, direct_item in pairs}
    resolved_warnings = tuple(
        ExportWarning(
            code=ExportWarningCode.POLICY_OVERLAP_RESOLVED,
            message=(f"Suppressed direct rule {item.key} in favor of overlapping proxy rules"),
            rule=item.key,
        )
        for item in sorted(suppressed_direct.values(), key=lambda rule: rule.key)
    )
    kept_direct = tuple(item for item in direct_items if item.key not in suppressed_direct)
    return (
        proxy_items,
        kept_direct,
        _merge_warnings(overlap_warnings, resolved_warnings),
    )


def _compute_payload(
    repository: ExportRepository,
    exporter: str,
    cursor_sites: tuple[str, ...],
    policy: SitePolicy,
    build: _PolicyBuild,
    mode: ExportMode,
) -> _PolicyDiff:
    previous_id = repository.get_cursor(exporter, cursor_sites, policy=policy)
    if mode is ExportMode.ALL:
        return _PolicyDiff(
            policy=policy,
            build=build,
            payload=build.items,
            removed=(),
            previous_export_id=previous_id,
            first_diff=False,
        )
    if previous_id is None:
        return _PolicyDiff(
            policy=policy,
            build=build,
            payload=build.items,
            removed=(),
            previous_export_id=None,
            first_diff=True,
        )
    previous_items = repository.get_rule_snapshot(previous_id)
    result = diff_rule_snapshots(previous_items, build.items)
    return _PolicyDiff(
        policy=policy,
        build=build,
        payload=result.added,
        removed=result.removed,
        previous_export_id=previous_id,
        first_diff=False,
        previous_items=previous_items,
    )


def _filter_excluded(
    excluded: Iterable[RuleItem],
    *blocked_groups: Iterable[RuleItem],
) -> tuple[RuleItem, ...]:
    blocked = {item.key for group in blocked_groups for item in group}
    unique: dict[str, RuleItem] = {}
    for item in excluded:
        if item.key not in blocked and item.key not in unique:
            unique[item.key] = item
    return _sorted_items(unique.values())


def _with_policy_suffix(relative_name: str, policy: SitePolicy) -> str:
    path = PurePosixPath(relative_name)
    if path.suffix:
        return str(path.with_name(f"{path.stem}.{policy.value}{path.suffix}"))
    return f"{relative_name}.{policy.value}"


def _first_diff_warning(policies: Iterable[SitePolicy]) -> ExportWarning | None:
    labels = ", ".join(policy.value for policy in policies)
    if not labels:
        return None
    return ExportWarning(
        code=ExportWarningCode.FIRST_DIFF_EXPORT,
        message=f"First diff export for {labels}; all current rules are included",
    )


def _removed_warning(items: tuple[RuleItem, ...]) -> ExportWarning | None:
    if not items:
        return None
    return ExportWarning(
        code=ExportWarningCode.REMOVED_RULES_PRESENT,
        message=f"{len(items)} rule(s) were removed since the previous export",
    )


def _empty_warning(items: tuple[RuleItem, ...]) -> ExportWarning | None:
    if items:
        return None
    return ExportWarning(
        code=ExportWarningCode.EMPTY_EXPORT,
        message="Effective export rule set is empty",
    )


def _removed_sidecar(
    primary_artifact: ExportArtifact,
    removed: tuple[RuleItem, ...],
) -> ExportArtifact | None:
    if not removed:
        return None
    content = "".join(f"{item.key}\n" for item in sorted(removed, key=lambda item: item.key))
    return ExportArtifact(
        relative_name=f"{primary_artifact.relative_name}.removed.txt",
        content=content,
    )


def _stable_json(data: object) -> str:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _model_json(model: BaseModel) -> object:
    return model.model_dump(mode="json")


def _bundle_fingerprint_payload(bundle: ExportBundle) -> dict[str, object]:
    data = bundle.model_dump(mode="json")
    data.pop("generated_at", None)
    return data


def _plan_fingerprint(
    *,
    exporter: str,
    mode: ExportMode,
    options: ExportOptions,
    proxy_group: str,
    policy_entries: dict[SitePolicy, tuple[SiteEntry, ...]],
    concrete_policies: tuple[SitePolicy, ...],
    cursor_sites: tuple[str, ...],
    scans: dict[str, ScanResult | None],
    diffs: dict[SitePolicy, _PolicyDiff],
    bundles: tuple[ExportBundle, ...],
    artifacts: tuple[ExportArtifact, ...],
    removed: tuple[RuleItem, ...],
    warnings: tuple[ExportWarning, ...],
) -> str:
    used_site_keys = sorted(
        {
            entry.site_key
            for concrete in concrete_policies
            for entry in policy_entries.get(concrete, ())
        }
    )
    scan_rows: list[dict[str, object]] = []
    for key in used_site_keys:
        scan = scans.get(key)
        scan_rows.append({"site_key": key, "scan": None if scan is None else _model_json(scan)})
    payload: dict[str, object] = {
        "version": 1,
        "exporter": exporter,
        "mode": mode.value,
        "options": _model_json(options),
        "proxy_group": proxy_group,
        "policies": [
            {
                "policy": concrete.value,
                "sites": [entry.site_key for entry in policy_entries.get(concrete, ())],
                "previous_export_id": (
                    None
                    if diffs[concrete].previous_export_id is None
                    else str(diffs[concrete].previous_export_id)
                ),
                "previous_items": [_model_json(item) for item in diffs[concrete].previous_items],
            }
            for concrete in concrete_policies
        ],
        "cursor_sites": list(cursor_sites),
        "scans": scan_rows,
        "bundles": [_bundle_fingerprint_payload(bundle) for bundle in bundles],
        "artifacts": [
            {"relative_name": artifact.relative_name, "content": artifact.content}
            for artifact in artifacts
        ],
        "removed": [_model_json(item) for item in removed],
        "warnings": [_model_json(warning) for warning in warnings],
    }
    return hashlib.sha256(_stable_json(payload).encode("utf-8")).hexdigest()


def _flatten_planned_artifacts(
    policies: Iterable[_PlannedPolicy],
) -> tuple[ExportArtifact, ...]:
    flattened: list[ExportArtifact] = []
    seen: dict[str, ExportArtifact] = {}
    for planned in policies:
        artifacts = list(planned.artifacts)
        if planned.removed_artifact is not None:
            artifacts.append(planned.removed_artifact)
        for artifact in artifacts:
            existing = seen.get(artifact.relative_name)
            if existing is not None:
                if existing.content != artifact.content:
                    raise ExportError(f"Duplicate export artifact path: {artifact.relative_name}")
                continue
            seen[artifact.relative_name] = artifact
            flattened.append(artifact)
    return tuple(flattened)


class ExportService:
    """Build ExportBundles, render files, diff snapshots and advance cursors."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        config: AppConfig | None = None,
        now: Callable[[], datetime] | None = None,
        collapser: HostCollapser | None = None,
    ) -> None:
        self._db_path = db_path
        self._config = AppConfig() if config is None else config
        self._now = _utc_now if now is None else now
        self._collapser = collapser
        self._database: Database | None = None

    def __enter__(self) -> ExportService:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        if self._database is not None:
            database = self._database
            self._database = None
            try:
                database.close()
            except StorageError as exc:
                raise DatabaseError(str(exc)) from exc

    def _db(self) -> Database:
        if self._database is None:
            self._database = open_database(self._db_path)
        return self._database

    def _read_db(self) -> Database | None:
        """Return a database handle for previews without creating a missing file."""
        if self._database is not None:
            return self._database
        if str(self._db_path) != ":memory:" and not Path(self._db_path).exists():
            return None
        return self._db()

    def _normalize_requested_sites(self, sites: Iterable[str]) -> tuple[str, ...]:
        requested = tuple(sites)
        if not requested:
            return ()
        with collapser_context(
            config=self._config,
            collapser=self._collapser,
        ) as collapser:
            normalized = {normalize_site_key(raw, collapser) for raw in requested}
        return tuple(sorted(normalized))

    def _build_options(
        self,
        *,
        mode: ExportMode,
        policy: ExportPolicy,
        layout: ExportLayout,
        overlap: OverlapStrategy,
        include_passive: bool,
        include_bgp_prefixes: bool,
        force_shared_cdn: bool,
    ) -> ExportOptions:
        del mode
        try:
            return ExportOptions(
                include_passive=include_passive,
                include_bgp_prefixes=include_bgp_prefixes,
                force_shared_cdn=force_shared_cdn,
                policy=policy,
                layout=layout,
                overlap=overlap,
            )
        except ValidationError as exc:
            raise ExportValidationError(f"Invalid export options: {exc}") from exc

    def preview_export(
        self,
        *,
        exporter: str = "clash",
        mode: ExportMode = ExportMode.ALL,
        policy: ExportPolicy = ExportPolicy.PROXY,
        layout: ExportLayout = ExportLayout.SPLIT,
        overlap: OverlapStrategy = OverlapStrategy.WARN,
        include_passive: bool = False,
        include_bgp_prefixes: bool = False,
        force_shared_cdn: bool = False,
        proxy_group: str | None = None,
        sites: Iterable[str] = (),
    ) -> ExportPreview:
        """Render an export preview without writing files or mutating the database."""
        plan = self._plan_export(
            exporter=exporter,
            mode=mode,
            policy=policy,
            layout=layout,
            overlap=overlap,
            include_passive=include_passive,
            include_bgp_prefixes=include_bgp_prefixes,
            force_shared_cdn=force_shared_cdn,
            proxy_group=proxy_group,
            sites=sites,
            create_database=False,
        )
        return ExportPreview(
            artifacts=plan.artifacts,
            warnings=plan.warnings,
            removed=plan.removed,
            fingerprint=plan.fingerprint,
        )

    def _plan_export(
        self,
        *,
        exporter: str,
        mode: ExportMode,
        policy: ExportPolicy,
        layout: ExportLayout,
        overlap: OverlapStrategy,
        include_passive: bool,
        include_bgp_prefixes: bool,
        force_shared_cdn: bool,
        proxy_group: str | None,
        sites: Iterable[str],
        create_database: bool,
    ) -> _ExportPlan:
        options = self._build_options(
            mode=mode,
            policy=policy,
            layout=layout,
            overlap=overlap,
            include_passive=include_passive,
            include_bgp_prefixes=include_bgp_prefixes,
            force_shared_cdn=force_shared_cdn,
        )
        try:
            renderer: Exporter = get_exporter(exporter)
        except UnknownExporterError as exc:
            raise ExportValidationError(str(exc)) from exc
        if options.layout is ExportLayout.COMBINED and not renderer.supports_combined:
            raise ExportValidationError(
                f"combined layout is not supported by {renderer.name} exporter"
            )
        resolved_group = (
            self._config.export.clash_proxy_group if proxy_group is None else proxy_group
        )

        requested_keys = self._normalize_requested_sites(sites)
        database = self._db() if create_database else self._read_db()
        if database is None:
            raise ExportError("No library sites selected for export")
        try:
            all_entries = {entry.site_key: entry for entry in SiteRepository(database).list_sites()}
            if requested_keys:
                missing = [key for key in requested_keys if key not in all_entries]
                if missing:
                    raise SiteDoesNotExistError(f"Site not found: {', '.join(missing)}")
                base_entries = tuple(all_entries[key] for key in requested_keys)
            else:
                base_entries = tuple(all_entries[key] for key in sorted(all_entries))
            if not base_entries:
                raise ExportError("No library sites selected for export")

            concrete_policies: tuple[SitePolicy, ...]
            if options.policy is ExportPolicy.ALL:
                concrete_policies = (SitePolicy.PROXY, SitePolicy.DIRECT)
                cursor_sites = tuple(sorted(entry.site_key for entry in base_entries))
                policy_entries: dict[SitePolicy, tuple[SiteEntry, ...]] = {
                    concrete: tuple(entry for entry in base_entries if entry.policy is concrete)
                    for concrete in concrete_policies
                }
            else:
                concrete = SitePolicy(options.policy.value)
                concrete_policies = (concrete,)
                matching = tuple(entry for entry in base_entries if entry.policy is concrete)
                if not matching:
                    raise ExportValidationError(f"No selected sites have policy {concrete.value}")
                cursor_sites = tuple(sorted(entry.site_key for entry in matching))
                policy_entries = {concrete: matching}

            scan_repository = ScanRepository(database)
            scans: dict[str, ScanResult | None] = {
                entry.site_key: scan_repository.get_current(entry.site_key)
                for entry in base_entries
            }
            builds: dict[SitePolicy, _PolicyBuild] = {
                concrete: _build_policy_effective(
                    policy_entries.get(concrete, ()),
                    scans,
                    options,
                    concrete,
                )
                for concrete in concrete_policies
            }
            overlap_warnings: tuple[ExportWarning, ...] = ()
            if options.policy is ExportPolicy.ALL:
                proxy_build = builds[SitePolicy.PROXY]
                direct_build = builds[SitePolicy.DIRECT]
                proxy_items, direct_items, overlap_warnings = _resolve_overlaps(
                    proxy_build.items,
                    direct_build.items,
                    strategy=options.overlap,
                    combined=options.layout is ExportLayout.COMBINED,
                )
                builds[SitePolicy.PROXY] = replace(proxy_build, items=proxy_items)
                builds[SitePolicy.DIRECT] = replace(direct_build, items=direct_items)

            repository = ExportRepository(database)
            diffs: dict[SitePolicy, _PolicyDiff] = {
                concrete: _compute_payload(
                    repository,
                    renderer.name,
                    cursor_sites,
                    concrete,
                    builds[concrete],
                    mode,
                )
                for concrete in concrete_policies
            }
            generated_at = self._now()
            bundles: tuple[ExportBundle, ...]
            policies_out: tuple[_PlannedPolicy, ...]
            final_warnings: tuple[ExportWarning, ...]

            if options.layout is ExportLayout.COMBINED:
                bundle, policies_out, final_warnings = self._assemble_combined(
                    renderer=renderer,
                    options=options,
                    mode=mode,
                    diffs=diffs,
                    cursor_sites=cursor_sites,
                    overlap_warnings=overlap_warnings,
                    proxy_group=resolved_group,
                    generated_at=generated_at,
                )
                bundles = (bundle,)
            else:
                bundles_list: list[ExportBundle] = []
                policies_list: list[_PlannedPolicy] = []
                for concrete in concrete_policies:
                    diff = diffs[concrete]
                    extra_warnings: list[ExportWarning] = []
                    if diff.first_diff:
                        first_warning = _first_diff_warning((concrete,))
                        if first_warning is not None:
                            extra_warnings.append(first_warning)
                    empty_warning = _empty_warning(diff.build.items)
                    if empty_warning is not None:
                        extra_warnings.append(empty_warning)
                    warnings = _merge_warnings(
                        diff.build.warnings,
                        overlap_warnings,
                        extra_warnings,
                    )
                    bundle = ExportBundle(
                        mode=mode,
                        options=options,
                        sites=cursor_sites,
                        items=diff.payload,
                        removed=diff.removed,
                        excluded_shared_cdn=_filter_excluded(
                            diff.build.excluded,
                            diff.payload,
                            diff.removed,
                        ),
                        warnings=warnings,
                        previous_export_id=diff.previous_export_id,
                        generated_at=generated_at,
                    )
                    rendered = self._render_bundle(renderer, bundle, proxy_group=resolved_group)
                    artifacts = rendered.artifacts
                    if options.policy is ExportPolicy.ALL:
                        artifacts = tuple(
                            ExportArtifact(
                                relative_name=_with_policy_suffix(artifact.relative_name, concrete),
                                content=artifact.content,
                            )
                            for artifact in artifacts
                        )
                    removed_warning = _removed_warning(bundle.removed)
                    final_bundle = bundle.model_copy(
                        update={
                            "warnings": _merge_warnings(
                                bundle.warnings,
                                rendered.warnings,
                                (removed_warning,) if removed_warning is not None else (),
                            )
                        }
                    )
                    sidecar = _removed_sidecar(artifacts[0], final_bundle.removed)
                    bundles_list.append(final_bundle)
                    policies_list.append(
                        _PlannedPolicy(
                            policy=concrete,
                            artifacts=artifacts,
                            removed_artifact=sidecar,
                            effective_items=diff.build.items,
                            previous_export_id=diff.previous_export_id,
                            item_count=len(final_bundle.items),
                            removed_count=len(final_bundle.removed),
                        )
                    )
                bundles = tuple(bundles_list)
                policies_out = tuple(policies_list)
                final_warnings = _merge_warnings(*(bundle.warnings for bundle in bundles))

            artifacts_out = _flatten_planned_artifacts(policies_out)
            removed_unique: dict[str, RuleItem] = {
                item.key: item for bundle in bundles for item in bundle.removed
            }
            removed_out = _sorted_items(removed_unique.values())
            fingerprint = _plan_fingerprint(
                exporter=renderer.name,
                mode=mode,
                options=options,
                proxy_group=resolved_group,
                policy_entries=policy_entries,
                concrete_policies=concrete_policies,
                cursor_sites=cursor_sites,
                scans=scans,
                diffs=diffs,
                bundles=bundles,
                artifacts=artifacts_out,
                removed=removed_out,
                warnings=final_warnings,
            )
            return _ExportPlan(
                exporter=renderer.name,
                mode=mode,
                options=options,
                sites=cursor_sites,
                bundles=bundles,
                policies=policies_out,
                artifacts=artifacts_out,
                removed=removed_out,
                warnings=final_warnings,
                fingerprint=fingerprint,
                generated_at=generated_at,
            )
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc

    def export(
        self,
        *,
        output_dir: str | Path,
        exporter: str = "clash",
        mode: ExportMode = ExportMode.ALL,
        policy: ExportPolicy = ExportPolicy.PROXY,
        layout: ExportLayout = ExportLayout.SPLIT,
        overlap: OverlapStrategy = OverlapStrategy.WARN,
        include_passive: bool = False,
        include_bgp_prefixes: bool = False,
        force_shared_cdn: bool = False,
        proxy_group: str | None = None,
        sites: Iterable[str] = (),
    ) -> ExportResult:
        plan = self._plan_export(
            exporter=exporter,
            mode=mode,
            policy=policy,
            layout=layout,
            overlap=overlap,
            include_passive=include_passive,
            include_bgp_prefixes=include_bgp_prefixes,
            force_shared_cdn=force_shared_cdn,
            proxy_group=proxy_group,
            sites=sites,
            create_database=True,
        )
        output_path = Path(output_dir)
        writes: dict[str | Path, bytes] = {}
        self._collect_write(writes, output_path, plan.artifacts, None)

        try:
            written = atomic_write_many(writes)
        except AtomicWriteError as exc:
            raise ExportError(str(exc)) from exc

        database = self._db()
        repository = ExportRepository(database)
        policies_out: list[ExportedPolicy] = []
        effective_snapshots: dict[UUID, tuple[RuleItem, ...]] = {}
        for planned in plan.policies:
            manifest = ExportManifest(
                export_id=uuid4(),
                mode=plan.mode,
                exporter=plan.exporter,
                policy=planned.policy,
                sites=plan.sites,
                options=plan.options,
                previous_export_id=planned.previous_export_id,
                exported_at=plan.generated_at,
                artifacts=tuple(artifact.relative_name for artifact in planned.artifacts),
                removed_artifact=(
                    None
                    if planned.removed_artifact is None
                    else planned.removed_artifact.relative_name
                ),
                item_count=planned.item_count,
                removed_count=planned.removed_count,
            )
            policies_out.append(
                ExportedPolicy(
                    policy=planned.policy,
                    manifest=manifest,
                    artifacts=planned.artifacts,
                    removed_artifact=planned.removed_artifact,
                )
            )
            effective_snapshots[manifest.export_id] = planned.effective_items

        try:
            with database.transaction():
                for exported in policies_out:
                    repository.save_manifest(exported.manifest)
                    repository.save_rule_snapshot(
                        exported.manifest.export_id,
                        effective_snapshots[exported.manifest.export_id],
                    )
                    repository.set_cursor(
                        plan.exporter,
                        exported.manifest.sites,
                        exported.manifest.export_id,
                        policy=exported.policy,
                        updated_at=plan.generated_at,
                    )
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc

        return ExportResult(
            exporter=plan.exporter,
            output_dir=output_path,
            mode=plan.mode,
            options=plan.options,
            bundles=plan.bundles,
            policies=tuple(policies_out),
            written_paths=written,
            removed=plan.removed,
            warnings=plan.warnings,
        )

    def _render_bundle(
        self,
        renderer: Exporter,
        bundle: ExportBundle,
        *,
        proxy_group: str,
    ) -> ExportRenderResult:
        try:
            return renderer.render(bundle, proxy_group=proxy_group)
        except ExporterError as exc:
            raise ExportValidationError(str(exc)) from exc

    def _collect_write(
        self,
        writes: dict[str | Path, bytes],
        output_path: Path,
        artifacts: Iterable[ExportArtifact],
        sidecar: ExportArtifact | None,
    ) -> None:
        all_artifacts = list(artifacts)
        if sidecar is not None:
            all_artifacts.append(sidecar)
        for artifact in all_artifacts:
            target = output_path / artifact.relative_name
            if target in writes:
                raise ExportError(f"Duplicate export artifact path: {target}")
            writes[target] = artifact.content.encode("utf-8")

    def _assemble_combined(
        self,
        *,
        renderer: Exporter,
        options: ExportOptions,
        mode: ExportMode,
        diffs: dict[SitePolicy, _PolicyDiff],
        cursor_sites: tuple[str, ...],
        overlap_warnings: tuple[ExportWarning, ...],
        proxy_group: str,
        generated_at: datetime,
    ) -> tuple[
        ExportBundle,
        tuple[_PlannedPolicy, ...],
        tuple[ExportWarning, ...],
    ]:
        proxy_diff = diffs[SitePolicy.PROXY]
        direct_diff = diffs[SitePolicy.DIRECT]
        payload_by_key: dict[str, RuleItem] = {}
        for diff in (proxy_diff, direct_diff):
            for item in diff.payload:
                if item.key in payload_by_key:
                    raise ExportValidationError(
                        f"Combined payload contains duplicate key {item.key}"
                    )
                payload_by_key[item.key] = item
        payload = _sorted_items(payload_by_key.values())
        removed_by_key: dict[str, RuleItem] = {}
        for diff in (proxy_diff, direct_diff):
            for item in diff.removed:
                removed_by_key.setdefault(item.key, item)
        combined_removed = tuple(
            item
            for item in _sorted_items(removed_by_key.values())
            if item.key not in payload_by_key
        )
        combined_effective = _sorted_items((*proxy_diff.build.items, *direct_diff.build.items))
        excluded_by_key: dict[str, RuleItem] = {}
        for diff in (proxy_diff, direct_diff):
            for item in diff.build.excluded:
                excluded_by_key.setdefault(item.key, item)
        excluded = _filter_excluded(
            excluded_by_key.values(),
            payload,
            combined_removed,
        )
        first_policies = [diff.policy for diff in (proxy_diff, direct_diff) if diff.first_diff]
        extra_warnings: list[ExportWarning] = []
        if first_policies:
            first_warning = _first_diff_warning(first_policies)
            if first_warning is not None:
                extra_warnings.append(first_warning)
        empty_warning = _empty_warning(combined_effective)
        if empty_warning is not None:
            extra_warnings.append(empty_warning)
        removed_warning = _removed_warning(combined_removed)
        if removed_warning is not None:
            extra_warnings.append(removed_warning)
        warnings = _merge_warnings(
            proxy_diff.build.warnings,
            direct_diff.build.warnings,
            overlap_warnings,
            extra_warnings,
        )
        previous_ids = {proxy_diff.previous_export_id, direct_diff.previous_export_id}
        previous = next(iter(previous_ids)) if len(previous_ids) == 1 else None
        bundle = ExportBundle(
            mode=mode,
            options=options,
            sites=cursor_sites,
            items=payload,
            removed=combined_removed,
            excluded_shared_cdn=excluded,
            warnings=warnings,
            previous_export_id=previous,
            generated_at=generated_at,
        )
        rendered = self._render_bundle(
            renderer,
            bundle,
            proxy_group=proxy_group,
        )
        final_bundle = bundle.model_copy(
            update={"warnings": _merge_warnings(bundle.warnings, rendered.warnings)}
        )
        sidecar = _removed_sidecar(
            rendered.artifacts[0],
            final_bundle.removed,
        )
        artifacts_tuple = rendered.artifacts
        policies = tuple(
            _PlannedPolicy(
                policy=diff.policy,
                artifacts=artifacts_tuple,
                removed_artifact=sidecar,
                effective_items=diff.build.items,
                previous_export_id=diff.previous_export_id,
                item_count=sum(1 for item in final_bundle.items if item.action is diff.policy),
                removed_count=sum(1 for item in final_bundle.removed if item.action is diff.policy),
            )
            for diff in (proxy_diff, direct_diff)
        )
        return final_bundle, policies, final_bundle.warnings
