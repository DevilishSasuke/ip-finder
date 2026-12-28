"""Library scenarios: add, remove and list sites."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from platformdirs import user_data_path

from ip_finder.config import AppConfig
from ip_finder.contracts import ExportDisposition, RulesBundle, ScanResult, SitePolicy
from ip_finder.core import (
    HostCollapser,
    NormalizationError,
    normalize_domain_name,
    normalize_site_url,
)
from ip_finder.services.database import open_database
from ip_finder.services.errors import (
    DatabaseError,
    InvalidSiteError,
    RulesetFailure,
    SiteAlreadyExistsError,
    SiteDoesNotExistError,
)
from ip_finder.services.rulesets import RulesetError, load_rulesets, open_host_collapser
from ip_finder.storage import (
    Database,
    DuplicateSiteError,
    ScanRepository,
    SiteEntry,
    SiteNotFoundError,
    SiteRepository,
    StorageError,
)


def default_database_path() -> Path:
    """Return the per-user default SQLite database path."""
    return Path(user_data_path("ip-finder", appauthor=False)) / "ip-finder.db"


def _utc_now() -> datetime:
    return datetime.now(UTC)


@contextmanager
def collapser_context(
    *,
    config: AppConfig,
    rules: RulesBundle | None = None,
    collapser: HostCollapser | None = None,
) -> Iterator[HostCollapser]:
    """Yield an injected collapser or build one from bundled rules/PSL."""
    if collapser is not None:
        yield collapser
        return
    resolved_rules = rules
    if resolved_rules is None:
        try:
            resolved_rules = load_rulesets(config.rulesets_dir)
        except RulesetError as exc:
            raise RulesetFailure(str(exc)) from exc
    try:
        with open_host_collapser(resolved_rules) as built:
            yield built
    except RulesetError as exc:
        raise RulesetFailure(str(exc)) from exc


def normalize_site_target(url: str, collapser: HostCollapser) -> tuple[str, str]:
    """Validate/normalize a site URL and derive its canonical site key."""
    try:
        normalized_url = normalize_site_url(url)
        hostname = urlsplit(normalized_url).hostname
        if hostname is None:
            raise NormalizationError("site URL must contain a hostname")
        normalized_host = normalize_domain_name(hostname)
        site_key = collapser.collapse(normalized_host)
    except (NormalizationError, ValueError) as exc:
        raise InvalidSiteError(f"Invalid site URL: {exc}") from exc
    return site_key, normalized_url


def normalize_site_key(raw_site_key: str, collapser: HostCollapser) -> str:
    """Validate and collapse a site key/domain argument."""
    try:
        domain = normalize_domain_name(raw_site_key)
        return collapser.collapse(domain)
    except (NormalizationError, ValueError) as exc:
        raise InvalidSiteError(f"Invalid site key: {exc}") from exc


@dataclass(frozen=True, slots=True)
class SiteSummary:
    """Library site plus current effective state and latest scan metadata."""

    site: SiteEntry
    current_scan: ScanResult | None
    latest_scan: ScanResult | None

    @property
    def included_host_count(self) -> int:
        if self.current_scan is None:
            return 0
        return sum(
            1 for host in self.current_scan.hosts if host.disposition is ExportDisposition.INCLUDED
        )

    @property
    def public_ip_count(self) -> int:
        if self.current_scan is None:
            return 0
        addresses = {
            ip.address
            for host in self.current_scan.hosts
            if host.disposition is ExportDisposition.INCLUDED
            for ip in host.ips
            if ip.is_public
        }
        return len(addresses)

    @property
    def warning_count(self) -> int:
        if self.current_scan is None:
            return 0
        return len(self.current_scan.warnings)


class LibraryService:
    """Application service for persistent library management."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        config: AppConfig | None = None,
        rules: RulesBundle | None = None,
        now: Callable[[], datetime] | None = None,
        collapser: HostCollapser | None = None,
    ) -> None:
        self._db_path = db_path
        self._config = AppConfig() if config is None else config
        self._rules = rules
        self._now = _utc_now if now is None else now
        self._collapser = collapser
        self._database: Database | None = None

    def __enter__(self) -> LibraryService:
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

    def add_site(self, url: str, *, policy: SitePolicy = SitePolicy.PROXY) -> SiteEntry:
        with collapser_context(
            collapser=self._collapser,
            config=self._config,
            rules=self._rules,
        ) as collapser:
            site_key, normalized_url = normalize_site_target(url, collapser)
        database = self._db()
        try:
            return SiteRepository(database).add(
                site_key,
                normalized_url,
                policy=policy,
                now=self._now(),
            )
        except DuplicateSiteError as exc:
            raise SiteAlreadyExistsError(f"Site already exists: {site_key}") from exc
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc

    def set_policy(self, site_key: str, policy: SitePolicy) -> SiteEntry:
        with collapser_context(
            collapser=self._collapser,
            config=self._config,
            rules=self._rules,
        ) as collapser:
            canonical = normalize_site_key(site_key, collapser)
        database = self._db()
        try:
            return SiteRepository(database).set_policy(canonical, policy, now=self._now())
        except SiteNotFoundError as exc:
            raise SiteDoesNotExistError(f"Site not found: {canonical}") from exc
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc

    def remove_site(self, site_key: str) -> str:
        with collapser_context(
            collapser=self._collapser,
            config=self._config,
            rules=self._rules,
        ) as collapser:
            canonical = normalize_site_key(site_key, collapser)
        database = self._db()
        try:
            removed = SiteRepository(database).remove(canonical)
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc
        if not removed:
            raise SiteDoesNotExistError(f"Site not found: {canonical}")
        return canonical

    def list_sites(self, *, policy: SitePolicy | None = None) -> tuple[SiteSummary, ...]:
        database = self._db()
        try:
            sites = SiteRepository(database).list_sites(policy=policy)
            scans = ScanRepository(database)
            summaries: list[SiteSummary] = []
            for site in sites:
                current = scans.get_current(site.site_key)
                latest = scans.latest_history(site.site_key)
                summaries.append(
                    SiteSummary(
                        site=site,
                        current_scan=current,
                        latest_scan=latest,
                    )
                )
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc
        return tuple(summaries)
