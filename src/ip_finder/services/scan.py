"""Scan scenario: capture, enrich and persist a site snapshot."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path

import httpx

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    RulesBundle,
    ScanMode,
    ScanRequest,
    ScanResult,
)
from ip_finder.core import (
    AsnClient,
    BrowserSessionFactory,
    DnsResolver,
    EnrichmentOptions,
    HostCollapser,
    SystemLookup,
    capture_scan,
    enrich_scan_result,
)
from ip_finder.services.browser import with_browser_install_hint
from ip_finder.services.database import open_database
from ip_finder.services.errors import (
    DatabaseError,
    RulesetFailure,
    ScanError,
    SiteDoesNotExistError,
)
from ip_finder.services.library import collapser_context, normalize_site_key
from ip_finder.services.rulesets import RulesetError, load_rulesets
from ip_finder.storage import (
    Database,
    ScanRepository,
    SiteNotFoundError,
    SiteRepository,
    SqliteEnrichmentCache,
    StorageError,
)

CaptureCallable = Callable[..., ScanResult]
EnrichCallable = Callable[..., Awaitable[ScanResult]]


def _utc_now() -> datetime:
    return datetime.now(UTC)


def enrichment_options_from_config(config: AppConfig) -> EnrichmentOptions:
    """Translate validated application config into core enrichment options."""
    return EnrichmentOptions(
        doh_endpoints=config.dns.doh_endpoints,
        ripestat_url=config.asn.ripestat_url,
        dns_timeout_s=config.dns.timeout_s,
        asn_timeout_s=config.asn.timeout_s,
        system_fallback=config.dns.system_fallback,
        proxy_configured=config.proxy is not None,
        success_ttl_days=config.asn.success_ttl_days,
        error_ttl_hours=config.asn.error_ttl_hours,
        enrich_passive=False,
    )


class ScanService:
    """Runs one scan for an existing site and stores its immutable snapshot."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        config: AppConfig,
        rules: RulesBundle | None = None,
        now: Callable[[], datetime] | None = None,
        collapser: HostCollapser | None = None,
    ) -> None:
        self._db_path = db_path
        self._config = config
        self._rules = rules
        self._now = _utc_now if now is None else now
        self._collapser = collapser
        self._database: Database | None = None

    def __enter__(self) -> ScanService:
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

    def _load_rules(self) -> RulesBundle:
        if self._rules is not None:
            return self._rules
        try:
            loaded = load_rulesets(self._config.rulesets_dir)
        except RulesetError as exc:
            raise RulesetFailure(str(exc)) from exc
        self._rules = loaded
        return loaded

    def _mark_error(self, database: Database, site_key: str, exc: Exception) -> None:
        message = str(exc).strip() or type(exc).__name__
        try:
            with database.transaction():
                SiteRepository(database).mark_scan_error(
                    site_key,
                    message,
                    now=self._now(),
                )
        except Exception:
            # A secondary status write failure must not hide the scan error.
            pass

    async def scan_site(
        self,
        site_key: str,
        *,
        mode: ScanMode = ScanMode.HEADLESS,
        profile_dir: str | None = None,
        capture_fn: CaptureCallable | None = None,
        enrich_fn: EnrichCallable | None = None,
        session_factory: BrowserSessionFactory | None = None,
        dns_resolver: DnsResolver | None = None,
        asn_resolver: AsnClient | None = None,
        http_client: httpx.AsyncClient | None = None,
        system_lookup: SystemLookup | None = None,
        enrichment_options: EnrichmentOptions | None = None,
    ) -> ScanResult:
        database = self._db()
        rules = self._load_rules()
        capture_impl = capture_scan if capture_fn is None else capture_fn
        enrich_impl = enrich_scan_result if enrich_fn is None else enrich_fn
        options = (
            enrichment_options_from_config(self._config)
            if enrichment_options is None
            else enrichment_options
        )

        try:
            with collapser_context(
                config=self._config,
                rules=rules,
                collapser=self._collapser,
            ) as collapser:
                canonical_key = normalize_site_key(site_key, collapser)
                try:
                    site = SiteRepository(database).get(canonical_key)
                except StorageError as exc:
                    raise DatabaseError(str(exc)) from exc
                if site is None:
                    raise SiteDoesNotExistError(f"Site not found: {canonical_key}")

                request = ScanRequest(
                    url=site.url,
                    mode=mode,
                    profile_dir=profile_dir,
                    proxy=self._config.proxy,
                    capture=self._config.capture,
                )
                try:
                    captured = await asyncio.to_thread(
                        capture_impl,
                        request,
                        rules=rules,
                        collapser=collapser,
                        session_factory=session_factory,
                        now=self._now,
                    )
                    cache = SqliteEnrichmentCache(database, now=self._now)
                    enriched = await enrich_impl(
                        captured,
                        rules=rules,
                        options=options,
                        asn_cache=cache,
                        dns_resolver=dns_resolver,
                        asn_resolver=asn_resolver,
                        http_client=http_client,
                        system_lookup=system_lookup,
                        now=self._now,
                    )
                except StorageError as exc:
                    self._mark_error(database, canonical_key, exc)
                    raise DatabaseError(str(exc)) from exc
                except Exception as exc:
                    self._mark_error(database, canonical_key, exc)
                    message = with_browser_install_hint(str(exc).strip() or type(exc).__name__)
                    raise ScanError(f"Scan failed for {canonical_key}: {message}") from exc

            try:
                with database.transaction():
                    SiteRepository(database).require(canonical_key)
                    ScanRepository(database).save_scan(enriched, now=self._now())
            except SiteNotFoundError as exc:
                raise SiteDoesNotExistError(f"Site not found: {canonical_key}") from exc
            except StorageError as exc:
                raise DatabaseError(str(exc)) from exc
            return enriched
        except (SiteDoesNotExistError, RulesetFailure, DatabaseError, ScanError):
            raise
