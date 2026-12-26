"""Refresh scenario: rescan selected or all library sites with error isolation."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    RulesBundle,
    ScanMode,
    ScanResult,
)
from ip_finder.core import (
    AsnClient,
    BrowserSessionFactory,
    DnsResolver,
    EnrichmentOptions,
    HostCollapser,
    SystemLookup,
)
from ip_finder.services.database import open_database
from ip_finder.services.errors import (
    DatabaseError,
    RefreshError,
    ServiceError,
)
from ip_finder.services.scan import CaptureCallable, EnrichCallable, ScanService
from ip_finder.storage import SiteRepository, StorageError


@dataclass(frozen=True, slots=True)
class RefreshItemResult:
    """Outcome of refreshing one site."""

    site_key: str
    ok: bool
    scan: ScanResult | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class RefreshReport:
    """Ordered per-site report of a refresh run."""

    results: tuple[RefreshItemResult, ...]

    @property
    def succeeded(self) -> int:
        return sum(1 for item in self.results if item.ok)

    @property
    def failed(self) -> int:
        return sum(1 for item in self.results if not item.ok)

    @property
    def all_ok(self) -> bool:
        return self.failed == 0


def _utc_now() -> datetime:
    return datetime.now(UTC)


class RefreshService:
    """Rescan sites without letting one failure corrupt other sites."""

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
        self._clock = _utc_now if now is None else now
        self._scan_service = ScanService(
            db_path,
            config=config,
            rules=rules,
            now=self._clock,
            collapser=collapser,
        )

    def __enter__(self) -> RefreshService:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        self._scan_service.close()

    async def refresh(
        self,
        site_keys: Iterable[str] = (),
        *,
        all_sites: bool = False,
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
    ) -> RefreshReport:
        requested = tuple(site_keys)
        if all_sites and requested:
            raise RefreshError("Specify either sites or --all, not both")
        if not all_sites and not requested:
            raise RefreshError("At least one site or --all is required")

        if all_sites:
            try:
                database = open_database(self._db_path)
                try:
                    targets = tuple(site.site_key for site in SiteRepository(database).list_sites())
                finally:
                    database.close()
            except StorageError as exc:
                raise DatabaseError(str(exc)) from exc
        else:
            targets = requested

        results: list[RefreshItemResult] = []
        for target in targets:
            try:
                scan = await self._scan_service.scan_site(
                    target,
                    mode=mode,
                    profile_dir=profile_dir,
                    capture_fn=capture_fn,
                    enrich_fn=enrich_fn,
                    session_factory=session_factory,
                    dns_resolver=dns_resolver,
                    asn_resolver=asn_resolver,
                    http_client=http_client,
                    system_lookup=system_lookup,
                    enrichment_options=enrichment_options,
                )
            except ServiceError as exc:
                results.append(
                    RefreshItemResult(
                        site_key=target,
                        ok=False,
                        error=str(exc),
                    )
                )
            except Exception as exc:
                results.append(
                    RefreshItemResult(
                        site_key=target,
                        ok=False,
                        error=f"Unexpected refresh error: {exc}",
                    )
                )
            else:
                results.append(
                    RefreshItemResult(
                        site_key=scan.site_key,
                        ok=True,
                        scan=scan,
                    )
                )
        return RefreshReport(results=tuple(results))
