"""Report scenario: load a scan, build reports and atomically write HTML."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from rich.tree import Tree

from ip_finder.config import AppConfig
from ip_finder.contracts import ScanResult
from ip_finder.core import HostCollapser
from ip_finder.reporters import (
    ReportModel,
    build_report,
    build_terminal_tree,
    render_html,
)
from ip_finder.services.atomic import AtomicWriteError, atomic_write_text
from ip_finder.services.database import open_database
from ip_finder.services.errors import (
    DatabaseError,
    ReportError,
    ReportValidationError,
    SiteDoesNotExistError,
)
from ip_finder.services.library import collapser_context, normalize_site_key
from ip_finder.storage import (
    Database,
    ScanRepository,
    SiteRepository,
    StorageError,
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class ReportResult:
    """Built report model, Rich terminal tree and optional HTML artifact."""

    report: ReportModel
    terminal: Tree
    html: str
    output_path: Path | None


class ReportService:
    """Selects a stored scan and renders terminal and standalone HTML reports."""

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

    def __enter__(self) -> ReportService:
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

    def _normalize_site_key(self, site_key: str) -> str:
        with collapser_context(config=self._config, collapser=self._collapser) as collapser:
            return normalize_site_key(site_key, collapser)

    def _select_scan(
        self,
        database: Database,
        *,
        site_key: str | None,
        scan_id: str | UUID | None,
    ) -> ScanResult:
        normalized_site = None if site_key is None else self._normalize_site_key(site_key)
        scans = ScanRepository(database)
        if scan_id is not None:
            raw_scan_id = str(scan_id).strip()
            try:
                identifier = UUID(raw_scan_id)
            except ValueError as exc:
                raise ReportValidationError(f"Invalid scan id: {raw_scan_id}") from exc
            scan = scans.get_scan(identifier)
            if scan is None:
                raise ReportError(f"Scan not found: {identifier}")
            if normalized_site is not None and normalized_site != scan.site_key:
                raise ReportValidationError(
                    f"Scan {identifier} belongs to site {scan.site_key}, not {normalized_site}"
                )
            return scan

        if normalized_site is None:
            raise ReportValidationError("Specify a site key or --scan")
        if SiteRepository(database).get(normalized_site) is None:
            raise SiteDoesNotExistError(f"Site not found: {normalized_site}")
        current = scans.get_current(normalized_site)
        if current is not None:
            return current
        latest = scans.latest_history(normalized_site)
        if latest is None:
            raise ReportError(f"No scan found for site: {normalized_site}")
        return latest

    def report(
        self,
        *,
        site_key: str | None = None,
        scan_id: str | UUID | None = None,
        output: str | Path | None = None,
    ) -> ReportResult:
        database = self._db()
        try:
            scan = self._select_scan(database, site_key=site_key, scan_id=scan_id)
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc

        model = build_report(scan)
        html = render_html(model)
        terminal = build_terminal_tree(model)
        output_path: Path | None = None
        if output is not None:
            target = Path(output)
            if target.exists() and target.is_dir():
                raise ReportError(f"Report output path is a directory: {target}")
            try:
                output_path = atomic_write_text(target, html)
            except AtomicWriteError as exc:
                raise ReportError(str(exc)) from exc
        return ReportResult(
            report=model,
            terminal=terminal,
            html=html,
            output_path=output_path,
        )
