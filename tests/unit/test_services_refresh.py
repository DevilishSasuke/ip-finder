from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    RulesBundle,
    ScanRequest,
    ScanResult,
)
from ip_finder.core import BrowserSessionFactory, HostCollapser
from ip_finder.services.errors import DatabaseError, RefreshError
from ip_finder.services.library import LibraryService
from ip_finder.services.refresh import RefreshReport, RefreshService
from ip_finder.storage import Database, ScanRepository, SiteRepository
from tests.unit.factories import (
    FIXED_START,
    make_host_record,
    make_ip_record,
    make_scan_result,
)


class _Clock:
    def __init__(self, start: datetime = FIXED_START) -> None:
        self.value = start

    def __call__(self) -> datetime:
        current = self.value
        self.value += timedelta(seconds=10)
        return current


def _capture_fake(
    clock: _Clock,
    *,
    fail_hosts: set[str] | None = None,
) -> Callable[..., ScanResult]:
    failing = set() if fail_hosts is None else fail_hosts

    def capture(
        request: ScanRequest,
        *,
        rules: RulesBundle,
        collapser: HostCollapser,
        session_factory: BrowserSessionFactory | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> ScanResult:
        del rules, session_factory
        hostname = urlsplit(request.url).hostname
        assert hostname is not None
        if hostname in failing:
            raise RuntimeError(f"capture failed for {hostname}")
        timestamp = clock() if now is None else now()
        site_key = collapser.collapse(hostname)
        host = make_host_record(
            hostname,
            canonical_key=site_key,
            ips=(make_ip_record("93.184.216.34"),),
        )
        return make_scan_result(
            hosts=(host,),
            site_key=site_key,
            requested_url=request.url,
            mode=request.mode,
            scan_id=uuid4(),
            started_at=timestamp,
            finished_at=timestamp + timedelta(seconds=1),
        )

    return capture


def _enrich_fake(*, delay: bool = False) -> Callable[..., Awaitable[ScanResult]]:
    async def enrich(scan: ScanResult, **kwargs: object) -> ScanResult:
        del kwargs
        if delay:
            await asyncio.sleep(0)
        return scan

    return enrich


def _add_sites(
    db_path: Path,
    *,
    urls: tuple[str, ...],
    rules: RulesBundle,
    collapser: HostCollapser,
) -> None:
    clock = _Clock()
    with LibraryService(
        db_path,
        config=AppConfig(),
        rules=rules,
        collapser=collapser,
        now=clock,
    ) as library:
        for url in urls:
            library.add_site(url)


def test_refresh_all_reports_partial_failure_without_corrupting_other_sites(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "refresh-all.db"
    _add_sites(
        db_path,
        urls=("https://example.com/", "https://broken.org/", "https://okay.net/"),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    clock = _Clock()
    with RefreshService(
        db_path,
        config=AppConfig(),
        rules=bundled_rules,
        now=clock,
        collapser=host_collapser,
    ) as service:
        report = asyncio.run(
            service.refresh(
                all_sites=True,
                capture_fn=_capture_fake(clock, fail_hosts={"broken.org"}),
                enrich_fn=_enrich_fake(),
            )
        )

    assert len(report.results) == 3
    assert report.succeeded == 2
    assert report.failed == 1
    assert report.all_ok is False
    failed = [item for item in report.results if not item.ok]
    succeeded = [item for item in report.results if item.ok]
    assert [item.site_key for item in failed] == ["broken.org"]
    assert failed[0].error is not None
    assert "capture failed" in failed[0].error
    assert {item.site_key for item in succeeded} == {"example.com", "okay.net"}
    assert all(item.scan is not None for item in succeeded)

    database = Database(db_path)
    database.migrate()
    try:
        sites = SiteRepository(database)
        scans = ScanRepository(database)
        broken = sites.require("broken.org")
        assert broken.status == "error"
        assert broken.last_error is not None
        assert "capture failed" in broken.last_error
        assert scans.history_count("broken.org") == 0
        assert scans.get_current("broken.org") is None
        for key in ("example.com", "okay.net"):
            site = sites.require(key)
            assert site.status == "ok"
            assert site.last_error is None
            assert scans.history_count(key) == 1
            assert scans.get_current(key) is not None
    finally:
        database.close()


def test_refresh_failure_keeps_previous_current_state_and_history(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "refresh-keep.db"
    _add_sites(
        db_path,
        urls=("https://example.com/", "https://broken.org/"),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    clock = _Clock()
    with RefreshService(
        db_path,
        config=AppConfig(),
        rules=bundled_rules,
        now=clock,
        collapser=host_collapser,
    ) as service:
        first_report = asyncio.run(
            service.refresh(
                all_sites=True,
                capture_fn=_capture_fake(clock),
                enrich_fn=_enrich_fake(),
            )
        )
        assert first_report.all_ok
        previous: dict[str, ScanResult] = {}
        for item in first_report.results:
            assert item.scan is not None
            previous[item.site_key] = item.scan
        second_report = asyncio.run(
            service.refresh(
                all_sites=True,
                capture_fn=_capture_fake(clock, fail_hosts={"broken.org"}),
                enrich_fn=_enrich_fake(),
            )
        )
    assert second_report.succeeded == 1
    assert second_report.failed == 1
    second = {item.site_key: item for item in second_report.results}
    assert second["example.com"].ok is True
    assert second["broken.org"].ok is False

    database = Database(db_path)
    database.migrate()
    try:
        sites = SiteRepository(database)
        scans = ScanRepository(database)
        broken = sites.require("broken.org")
        assert broken.status == "error"
        assert scans.get_current("broken.org") == previous["broken.org"]
        assert scans.history_count("broken.org") == 1
        example = sites.require("example.com")
        assert example.status == "ok"
        assert example.last_error is None
        new_scan = second["example.com"].scan
        assert new_scan is not None
        assert scans.get_current("example.com") == new_scan
        assert new_scan.scan_id != previous["example.com"].scan_id
        assert scans.history_count("example.com") == 2
        assert scans.get_scan(previous["example.com"].scan_id) == previous["example.com"]
    finally:
        database.close()


def test_refresh_specific_site_missing_site_and_validation(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "refresh-specific.db"
    _add_sites(
        db_path,
        urls=("https://example.com/", "https://okay.net/"),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    clock = _Clock()
    with RefreshService(
        db_path,
        config=AppConfig(),
        rules=bundled_rules,
        now=clock,
        collapser=host_collapser,
    ) as service:
        with pytest.raises(RefreshError):
            asyncio.run(service.refresh())
        with pytest.raises(RefreshError):
            asyncio.run(service.refresh(("example.com",), all_sites=True))

        report = asyncio.run(
            service.refresh(
                ("missing.org", "example.com"),
                capture_fn=_capture_fake(clock),
                enrich_fn=_enrich_fake(),
            )
        )
    assert [item.site_key for item in report.results] == ["missing.org", "example.com"]
    assert report.results[0].ok is False
    assert report.results[0].error is not None
    assert "Site not found" in report.results[0].error
    assert report.results[1].ok is True

    database = Database(db_path)
    database.migrate()
    try:
        scans = ScanRepository(database)
        assert scans.history_count("example.com") == 1
        assert scans.history_count("okay.net") == 0
        assert scans.get_current("okay.net") is None
    finally:
        database.close()


def test_refresh_all_on_empty_library_and_database_errors(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    empty_db = tmp_path / "empty.db"
    with RefreshService(
        empty_db,
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
    ) as service:
        report = asyncio.run(service.refresh(all_sites=True))
    assert report.results == ()
    assert report.all_ok is True
    assert report.succeeded == 0

    unavailable = RefreshService(
        tmp_path,
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    with pytest.raises(DatabaseError):
        asyncio.run(unavailable.refresh(all_sites=True))
    report = asyncio.run(
        unavailable.refresh(
            ("example.com",),
            capture_fn=_capture_fake(_Clock()),
            enrich_fn=_enrich_fake(),
        )
    )
    assert report.failed == 1
    assert report.results[0].ok is False
    assert report.results[0].error is not None
    assert "directory" in report.results[0].error
    unavailable.close()


def test_concurrent_refreshes_serialize_and_keep_both_history_entries(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "concurrent.db"
    _add_sites(
        db_path,
        urls=("https://example.com/",),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    first_clock = _Clock()
    second_clock = _Clock()
    with (
        RefreshService(
            db_path,
            config=AppConfig(),
            rules=bundled_rules,
            now=first_clock,
            collapser=host_collapser,
        ) as first,
        RefreshService(
            db_path,
            config=AppConfig(),
            rules=bundled_rules,
            now=second_clock,
            collapser=host_collapser,
        ) as second,
    ):

        async def run_both() -> tuple[RefreshReport, RefreshReport]:
            return await asyncio.gather(
                first.refresh(
                    ("example.com",),
                    capture_fn=_capture_fake(first_clock),
                    enrich_fn=_enrich_fake(delay=True),
                ),
                second.refresh(
                    ("example.com",),
                    capture_fn=_capture_fake(second_clock),
                    enrich_fn=_enrich_fake(delay=True),
                ),
            )

        reports = asyncio.run(run_both())

    assert all(report.all_ok for report in reports)
    database = Database(db_path)
    database.migrate()
    try:
        scans = ScanRepository(database)
        assert scans.history_count("example.com") == 2
        current = scans.get_current("example.com")
        assert current is not None
        history_ids = {item.scan_id for item in scans.get_history("example.com")}
        assert current.scan_id in history_ids
        assert SiteRepository(database).require("example.com").status == "ok"
    finally:
        database.close()
