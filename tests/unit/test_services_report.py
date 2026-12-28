from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import ExportMode, ExportPolicy, SitePolicy
from ip_finder.core import HostCollapser
from ip_finder.services.atomic import AtomicWriteError
from ip_finder.services.errors import (
    DatabaseError,
    ReportError,
    ReportValidationError,
    SiteDoesNotExistError,
)
from ip_finder.services.export import ExportService
from ip_finder.services.report import ReportService
from ip_finder.storage import Database, ScanRepository, SiteRepository
from tests.unit.factories import FIXED_END, FIXED_START, make_host_record, make_scan_result
from tests.unit.report_fixtures import make_report_scan


def _seed_db(
    tmp_path: Path,
    *,
    include_scan: bool = True,
) -> Path:
    db_path = tmp_path / "report.db"
    scan = make_report_scan()
    with Database(db_path) as database:
        database.migrate()
        SiteRepository(database).add(
            scan.site_key,
            "https://example.com/",
            policy=SitePolicy.PROXY,
            now=FIXED_START,
        )
        if include_scan:
            ScanRepository(database).save_scan(scan, now=FIXED_START)
    return db_path


def test_report_service_writes_html_atomically_and_returns_terminal_tree(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = _seed_db(tmp_path)
    output = tmp_path / "reports" / "example.html"

    with ReportService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        result = service.report(site_key="www.example.com", output=output)

    assert result.output_path == output
    assert output.is_file()
    assert output.read_text(encoding="utf-8") == result.html
    assert [path.name for path in output.parent.iterdir()] == ["example.html"]
    assert result.report.site_key == "example.com"
    assert result.report.tracker_host_count == 1
    assert result.terminal is not None
    assert "Report written" not in result.html
    assert "tracker.ads-example.net" in result.html
    assert "Passive candidates (1)" in result.html


def test_report_selects_current_and_specific_history_scan(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "history.db"
    first_scan_id = uuid4()
    second_scan_id = uuid4()
    first_scan = make_scan_result(
        hosts=(make_host_record("old.example.com", canonical_key="example.com"),),
        scan_id=first_scan_id,
        started_at=FIXED_START,
        finished_at=FIXED_END,
    )
    second_scan = make_scan_result(
        hosts=(make_host_record("new.example.com", canonical_key="example.com"),),
        scan_id=second_scan_id,
        started_at=FIXED_START + timedelta(seconds=10),
        finished_at=FIXED_END + timedelta(seconds=10),
    )
    with Database(db_path) as database:
        database.migrate()
        SiteRepository(database).add(
            "example.com",
            "https://example.com/",
            now=FIXED_START,
        )
        scans = ScanRepository(database)
        scans.save_scan(first_scan, now=FIXED_START)
        scans.save_scan(second_scan, now=FIXED_END)

    with ReportService(db_path, collapser=host_collapser) as service:
        current = service.report(site_key="example.com")
        historical = service.report(scan_id=str(first_scan_id))
        by_both = service.report(site_key="example.com", scan_id=str(first_scan_id))

    assert "new.example.com" in current.html
    assert "old.example.com" not in current.html
    assert "old.example.com" in historical.html
    assert by_both.report.scan_id == str(first_scan_id)


def test_report_shows_trackers_that_export_excludes(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = _seed_db(tmp_path)
    output_dir = tmp_path / "exported"

    with ReportService(db_path, collapser=host_collapser) as service:
        report = service.report(site_key="example.com")

    with ExportService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        exported = service.export(
            output_dir=output_dir,
            exporter="plain",
            mode=ExportMode.ALL,
            policy=ExportPolicy.PROXY,
        )

    exported_text = "\n".join(
        artifact.content for policy in exported.policies for artifact in policy.artifacts
    )
    assert "Tracker & ads" in report.html or "Trackers &amp; ads" in report.html
    assert "tracker.ads-example.net" in report.html
    assert "tracker.ads-example.net" not in exported_text
    assert "ads-example.net" not in exported_text
    assert "93.184.216.77" not in exported_text
    assert "example.com" in exported_text
    assert "93.184.216.34" in report.html


def test_report_service_validation_and_missing_selection_errors(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = _seed_db(tmp_path, include_scan=False)
    scan_id = uuid4()
    with Database(db_path) as database:
        database.migrate()
        SiteRepository(database).add("empty.example", "https://empty.example/")

    with ReportService(db_path, collapser=host_collapser) as service:
        with pytest.raises(ReportValidationError, match="Specify a site key or --scan"):
            service.report()
        with pytest.raises(ReportValidationError, match="Invalid scan id"):
            service.report(scan_id="not-a-uuid")
        with pytest.raises(ReportError, match="No scan found"):
            service.report(site_key="example.com")
        with pytest.raises(ReportError, match="Scan not found"):
            service.report(scan_id=str(scan_id))
        with pytest.raises(SiteDoesNotExistError, match="Site not found"):
            service.report(site_key="missing.example")

    with Database(db_path) as database:
        database.migrate()
        scan = make_report_scan()
        ScanRepository(database).save_scan(scan, now=FIXED_START)
    with (
        ReportService(db_path, collapser=host_collapser) as service,
        pytest.raises(ReportValidationError, match="belongs to site"),
    ):
        service.report(site_key="empty.example", scan_id=str(make_report_scan().scan_id))


def test_report_service_output_errors_and_atomic_failure(
    tmp_path: Path,
    host_collapser: HostCollapser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _seed_db(tmp_path)
    directory = tmp_path / "outdir"
    directory.mkdir()

    with ReportService(db_path, collapser=host_collapser) as service:
        with pytest.raises(ReportError, match="directory"):
            service.report(site_key="example.com", output=directory)

        def failing_write(*args: object, **kwargs: object) -> Path:
            del args, kwargs
            raise AtomicWriteError("disk full")

        monkeypatch.setattr("ip_finder.services.report.atomic_write_text", failing_write)
        with pytest.raises(ReportError, match="disk full"):
            service.report(site_key="example.com", output=tmp_path / "out.html")


def test_report_service_database_error_is_clean(tmp_path: Path) -> None:
    service = ReportService(tmp_path)
    with pytest.raises(DatabaseError, match="directory"):
        service.report(site_key="example.com")
    service.close()
