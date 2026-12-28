from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from uuid import uuid4

from typer.testing import CliRunner, Result

from ip_finder.cli.app import app
from ip_finder.contracts import SitePolicy
from ip_finder.storage import Database, ScanRepository, SiteRepository
from tests.unit.factories import FIXED_END, FIXED_START, make_host_record, make_scan_result
from tests.unit.report_fixtures import make_report_scan

runner = CliRunner()


def _text(result: Result) -> str:
    return result.output + str(getattr(result, "stderr", "") or "")


def _invoke(db_path: Path, *args: str) -> Result:
    return runner.invoke(app, ["--db", str(db_path), *args])


def _seed_report_db(tmp_path: Path, *, include_scan: bool = True) -> Path:
    db_path = tmp_path / "cli-report.db"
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


def test_cli_report_prints_terminal_tree_and_writes_html(tmp_path: Path) -> None:
    db_path = _seed_report_db(tmp_path)
    html_path = tmp_path / "out" / "example.html"

    result = _invoke(db_path, "report", "www.example.com", "--output", str(html_path))
    assert result.exit_code == 0, _text(result)
    text = _text(result)
    assert "Scan report: example.com" in text
    assert "Passive candidates (1)" in text
    assert "Shared CDN" in text
    assert "tracker.ads-example.net" in text
    assert "doh_fallback_to_system" in text
    assert f"Report written to {html_path}" in text
    assert "Traceback" not in text
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")
    assert "tracker.ads-example.net" in html
    assert "<!DOCTYPE html>" in html


def test_cli_report_selects_specific_scan_by_id(tmp_path: Path) -> None:
    db_path = tmp_path / "cli-history.db"
    old_scan_id = uuid4()
    old_scan = make_scan_result(
        hosts=(make_host_record("old.example.com", canonical_key="example.com"),),
        scan_id=old_scan_id,
        started_at=FIXED_START,
        finished_at=FIXED_END,
    )
    new_scan = make_scan_result(
        hosts=(make_host_record("new.example.com", canonical_key="example.com"),),
        scan_id=uuid4(),
        started_at=FIXED_START + timedelta(seconds=5),
        finished_at=FIXED_END + timedelta(seconds=5),
    )
    with Database(db_path) as database:
        database.migrate()
        SiteRepository(database).add("example.com", "https://example.com/", now=FIXED_START)
        scans = ScanRepository(database)
        scans.save_scan(old_scan, now=FIXED_START)
        scans.save_scan(new_scan, now=FIXED_END)

    current = _invoke(db_path, "report", "example.com")
    assert current.exit_code == 0, _text(current)
    assert "new.example.com" in _text(current)

    historical = _invoke(db_path, "report", "--scan", str(old_scan_id))
    assert historical.exit_code == 0, _text(historical)
    assert "old.example.com" in _text(historical)
    assert "new.example.com" not in _text(historical)

    mismatch = _invoke(
        db_path,
        "report",
        "other.example",
        "--scan-id",
        str(old_scan_id),
    )
    assert mismatch.exit_code == 2
    assert "belongs to site" in _text(mismatch)


def test_cli_report_errors_are_clean(tmp_path: Path) -> None:
    db_path = _seed_report_db(tmp_path, include_scan=False)
    output_dir = tmp_path / "directory"
    output_dir.mkdir()

    missing_args = _invoke(db_path, "report")
    assert missing_args.exit_code == 2
    assert "Specify a site key or --scan" in _text(missing_args)

    bad_scan = _invoke(db_path, "report", "--scan", "not-a-uuid")
    assert bad_scan.exit_code == 2
    assert "Invalid scan id" in _text(bad_scan)

    missing_site = _invoke(db_path, "report", "missing.example")
    assert missing_site.exit_code == 1
    assert "Site not found" in _text(missing_site)

    no_scan = _invoke(db_path, "report", "example.com")
    assert no_scan.exit_code == 1
    assert "No scan found" in _text(no_scan)

    with Database(db_path) as database:
        database.migrate()
        scan = make_report_scan()
        ScanRepository(database).save_scan(scan, now=FIXED_START)

    directory_output = _invoke(
        db_path,
        "report",
        "example.com",
        "-o",
        str(output_dir),
    )
    assert directory_output.exit_code == 1
    assert "directory" in _text(directory_output).lower()

    missing_scan = _invoke(db_path, "report", "--scan", str(uuid4()))
    assert missing_scan.exit_code == 1
    assert "Scan not found" in _text(missing_scan)

    for result in (
        missing_args,
        bad_scan,
        missing_site,
        no_scan,
        directory_output,
        missing_scan,
    ):
        assert "Traceback" not in _text(result)
