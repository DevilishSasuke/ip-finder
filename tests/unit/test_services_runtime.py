from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    ExportDisposition,
    HostCategory,
    RulesBundle,
    ScanWarning,
    ScanWarningCode,
    SitePolicy,
)
from ip_finder.core import HostCollapser
from ip_finder.services.atomic import (
    AtomicWriteError,
    atomic_write_bytes,
    atomic_write_text,
)
from ip_finder.services.errors import (
    DatabaseError,
    InvalidSiteError,
    SiteAlreadyExistsError,
    SiteDoesNotExistError,
)
from ip_finder.services.library import LibraryService
from ip_finder.services.rulesets import open_host_collapser, open_psl_resolver
from ip_finder.storage import Database, ScanRepository
from tests.unit.factories import (
    FIXED_START,
    make_host_record,
    make_ip_record,
    make_scan_result,
)


def test_atomic_write_text_and_bytes_replace_existing(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "output.txt"
    result = atomic_write_text(target, "первая версия\n")
    assert result == target
    assert target.read_text(encoding="utf-8") == "первая версия\n"

    atomic_write_text(target, "вторая версия\n")
    assert target.read_text(encoding="utf-8") == "вторая версия\n"
    assert [path.name for path in target.parent.iterdir()] == ["output.txt"]

    binary = tmp_path / "nested" / "data.bin"
    atomic_write_bytes(binary, b"\x00\x01\x02")
    assert binary.read_bytes() == b"\x00\x01\x02"


def test_atomic_write_failure_keeps_existing_file_and_cleans_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "config.yaml"
    target.write_text("old", encoding="utf-8")

    def failing_replace(source: Path, destination: Path) -> None:
        del source, destination
        raise OSError("simulated replace failure")

    monkeypatch.setattr("ip_finder.services.atomic.os.replace", failing_replace)
    with pytest.raises(AtomicWriteError, match="simulated replace failure"):
        atomic_write_text(target, "new")
    assert target.read_text(encoding="utf-8") == "old"
    assert [path.name for path in tmp_path.iterdir()] == ["config.yaml"]


def test_open_psl_resolver_and_host_collapser_are_offline(bundled_rules: RulesBundle) -> None:
    with open_psl_resolver() as resolver:
        assert resolver.registrable_domain("a.b.example.co.uk") == "example.co.uk"
    with open_host_collapser(bundled_rules) as collapser:
        assert collapser.collapse("a.b.example.co.uk") == "example.co.uk"


def test_library_service_add_normalizes_url_collapses_key_and_removes(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "library.db"
    with LibraryService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
        now=lambda: FIXED_START,
    ) as service:
        entry = service.add_site("HTTPS://WWW.Example.COM:443/App?token=secret#frag")
        assert entry.site_key == "example.com"
        assert entry.url == "https://www.example.com/App"
        assert entry.policy is SitePolicy.PROXY
        assert "secret" not in entry.url
        assert "frag" not in entry.url
        assert entry.status == "pending"
        direct = service.add_site("https://direct.example/", policy=SitePolicy.DIRECT)
        assert direct.policy is SitePolicy.DIRECT
        assert [item.site.site_key for item in service.list_sites(policy=SitePolicy.DIRECT)] == [
            "direct.example"
        ]
        updated = service.set_policy("www.example.com", SitePolicy.DIRECT)
        assert updated.policy is SitePolicy.DIRECT
        restored = service.set_policy("example.com", SitePolicy.PROXY)
        assert restored.policy is SitePolicy.PROXY
        with pytest.raises(SiteDoesNotExistError):
            service.set_policy("missing.example", SitePolicy.PROXY)
        service.remove_site("direct.example")

        with pytest.raises(SiteAlreadyExistsError):
            service.add_site("https://example.com/other")
        with pytest.raises(InvalidSiteError):
            service.add_site("ftp://example.com/")

        summaries = service.list_sites()
        assert len(summaries) == 1
        assert summaries[0].site == entry
        assert summaries[0].current_scan is None
        assert summaries[0].included_host_count == 0
        assert summaries[0].public_ip_count == 0
        assert summaries[0].warning_count == 0

        assert service.remove_site("www.example.com") == "example.com"
        assert service.list_sites() == ()
        with pytest.raises(SiteDoesNotExistError):
            service.remove_site("example.com")
        with pytest.raises(InvalidSiteError):
            service.remove_site("invalid key")


def test_library_service_summary_reports_effective_records(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "summary.db"
    with LibraryService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
        now=lambda: FIXED_START,
    ) as service:
        service.add_site("https://example.com/")

    database = Database(db_path)
    database.migrate()
    try:
        included = make_host_record(
            "www.example.com",
            canonical_key="example.com",
            ips=(make_ip_record("93.184.216.34"),),
        )
        tracker = make_host_record(
            "track.example.com",
            canonical_key="example.com",
            category=HostCategory.TRACKERS_ADS,
            disposition=ExportDisposition.EXCLUDED_TRACKER,
            ips=(make_ip_record("93.184.216.35"),),
        )
        passive = make_host_record(
            "passive.example.com",
            canonical_key="example.com",
            disposition=ExportDisposition.PASSIVE_CANDIDATE,
        )
        scan = make_scan_result(
            hosts=(included, tracker, passive),
            warnings=(
                ScanWarning(
                    code=ScanWarningCode.NO_REQUESTS_CAPTURED,
                    message="No network requests were captured",
                ),
            ),
            scan_id=uuid4(),
            started_at=FIXED_START,
            finished_at=FIXED_START + timedelta(seconds=3),
        )
        ScanRepository(database).save_scan(scan, now=FIXED_START)
    finally:
        database.close()

    with LibraryService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        summaries = service.list_sites()
        assert len(summaries) == 1
        summary = summaries[0]
        assert summary.site.status == "ok"
        assert summary.current_scan == scan
        assert summary.latest_scan == scan
        assert summary.included_host_count == 1
        assert summary.public_ip_count == 1
        assert summary.warning_count == 1


def test_library_service_database_unavailable_raises_clean_error(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    service = LibraryService(
        tmp_path,
        config=AppConfig(),
        collapser=host_collapser,
    )
    with pytest.raises(DatabaseError, match="directory"):
        service.add_site("https://example.com/")
    service.close()


def test_library_service_loads_rules_when_collapser_not_injected(tmp_path: Path) -> None:
    with LibraryService(tmp_path / "rules.db", config=AppConfig()) as service:
        entry = service.add_site("https://www.example.co.uk/")
        assert entry.site_key == "example.co.uk"
        assert service.remove_site("www.example.co.uk") == "example.co.uk"
