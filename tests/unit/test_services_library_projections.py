from __future__ import annotations

import socket
import sqlite3
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    ExportDisposition,
    HostCategory,
    ScanWarning,
    ScanWarningCode,
    SitePolicy,
)
from ip_finder.core import HostCollapser
from ip_finder.services.errors import (
    DatabaseError,
    InvalidSiteError,
    SiteDoesNotExistError,
)
from ip_finder.services.library import (
    LibraryService,
    SiteDetails,
    SiteOverview,
    SiteUrlCheck,
)
from ip_finder.storage import (
    Database,
    ScanRepository,
    SiteRepository,
    StorageError,
)
from tests.unit.factories import (
    FIXED_START,
    make_host_record,
    make_ip_record,
    make_scan_result,
)


def _snapshot_database(path: Path) -> dict[str, list[tuple[object, ...]]]:
    connection = sqlite3.connect(path)
    try:
        tables = [
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            )
        ]
        return {
            table: sorted(
                connection.execute(f'SELECT * FROM "{table}"').fetchall(),
                key=repr,
            )
            for table in tables
        }
    finally:
        connection.close()


def test_check_site_url_normalizes_and_collapses_without_creating_database(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "missing" / "library.db"
    with LibraryService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        checked = service.check_site_url("HTTPS://WWW.Example.COM:443/App?token=secret#frag")
        assert checked == SiteUrlCheck(
            normalized_url="https://www.example.com/App",
            site_key="example.com",
            exists=False,
            existing_policy=None,
        )

        psl = service.check_site_url("https://www.example.co.uk/app")
        assert psl == SiteUrlCheck(
            normalized_url="https://www.example.co.uk/app",
            site_key="example.co.uk",
            exists=False,
            existing_policy=None,
        )

        idn = service.check_site_url("https://пример.рф/путь?x=1#f")
        assert idn == SiteUrlCheck(
            normalized_url="https://xn--e1afmkfd.xn--p1ai/%D0%BF%D1%83%D1%82%D1%8C",
            site_key="xn--e1afmkfd.xn--p1ai",
            exists=False,
            existing_policy=None,
        )
        assert not db_path.exists()
        assert service.library_overview() == ()
        assert not db_path.exists()
        with pytest.raises(SiteDoesNotExistError):
            service.site_details("example.com")
        assert not db_path.exists()


@pytest.mark.parametrize(
    "url",
    [
        "",
        "ftp://example.com/",
        "https://",
        "https://exa mple.com/",
        "https://127.0.0.1/",
        "not a url",
    ],
)
def test_check_site_url_rejects_invalid_syntax(
    tmp_path: Path,
    host_collapser: HostCollapser,
    url: str,
) -> None:
    db_path = tmp_path / "library.db"
    with (
        LibraryService(
            db_path,
            config=AppConfig(),
            collapser=host_collapser,
        ) as service,
        pytest.raises(InvalidSiteError),
    ):
        service.check_site_url(url)
    assert not db_path.exists()


def test_check_site_url_detects_duplicates_in_both_policies(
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
        service.add_site("https://www.example.com/", policy=SitePolicy.PROXY)
        service.add_site("https://direct.example/", policy=SitePolicy.DIRECT)

        same_policy = service.check_site_url("https://example.com/other?secret=1#x")
        assert same_policy == SiteUrlCheck(
            normalized_url="https://example.com/other",
            site_key="example.com",
            exists=True,
            existing_policy=SitePolicy.PROXY,
        )
        other_policy = service.check_site_url("https://www.direct.example/app")
        assert other_policy.site_key == "direct.example"
        assert other_policy.normalized_url == "https://www.direct.example/app"
        assert other_policy.exists is True
        assert other_policy.existing_policy is SitePolicy.DIRECT

        service.set_policy("example.com", SitePolicy.DIRECT)
        moved = service.check_site_url("https://example.com/")
        assert moved.exists is True
        assert moved.existing_policy is SitePolicy.DIRECT

        before = _snapshot_database(db_path)
        service.check_site_url("https://new.example/")
        service.check_site_url("https://example.com/again")
        after = _snapshot_database(db_path)
        assert after == before


def test_check_site_url_does_not_use_network(
    tmp_path: Path,
    host_collapser: HostCollapser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_network(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise AssertionError("network access is forbidden")

    monkeypatch.setattr(socket, "getaddrinfo", fail_network)
    monkeypatch.setattr(socket, "create_connection", fail_network)
    with LibraryService(
        tmp_path / "library.db",
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        service.add_site("https://example.com/")
        checked = service.check_site_url("https://example.com/")
        assert checked.exists is True
        assert service.library_overview()[0].site_key == "example.com"
        assert service.site_details("example.com").site.site_key == "example.com"


def test_library_overview_reports_counters_status_and_policy_filter(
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
        service.add_site("https://zeta.example/", policy=SitePolicy.PROXY)
        service.add_site("https://alpha.example/", policy=SitePolicy.DIRECT)
        service.add_site("https://beta.example/", policy=SitePolicy.PROXY)

    database = Database(db_path)
    database.migrate()
    try:
        included = make_host_record(
            "www.alpha.example",
            canonical_key="alpha.example",
            ips=(
                make_ip_record("93.184.216.34"),
                make_ip_record("93.184.216.35"),
            ),
        )
        duplicate_ip = make_host_record(
            "api.alpha.example",
            canonical_key="alpha.example",
            ips=(make_ip_record("93.184.216.34"),),
        )
        tracker = make_host_record(
            "track.alpha.example",
            canonical_key="alpha.example",
            category=HostCategory.TRACKERS_ADS,
            disposition=ExportDisposition.EXCLUDED_TRACKER,
            ips=(make_ip_record("93.184.216.99"),),
        )
        passive = make_host_record(
            "passive.alpha.example",
            canonical_key="alpha.example",
            disposition=ExportDisposition.PASSIVE_CANDIDATE,
        )
        scan = make_scan_result(
            hosts=(included, duplicate_ip, tracker, passive),
            warnings=(
                ScanWarning(
                    code=ScanWarningCode.CAPTURE_TIMEOUT,
                    message="Capture timed out",
                ),
                ScanWarning(
                    code=ScanWarningCode.NO_REQUESTS_CAPTURED,
                    message="No requests captured",
                ),
            ),
            site_key="alpha.example",
            scan_id=uuid4(),
            started_at=FIXED_START,
            finished_at=FIXED_START + timedelta(seconds=3),
        )
        ScanRepository(database).save_scan(scan, now=FIXED_START + timedelta(seconds=4))
        SiteRepository(database).mark_scan_error(
            "beta.example",
            "browser missing",
            now=FIXED_START + timedelta(seconds=5),
        )
    finally:
        database.close()

    before = _snapshot_database(db_path)
    with LibraryService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        overview = service.library_overview()
        assert [row.site_key for row in overview] == [
            "alpha.example",
            "beta.example",
            "zeta.example",
        ]
        alpha, beta, zeta = overview
        assert alpha == SiteOverview(
            site_key="alpha.example",
            url="https://alpha.example/",
            policy=SitePolicy.DIRECT,
            status="ok",
            last_scan_at=FIXED_START + timedelta(seconds=3),
            last_error=None,
            included_host_count=2,
            public_ip_count=2,
            warning_count=2,
        )
        assert beta == SiteOverview(
            site_key="beta.example",
            url="https://beta.example/",
            policy=SitePolicy.PROXY,
            status="error",
            last_scan_at=None,
            last_error="browser missing",
            included_host_count=0,
            public_ip_count=0,
            warning_count=0,
        )
        assert zeta == SiteOverview(
            site_key="zeta.example",
            url="https://zeta.example/",
            policy=SitePolicy.PROXY,
            status="pending",
            last_scan_at=None,
            last_error=None,
            included_host_count=0,
            public_ip_count=0,
            warning_count=0,
        )
        assert service.library_overview(policy=SitePolicy.DIRECT) == (alpha,)
        assert service.library_overview(policy=SitePolicy.PROXY) == (beta, zeta)
        assert service.library_overview() == overview
    assert _snapshot_database(db_path) == before


def test_site_details_returns_entry_latest_scan_and_current_state(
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
        entry = service.add_site("https://www.example.com/")
        empty = service.site_details("www.example.com")
        assert empty == SiteDetails(site=entry, latest_scan=None, current_scan=None)

    first_scan = make_scan_result(
        site_key="example.com",
        scan_id=uuid4(),
        started_at=FIXED_START,
        finished_at=FIXED_START + timedelta(seconds=2),
    )
    latest_history_scan = make_scan_result(
        site_key="example.com",
        scan_id=uuid4(),
        started_at=FIXED_START + timedelta(seconds=10),
        finished_at=FIXED_START + timedelta(seconds=12),
    )
    database = Database(db_path)
    database.migrate()
    try:
        scans = ScanRepository(database)
        scans.save_scan(first_scan, now=FIXED_START + timedelta(seconds=3))
        scans.add_history(latest_history_scan)
        SiteRepository(database).mark_scan_error(
            "example.com",
            "last attempt failed",
            now=FIXED_START + timedelta(seconds=20),
        )
    finally:
        database.close()

    before = _snapshot_database(db_path)
    with LibraryService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        details = service.site_details("www.example.com")
        assert details.site.site_key == "example.com"
        assert details.site.status == "error"
        assert details.site.last_error == "last attempt failed"
        assert details.site.last_scan_id == str(first_scan.scan_id)
        assert details.latest_scan == latest_history_scan
        assert details.current_scan == first_scan
        assert service.site_details("example.com") == details

        with pytest.raises(SiteDoesNotExistError):
            service.site_details("missing.example")
        with pytest.raises(InvalidSiteError):
            service.site_details("invalid key")
    assert _snapshot_database(db_path) == before


def test_library_read_projections_map_database_failures(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    directory = tmp_path / "not-a-database"
    directory.mkdir()
    with LibraryService(
        directory,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        with pytest.raises(DatabaseError):
            service.check_site_url("https://example.com/")
        with pytest.raises(DatabaseError):
            service.library_overview()
        with pytest.raises(DatabaseError):
            service.site_details("example.com")


def test_storage_error_propagates_as_database_error(
    tmp_path: Path,
    host_collapser: HostCollapser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "library.db"
    with LibraryService(
        db_path,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        service.add_site("https://example.com/")

        def fail_get(self: SiteRepository, site_key: str) -> None:
            del self, site_key
            raise StorageError("simulated read failure")

        monkeypatch.setattr(SiteRepository, "get", fail_get)
        with pytest.raises(DatabaseError, match="simulated read failure"):
            service.check_site_url("https://example.com/")
        with pytest.raises(DatabaseError, match="simulated read failure"):
            service.site_details("example.com")
