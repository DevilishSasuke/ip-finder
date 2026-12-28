from __future__ import annotations

import json
from pathlib import Path

import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import SitePolicy
from ip_finder.core import HostCollapser
from ip_finder.services.errors import DatabaseError, LibraryTransferError
from ip_finder.services.library import LibraryService
from ip_finder.services.portability import export_library, import_library
from ip_finder.storage import SiteRepository, StorageError
from tests.unit.factories import FIXED_START


def _add(
    db_path: Path,
    url: str,
    policy: SitePolicy,
    collapser: HostCollapser,
) -> None:
    with LibraryService(
        db_path,
        config=AppConfig(),
        collapser=collapser,
        now=lambda: FIXED_START,
    ) as service:
        service.add_site(url, policy=policy)


def test_export_and_import_library_round_trip_preserves_policy(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    source_db = tmp_path / "source.db"
    target_db = tmp_path / "target.db"
    _add(
        source_db,
        "https://www.example.com/App?token=secret#frag",
        SitePolicy.PROXY,
        host_collapser,
    )
    _add(source_db, "https://direct.example/", SitePolicy.DIRECT, host_collapser)

    output = tmp_path / "library.json"
    assert export_library(source_db, output, config=AppConfig()) == output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 2
    assert "secret" not in output.read_text(encoding="utf-8")
    assert "frag" not in output.read_text(encoding="utf-8")
    assert payload["sites"] == [
        {"policy": "direct", "url": "https://direct.example/"},
        {"policy": "proxy", "url": "https://www.example.com/App"},
    ]

    report = import_library(
        target_db,
        output,
        config=AppConfig(),
        collapser=host_collapser,
    )
    assert report.added == ("direct.example", "example.com")
    assert report.already_present == ()
    assert report.policy_mismatches == ()
    with LibraryService(
        target_db,
        config=AppConfig(),
        collapser=host_collapser,
    ) as service:
        sites = {item.site.site_key: item.site for item in service.list_sites()}
    assert sites["example.com"].policy is SitePolicy.PROXY
    assert sites["example.com"].url == "https://www.example.com/App"
    assert sites["direct.example"].policy is SitePolicy.DIRECT


def test_import_skips_existing_and_does_not_overwrite_policy(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "library.db"
    _add(db_path, "https://example.com/", SitePolicy.PROXY, host_collapser)
    _add(db_path, "https://same.example/", SitePolicy.DIRECT, host_collapser)

    incoming = tmp_path / "incoming.json"
    incoming.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "sites": [
                    {"url": "https://example.com/", "policy": "direct"},
                    {"url": "https://same.example/", "policy": "direct"},
                    {"url": "https://new.example/", "policy": "proxy"},
                ],
            }
        ),
        encoding="utf-8",
    )
    report = import_library(
        db_path,
        incoming,
        config=AppConfig(),
        collapser=host_collapser,
    )
    assert report.added == ("new.example",)
    assert report.already_present == ("same.example",)
    assert len(report.policy_mismatches) == 1
    mismatch = report.policy_mismatches[0]
    assert mismatch.site_key == "example.com"
    assert mismatch.existing is SitePolicy.PROXY
    assert mismatch.incoming is SitePolicy.DIRECT

    with LibraryService(db_path, config=AppConfig(), collapser=host_collapser) as service:
        sites = {item.site.site_key: item.site for item in service.list_sites()}
    assert sites["example.com"].policy is SitePolicy.PROXY
    assert sites["same.example"].policy is SitePolicy.DIRECT
    assert sites["new.example"].policy is SitePolicy.PROXY


def test_import_rejects_invalid_or_conflicting_file_without_partial_writes(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    db_path = tmp_path / "library.db"
    invalid_json = tmp_path / "invalid.json"
    invalid_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(LibraryTransferError, match="Invalid library file"):
        import_library(
            db_path,
            invalid_json,
            config=AppConfig(),
            collapser=host_collapser,
        )

    conflicting = tmp_path / "conflicting.json"
    conflicting.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "sites": [
                    {"url": "https://www.example.com/", "policy": "proxy"},
                    {"url": "https://example.com/", "policy": "direct"},
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(LibraryTransferError, match="Conflicting policies"):
        import_library(
            db_path,
            conflicting,
            config=AppConfig(),
            collapser=host_collapser,
        )
    with LibraryService(db_path, config=AppConfig(), collapser=host_collapser) as service:
        assert service.list_sites() == ()


def test_import_rejects_newer_document_schema_and_missing_file(
    tmp_path: Path,
    host_collapser: HostCollapser,
) -> None:
    newer = tmp_path / "newer.json"
    newer.write_text('{"schema_version": 3, "sites": []}', encoding="utf-8")
    with pytest.raises(LibraryTransferError, match="Invalid library file"):
        import_library(
            tmp_path / "db.sqlite",
            newer,
            config=AppConfig(),
            collapser=host_collapser,
        )
    with pytest.raises(LibraryTransferError, match="Cannot read library file"):
        import_library(
            tmp_path / "db.sqlite",
            tmp_path / "missing.json",
            config=AppConfig(),
            collapser=host_collapser,
        )


def test_export_I_O_error_is_reported_cleanly(tmp_path: Path) -> None:
    with pytest.raises(LibraryTransferError, match="Cannot atomically write"):
        export_library(
            tmp_path / "db.sqlite",
            tmp_path,
            config=AppConfig(),
        )


def test_import_database_failure_rolls_back_all_added_sites(
    tmp_path: Path,
    host_collapser: HostCollapser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "library.db"
    source = tmp_path / "sites.json"
    source.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "sites": [
                    {"url": "https://one.example/", "policy": "proxy"},
                    {"url": "https://two.example/", "policy": "direct"},
                ],
            }
        ),
        encoding="utf-8",
    )
    original_add = SiteRepository.add
    calls = 0

    def failing_add(self: SiteRepository, *args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise StorageError("simulated disk failure")
        return original_add(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(SiteRepository, "add", failing_add)
    with pytest.raises(DatabaseError, match="simulated disk failure"):
        import_library(
            db_path,
            source,
            config=AppConfig(),
            collapser=host_collapser,
        )
    monkeypatch.setattr(SiteRepository, "add", original_add)
    with LibraryService(db_path, config=AppConfig(), collapser=host_collapser) as service:
        assert service.list_sites() == ()
