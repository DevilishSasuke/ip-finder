"""Offline integration tests for the export preview and diff commit API."""

from __future__ import annotations

import sqlite3
import tempfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import HostRecord, SitePolicy
from ip_finder.paths import detect_runtime_paths
from ip_finder.services.atomic import AtomicWriteError
from ip_finder.storage import (
    Database,
    ExportRepository,
    ScanRepository,
    SiteRepository,
)
from ip_finder.web import WebContext, create_app
from ip_finder.web import export as web_export
from tests.unit.factories import (
    FIXED_END,
    FIXED_START,
    make_host_record,
    make_ip_record,
    make_scan_result,
)

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
DEFAULT_ORIGIN = "http://127.0.0.1:8765"

SiteSpec = tuple[str, SitePolicy, tuple[HostRecord, ...]]


def _clock() -> datetime:
    return FIXED_NOW


def _context(tmp_path: Path, *, db_path: Path, portable: bool = True) -> WebContext:
    if portable:
        runtime = detect_runtime_paths(
            env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
            cwd=tmp_path,
        )
    else:
        runtime = detect_runtime_paths(env={}, cwd=tmp_path)
    return WebContext(
        paths=runtime,
        config=AppConfig(),
        db_path=db_path,
        clock=_clock,
    )


def _seed_db(tmp_path: Path, specs: Iterable[SiteSpec]) -> Path:
    db_path = tmp_path / "export.db"
    with Database(db_path) as database:
        database.migrate()
        sites = SiteRepository(database)
        scans = ScanRepository(database)
        for site_key, policy, hosts in specs:
            sites.add(site_key, f"https://{site_key}/", policy=policy, now=FIXED_START)
            scan = make_scan_result(
                hosts=hosts,
                site_key=site_key,
                requested_url=f"https://{site_key}/",
                final_url=f"https://{site_key}/",
                scan_id=uuid4(),
                started_at=FIXED_START,
                finished_at=FIXED_END,
            )
            scans.save_scan(scan, now=FIXED_START)
    return db_path


def _seed_rich_library(tmp_path: Path) -> Path:
    proxy_host = make_host_record(
        "www.proxy.example",
        canonical_key="proxy.example",
        ips=(
            make_ip_record("93.184.216.34", bgp_prefix="93.184.216.0/24"),
            make_ip_record("2001:4860:4860::8888", bgp_prefix="2001:4860:4860::/48"),
        ),
    )
    direct_host = make_host_record(
        "www.direct.example",
        canonical_key="direct.example",
        ips=(make_ip_record("93.184.216.50", bgp_prefix="93.184.216.0/24"),),
    )
    return _seed_db(
        tmp_path,
        [
            ("proxy.example", SitePolicy.PROXY, (proxy_host,)),
            ("direct.example", SitePolicy.DIRECT, (direct_host,)),
        ],
    )


def _replace_proxy_scan(db_path: Path) -> None:
    with Database(db_path) as database:
        database.migrate()
        scan = make_scan_result(
            hosts=(
                make_host_record(
                    "www.proxy.example",
                    canonical_key="proxy.example",
                    ips=(make_ip_record("93.184.216.70"),),
                ),
            ),
            site_key="proxy.example",
            requested_url="https://proxy.example/",
            final_url="https://proxy.example/",
            scan_id=uuid4(),
            started_at=FIXED_START,
            finished_at=FIXED_END,
        )
        ScanRepository(database).save_scan(scan, now=FIXED_END)


def _preview_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "exporter": "clash",
        "policy": "all",
        "mode": "diff",
        "layout": "split",
        "overlap": "warn",
        "include_passive": False,
        "include_bgp_prefixes": True,
        "force_shared_cdn": False,
    }
    payload.update(overrides)
    return payload


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf}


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


def _snapshot_files(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


@pytest.mark.asyncio
async def test_export_preview_all_and_diff_are_read_only(tmp_path: Path) -> None:
    db_path = _seed_rich_library(tmp_path)
    context = _context(tmp_path, db_path=db_path)
    before_db = _snapshot_database(db_path)
    before_files = _snapshot_files(tmp_path)

    app = create_app(context)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        session = await client.get("/api/session")
        assert session.status_code == 200
        headers = _auth_headers(session.json()["csrf_token"])

        for mode in ("all", "diff"):
            response = await client.post(
                "/api/export/preview",
                json=_preview_payload(mode=mode),
                headers=headers,
            )
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            assert "content-security-policy" in response.headers
            body = response.json()
            assert set(body) == {"artifacts", "warnings", "removed", "fingerprint"}
            assert body["fingerprint"]
            assert [item["relative_name"] for item in body["artifacts"]] == [
                "rules.proxy.yaml",
                "rules.direct.yaml",
            ]
            assert any(item["content"].strip() for item in body["artifacts"])
            assert body["removed"] == []
            warning_codes = {item["code"] for item in body["warnings"]}
            if mode == "diff":
                assert "first_diff_export" in warning_codes

    assert _snapshot_database(db_path) == before_db
    assert _snapshot_files(tmp_path) == before_files
    assert not (tmp_path / "portable-root").exists()


@pytest.mark.asyncio
async def test_export_preview_rejects_paths_and_invalid_parameters(tmp_path: Path) -> None:
    db_path = _seed_rich_library(tmp_path)
    context = _context(tmp_path, db_path=db_path)
    app = create_app(context)
    transport = httpx.ASGITransport(app=app)
    before_files = _snapshot_files(tmp_path)
    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])

        for extra in ("output_dir", "path", "filename", "full_path"):
            response = await client.post(
                "/api/export/preview",
                json=_preview_payload(**{extra: str(tmp_path / "escaped")}),
                headers=headers,
            )
            assert response.status_code == 422
            assert response.json()["error"]["code"] == "invalid_export_request"

        assert not (tmp_path / "escaped").exists()

        invalid_payloads = [
            _preview_payload(mode="partial"),
            _preview_payload(policy="combined"),
            _preview_payload(layout="single"),
            _preview_payload(overlap="allow"),
            _preview_payload(include_passive="yes"),
            _preview_payload(sites="proxy.example"),
            _preview_payload(sites=[""]),
            _preview_payload(proxy_group="bad,group"),
            _preview_payload(exporter=""),
        ]
        for payload in invalid_payloads:
            response = await client.post(
                "/api/export/preview",
                json=payload,
                headers=headers,
            )
            assert response.status_code == 422
            assert response.json()["error"]["code"] == "invalid_export_request"

        invalid_layout = await client.post(
            "/api/export/preview",
            json=_preview_payload(policy="proxy", layout="combined"),
            headers=headers,
        )
        assert invalid_layout.status_code == 422
        assert invalid_layout.json()["error"]["code"] == "invalid_export_request"
        assert "combined" not in invalid_layout.json()["error"]["message"]

        unknown_exporter = await client.post(
            "/api/export/preview",
            json=_preview_payload(exporter="wireguard"),
            headers=headers,
        )
        assert unknown_exporter.status_code == 422
        assert unknown_exporter.json()["error"]["code"] == "invalid_export_request"

        missing_csrf = await client.post(
            "/api/export/preview",
            json=_preview_payload(),
            headers={"origin": DEFAULT_ORIGIN},
        )
        assert missing_csrf.status_code == 403
        assert missing_csrf.json()["error"]["code"] == "invalid_csrf"

    assert _snapshot_files(tmp_path) == before_files


@pytest.mark.asyncio
async def test_export_commit_diff_moves_cursor_cleans_staging_and_updates_base(
    tmp_path: Path,
) -> None:
    db_path = _seed_rich_library(tmp_path)
    context = _context(tmp_path, db_path=db_path)
    app = create_app(context)
    transport = httpx.ASGITransport(app=app)
    payload = _preview_payload()

    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])

        first_preview_response = await client.post(
            "/api/export/preview",
            json=payload,
            headers=headers,
        )
        assert first_preview_response.status_code == 200
        first_preview = first_preview_response.json()
        assert "first_diff_export" in {item["code"] for item in first_preview["warnings"]}

        commit_response = await client.post(
            "/api/export/commit",
            json={**payload, "fingerprint": first_preview["fingerprint"]},
            headers=headers,
        )
        assert commit_response.status_code == 200
        assert commit_response.headers["cache-control"] == "no-store"
        commit_body = commit_response.json()
        assert commit_body["committed"] is True
        assert commit_body["exporter"] == "clash"
        assert commit_body["mode"] == "diff"
        assert [item["policy"] for item in commit_body["policies"]] == ["proxy", "direct"]
        assert all(item["artifacts"] for item in commit_body["policies"])
        assert commit_body["policies"][0]["item_count"] > 0
        assert str(tmp_path) not in commit_response.text
        assert "portable-root" not in commit_response.text

        assert context.paths.tmp_dir is not None
        assert list(context.paths.tmp_dir.iterdir()) == []

        with Database(db_path) as database:
            repository = ExportRepository(database)
            manifests = repository.list_manifests()
            assert len(manifests) == 2
            proxy_cursor = repository.get_cursor(
                "clash",
                ("proxy.example", "direct.example"),
                policy=SitePolicy.PROXY,
            )
            direct_cursor = repository.get_cursor(
                "clash",
                ("proxy.example", "direct.example"),
                policy=SitePolicy.DIRECT,
            )
            assert proxy_cursor is not None
            assert direct_cursor is not None
            assert repository.get_rule_snapshot(proxy_cursor)
            assert repository.get_rule_snapshot(direct_cursor)
            assert {manifest.export_id for manifest in manifests} == {
                proxy_cursor,
                direct_cursor,
            }

        after_commit = await client.post(
            "/api/export/preview",
            json=payload,
            headers=headers,
        )
        assert after_commit.status_code == 200
        after_commit_body = after_commit.json()
        assert after_commit_body["fingerprint"] != first_preview["fingerprint"]
        assert "first_diff_export" not in {item["code"] for item in after_commit_body["warnings"]}

        _replace_proxy_scan(db_path)
        changed_preview_response = await client.post(
            "/api/export/preview",
            json=payload,
            headers=headers,
        )
        assert changed_preview_response.status_code == 200
        changed_preview = changed_preview_response.json()
        assert changed_preview["fingerprint"] != after_commit_body["fingerprint"]
        assert changed_preview["removed"]
        removed_sidecar = next(
            item
            for item in changed_preview["artifacts"]
            if item["relative_name"] == "rules.proxy.yaml.removed.txt"
        )
        assert removed_sidecar["content"] == "".join(
            f"{item['kind']}:{item['value']}\n"
            for item in sorted(
                changed_preview["removed"],
                key=lambda rule: f"{rule['kind']}:{rule['value']}",
            )
        )

        second_commit = await client.post(
            "/api/export/commit",
            json={**payload, "fingerprint": changed_preview["fingerprint"]},
            headers=headers,
        )
        assert second_commit.status_code == 200
        assert list(context.paths.tmp_dir.iterdir()) == []

    with Database(db_path) as database:
        assert len(ExportRepository(database).list_manifests()) == 4


@pytest.mark.asyncio
async def test_export_commit_rejects_all_mode_and_stale_fingerprint(tmp_path: Path) -> None:
    db_path = _seed_rich_library(tmp_path)
    context = _context(tmp_path, db_path=db_path)
    app = create_app(context)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])

        all_payload = _preview_payload(mode="all")
        all_preview = await client.post(
            "/api/export/preview",
            json=all_payload,
            headers=headers,
        )
        assert all_preview.status_code == 200
        before = _snapshot_database(db_path)

        all_commit = await client.post(
            "/api/export/commit",
            json={**all_payload, "fingerprint": all_preview.json()["fingerprint"]},
            headers=headers,
        )
        assert all_commit.status_code == 422
        assert all_commit.json()["error"]["code"] == "commit_requires_diff"
        assert _snapshot_database(db_path) == before
        assert not (tmp_path / "portable-root").exists()

        diff_payload = _preview_payload()
        diff_preview = await client.post(
            "/api/export/preview",
            json=diff_payload,
            headers=headers,
        )
        assert diff_preview.status_code == 200

        stale = await client.post(
            "/api/export/commit",
            json={**diff_payload, "fingerprint": "0" * 64},
            headers=headers,
        )
        assert stale.status_code == 409
        assert stale.json()["error"]["code"] == "export_preview_stale"
        assert _snapshot_database(db_path) == before
        assert not (tmp_path / "portable-root").exists()

        for bad_payload in (
            diff_payload,
            {**diff_payload, "fingerprint": ""},
            {**diff_payload, "fingerprint": 123},
            {**diff_payload, "fingerprint": diff_preview.json()["fingerprint"], "path": "x"},
            {
                **diff_payload,
                "fingerprint": diff_preview.json()["fingerprint"],
                "output_dir": str(tmp_path / "escaped"),
            },
        ):
            response = await client.post(
                "/api/export/commit",
                json=bad_payload,
                headers=headers,
            )
            assert response.status_code == 422
            assert response.json()["error"]["code"] == "invalid_export_request"

        assert not (tmp_path / "escaped").exists()
        assert _snapshot_database(db_path) == before

        missing_csrf = await client.post(
            "/api/export/commit",
            json={**diff_payload, "fingerprint": diff_preview.json()["fingerprint"]},
            headers={"origin": DEFAULT_ORIGIN},
        )
        assert missing_csrf.status_code == 403
        assert missing_csrf.json()["error"]["code"] == "invalid_csrf"


@pytest.mark.asyncio
async def test_export_commit_staging_write_failure_preserves_state_and_cleans_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _seed_rich_library(tmp_path)
    context = _context(tmp_path, db_path=db_path)
    app = create_app(context)
    transport = httpx.ASGITransport(app=app)
    payload = _preview_payload()

    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])
        preview = await client.post(
            "/api/export/preview",
            json=payload,
            headers=headers,
        )
        assert preview.status_code == 200
        before = _snapshot_database(db_path)

        def fail_atomic_write(*args: object, **kwargs: object) -> None:
            del args, kwargs
            raise AtomicWriteError("simulated staging write failure")

        monkeypatch.setattr(
            "ip_finder.services.export.atomic_write_many",
            fail_atomic_write,
        )
        failed = await client.post(
            "/api/export/commit",
            json={**payload, "fingerprint": preview.json()["fingerprint"]},
            headers=headers,
        )
        assert failed.status_code == 400
        assert failed.json() == {
            "error": {
                "code": "export_failed",
                "message": "Export failed.",
            }
        }
        assert str(tmp_path) not in failed.text
        assert "Traceback" not in failed.text
        assert _snapshot_database(db_path) == before
        assert context.paths.tmp_dir is not None
        assert list(context.paths.tmp_dir.iterdir()) == []


def test_export_staging_uses_portable_tmp_and_system_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    portable = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    with web_export.export_staging(portable) as staging:
        assert portable.tmp_dir is not None
        assert staging.parent == portable.tmp_dir
        (staging / "artifact.txt").write_text("state", encoding="utf-8")
        assert staging.is_dir()
    assert not staging.exists()
    assert portable.tmp_dir is not None
    assert list(portable.tmp_dir.iterdir()) == []

    system = detect_runtime_paths(env={}, cwd=tmp_path)
    real_mkdtemp = tempfile.mkdtemp
    calls: list[Any] = []

    def recording_mkdtemp(*, prefix: str | None = None, dir: Any = None) -> str:
        calls.append(dir)
        return real_mkdtemp(prefix=prefix, dir=dir)

    monkeypatch.setattr(tempfile, "mkdtemp", recording_mkdtemp)
    with web_export.export_staging(system) as system_staging:
        assert calls == [None]
        assert system_staging.is_dir()
    assert not system_staging.exists()
