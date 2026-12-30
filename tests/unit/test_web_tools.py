"""Offline integration tests for the secondary tools API."""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
import threading
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from ip_finder.config import AppConfig, DnsSettings
from ip_finder.contracts import ProxyConfig, SitePolicy
from ip_finder.paths import detect_runtime_paths
from ip_finder.services.backup import backup_database
from ip_finder.storage import Database, SiteRepository
from ip_finder.web import BrowserJobQueue, WebContext, create_app
from ip_finder.web import app as web_app

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
DEFAULT_ORIGIN = "http://127.0.0.1:8765"
BOUNDARY = "----ipfindertoolsboundary"


def _clock() -> datetime:
    return FIXED_NOW


def _context(
    tmp_path: Path,
    *,
    db_path: Path | None = None,
    config: AppConfig | None = None,
    portable: bool = True,
    queue: BrowserJobQueue | None = None,
) -> WebContext:
    if portable:
        runtime = detect_runtime_paths(
            env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
            cwd=tmp_path,
        )
    else:
        runtime = detect_runtime_paths(env={}, cwd=tmp_path)
    resolved_db = runtime.db_path if db_path is None else db_path
    return WebContext(
        paths=runtime,
        config=AppConfig() if config is None else config,
        db_path=resolved_db,
        clock=_clock,
        queue=queue,
    )


def _seed_db(
    tmp_path: Path,
    specs: Iterable[tuple[str, SitePolicy]],
    *,
    name: str = "tools.db",
) -> Path:
    db_path = tmp_path / name
    with Database(db_path) as database:
        database.migrate()
        repository = SiteRepository(database)
        for site_key, policy in specs:
            repository.add(
                site_key,
                f"https://{site_key}/",
                policy=policy,
                now=FIXED_NOW,
            )
    return db_path


def _site_policies(db_path: Path) -> dict[str, SitePolicy]:
    with Database(db_path) as database:
        database.migrate()
        return {site.site_key: site.policy for site in SiteRepository(database).list_sites()}


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf}


def _multipart_body(
    parts: list[tuple[str, str, bytes]],
    *,
    boundary: str = BOUNDARY,
) -> bytes:
    chunks: list[bytes] = []
    for name, filename, content in parts:
        chunks.append(f"--{boundary}\r\n".encode("ascii"))
        if filename:
            chunks.append(
                (
                    f'Content-Disposition: form-data; name="{name}"; '
                    f'filename="{filename}"\r\n'
                    "Content-Type: application/octet-stream\r\n\r\n"
                ).encode()
            )
        else:
            chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        chunks.append(content)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(chunks)


def _multipart_headers(body_length: int | None = None) -> dict[str, str]:
    headers = {"content-type": f"multipart/form-data; boundary={BOUNDARY}"}
    if body_length is not None:
        headers["content-length"] = str(body_length)
    return headers


def _portable_tmp(context: WebContext) -> Path:
    assert context.paths.tmp_dir is not None
    return context.paths.tmp_dir


@pytest.mark.asyncio
async def test_library_export_and_import_round_trip_with_cleanup(tmp_path: Path) -> None:
    source_db = _seed_db(
        tmp_path,
        [
            ("example.com", SitePolicy.PROXY),
            ("direct.example", SitePolicy.DIRECT),
        ],
    )
    source_context = _context(tmp_path, db_path=source_db)
    source_app = create_app(source_context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=source_app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        response = await client.get("/api/library/export")
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert "attachment" in response.headers["content-disposition"]
        assert "ip-finder-library.json" in response.headers["content-disposition"]
        assert "content-security-policy" in response.headers
        exported_bytes = response.content
    document = json.loads(exported_bytes.decode("utf-8"))
    assert document == {
        "schema_version": 2,
        "sites": [
            {"url": "https://direct.example/", "policy": "direct"},
            {"url": "https://example.com/", "policy": "proxy"},
        ],
    }
    assert list(_portable_tmp(source_context).iterdir()) == []

    target_db = tmp_path / "target.db"
    target_context = _context(tmp_path, db_path=target_db)
    target_app = create_app(target_context)
    body = _multipart_body([("file", "../../evil\\library.json", exported_bytes)])
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=target_app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])
        imported = await client.post(
            "/api/library/import",
            content=body,
            headers={**headers, **_multipart_headers(len(body))},
        )
        assert imported.status_code == 200
        assert imported.headers["cache-control"] == "no-store"
        assert imported.json() == {
            "added": ["direct.example", "example.com"],
            "already_present": [],
            "policy_mismatches": [],
        }

        repeated_body = _multipart_body([("file", "library.json", exported_bytes)])
        repeated = await client.post(
            "/api/library/import",
            content=repeated_body,
            headers={**headers, **_multipart_headers(len(repeated_body))},
        )
        assert repeated.status_code == 200
        assert repeated.json() == {
            "added": [],
            "already_present": ["direct.example", "example.com"],
            "policy_mismatches": [],
        }

    assert _site_policies(target_db) == {
        "direct.example": SitePolicy.DIRECT,
        "example.com": SitePolicy.PROXY,
    }
    assert list(_portable_tmp(target_context).iterdir()) == []
    assert not (tmp_path / "evil.json").exists()


@pytest.mark.asyncio
async def test_library_import_rejects_invalid_json_without_partial_changes(
    tmp_path: Path,
) -> None:
    db_path = _seed_db(tmp_path, [("keep.example", SitePolicy.PROXY)])
    context = _context(tmp_path, db_path=db_path)
    app = create_app(context)
    body = _multipart_body([("file", "broken.json", b"{not json")])
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])
        response = await client.post(
            "/api/library/import",
            content=body,
            headers={**headers, **_multipart_headers(len(body))},
        )
    assert response.status_code == 400
    assert response.json() == {
        "error": {
            "code": "library_transfer_failed",
            "message": "Library transfer failed.",
        }
    }
    assert "Traceback" not in response.text
    assert str(tmp_path) not in response.text
    assert _site_policies(db_path) == {"keep.example": SitePolicy.PROXY}
    assert list(_portable_tmp(context).iterdir()) == []


@pytest.mark.asyncio
async def test_backup_and_restore_round_trip_publishes_state_event(tmp_path: Path) -> None:
    source_db = _seed_db(tmp_path, [("saved.example", SitePolicy.DIRECT)], name="source.db")
    source_context = _context(tmp_path, db_path=source_db)
    source_app = create_app(source_context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=source_app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        backup_response = await client.get("/api/backup")
        assert backup_response.status_code == 200
        assert backup_response.headers["cache-control"] == "no-store"
        assert "attachment" in backup_response.headers["content-disposition"]
        assert "ip-finder-backup.sqlite" in backup_response.headers["content-disposition"]
        backup_bytes = backup_response.content
    assert backup_bytes.startswith(b"SQLite format 3\x00")
    assert list(_portable_tmp(source_context).iterdir()) == []

    target_db = _seed_db(tmp_path, [("old.example", SitePolicy.PROXY)], name="target.db")
    target_context = _context(tmp_path, db_path=target_db)
    target_app = create_app(target_context)
    broker = target_app.state.web_events
    subscription = broker.subscribe(loop=asyncio.get_running_loop())
    try:
        body = _multipart_body(
            [
                ("force", "", b"true"),
                ("file", "../../backup.sqlite", backup_bytes),
            ]
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=target_app),
            base_url=DEFAULT_ORIGIN,
        ) as client:
            session = await client.get("/api/session")
            headers = _auth_headers(session.json()["csrf_token"])
            restored = await client.post(
                "/api/restore",
                content=body,
                headers={**headers, **_multipart_headers(len(body))},
            )
            assert restored.status_code == 200
            assert restored.json() == {"restored": True}
            assert restored.headers["cache-control"] == "no-store"

            sites = await client.get("/api/sites")
            assert sites.status_code == 200
            assert [item["site_key"] for item in sites.json()["sites"]] == ["saved.example"]

        event = await asyncio.wait_for(subscription.queue.get(), timeout=1.0)
        assert event.event == "state.updated"
        assert event.data == {"reason": "restore"}
    finally:
        broker.unsubscribe(subscription)

    assert _site_policies(target_db) == {"saved.example": SitePolicy.DIRECT}
    assert list(_portable_tmp(target_context).iterdir()) == []
    assert not (tmp_path / "backup.sqlite").exists()


@pytest.mark.asyncio
async def test_restore_requires_force_and_rejects_corrupt_sqlite_safely(
    tmp_path: Path,
) -> None:
    db_path = _seed_db(tmp_path, [("keep.example", SitePolicy.PROXY)])
    context = _context(tmp_path, db_path=db_path)
    app = create_app(context)
    backup_body = _multipart_body(
        [
            ("force", "", b"true"),
            ("file", "backup.sqlite", b"not a sqlite database"),
        ]
    )
    unconfirmed_body = _multipart_body([("file", "backup.sqlite", b"unused")])
    disabled_body = _multipart_body(
        [
            ("force", "", b"false"),
            ("file", "backup.sqlite", b"unused"),
        ]
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])
        missing_force = await client.post(
            "/api/restore",
            content=unconfirmed_body,
            headers={**headers, **_multipart_headers(len(unconfirmed_body))},
        )
        assert missing_force.status_code == 422
        assert missing_force.json()["error"]["code"] == "invalid_restore_request"

        false_force = await client.post(
            "/api/restore",
            content=disabled_body,
            headers={**headers, **_multipart_headers(len(disabled_body))},
        )
        assert false_force.status_code == 422
        assert false_force.json()["error"]["code"] == "invalid_restore_request"

        corrupt = await client.post(
            "/api/restore",
            content=backup_body,
            headers={**headers, **_multipart_headers(len(backup_body))},
        )
    assert corrupt.status_code == 400
    assert corrupt.json() == {
        "error": {
            "code": "backup_failed",
            "message": "Backup operation failed.",
        }
    }
    assert "Traceback" not in corrupt.text
    assert str(tmp_path) not in corrupt.text
    assert _site_policies(db_path) == {"keep.example": SitePolicy.PROXY}
    assert list(_portable_tmp(context).iterdir()) == []


@pytest.mark.asyncio
async def test_restore_is_blocked_while_browser_jobs_are_active(tmp_path: Path) -> None:
    source_db = _seed_db(tmp_path, [("saved.example", SitePolicy.PROXY)], name="source.db")
    backup_path = tmp_path / "snapshot.db"
    backup_database(source_db, backup_path)
    backup_bytes = backup_path.read_bytes()

    target_db = _seed_db(tmp_path, [("keep.example", SitePolicy.PROXY)], name="target.db")
    started = threading.Event()
    release = threading.Event()

    def blocking_runner(job: Any) -> object:
        del job
        started.set()
        release.wait(5)
        return None

    queue = BrowserJobQueue(target_db, config=AppConfig(), clock=_clock, runner=blocking_runner)
    context = _context(tmp_path, db_path=target_db, queue=queue)
    app = create_app(context)
    queue.enqueue_scan("keep.example")
    assert started.wait(2)
    queue.enqueue_scan("queued.example")
    try:
        body = _multipart_body(
            [
                ("force", "", b"true"),
                ("file", "snapshot.db", backup_bytes),
            ]
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=DEFAULT_ORIGIN,
        ) as client:
            session = await client.get("/api/session")
            headers = _auth_headers(session.json()["csrf_token"])
            blocked = await client.post(
                "/api/restore",
                content=body,
                headers={**headers, **_multipart_headers(len(body))},
            )
        assert blocked.status_code == 409
        assert blocked.json()["error"]["code"] == "restore_blocked"
        assert _site_policies(target_db) == {"keep.example": SitePolicy.PROXY}
        tmp_dir = _portable_tmp(context)
        assert not tmp_dir.exists() or list(tmp_dir.iterdir()) == []
    finally:
        release.set()
        assert queue.wait_for_idle(5)
        queue.shutdown(5)


@pytest.mark.asyncio
async def test_upload_limits_apply_to_declared_and_chunked_bodies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _seed_db(tmp_path, [("keep.example", SitePolicy.PROXY)])
    context = _context(tmp_path, db_path=db_path)
    app = create_app(context)
    monkeypatch.setattr(web_app, "MAX_LIBRARY_JSON_BYTES", 128)
    monkeypatch.setattr(web_app, "MAX_SQLITE_RESTORE_BYTES", 128)

    declared_body = _multipart_body([("file", "library.json", b"x" * 256)])
    restore_body = _multipart_body(
        [
            ("force", "", b"true"),
            ("file", "backup.sqlite", b"x" * 256),
        ]
    )

    async def chunked(body: bytes) -> Any:
        for index in range(0, len(body), 32):
            yield body[index : index + 32]

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])

        declared = await client.post(
            "/api/library/import",
            content=declared_body,
            headers={**headers, **_multipart_headers(len(declared_body))},
        )
        assert declared.status_code == 413
        assert declared.json()["error"]["code"] == "payload_too_large"

        chunked_import = await client.post(
            "/api/library/import",
            content=chunked(declared_body),
            headers={**headers, **_multipart_headers()},
        )
        assert chunked_import.status_code == 413
        assert chunked_import.json()["error"]["code"] == "payload_too_large"

        chunked_restore = await client.post(
            "/api/restore",
            content=chunked(restore_body),
            headers={**headers, **_multipart_headers()},
        )
        assert chunked_restore.status_code == 413
        assert chunked_restore.json()["error"]["code"] == "payload_too_large"

    assert _site_policies(db_path) == {"keep.example": SitePolicy.PROXY}
    assert list(_portable_tmp(context).iterdir()) == []


@pytest.mark.asyncio
async def test_config_endpoint_exposes_safe_settings_only(tmp_path: Path) -> None:
    config = AppConfig(
        proxy=ProxyConfig(
            server="socks5://127.0.0.1:1080",
            username="proxy-user",
            password=SecretStr("proxy-secret-password"),
        ),
        dns=DnsSettings(system_fallback=False),
    )
    context = _context(tmp_path, db_path=tmp_path / "config.db", config=config)
    app = create_app(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        response = await client.get("/api/config")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["schema_version"] == 1
    assert body["mode"] == "portable"
    assert body["proxy_configured"] is True
    assert body["paths"]["db_path"] == str(tmp_path / "config.db")
    assert body["paths"]["tmp_dir"] == str(tmp_path / "portable-root" / "data" / "tmp")
    assert body["capture"]["navigation_timeout_s"] > 0
    assert body["dns"]["system_fallback"] is False
    assert body["dns"]["doh_endpoints"]
    assert body["asn"]["success_ttl_days"] == 30
    assert body["export"]["clash_proxy_group"] == "PROXY"

    text = response.text
    assert "proxy-secret-password" not in text
    assert "proxy-user" not in text
    assert "socks5://" not in text
    assert "127.0.0.1:1080" not in text
    assert "password" not in text.lower()


@pytest.mark.asyncio
async def test_system_mode_tools_use_system_temp_and_clean_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _seed_db(tmp_path, [("saved.example", SitePolicy.PROXY)])
    context = _context(tmp_path, db_path=db_path, portable=False)
    app = create_app(context)
    real_mkdtemp = tempfile.mkdtemp
    real_rmtree = shutil.rmtree
    temp_dirs: list[Any] = []
    cleaned: list[Path] = []

    def recording_mkdtemp(*, prefix: str | None = None, dir: Any = None) -> str:
        temp_dirs.append(dir)
        return real_mkdtemp(prefix=prefix, dir=dir)

    def tracked_rmtree(path: Any, *args: Any, **kwargs: Any) -> None:
        cleaned.append(Path(path))
        real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr("ip_finder.web.tools.tempfile.mkdtemp", recording_mkdtemp)
    monkeypatch.setattr("ip_finder.web.tools.shutil.rmtree", tracked_rmtree)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        backup_response = await client.get("/api/backup")
        assert backup_response.status_code == 200
        assert backup_response.content.startswith(b"SQLite format 3\x00")
    assert temp_dirs == [None]
    assert len(cleaned) == 1
    assert not cleaned[0].exists()
