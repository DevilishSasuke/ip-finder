"""Offline release acceptance tests for the local Web UI and packaged boundaries."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

import httpx
import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import SCHEMA_VERSION, HostRecord
from ip_finder.paths import detect_runtime_paths
from ip_finder.services.database import open_database
from ip_finder.storage import MIGRATIONS, ScanRepository
from ip_finder.web import BrowserJobQueue, WebContext, create_app
from ip_finder.web import app as web_app
from ip_finder.web.csp import APP_CSP, REPORT_CSP
from ip_finder.web.jobs import JobKind, JobSnapshot

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
DEFAULT_ORIGIN = "http://127.0.0.1:8765"
BOUNDARY = "----ipfinderacceptanceboundary"
WEB_DEP_SCHEMA_VERSION = 2


def _clock() -> datetime:
    return FIXED_NOW


def _context(
    tmp_path: Path,
    *,
    queue: BrowserJobQueue | None = None,
) -> WebContext:
    runtime = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    return WebContext(
        paths=runtime,
        config=AppConfig(),
        db_path=runtime.db_path,
        clock=_clock,
        queue=queue,
    )


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf}


def _multipart_body(parts: list[tuple[str, str, bytes]]) -> bytes:
    chunks: list[bytes] = []
    for name, filename, content in parts:
        chunks.append(f"--{BOUNDARY}\r\n".encode("ascii"))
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
    chunks.append(f"--{BOUNDARY}--\r\n".encode("ascii"))
    return b"".join(chunks)


def _multipart_headers(*, body_length: int | None = None) -> dict[str, str]:
    headers = {"content-type": f"multipart/form-data; boundary={BOUNDARY}"}
    if body_length is not None:
        headers["content-length"] = str(body_length)
    return headers


def _noop_runner(job: JobSnapshot) -> object:
    del job
    return None


class ScanWritingRunner:
    """Fake browser runner that persists a deterministic scan for each job."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._calls: list[tuple[str, JobKind]] = []
        self._scan_ids: list[str] = []

    def __call__(self, job: JobSnapshot) -> object:
        with self._lock:
            index = len(self._calls)
            self._calls.append((job.site_key, job.kind))
            scan_id = uuid5(NAMESPACE_URL, f"https://{job.site_key}/acceptance/{index}")
            self._scan_ids.append(str(scan_id))
        host: HostRecord = _make_host(job.site_key)
        scan = _make_scan(job.site_key, scan_id=scan_id, hosts=(host,))
        database = open_database(self._db_path)
        try:
            ScanRepository(database).save_scan(scan, now=FIXED_NOW)
        finally:
            database.close()
        return scan

    def snapshot(self) -> tuple[list[tuple[str, JobKind]], list[str]]:
        with self._lock:
            return list(self._calls), list(self._scan_ids)


def _make_host(site_key: str) -> HostRecord:
    from tests.unit.factories import make_host_record, make_ip_record

    return make_host_record(
        f"www.{site_key}",
        canonical_key=site_key,
        ips=(make_ip_record("93.184.216.34"),),
    )


def _make_scan(site_key: str, *, scan_id: Any, hosts: tuple[HostRecord, ...]) -> Any:
    from tests.unit.factories import FIXED_END, FIXED_START, make_scan_result

    return make_scan_result(
        hosts=hosts,
        site_key=site_key,
        requested_url=f"https://{site_key}/App",
        final_url=f"https://www.{site_key}/App",
        scan_id=scan_id,
        started_at=FIXED_START,
        finished_at=FIXED_END,
    )


def _export_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "exporter": "clash",
        "policy": "proxy",
        "mode": "diff",
        "layout": "split",
        "overlap": "warn",
        "include_passive": False,
        "include_bgp_prefixes": False,
        "force_shared_cdn": False,
    }
    payload.update(overrides)
    return payload


def _assert_tmp_is_clean(context: WebContext) -> None:
    tmp_dir = context.paths.tmp_dir
    assert tmp_dir is not None
    assert not tmp_dir.exists() or list(tmp_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_full_web_acceptance_flow_from_add_site_to_tools(tmp_path: Path) -> None:
    runtime = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    config = AppConfig()
    runner = ScanWritingRunner(runtime.db_path)
    queue = BrowserJobQueue(
        db_path=runtime.db_path,
        config=config,
        runner=runner,
        clock=_clock,
    )
    context = WebContext(
        paths=runtime,
        config=config,
        db_path=runtime.db_path,
        clock=_clock,
        queue=queue,
    )
    app = create_app(context)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
            health = await client.get("/api/health")
            assert health.status_code == 200
            assert health.json()["mode"] == "portable"

            session = await client.get("/api/session")
            assert session.status_code == 200
            headers = _auth_headers(session.json()["csrf_token"])

            checked = await client.post(
                "/api/sites/check",
                json={"url": "https://www.example.com/App?token=secret#frag"},
                headers=headers,
            )
            assert checked.status_code == 200
            assert checked.json() == {
                "normalized_url": "https://www.example.com/App",
                "site_key": "example.com",
                "exists": False,
                "existing_policy": None,
            }
            assert not runtime.db_path.exists()

            added = await client.post(
                "/api/sites",
                json={
                    "url": "https://www.example.com/App?token=secret#frag",
                    "policy": "proxy",
                },
                headers=headers,
            )
            assert added.status_code == 201
            assert added.json()["site"]["site_key"] == "example.com"
            assert added.json()["site"]["url"] == "https://www.example.com/App"
            assert added.json()["site"]["policy"] == "proxy"
            assert "secret" not in added.text
            assert "frag" not in added.text

            queued = await client.post(
                "/api/queue/scan",
                json={"site_key": "example.com"},
                headers=headers,
            )
            assert queued.status_code == 202
            assert queued.json()["job"]["kind"] == "scan"
            assert queue.wait_for_idle(3.0) is True
            calls, scan_ids = runner.snapshot()
            assert calls == [("example.com", JobKind.SCAN)]
            assert len(scan_ids) == 1
            first_scan_id = scan_ids[0]

            details = await client.get("/api/sites/example.com")
            assert details.status_code == 200
            body = details.json()
            assert body["site"]["status"] == "ok"
            assert body["latest_scan"]["scan_id"] == first_scan_id
            assert body["latest_scan"]["requested_url"] == "https://example.com/App"
            assert body["latest_scan"]["final_url"] == "https://www.example.com/App"
            assert [host["hostname"] for host in body["latest_scan"]["included_hosts"]] == [
                "www.example.com"
            ]
            assert "secret" not in details.text
            assert "frag" not in details.text

            report = await client.get("/api/reports", params={"site_key": "example.com"})
            assert report.status_code == 200
            assert report.headers["content-security-policy"] == REPORT_CSP
            assert report.headers["cache-control"] == "no-store"
            assert "example.com" in report.text
            assert "secret" not in report.text
            assert "#frag" not in report.text
            assert list(tmp_path.rglob("*.html")) == []

            payload = _export_payload()
            preview = await client.post(
                "/api/export/preview",
                json=payload,
                headers=headers,
            )
            assert preview.status_code == 200
            preview_body = preview.json()
            assert [item["relative_name"] for item in preview_body["artifacts"]] == ["rules.yaml"]
            assert preview_body["artifacts"][0]["content"].strip()
            assert preview_body["fingerprint"]
            assert "first_diff_export" in {item["code"] for item in preview_body["warnings"]}
            assert list(tmp_path.rglob("*.yaml")) == []
            _assert_tmp_is_clean(context)

            committed = await client.post(
                "/api/export/commit",
                json={**payload, "fingerprint": preview_body["fingerprint"]},
                headers=headers,
            )
            assert committed.status_code == 200
            assert committed.json()["committed"] is True
            assert committed.json()["mode"] == "diff"
            assert [item["policy"] for item in committed.json()["policies"]] == ["proxy"]
            assert committed.json()["policies"][0]["item_count"] > 0
            assert str(tmp_path) not in committed.text
            assert "Traceback" not in committed.text
            assert list(tmp_path.rglob("*.yaml")) == []
            assert list(tmp_path.rglob("*.removed.txt")) == []
            _assert_tmp_is_clean(context)

            after_commit = await client.post(
                "/api/export/preview",
                json=payload,
                headers=headers,
            )
            assert after_commit.status_code == 200
            assert "first_diff_export" not in {
                item["code"] for item in after_commit.json()["warnings"]
            }

            current_config = await client.get("/api/config")
            assert current_config.status_code == 200
            assert current_config.json()["mode"] == "portable"
            assert current_config.json()["paths"]["db_path"] == str(runtime.db_path)
            assert "password" not in current_config.text.lower()
            _assert_tmp_is_clean(context)

            library_export = await client.get("/api/library/export")
            assert library_export.status_code == 200
            exported_document = json.loads(library_export.content.decode("utf-8"))
            assert exported_document == {
                "schema_version": WEB_DEP_SCHEMA_VERSION,
                "sites": [
                    {"url": "https://www.example.com/App", "policy": "proxy"},
                ],
            }
            assert "secret" not in library_export.text
            _assert_tmp_is_clean(context)

            import_body = _multipart_body(
                [("file", "../../evil\\library.json", library_export.content)]
            )
            imported = await client.post(
                "/api/library/import",
                content=import_body,
                headers={
                    **headers,
                    **_multipart_headers(body_length=len(import_body)),
                },
            )
            assert imported.status_code == 200
            assert imported.json() == {
                "added": [],
                "already_present": ["example.com"],
                "policy_mismatches": [],
            }
            assert not (tmp_path / "evil.json").exists()
            _assert_tmp_is_clean(context)

            backup = await client.get("/api/backup")
            assert backup.status_code == 200
            assert backup.content.startswith(b"SQLite format 3\x00")
            assert "Traceback" not in backup.text
            _assert_tmp_is_clean(context)

            restore_body = _multipart_body(
                [
                    ("force", "", b"true"),
                    ("file", "../../evil.sqlite", backup.content),
                ]
            )
            restored = await client.post(
                "/api/restore",
                content=restore_body,
                headers={
                    **headers,
                    **_multipart_headers(body_length=len(restore_body)),
                },
            )
            assert restored.status_code == 200
            assert restored.json() == {"restored": True}
            assert not (tmp_path / "evil.sqlite").exists()
            _assert_tmp_is_clean(context)

            sites_after_restore = await client.get("/api/sites")
            assert sites_after_restore.status_code == 200
            assert [item["site_key"] for item in sites_after_restore.json()["sites"]] == [
                "example.com"
            ]

            benchmark_status = await client.get("/api/benchmark")
            assert benchmark_status.status_code == 200
            assert benchmark_status.json()["available"] is False
            assert benchmark_status.json()["reason"]
            assert "Traceback" not in benchmark_status.text

            benchmark_start = await client.post("/api/benchmark", headers=headers)
            assert benchmark_start.status_code == 404
            assert benchmark_start.json()["error"]["code"] == "benchmark_unavailable"
            assert str(tmp_path) not in benchmark_start.text
            assert "Traceback" not in benchmark_start.text
            _assert_tmp_is_clean(context)

        assert list(tmp_path.rglob("*.yaml")) == []
        assert list(tmp_path.rglob("*.removed.txt")) == []
        assert list(tmp_path.rglob("*.html")) == []
    finally:
        queue.shutdown(timeout=3.0)


@pytest.mark.asyncio
async def test_release_security_upload_limits_and_error_regressions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    queue = BrowserJobQueue(runner=_noop_runner, clock=_clock)
    context = _context(tmp_path, queue=queue)
    app = create_app(context)
    monkeypatch.setattr(web_app, "MAX_LIBRARY_JSON_BYTES", 128)
    monkeypatch.setattr(web_app, "MAX_SQLITE_RESTORE_BYTES", 128)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
            for path in ("/", "/api/health", "/api/sites"):
                bad_host = await client.get(path, headers={"host": "evil.example:8765"})
                assert bad_host.status_code == 403
                assert bad_host.json()["error"]["code"] == "invalid_host"
                assert bad_host.headers["content-security-policy"] == APP_CSP
                assert "Traceback" not in bad_host.text

            spoofed_host = await client.get(
                "/api/health",
                headers={
                    "host": "evil.example:8765",
                    "x-forwarded-host": "127.0.0.1:8765",
                },
            )
            assert spoofed_host.status_code == 403
            assert spoofed_host.json()["error"]["code"] == "invalid_host"

            missing_origin = await client.post(
                "/api/sites",
                json={"url": "https://example.com/", "policy": "proxy"},
            )
            assert missing_origin.status_code == 403
            assert missing_origin.json()["error"]["code"] == "invalid_origin"

            session = await client.get("/api/session")
            assert session.status_code == 200
            headers = _auth_headers(session.json()["csrf_token"])

            missing_csrf = await client.post(
                "/api/sites",
                json={"url": "https://example.com/", "policy": "proxy"},
                headers={"origin": DEFAULT_ORIGIN},
            )
            assert missing_csrf.status_code == 403
            assert missing_csrf.json()["error"]["code"] == "invalid_csrf"

            wrong_origin = await client.post(
                "/api/sites",
                json={"url": "https://example.com/", "policy": "proxy"},
                headers={
                    "origin": "http://evil.example:8765",
                    "x-csrf-token": headers["x-csrf-token"],
                },
            )
            assert wrong_origin.status_code == 403
            assert wrong_origin.json()["error"]["code"] == "invalid_origin"

            all_commit = await client.post(
                "/api/export/commit",
                json=_export_payload(mode="all", fingerprint="0" * 64),
                headers=headers,
            )
            assert all_commit.status_code == 422
            assert all_commit.json()["error"]["code"] == "commit_requires_diff"
            assert "Traceback" not in all_commit.text

            declared_body = _multipart_body([("file", "library.json", b"x" * 256)])
            chunked_import_body = _multipart_body([("file", "../../library.json", b"x" * 256)])
            chunked_restore_body = _multipart_body(
                [
                    ("force", "", b"true"),
                    ("file", "../../backup.sqlite", b"x" * 256),
                ]
            )

            async def chunked(body: bytes) -> Any:
                for index in range(0, len(body), 32):
                    yield body[index : index + 32]

            declared = await client.post(
                "/api/library/import",
                content=declared_body,
                headers={
                    **headers,
                    **_multipart_headers(body_length=len(declared_body)),
                },
            )
            assert declared.status_code == 413
            assert declared.json()["error"]["code"] == "payload_too_large"

            chunked_import = await client.post(
                "/api/library/import",
                content=chunked(chunked_import_body),
                headers={**headers, **_multipart_headers()},
            )
            assert chunked_import.status_code == 413
            assert chunked_import.json()["error"]["code"] == "payload_too_large"

            chunked_restore = await client.post(
                "/api/restore",
                content=chunked(chunked_restore_body),
                headers={**headers, **_multipart_headers()},
            )
            assert chunked_restore.status_code == 413
            assert chunked_restore.json()["error"]["code"] == "payload_too_large"

            async def oversized_json() -> Any:
                yield b'{"url":"'
                for _ in range(17):
                    yield b"a" * (64 * 1024)
                yield b'"'

            oversized_check = await client.post(
                "/api/sites/check",
                content=oversized_json(),
                headers=headers,
            )
            assert oversized_check.status_code == 413
            assert oversized_check.json()["error"]["code"] == "payload_too_large"
            assert "Traceback" not in oversized_check.text

            sites = await client.get("/api/sites")
            assert sites.status_code == 200
            assert sites.json()["sites"] == []

            benchmark_status = await client.get("/api/benchmark")
            assert benchmark_status.status_code == 200
            assert benchmark_status.json()["available"] is False
            benchmark_start = await client.post("/api/benchmark", headers=headers)
            assert benchmark_start.status_code == 404
            assert benchmark_start.json()["error"]["code"] == "benchmark_unavailable"
            assert "Traceback" not in benchmark_start.text

            _assert_tmp_is_clean(context)
    finally:
        queue.shutdown(timeout=3.0)


def _blocked_subprocess(code: str) -> subprocess.CompletedProcess[str]:
    blocker = """
import sys

class Blocker:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {
            'fastapi', 'starlette', 'uvicorn', 'multipart', 'python_multipart'
        }:
            raise ModuleNotFoundError(f'blocked {fullname}')
        return None

sys.meta_path.insert(0, Blocker())
"""
    return subprocess.run(
        [sys.executable, "-c", blocker + code],
        cwd=PROJECT_ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def test_app_factory_without_web_extras_gives_install_instruction() -> None:
    completed = _blocked_subprocess(
        """
import ip_finder.web
from ip_finder.web.errors import WebDependencyError

try:
    ip_finder.web.create_app()
except WebDependencyError as exc:
    assert 'pip install -e ".[web]"' in str(exc), str(exc)
else:
    raise AssertionError('create_app should fail without web extras')
assert 'fastapi' not in __import__('sys').modules
"""
    )
    assert completed.returncode == 0, completed.stderr


def test_cli_web_without_web_extras_reports_install_hint(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    config_path.write_text("schema_version = 1\n", encoding="utf-8")
    env = os.environ.copy()
    env["IP_FINDER_HOME"] = str(tmp_path / "portable-root")
    blocker = """
import sys

class Blocker:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {
            'fastapi', 'starlette', 'uvicorn', 'multipart', 'python_multipart'
        }:
            raise ModuleNotFoundError(f'blocked {fullname}')
        return None

sys.meta_path.insert(0, Blocker())
"""
    code = (
        "import sys\n"
        'sys.argv = ["ip-finder", "--config", sys.argv[1], "web", "--no-browser"]\n'
        "from ip_finder.cli.app import main\n"
        "main()\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", blocker + code, str(config_path)],
        cwd=PROJECT_ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    output = f"{completed.stdout}\n{completed.stderr}"
    assert completed.returncode != 0
    assert 'pip install -e ".[web]"' in output
    assert "Traceback" not in output


def test_frozen_schema_and_migrations_remain_at_v2() -> None:
    assert SCHEMA_VERSION == WEB_DEP_SCHEMA_VERSION
    assert [(migration.version, migration.name) for migration in MIGRATIONS] == [
        (1, "initial library and history schema"),
        (2, "site policies, policy cursors and export rule snapshots"),
    ]
