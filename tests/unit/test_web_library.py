"""Offline integration tests for the library, site and report API."""

from __future__ import annotations

import asyncio
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

import httpx
import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import SitePolicy
from ip_finder.paths import detect_runtime_paths
from ip_finder.services.database import open_database
from ip_finder.services.library import LibraryService
from ip_finder.storage import ScanRepository, SiteRepository
from ip_finder.web import WebContext, create_app
from ip_finder.web.csp import REPORT_CSP
from ip_finder.web.events import SITE_UPDATED_EVENT
from ip_finder.web.jobs import INTERACTIVE_RUNNING_MESSAGE, BrowserJobQueue, JobKind, JobSnapshot
from tests.unit.factories import (
    FIXED_END,
    FIXED_START,
    make_host_record,
    make_scan_result,
)
from tests.unit.report_fixtures import make_report_scan

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
DEFAULT_ORIGIN = "http://127.0.0.1:8765"


def _clock() -> datetime:
    return FIXED_NOW


def _noop_runner(job: JobSnapshot) -> object:
    del job
    return None


class ScanWritingRunner:
    """Fake browser runner that persists a deterministic scan for each job."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._calls: list[tuple[str, JobKind, str | None]] = []
        self._scan_ids: list[str] = []

    def __call__(self, job: JobSnapshot) -> object:
        with self._lock:
            index = len(self._calls)
            self._calls.append((job.site_key, job.kind, job.message))
            scan_id = uuid5(NAMESPACE_URL, f"https://{job.site_key}/scan/{index}")
            self._scan_ids.append(str(scan_id))
        scan = make_report_scan().model_copy(update={"scan_id": scan_id, "site_key": job.site_key})
        database = open_database(self._db_path)
        try:
            ScanRepository(database).save_scan(scan, now=FIXED_END)
        finally:
            database.close()
        return scan

    def snapshot(self) -> tuple[list[tuple[str, JobKind, str | None]], list[str]]:
        with self._lock:
            return list(self._calls), list(self._scan_ids)


def _context(
    tmp_path: Path,
    *,
    queue: BrowserJobQueue | None = None,
    db_path: Path | None = None,
) -> WebContext:
    runtime = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    return WebContext(
        paths=runtime,
        config=AppConfig(),
        db_path=runtime.db_path if db_path is None else db_path,
        clock=_clock,
        queue=queue,
    )


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf}


@pytest.mark.asyncio
async def test_sites_check_add_list_details_actions_and_report_flow(tmp_path: Path) -> None:
    context = _context(tmp_path)
    runner = ScanWritingRunner(context.db_path)
    queue = BrowserJobQueue(
        db_path=context.db_path,
        config=context.config,
        runner=runner,
        clock=_clock,
    )
    app = create_app(_context(tmp_path, queue=queue))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
            session = await client.get("/api/session")
            assert session.status_code == 200
            headers = _auth_headers(session.json()["csrf_token"])

            initial = await client.get("/api/sites")
            assert initial.status_code == 200
            assert initial.json() == {"sites": []}
            assert initial.headers["cache-control"] == "no-store"

            assert not context.db_path.exists()
            checked = await client.post(
                "/api/sites/check",
                json={"url": "HTTPS://WWW.Example.COM:443/App?token=secret#frag"},
                headers=headers,
            )
            assert checked.status_code == 200
            assert checked.json() == {
                "normalized_url": "https://www.example.com/App",
                "site_key": "example.com",
                "exists": False,
                "existing_policy": None,
            }
            assert not context.db_path.exists()

            invalid_syntax = await client.post(
                "/api/sites/check",
                json={"url": "ftp://example.com/"},
                headers=headers,
            )
            assert invalid_syntax.status_code == 422
            assert invalid_syntax.json()["error"]["code"] == "invalid_site"

            invalid_check = await client.post(
                "/api/sites/check",
                json={"url": "https://example.com/", "extra": True},
                headers=headers,
            )
            assert invalid_check.status_code == 422
            assert invalid_check.json()["error"]["code"] == "invalid_site_request"

            created = await client.post(
                "/api/sites",
                json={"url": "https://www.example.com/App?token=secret#frag", "policy": "proxy"},
                headers=headers,
            )
            assert created.status_code == 201
            site = created.json()["site"]
            assert site["site_key"] == "example.com"
            assert site["url"] == "https://www.example.com/App"
            assert site["policy"] == "proxy"
            assert site["status"] == "pending"
            assert site["last_attempt_failed"] is False
            assert site["last_error"] is None
            assert site["last_scan_id"] is None
            assert site["last_scan_at"] is None
            assert site["added_at"] == FIXED_NOW.isoformat()

            direct_add = await client.post(
                "/api/sites",
                json={"url": "https://other.example/", "policy": "direct"},
                headers=headers,
            )
            assert direct_add.status_code == 201
            assert direct_add.json()["site"]["policy"] == "direct"

            duplicate = await client.post(
                "/api/sites",
                json={"url": "https://www.example.com/", "policy": "direct"},
                headers=headers,
            )
            assert duplicate.status_code == 409
            assert duplicate.json()["error"]["code"] == "site_exists"

            invalid_add = await client.post(
                "/api/sites",
                json={"url": "https://example.com/", "policy": "unknown"},
                headers=headers,
            )
            assert invalid_add.status_code == 422
            assert invalid_add.json()["error"]["code"] == "invalid_site_request"

            invalid_add_url = await client.post(
                "/api/sites",
                json={"url": "ftp://example.com/", "policy": "proxy"},
                headers=headers,
            )
            assert invalid_add_url.status_code == 422
            assert invalid_add_url.json()["error"]["code"] == "invalid_site"

            missing_details = await client.get("/api/sites/missing.example")
            assert missing_details.status_code == 404
            assert missing_details.json()["error"]["code"] == "site_not_found"

            checked_existing = await client.post(
                "/api/sites/check",
                json={"url": "https://example.com/"},
                headers=headers,
            )
            assert checked_existing.json() == {
                "normalized_url": "https://example.com/",
                "site_key": "example.com",
                "exists": True,
                "existing_policy": "proxy",
            }

            proxy_list = await client.get("/api/sites", params={"policy": "proxy"})
            assert proxy_list.status_code == 200
            proxy_sites = proxy_list.json()["sites"]
            assert [item["site_key"] for item in proxy_sites] == ["example.com"]
            assert proxy_sites[0]["included_host_count"] == 0
            assert proxy_sites[0]["public_ip_count"] == 0
            assert proxy_sites[0]["warning_count"] == 0

            direct_list = await client.get("/api/sites", params={"policy": "direct"})
            assert [item["site_key"] for item in direct_list.json()["sites"]] == ["other.example"]

            bad_policy = await client.get("/api/sites", params={"policy": "bogus"})
            assert bad_policy.status_code == 422
            assert bad_policy.json()["error"]["code"] == "invalid_site_request"

            scan_response = await client.post(
                "/api/queue/scan",
                json={"site_key": "example.com"},
                headers=headers,
            )
            assert scan_response.status_code == 202
            assert scan_response.json()["job"]["kind"] == "scan"
            assert queue.wait_for_idle(3.0) is True

            calls, scan_ids = runner.snapshot()
            assert calls == [("example.com", JobKind.SCAN, None)]
            first_scan_id = scan_ids[0]

            details = await client.get("/api/sites/example.com")
            assert details.status_code == 200
            assert details.headers["cache-control"] == "no-store"
            details_body = details.json()
            assert details_body["site"]["status"] == "ok"
            assert details_body["site"]["last_scan_id"] == first_scan_id
            assert details_body["last_attempt_failed"] is False
            scan_data = details_body["latest_scan"]
            assert scan_data["scan_id"] == first_scan_id
            assert scan_data["site_key"] == "example.com"
            assert scan_data["requested_url"] == "https://example.com/"
            assert scan_data["final_url"] == "https://www.example.com/"
            assert scan_data["mode"] == "headless"
            assert [host["hostname"] for host in scan_data["included_hosts"]] == [
                "www.example.com",
                "cdn.example.com",
            ]
            included_www = scan_data["included_hosts"][0]
            assert included_www["category"] == "core"
            assert included_www["cname_chain"] == ["edge.cdn.example.net"]
            assert included_www["evidence"][0]["url"] == "https://www.example.com/app.js"
            assert included_www["evidence"][0]["seen_count"] == 2
            assert any(ip["address"] == "10.0.0.5" for ip in included_www["ips"])
            assert [host["hostname"] for host in scan_data["filtered_noise"]] == [
                "tracker.ads-example.net"
            ]
            assert [host["hostname"] for host in scan_data["passive_candidates"]] == [
                "passive.example.com"
            ]
            ips_by_address = {item["address"]: item for item in scan_data["ips"]}
            assert ips_by_address["93.184.216.34"]["asn"] == 15133
            assert ips_by_address["93.184.216.34"]["asn_name"] == "Example Edge"
            assert ips_by_address["93.184.216.34"]["bgp_prefix"] == "93.184.216.0/24"
            assert ips_by_address["93.184.216.34"]["hostnames"] == ["www.example.com"]
            assert ips_by_address["93.184.216.34"]["is_shared_cdn"] is True
            assert ips_by_address["93.184.216.34"]["cdn"]["provider_name"] == "Cloudflare"
            assert "10.0.0.5" in ips_by_address
            assert "2606:2800:220:1:248:1893:25c8:1946" in ips_by_address
            assert len(scan_data["shared_cdn"]) == 3
            assert {item["provider_name"] for item in scan_data["shared_cdn"]} == {"Cloudflare"}
            assert {item["address"] for item in scan_data["shared_cdn"]} == {
                "93.184.216.34",
                "93.184.216.35",
                "2606:2800:220:1:248:1893:25c8:1946",
            }
            assert [warning["code"] for warning in scan_data["warnings"]] == [
                "doh_fallback_to_system",
                "shared_cdn_detected",
            ]

            overview = await client.get("/api/sites", params={"policy": "proxy"})
            overview_site = overview.json()["sites"][0]
            assert overview_site["status"] == "ok"
            assert overview_site["included_host_count"] == 2
            assert overview_site["public_ip_count"] == 3
            assert overview_site["warning_count"] == 2
            assert overview_site["last_error"] is None

            interactive = await client.post(
                "/api/queue/interactive",
                json={"site_key": "example.com"},
                headers=headers,
            )
            assert interactive.status_code == 202
            assert interactive.json()["job"]["kind"] == "interactive"
            assert queue.wait_for_idle(3.0) is True

            refresh = await client.post(
                "/api/queue/refresh",
                json={"site_keys": ["example.com"]},
                headers=headers,
            )
            assert refresh.status_code == 202
            assert refresh.json()["jobs"][0]["site_key"] == "example.com"
            assert refresh.json()["jobs"][0]["batch_id"] == refresh.json()["batch_id"]
            assert queue.wait_for_idle(3.0) is True

            calls, scan_ids = runner.snapshot()
            assert [(site_key, kind) for site_key, kind, _message in calls] == [
                ("example.com", JobKind.SCAN),
                ("example.com", JobKind.INTERACTIVE),
                ("example.com", JobKind.SCAN),
            ]
            assert calls[1][2] == INTERACTIVE_RUNNING_MESSAGE
            assert len(scan_ids) == 3

            latest_details = (await client.get("/api/sites/example.com")).json()
            assert latest_details["latest_scan"]["scan_id"] == scan_ids[-1]
            assert latest_details["latest_scan"]["mode"] == "headless"
            assert latest_details["site"]["last_scan_id"] == scan_ids[-1]

            report_by_site = await client.get("/api/reports", params={"site_key": "example.com"})
            assert report_by_site.status_code == 200
            assert report_by_site.headers["content-type"].startswith("text/html")
            assert report_by_site.headers["content-security-policy"] == REPORT_CSP
            assert report_by_site.headers["cache-control"] == "no-store"
            assert "<html" in report_by_site.text.lower()
            assert "example.com" in report_by_site.text

            report_by_scan = await client.get("/api/reports", params={"scan_id": first_scan_id})
            assert report_by_scan.status_code == 200
            assert report_by_scan.headers["content-security-policy"] == REPORT_CSP
            assert "<html" in report_by_scan.text.lower()

            invalid_scan_id = await client.get("/api/reports", params={"scan_id": "not-a-uuid"})
            assert invalid_scan_id.status_code == 422
            assert invalid_scan_id.json()["error"]["code"] == "invalid_report_request"

            missing_scan = await client.get(
                "/api/reports",
                params={"scan_id": "00000000-0000-0000-0000-000000000000"},
            )
            assert missing_scan.status_code == 404
            assert missing_scan.json()["error"]["code"] == "report_unavailable"

            mismatched_scan = await client.get(
                "/api/reports",
                params={"site_key": "other.example", "scan_id": first_scan_id},
            )
            assert mismatched_scan.status_code == 422
            assert mismatched_scan.json()["error"]["code"] == "invalid_report_request"

            missing_report_params = await client.get("/api/reports")
            assert missing_report_params.status_code == 422
            assert missing_report_params.json()["error"]["code"] == "invalid_report_request"

            missing_report_site = await client.get(
                "/api/reports",
                params={"site_key": "missing.example"},
            )
            assert missing_report_site.status_code == 404
            assert missing_report_site.json()["error"]["code"] == "site_not_found"

            assert list(tmp_path.rglob("*.html")) == []

            moved = await client.patch(
                "/api/sites/example.com/policy",
                json={"policy": "direct"},
                headers=headers,
            )
            assert moved.status_code == 200
            assert moved.json()["site"]["policy"] == "direct"

            assert (await client.get("/api/sites", params={"policy": "proxy"})).json() == {
                "sites": []
            }
            direct_after_move = await client.get("/api/sites", params={"policy": "direct"})
            assert [item["site_key"] for item in direct_after_move.json()["sites"]] == [
                "example.com",
                "other.example",
            ]

            missing_move = await client.patch(
                "/api/sites/missing.example/policy",
                json={"policy": "proxy"},
                headers=headers,
            )
            assert missing_move.status_code == 404
            assert missing_move.json()["error"]["code"] == "site_not_found"

            invalid_move = await client.patch(
                "/api/sites/example.com/policy",
                json={"policy": "sideways"},
                headers=headers,
            )
            assert invalid_move.status_code == 422
            assert invalid_move.json()["error"]["code"] == "invalid_site_request"

            deleted = await client.delete("/api/sites/example.com", headers=headers)
            assert deleted.status_code == 200
            assert deleted.json() == {"removed": True, "site_key": "example.com"}

            deleted_details = await client.get("/api/sites/example.com")
            assert deleted_details.status_code == 404
            assert deleted_details.json()["error"]["code"] == "site_not_found"

            checked_after_delete = await client.post(
                "/api/sites/check",
                json={"url": "https://example.com/"},
                headers=headers,
            )
            assert checked_after_delete.json()["exists"] is False
            assert checked_after_delete.json()["existing_policy"] is None

            delete_again = await client.delete("/api/sites/example.com", headers=headers)
            assert delete_again.status_code == 404
            assert delete_again.json()["error"]["code"] == "site_not_found"
    finally:
        queue.shutdown(timeout=3.0)


@pytest.mark.asyncio
async def test_site_mutations_publish_site_updated_events(tmp_path: Path) -> None:
    queue = BrowserJobQueue(runner=_noop_runner, clock=_clock)
    app = create_app(_context(tmp_path, queue=queue))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
            session = await client.get("/api/session")
            headers = _auth_headers(session.json()["csrf_token"])
            subscription = queue.events.subscribe()
            try:
                created = await client.post(
                    "/api/sites",
                    json={"url": "https://www.example.com/", "policy": "proxy"},
                    headers=headers,
                )
                assert created.status_code == 201
                added_event = await asyncio.wait_for(subscription.queue.get(), timeout=1.0)
                assert added_event.event == SITE_UPDATED_EVENT
                assert added_event.data == {
                    "site_key": "example.com",
                    "action": "added",
                    "policy": "proxy",
                }

                updated = await client.patch(
                    "/api/sites/example.com/policy",
                    json={"policy": "direct"},
                    headers=headers,
                )
                assert updated.status_code == 200
                moved_event = await asyncio.wait_for(subscription.queue.get(), timeout=1.0)
                assert moved_event.event == SITE_UPDATED_EVENT
                assert moved_event.data == {
                    "site_key": "example.com",
                    "action": "policy_changed",
                    "policy": "direct",
                }

                deleted = await client.delete("/api/sites/example.com", headers=headers)
                assert deleted.status_code == 200
                removed_event = await asyncio.wait_for(subscription.queue.get(), timeout=1.0)
                assert removed_event.event == SITE_UPDATED_EVENT
                assert removed_event.data == {
                    "site_key": "example.com",
                    "action": "removed",
                }
            finally:
                queue.events.unsubscribe(subscription)
    finally:
        queue.shutdown(timeout=3.0)


@pytest.mark.asyncio
async def test_site_details_mark_last_attempt_failure_without_losing_scan(
    tmp_path: Path,
) -> None:
    context = _context(tmp_path)
    with LibraryService(
        context.db_path,
        config=context.config,
        now=context.now,
    ) as library:
        library.add_site("https://fail.example/", policy=SitePolicy.PROXY)

    scan = make_scan_result(
        site_key="fail.example",
        hosts=(make_host_record("www.fail.example", canonical_key="fail.example"),),
        started_at=FIXED_START,
        finished_at=FIXED_END,
    )
    database = open_database(context.db_path)
    try:
        ScanRepository(database).save_scan(scan, now=FIXED_END)
        SiteRepository(database).mark_scan_error(
            "fail.example",
            "upstream capture failed",
            now=FIXED_END,
        )
    finally:
        database.close()

    app = create_app(context)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        response = await client.get("/api/sites/fail.example")
        assert response.status_code == 200
        body = response.json()
        assert body["site"]["status"] == "error"
        assert body["site"]["last_error"] == "upstream capture failed"
        assert body["last_attempt_failed"] is True
        assert body["latest_scan"]["scan_id"] == str(scan.scan_id)
        assert [host["hostname"] for host in body["latest_scan"]["included_hosts"]] == [
            "www.fail.example"
        ]


@pytest.mark.asyncio
async def test_scan_completion_and_site_mutations_require_security_boundary(
    tmp_path: Path,
) -> None:
    context = _context(tmp_path)
    queue = BrowserJobQueue(
        db_path=context.db_path,
        config=context.config,
        runner=ScanWritingRunner(context.db_path),
        clock=_clock,
    )
    app = create_app(_context(tmp_path, queue=queue))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
            unauthenticated = await client.post(
                "/api/sites",
                json={"url": "https://example.com/"},
                headers={"origin": DEFAULT_ORIGIN},
            )
            assert unauthenticated.status_code == 403
            assert unauthenticated.json()["error"]["code"] == "invalid_csrf"

            session = await client.get("/api/session")
            headers = _auth_headers(session.json()["csrf_token"])
            created = await client.post(
                "/api/sites",
                json={"url": "https://example.com/", "policy": "proxy"},
                headers=headers,
            )
            assert created.status_code == 201

            missing_csrf = await client.delete(
                "/api/sites/example.com",
                headers={"origin": DEFAULT_ORIGIN},
            )
            assert missing_csrf.status_code == 403
            assert missing_csrf.json()["error"]["code"] == "invalid_csrf"

            wrong_origin = await client.patch(
                "/api/sites/example.com/policy",
                json={"policy": "direct"},
                headers={"origin": "http://example.com", "x-csrf-token": headers["x-csrf-token"]},
            )
            assert wrong_origin.status_code == 403
            assert wrong_origin.json()["error"]["code"] == "invalid_origin"

            subscription = queue.events.subscribe()
            try:
                enqueued = await client.post(
                    "/api/queue/scan",
                    json={"site_key": "example.com"},
                    headers=headers,
                )
                assert enqueued.status_code == 202
                assert queue.wait_for_idle(3.0) is True
                site_event: Any = None
                while site_event is None:
                    event = await asyncio.wait_for(subscription.queue.get(), timeout=2.0)
                    if event.event == SITE_UPDATED_EVENT:
                        site_event = event
                assert site_event.data["site_key"] == "example.com"
                assert site_event.data["state"] == "succeeded"
            finally:
                queue.events.unsubscribe(subscription)
    finally:
        queue.shutdown(timeout=3.0)


@pytest.mark.asyncio
async def test_site_and_report_errors_use_safe_envelopes(tmp_path: Path) -> None:
    app = create_app(_context(tmp_path, db_path=tmp_path))
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
        sites = await client.get("/api/sites")
        assert sites.status_code == 500
        assert sites.json() == {
            "error": {
                "code": "database_error",
                "message": "Database is unavailable.",
            }
        }
        assert str(tmp_path) not in sites.text
        assert "Traceback" not in sites.text
        assert "content-security-policy" in sites.headers

        report = await client.get("/api/reports", params={"site_key": "example.com"})
        assert report.status_code == 500
        assert report.json()["error"]["code"] == "database_error"
        assert str(tmp_path) not in report.text
        assert "Traceback" not in report.text
        assert "unsafe-inline" not in report.headers["content-security-policy"]
        assert "content-security-policy" in report.headers
