"""Static security and asset tests for the offline web frontend shell."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from ip_finder.config import AppConfig
from ip_finder.paths import detect_runtime_paths
from ip_finder.web import WebContext, create_app
from ip_finder.web.csp import APP_CSP

STATIC_DIR = Path(__file__).resolve().parents[2] / "src" / "ip_finder" / "web" / "static"
FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

FORBIDDEN_JS_TOKENS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "Function(",
    "javascript:",
    ".style",
    "localStorage",
    "sessionStorage",
    'setAttribute("on',
    "setAttribute('on",
)

JS_MODULES = (
    "dom.js",
    "api.js",
    "events.js",
    "export-ui.js",
    "tools-ui.js",
    "app.js",
)


def _context(tmp_path: Path) -> WebContext:
    runtime = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    return WebContext(
        paths=runtime,
        config=AppConfig(),
        db_path=runtime.db_path,
        clock=lambda: FIXED_NOW,
    )


def test_index_references_external_module_and_has_no_inline_code_or_styles() -> None:
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    assert "http://" not in html and "https://" not in html
    assert "<style" not in html.lower()
    assert re.search(r"\sstyle\s*=", html, re.IGNORECASE) is None
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None
    assert "javascript:" not in html.lower()

    scripts = list(re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.IGNORECASE | re.DOTALL))
    assert len(scripts) == 1
    attributes, body = scripts[0].groups()
    assert body.strip() == ""
    assert 'type="module"' in attributes
    assert 'src="/static/app.js"' in attributes

    for label in (
        "PROXY",
        "DIRECT",
        "Queue",
        "Refresh",
        "Add",
        "Export preview",
        "Commit diff state",
        "Tools",
        "Import / Export library JSON",
        "Backup / Restore SQLite",
        "Benchmark",
        "Current configuration",
    ):
        assert label in html
    assert 'role="dialog"' in html
    assert 'aria-modal="true"' in html
    for control_id in (
        'id="export-exporter"',
        'id="export-policy"',
        'id="export-mode"',
        'id="export-layout"',
        'id="export-overlap"',
        'id="export-proxy-group"',
        'id="export-include-passive"',
        'id="export-include-bgp-prefixes"',
        'id="export-force-shared-cdn"',
        'id="tools-modal"',
        'id="library-export-button"',
        'id="library-import-file"',
        'id="backup-button"',
        'id="restore-file"',
        'id="benchmark-run-button"',
        'id="config-content"',
    ):
        assert control_id in html


def test_css_has_no_external_resources_or_imports() -> None:
    css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")

    assert "http://" not in css and "https://" not in css
    assert "@import" not in css.lower()
    assert "url(" not in css.lower()
    assert "expression(" not in css.lower()


def test_es_modules_exist_and_local_imports_resolve() -> None:
    expected = {"index.html", "styles.css", *JS_MODULES}
    assert expected <= {path.name for path in STATIC_DIR.iterdir() if path.is_file()}

    for name in JS_MODULES:
        source = (STATIC_DIR / name).read_text(encoding="utf-8")
        for specifier in re.findall(r"""from\s+["'](\./[^"']+)["']""", source):
            assert (STATIC_DIR / specifier.removeprefix("./")).is_file()


def test_javascript_uses_safe_dom_apis_and_csrf_client() -> None:
    dom_source = (STATIC_DIR / "dom.js").read_text(encoding="utf-8")
    api_source = (STATIC_DIR / "api.js").read_text(encoding="utf-8")
    app_source = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    export_source = (STATIC_DIR / "export-ui.js").read_text(encoding="utf-8")
    tools_source = (STATIC_DIR / "tools-ui.js").read_text(encoding="utf-8")

    assert "document.createElement" in dom_source
    assert "textContent" in dom_source
    assert "addEventListener" in dom_source
    assert "X-CSRF-Token" in api_source
    assert "/api/session" in api_source
    assert "site_key" in app_source
    assert "onBenchmarkProgress" in app_source
    assert "onStateUpdated" in app_source
    assert "EventSource" in (STATIC_DIR / "events.js").read_text(encoding="utf-8")
    assert "Commit diff state" in export_source
    assert "window.confirm" in export_source
    assert "export_preview_stale" in export_source
    assert "window.confirm" in tools_source

    for name in JS_MODULES:
        source = (STATIC_DIR / name).read_text(encoding="utf-8")
        for token in FORBIDDEN_JS_TOKENS:
            assert token not in source, (name, token)
        assert "http://" not in source and "https://" not in source


def test_api_client_covers_library_and_queue_routes() -> None:
    source = (STATIC_DIR / "api.js").read_text(encoding="utf-8")
    events_source = (STATIC_DIR / "events.js").read_text(encoding="utf-8")
    for route in (
        "/api/session",
        "/api/sites/check",
        "/api/sites",
        "/api/queue",
        "/api/queue/scan",
        "/api/queue/interactive",
        "/api/queue/refresh",
        "/api/queue/jobs/",
        "/api/reports",
        "/api/export/preview",
        "/api/export/commit",
        "/api/library/export",
        "/api/library/import",
        "/api/backup",
        "/api/restore",
        "/api/config",
        "/api/benchmark",
        "/api/events",
    ):
        if route == "/api/events":
            assert route in events_source
        else:
            assert route in source, route
    for event_name in (
        "snapshot",
        "queue.updated",
        "job.updated",
        "site.updated",
        "benchmark.progress",
        "state.updated",
        "heartbeat",
    ):
        assert event_name in events_source


@pytest.mark.asyncio
async def test_app_serves_frontend_modules_with_csp(tmp_path: Path) -> None:
    app = create_app(_context(tmp_path))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
        index = await client.get("/")
        assert index.status_code == 200
        assert '<script type="module" src="/static/app.js"></script>' in index.text
        for name in ("styles.css", *JS_MODULES):
            asset = await client.get(f"/static/{name}")
            assert asset.status_code == 200, name
            assert asset.headers["content-security-policy"] == APP_CSP
            if name.endswith(".js"):
                assert "javascript" in asset.headers["content-type"]
            assert "http://" not in asset.text and "https://" not in asset.text
