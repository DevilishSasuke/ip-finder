"""Offline tests for the optional local web skeleton and CLI launcher."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
import webbrowser
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from ip_finder import __version__
from ip_finder.cli.app import app
from ip_finder.config import AppConfig
from ip_finder.paths import detect_runtime_paths
from ip_finder.web import WebContext, create_app, default_web_context
from ip_finder.web import server as web_server
from ip_finder.web.errors import WebDependencyError, WebStartError
from ip_finder.web.server import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    build_base_url,
    ensure_port_available,
    is_loopback_host,
    make_ready_callback,
    run_web,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
runner = CliRunner()


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def _text(result: Result) -> str:
    return result.output + str(getattr(result, "stderr", "") or "")


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text)


def _write_config(path: Path) -> Path:
    path.write_text("schema_version = 1\n", encoding="utf-8")
    return path


def _context(tmp_path: Path, *, portable: bool = False) -> WebContext:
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
        db_path=runtime.db_path,
        clock=lambda: FIXED_NOW,
    )


def _fake_uvicorn(monkeypatch: pytest.MonkeyPatch, captured: dict[str, Any]) -> None:
    def fake_run_uvicorn(
        application: Any,
        *,
        host: str,
        port: int,
        on_ready: Any,
    ) -> None:
        captured["app"] = application
        captured["host"] = host
        captured["port"] = port
        captured["on_ready"] = on_ready
        on_ready()

    monkeypatch.setattr(web_server, "run_uvicorn", fake_run_uvicorn)


def _allow_web_dependencies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web_server, "_import_module", lambda name: object())


def test_web_extras_are_declared_for_optional_and_dev_installs() -> None:
    data = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    optional = data["project"]["optional-dependencies"]
    web_dependencies = optional["web"]
    dev_dependencies = optional["dev"]

    for name in ("fastapi", "uvicorn", "python-multipart"):
        web_entry = next(dep for dep in web_dependencies if dep.startswith(name))
        dev_entry = next(dep for dep in dev_dependencies if dep.startswith(name))
        for entry in (web_entry, dev_entry):
            assert ">=" in entry
            assert "<" in entry


def test_static_assets_are_packaged_with_the_web_package() -> None:
    static = resources.files("ip_finder.web").joinpath("static")
    index = static.joinpath("index.html")
    styles = static.joinpath("styles.css")
    assert index.is_file()
    assert styles.is_file()

    html = index.read_text(encoding="utf-8")
    css = styles.read_text(encoding="utf-8")
    assert 'href="/static/styles.css"' in html
    assert '<script type="module" src="/static/app.js"></script>' in html
    assert "http://" not in html and "https://" not in html
    assert "http://" not in css and "https://" not in css


def test_importing_web_modules_and_cli_does_not_require_web_extras() -> None:
    code = """
import sys

class Blocker:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {
            'fastapi', 'starlette', 'uvicorn', 'multipart', 'python_multipart'
        }:
            raise ModuleNotFoundError(f'blocked {fullname}')
        return None

sys.meta_path.insert(0, Blocker())
import ip_finder.web
import ip_finder.web.app
import ip_finder.web.context
import ip_finder.web.errors
import ip_finder.web.events
import ip_finder.web.jobs
import ip_finder.web.requests
import ip_finder.web.server
import ip_finder.cli.app
"""
    completed = subprocess.run(
        [sys.executable, "-c", code],
        cwd=PROJECT_ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert completed.returncode == 0, completed.stderr

    cli_lazy = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; import ip_finder.cli.app; "
                "assert 'ip_finder.web' not in sys.modules; "
                "assert 'fastapi' not in sys.modules"
            ),
        ],
        cwd=PROJECT_ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert cli_lazy.returncode == 0, cli_lazy.stderr


@pytest.mark.asyncio
async def test_create_app_serves_static_page_and_health_session_stubs(tmp_path: Path) -> None:
    import httpx

    context = _context(tmp_path, portable=True)
    app = create_app(context)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://127.0.0.1:8765",
    ) as client:
        index = await client.get("/")
        assert index.status_code == 200
        assert "text/html" in index.headers["content-type"]
        assert "ip-finder" in index.text

        styles = await client.get("/static/styles.css")
        assert styles.status_code == 200
        assert "text/css" in styles.headers["content-type"]

        health = await client.get("/api/health")
        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "version": __version__,
            "mode": "portable",
            "time": FIXED_NOW.isoformat(),
        }

        session = await client.get("/api/session")
        assert session.status_code == 200
        payload = session.json()
        assert payload["status"] == "ok"
        assert payload["authenticated"] is True
        assert isinstance(payload["csrf_token"], str)
        assert payload["csrf_token"]

        missing = await client.get("/api/missing")
        assert missing.status_code == 404
        assert missing.json() == {
            "error": {"code": "not_found", "message": "Not Found"},
        }


def test_web_mutating_routes_match_expected_set(tmp_path: Path) -> None:
    app = create_app(_context(tmp_path))
    mutating_routes: dict[str, set[str]] = {}
    for route in app.routes:
        methods = getattr(route, "methods", None)
        if not methods:
            continue
        extra_methods = set(methods) - {"GET", "HEAD"}
        if extra_methods:
            mutating_routes[getattr(route, "path", "")] = extra_methods
    assert mutating_routes == {
        "/api/queue/scan": {"POST"},
        "/api/queue/interactive": {"POST"},
        "/api/queue/refresh": {"POST"},
        "/api/queue/jobs/{job_id}/cancel": {"POST"},
        "/api/sites": {"POST"},
        "/api/sites/check": {"POST"},
        "/api/sites/{site_key}": {"DELETE"},
        "/api/sites/{site_key}/policy": {"PATCH"},
        "/api/export/preview": {"POST"},
        "/api/export/commit": {"POST"},
        "/api/library/import": {"POST"},
        "/api/restore": {"POST"},
        "/api/benchmark": {"POST"},
        "/api/benchmark/run": {"POST"},
    }


def test_default_web_context_uses_active_runtime_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "portable"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("IP_FINDER_HOME", str(root))
    context = default_web_context(config=AppConfig())
    assert context.paths.is_portable
    assert context.db_path == root / "data" / "ip-finder.db"
    assert context.queue is None
    assert context.now().tzinfo is UTC


def test_cli_web_default_flags_and_overrides(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("IP_FINDER_HOME", raising=False)
    config = _write_config(tmp_path / "config.toml")
    captured: list[tuple[WebContext, str, int, bool]] = []

    def fake_run_web(
        context: WebContext,
        *,
        host: str,
        port: int,
        open_browser: bool,
    ) -> None:
        captured.append((context, host, port, open_browser))

    monkeypatch.setattr(web_server, "run_web", fake_run_web)

    default = runner.invoke(app, ["--config", str(config), "web"])
    assert default.exit_code == 0, _text(default)
    assert captured[-1][1:] == ("127.0.0.1", 8765, True)
    assert isinstance(captured[-1][0], WebContext)

    overridden = runner.invoke(
        app,
        [
            "--config",
            str(config),
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "9001",
            "--no-browser",
        ],
    )
    assert overridden.exit_code == 0, _text(overridden)
    assert captured[-1][1:] == ("0.0.0.0", 9001, False)

    help_result = runner.invoke(app, ["web", "--help"])
    assert help_result.exit_code == 0, _text(help_result)
    help_text = _strip_ansi(_text(help_result))
    for flag in ("--host", "--port", "--no-browser"):
        assert flag in help_text


def test_missing_web_dependencies_raise_clear_message_without_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("IP_FINDER_HOME", raising=False)
    config = _write_config(tmp_path / "config.toml")

    def missing_import(name: str) -> object:
        raise ModuleNotFoundError(name)

    monkeypatch.setattr(web_server, "_import_module", missing_import)
    with pytest.raises(WebDependencyError) as exc_info:
        run_web(_context(tmp_path))
    assert 'pip install -e ".[web]"' in str(exc_info.value)

    result = runner.invoke(app, ["--config", str(config), "web"])
    assert result.exit_code != 0
    text = _text(result)
    assert 'pip install -e ".[web]"' in text
    assert "Traceback" not in text


def test_non_loopback_warning_and_auto_open_after_ready(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _allow_web_dependencies(monkeypatch)
    monkeypatch.setattr(web_server, "ensure_port_available", lambda host, port: None)
    opened: list[tuple[str, int]] = []

    def fake_open(url: str, *, new: int = 0) -> bool:
        opened.append((url, new))
        return True

    monkeypatch.setattr(webbrowser, "open", fake_open)
    captured: dict[str, Any] = {}
    _fake_uvicorn(monkeypatch, captured)
    messages: list[str] = []

    run_web(
        _context(tmp_path),
        host=DEFAULT_HOST,
        port=DEFAULT_PORT,
        echo=messages.append,
    )

    assert captured["host"] == DEFAULT_HOST
    assert captured["port"] == DEFAULT_PORT
    assert opened == [(f"http://{DEFAULT_HOST}:{DEFAULT_PORT}/", 2)]
    assert not any("Warning:" in message for message in messages)
    assert any(f"http://{DEFAULT_HOST}:{DEFAULT_PORT}/" in message for message in messages)

    opened.clear()
    messages.clear()
    run_web(
        _context(tmp_path),
        host="0.0.0.0",
        port=9002,
        open_browser=False,
        echo=messages.append,
    )
    assert opened == []
    assert any("non-loopback" in message and "0.0.0.0:9002" in message for message in messages)


def test_loopback_detection_and_base_url_formatting() -> None:
    for host in ("127.0.0.1", "localhost", "::1", "[::1]"):
        assert is_loopback_host(host)
    for host in ("0.0.0.0", "192.168.1.10", "example.internal"):
        assert not is_loopback_host(host)

    assert build_base_url("127.0.0.1", 8765) == "http://127.0.0.1:8765/"
    assert build_base_url("::1", 8765) == "http://[::1]:8765/"
    assert build_base_url("[::1]", 8765) == "http://[::1]:8765/"


def test_ready_callback_opens_browser_only_when_enabled() -> None:
    calls: list[tuple[str, int]] = []

    def opener(url: str, *, new: int = 0) -> bool:
        calls.append((url, new))
        return True

    make_ready_callback("http://127.0.0.1:8765/", open_browser=True, browser_opener=opener)()
    assert calls == [("http://127.0.0.1:8765/", 2)]

    make_ready_callback("http://127.0.0.1:8765/", open_browser=False, browser_opener=opener)()
    assert calls == [("http://127.0.0.1:8765/", 2)]


def test_port_validation_and_occupied_port_are_clean_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("IP_FINDER_HOME", raising=False)
    config = _write_config(tmp_path / "config.toml")
    _allow_web_dependencies(monkeypatch)

    with pytest.raises(WebStartError, match="Port must be between 1 and 65535"):
        run_web(_context(tmp_path), port=0)

    def occupied(host: str, port: int) -> None:
        raise WebStartError(
            f"Cannot bind web server to {host}:{port}: "
            "the address is unavailable or already in use."
        )

    monkeypatch.setattr(web_server, "ensure_port_available", occupied)
    result = runner.invoke(app, ["--config", str(config), "web", "--port", "8766"])
    assert result.exit_code == 1
    text = _text(result)
    assert "Cannot bind web server to 127.0.0.1:8766" in text
    assert "Traceback" not in text


def test_ensure_port_available_detects_bound_socket() -> None:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        with pytest.raises(WebStartError, match="already in use"):
            ensure_port_available("127.0.0.1", port)
