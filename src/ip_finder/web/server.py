"""Single-process Uvicorn launcher for the local web interface."""

from __future__ import annotations

import importlib
import ipaddress
import socket
import webbrowser
from collections.abc import Callable
from typing import Any

from ip_finder.web.context import WebContext
from ip_finder.web.errors import WebDependencyError, WebStartError

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
REQUIRED_WEB_MODULES = ("fastapi", "uvicorn", "multipart")
INSTALL_HINT = 'pip install -e ".[web]"'


def _import_module(name: str) -> object:
    return importlib.import_module(name)


def missing_web_dependencies() -> tuple[str, ...]:
    """Return the optional web modules that cannot be imported."""
    missing: list[str] = []
    for name in REQUIRED_WEB_MODULES:
        try:
            _import_module(name)
        except ImportError:
            missing.append(name)
    return tuple(missing)


def ensure_web_dependencies() -> None:
    """Raise a clear error when optional web dependencies are unavailable."""
    missing = missing_web_dependencies()
    if missing:
        raise WebDependencyError(
            "Web UI dependencies are not installed: "
            f"{', '.join(missing)}. Install them with `{INSTALL_HINT}`."
        )


def is_loopback_host(host: str) -> bool:
    """Return whether a bind host is loopback-only."""
    normalized = host.strip().lower()
    if normalized == "localhost":
        return True
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def format_non_loopback_warning(host: str, port: int) -> str:
    return (
        f"Warning: binding the web UI to non-loopback host {host}:{port} "
        "exposes it to other machines on the network."
    )


def validate_port(port: int) -> None:
    if not 1 <= port <= 65535:
        raise WebStartError("Port must be between 1 and 65535.")


def ensure_port_available(host: str, port: int) -> None:
    """Fail cleanly when the requested bind address/port is already occupied."""
    bind_host = host.strip()
    if bind_host.startswith("[") and bind_host.endswith("]"):
        bind_host = bind_host[1:-1]
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.bind((bind_host, port))
    except OSError as exc:
        raise WebStartError(
            f"Cannot bind web server to {host}:{port}: "
            "the address is unavailable or already in use."
        ) from exc


def build_base_url(host: str, port: int) -> str:
    display_host = host
    if ":" in display_host and not (display_host.startswith("[") and display_host.endswith("]")):
        display_host = f"[{display_host}]"
    return f"http://{display_host}:{port}/"


def make_ready_callback(
    url: str,
    *,
    open_browser: bool,
    browser_opener: Callable[..., bool] | None = None,
) -> Callable[[], None]:
    """Build the callback invoked only after the server has started listening."""

    def on_ready() -> None:
        if not open_browser:
            return
        opener = webbrowser.open if browser_opener is None else browser_opener
        opener(url, new=2)

    return on_ready


def run_uvicorn(
    app: Any,
    *,
    host: str,
    port: int,
    on_ready: Callable[[], None],
) -> None:
    """Run one Uvicorn process without reload or proxy-header trust."""
    import uvicorn

    config = uvicorn.Config(
        app=app,
        host=host,
        port=port,
        reload=False,
        proxy_headers=False,
        forwarded_allow_ips=None,
    )

    class _Server(uvicorn.Server):
        async def startup(self, sockets: Any = None) -> None:
            await super().startup(sockets=sockets)
            if self.started:
                on_ready()

    try:
        _Server(config).run()
    except WebStartError:
        raise
    except (OSError, SystemExit) as exc:
        raise WebStartError(f"Cannot start web server on {host}:{port}.") from exc


def run_web(
    context: WebContext,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    open_browser: bool = True,
    echo: Callable[[str], None] = print,
    browser_opener: Callable[..., bool] | None = None,
) -> None:
    """Start the local web server, optionally opening the browser when ready."""
    validate_port(port)
    ensure_web_dependencies()
    if not is_loopback_host(host):
        echo(format_non_loopback_warning(host, port))
    ensure_port_available(host, port)

    from ip_finder.web.app import create_app

    app = create_app(context, host=host, port=port)
    url = build_base_url(host, port)
    echo(f"ip-finder web UI: {url}")
    on_ready = make_ready_callback(url, open_browser=open_browser, browser_opener=browser_opener)
    run_uvicorn(app, host=host, port=port, on_ready=on_ready)
