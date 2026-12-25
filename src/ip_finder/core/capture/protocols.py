"""Browser-independent capture protocols and event payloads."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ip_finder.contracts import ProxyConfig


class CaptureError(Exception):
    """Raised when a browser session cannot be prepared or driven."""


class NavigationError(CaptureError):
    """Raised when navigation fails for a reason other than a timeout."""


class NavigationTimeoutError(CaptureError):
    """Raised when navigation exceeds its timeout."""


class PageClosedError(CaptureError):
    """Raised when the browser page or window is already closed."""


@dataclass(frozen=True, slots=True)
class RequestEvent:
    """One raw browser network request before normalization/aggregation."""

    url: str
    resource_type: str | None = None
    is_subframe: bool = False


class CaptureObserver(Protocol):
    """Receiver of browser events; implemented by the evidence collector."""

    def on_request(self, event: RequestEvent) -> None: ...

    def on_response_headers(self, headers: Sequence[tuple[str, str]]) -> None: ...

    def on_certificate(self, san_names: Sequence[str] | None) -> None: ...

    def on_cname(self, hostname: str, detail: str) -> None: ...

    def on_page_error(self, message: str) -> None: ...


class BrowserSession(Protocol):
    """Synchronous browser session used by the capture orchestrator."""

    @property
    def final_url(self) -> str | None: ...

    @property
    def is_closed(self) -> bool: ...

    def goto(self, url: str, *, timeout_s: float) -> None: ...

    def wait_for_network_settle(self, *, timeout_s: float) -> None: ...

    def scroll_step(self) -> None: ...

    def wait(self, *, seconds: float) -> None: ...

    def wait_for_close(self, *, timeout_s: float) -> bool: ...

    def close(self) -> None: ...


class BrowserSessionFactory(Protocol):
    """Factory abstraction so tests can replace Playwright with fakes."""

    def open_session(
        self,
        *,
        headless: bool,
        profile_dir: Path,
        proxy: ProxyConfig | None,
        observer: CaptureObserver,
    ) -> BrowserSession: ...
