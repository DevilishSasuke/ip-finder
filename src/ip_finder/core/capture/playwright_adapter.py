"""Playwright Chromium adapter implementing the capture session protocol."""

from __future__ import annotations

import contextlib
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import (
    Browser,
    BrowserContext,
    CDPSession,
    Frame,
    Page,
    Playwright,
    ProxySettings,
    Request,
    Response,
    WebSocket,
    sync_playwright,
)
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError

from ip_finder.contracts import ProxyConfig
from ip_finder.core.capture.protocols import (
    CaptureError,
    CaptureObserver,
    NavigationError,
    NavigationTimeoutError,
    PageClosedError,
    RequestEvent,
)

_POLL_INTERVAL_S = 0.2


def _proxy_settings(proxy: ProxyConfig | None) -> ProxySettings | None:
    """Translate validated proxy config into Playwright launch arguments."""
    if proxy is None:
        return None
    settings: ProxySettings = {"server": proxy.server}
    if proxy.username is not None:
        settings["username"] = proxy.username
    if proxy.password is not None:
        settings["password"] = proxy.password.get_secret_value()
    return settings


def _certificate_expected(current_url: str | None, requested_url: str) -> bool:
    """Report missing certificates only when an HTTPS navigation is expected."""
    for candidate in (current_url, requested_url):
        if not candidate:
            continue
        try:
            scheme = urlsplit(candidate).scheme.lower()
        except ValueError:
            continue
        if scheme == "https":
            return True
        if scheme == "http":
            return False
    return False


def _is_usable_url(url: str | None) -> bool:
    return bool(url) and url != "about:blank"


class PlaywrightBrowserSession:
    """One persistent Chromium context with all page/frame event wiring."""

    def __init__(
        self,
        playwright: Playwright,
        context: BrowserContext,
        observer: CaptureObserver,
    ) -> None:
        self._playwright = playwright
        self._context = context
        self._observer = observer
        self._closed = False
        self._page: Page | None = None
        self._pages: dict[int, Page] = {}
        self._seen_requests: dict[int, Request] = {}
        self._cdp: CDPSession | None = None
        self._cdp_attempted = False
        self._certificate_reported = False
        self._last_url: str | None = None

        self._context.on("page", self._on_new_page)
        existing_pages = list(self._context.pages)
        if existing_pages:
            for page in existing_pages:
                self._attach_page(page)
        else:
            created = self._context.new_page()
            self._attach_page(created)

    @property
    def final_url(self) -> str | None:
        if self._last_url is not None:
            return self._last_url
        page = self._page
        if page is not None:
            try:
                if not page.is_closed():
                    url = page.url
                    if _is_usable_url(url):
                        self._last_url = url
            except Exception:
                pass
        return self._last_url

    @property
    def is_closed(self) -> bool:
        if self._closed:
            return True
        try:
            if self._context.is_closed():
                return True
        except Exception:
            return True
        return not self._open_pages()

    def goto(self, url: str, *, timeout_s: float) -> None:
        page = self._primary_page()
        if page is None:
            raise PageClosedError("The browser page is closed")
        timeout_ms = max(1, int(timeout_s * 1000))
        try:
            page.goto(url, wait_until="load", timeout=timeout_ms)
        except PlaywrightTimeoutError:
            raise NavigationTimeoutError("Navigation timed out") from None
        except PlaywrightError:
            if self.is_closed:
                raise PageClosedError("The browser page is closed") from None
            raise NavigationError("Navigation failed") from None
        finally:
            current_url: str | None = self._last_url
            with contextlib.suppress(Exception):
                current_url = page.url or self._last_url
            if _certificate_expected(current_url, url):
                self._report_certificate_if_missing()
        try:
            current_url = page.url
            if _is_usable_url(current_url):
                self._last_url = current_url
        except Exception:
            pass

    def wait_for_network_settle(self, *, timeout_s: float) -> None:
        if timeout_s <= 0:
            return
        page = self._primary_page()
        if page is None:
            raise PageClosedError("The browser page is closed")
        try:
            page.wait_for_load_state(
                "networkidle",
                timeout=max(1, int(timeout_s * 1000)),
            )
        except PlaywrightTimeoutError:
            return
        except PlaywrightError:
            if self.is_closed:
                raise PageClosedError("The browser page is closed") from None

    def scroll_step(self) -> None:
        page = self._primary_page()
        if page is None:
            raise PageClosedError("The browser page is closed")
        try:
            page.evaluate("window.scrollBy(0, window.innerHeight)")
        except PlaywrightError:
            if self.is_closed:
                raise PageClosedError("The browser page is closed") from None
            return

    def wait(self, *, seconds: float) -> None:
        if seconds <= 0:
            return
        page = self._primary_page()
        if page is None:
            raise PageClosedError("The browser page is closed")
        try:
            page.wait_for_timeout(max(1, int(seconds * 1000)))
        except PlaywrightError:
            if self.is_closed:
                raise PageClosedError("The browser page is closed") from None

    def wait_for_close(self, *, timeout_s: float) -> bool:
        deadline = time.monotonic() + max(timeout_s, 0.0)
        while True:
            if self.is_closed:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            page = self._any_open_page()
            if page is None:
                return True
            try:
                page.wait_for_timeout(max(1, int(min(_POLL_INTERVAL_S, remaining) * 1000)))
            except PlaywrightError:
                if self.is_closed:
                    return True

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._cdp is not None:
            with contextlib.suppress(Exception):
                self._cdp.detach()
            self._cdp = None

        pages = list(self._pages.values())
        browser: Browser | None = None
        with contextlib.suppress(Exception):
            browser = self._context.browser
        for page in pages:
            with contextlib.suppress(Exception):
                if not page.is_closed():
                    page.close()
        with contextlib.suppress(Exception):
            self._context.close()
        if browser is not None:
            with contextlib.suppress(Exception):
                browser.close()
        with contextlib.suppress(Exception):
            self._playwright.stop()

    def _on_new_page(self, page: Page) -> None:
        self._attach_page(page)

    def _attach_page(self, page: Page) -> None:
        page_id = id(page)
        if page_id in self._pages:
            return
        self._pages[page_id] = page
        if self._page is None:
            self._page = page
        page.on("popup", self._attach_page)
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("requestfailed", self._on_request_failed)
        page.on("websocket", self._on_websocket)
        page.on("pageerror", self._on_page_error)
        page.on("crash", self._on_crash)
        page.on(
            "framenavigated",
            self._make_frame_navigated_handler(page),
        )
        if not self._cdp_attempted:
            self._cdp_attempted = True
            self._setup_certificate_events(page)

    def _setup_certificate_events(self, page: Page) -> None:
        try:
            cdp = self._context.new_cdp_session(page)
            cdp.on("Network.responseReceived", self._on_cdp_response_received)
            cdp.send("Network.enable")
        except Exception:
            self._cdp = None
            return
        self._cdp = cdp

    def _on_cdp_response_received(self, params: dict[str, object]) -> None:
        if self._certificate_reported:
            return
        response = params.get("response")
        if not isinstance(response, dict):
            return
        security_details = response.get("securityDetails")
        if not isinstance(security_details, dict):
            return
        san_list = security_details.get("sanList")
        names: list[str] = []
        if isinstance(san_list, list):
            for item in san_list:
                if isinstance(item, str) and item:
                    names.append(item)
        self._certificate_reported = True
        self._observer.on_certificate(tuple(names))

    def _report_certificate_if_missing(self) -> None:
        if self._certificate_reported:
            return
        self._certificate_reported = True
        self._observer.on_certificate(None)

    def _on_request(self, request: Request) -> None:
        self._record_request(request)

    def _on_request_failed(self, request: Request) -> None:
        # ``request`` normally fired first and already counted this attempt.
        # Record a failed request only if a request event was never delivered.
        self._record_request(request)

    def _record_request(self, request: Request) -> None:
        key = id(request)
        if key in self._seen_requests:
            return
        self._seen_requests[key] = request
        is_subframe = False
        try:
            frame = request.frame
            is_subframe = frame.parent_frame is not None
        except Exception:
            is_subframe = False
        self._observer.on_request(
            RequestEvent(
                url=request.url,
                resource_type=request.resource_type,
                is_subframe=is_subframe,
            )
        )

    def _on_response(self, response: Response) -> None:
        headers: list[tuple[str, str]] = []
        headers_array_method = getattr(response, "headers_array", None)
        if callable(headers_array_method):
            try:
                entries = headers_array_method()
            except Exception:
                entries = None
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict):
                        name = entry.get("name")
                        value = entry.get("value")
                        if isinstance(name, str) and isinstance(value, str):
                            headers.append((name, value))
        if not headers:
            try:
                mapping = response.headers
            except Exception:
                mapping = {}
            if isinstance(mapping, dict):
                for name, value in mapping.items():
                    if isinstance(name, str) and isinstance(value, str):
                        headers.append((name, value))
        if headers:
            self._observer.on_response_headers(tuple(headers))

    def _on_websocket(self, websocket: WebSocket) -> None:
        self._observer.on_request(RequestEvent(url=websocket.url, resource_type="websocket"))

    def _on_page_error(self, error: object) -> None:
        del error
        self._observer.on_page_error("page error")

    def _on_crash(self, page: object) -> None:
        del page
        self._observer.on_page_error("page crashed")

    def _make_frame_navigated_handler(self, page: Page) -> Callable[[Frame], None]:
        def handle(frame: Frame) -> None:
            if page is not self._page:
                return
            try:
                if frame.parent_frame is None and _is_usable_url(frame.url):
                    self._last_url = frame.url
            except Exception:
                return

        return handle

    def _primary_page(self) -> Page | None:
        page = self._page
        if page is not None:
            try:
                if not page.is_closed():
                    return page
            except Exception:
                pass
        return self._any_open_page()

    def _any_open_page(self) -> Page | None:
        for page in list(self._pages.values()):
            try:
                if not page.is_closed():
                    return page
            except Exception:
                continue
        return None

    def _open_pages(self) -> list[Page]:
        open_pages: list[Page] = []
        for page in list(self._pages.values()):
            try:
                if not page.is_closed():
                    open_pages.append(page)
            except Exception:
                continue
        return open_pages


class PlaywrightBrowserSessionFactory:
    """Starts Playwright and opens one persistent Chromium context."""

    def open_session(
        self,
        *,
        headless: bool,
        profile_dir: Path,
        proxy: ProxyConfig | None,
        observer: CaptureObserver,
    ) -> PlaywrightBrowserSession:
        try:
            playwright = sync_playwright().start()
        except Exception:
            raise CaptureError("Cannot start Playwright") from None
        try:
            context = playwright.chromium.launch_persistent_context(
                str(profile_dir),
                headless=headless,
                proxy=_proxy_settings(proxy),
            )
        except Exception:
            with contextlib.suppress(Exception):
                playwright.stop()
            raise CaptureError("Cannot launch Chromium") from None
        try:
            return PlaywrightBrowserSession(playwright, context, observer)
        except Exception:
            with contextlib.suppress(Exception):
                context.close()
            with contextlib.suppress(Exception):
                playwright.stop()
            raise CaptureError("Cannot attach Chromium session") from None


__all__ = [
    "PlaywrightBrowserSession",
    "PlaywrightBrowserSessionFactory",
]
