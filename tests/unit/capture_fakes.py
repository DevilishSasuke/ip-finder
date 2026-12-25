"""Offline fake browser sessions, factories and Playwright objects for tests."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ip_finder.contracts import ProxyConfig
from ip_finder.core.capture.protocols import (
    BrowserSession,
    CaptureObserver,
    RequestEvent,
)


class FakeMonotonic:
    """Controllable monotonic clock for offline timing tests."""

    def __init__(self, start: float = 100.0) -> None:
        self.value = start

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


@dataclass(slots=True)
class FakeSessionOptions:
    events: tuple[RequestEvent, ...] = ()
    header_batches: tuple[tuple[tuple[str, str], ...], ...] = ()
    emit_certificate: bool = False
    certificate_event: tuple[str, ...] | None = None
    cnames: tuple[tuple[str, str], ...] = ()
    page_errors: tuple[str, ...] = ()
    final_url: str | None = None
    nav_error: Exception | None = None
    nav_advance_s: float = 0.0
    settle_advance_s: float = 0.0
    scroll_advance_s: float = 0.0
    wait_advance_s: float = 0.0
    settle_error: Exception | None = None
    scroll_error: Exception | None = None
    scroll_error_at: int = 1
    wait_error: Exception | None = None
    wait_for_close_error: Exception | None = None
    closed_by_user: bool = True
    close_error: Exception | None = None


class FakeBrowserSession:
    """Synchronous protocol fake with call recording and injectable failures."""

    def __init__(
        self,
        observer: CaptureObserver,
        options: FakeSessionOptions,
        clock: FakeMonotonic | None = None,
    ) -> None:
        self.observer = observer
        self.options = options
        self.clock = clock
        self.goto_calls: list[tuple[str, float]] = []
        self.settle_calls: list[float] = []
        self.scroll_calls = 0
        self.wait_calls: list[float] = []
        self.wait_for_close_calls: list[float] = []
        self.close_calls = 0
        self.closed = False

    @property
    def final_url(self) -> str | None:
        return self.options.final_url

    @property
    def is_closed(self) -> bool:
        return self.closed

    def goto(self, url: str, *, timeout_s: float) -> None:
        self.goto_calls.append((url, timeout_s))
        self._advance(self.options.nav_advance_s)
        self._emit_observer_events()
        if self.options.nav_error is not None:
            raise self.options.nav_error

    def _emit_observer_events(self) -> None:
        for message in self.options.page_errors:
            self.observer.on_page_error(message)
        for event in self.options.events:
            self.observer.on_request(event)
        for headers in self.options.header_batches:
            self.observer.on_response_headers(headers)
        if self.options.emit_certificate:
            self.observer.on_certificate(self.options.certificate_event)
        for hostname, detail in self.options.cnames:
            self.observer.on_cname(hostname, detail)

    def wait_for_network_settle(self, *, timeout_s: float) -> None:
        self.settle_calls.append(timeout_s)
        self._advance(self.options.settle_advance_s)
        if self.options.settle_error is not None:
            raise self.options.settle_error

    def scroll_step(self) -> None:
        self.scroll_calls += 1
        self._advance(self.options.scroll_advance_s)
        if (
            self.options.scroll_error is not None
            and self.scroll_calls >= self.options.scroll_error_at
        ):
            raise self.options.scroll_error

    def wait(self, *, seconds: float) -> None:
        self.wait_calls.append(seconds)
        self._advance(self.options.wait_advance_s)
        if self.options.wait_error is not None:
            raise self.options.wait_error

    def wait_for_close(self, *, timeout_s: float) -> bool:
        self.wait_for_close_calls.append(timeout_s)
        if self.options.wait_for_close_error is not None:
            raise self.options.wait_for_close_error
        return self.options.closed_by_user

    def close(self) -> None:
        self.close_calls += 1
        self.closed = True
        if self.options.close_error is not None:
            raise self.options.close_error

    def _advance(self, seconds: float) -> None:
        if seconds and self.clock is not None:
            self.clock.advance(seconds)


@dataclass(frozen=True, slots=True)
class SessionOpenCall:
    headless: bool
    profile_dir: Path
    proxy: ProxyConfig | None


class FakeSessionFactory:
    """Records ``open_session`` arguments and builds fake sessions."""

    def __init__(
        self,
        *,
        options: FakeSessionOptions | None = None,
        clock: FakeMonotonic | None = None,
        error: Exception | None = None,
        write_profile_marker: bool = False,
    ) -> None:
        self.options = options or FakeSessionOptions()
        self.clock = clock
        self.error = error
        self.write_profile_marker = write_profile_marker
        self.calls: list[SessionOpenCall] = []
        self.sessions: list[FakeBrowserSession] = []

    def open_session(
        self,
        *,
        headless: bool,
        profile_dir: Path,
        proxy: ProxyConfig | None,
        observer: CaptureObserver,
    ) -> BrowserSession:
        self.calls.append(SessionOpenCall(headless=headless, profile_dir=profile_dir, proxy=proxy))
        if self.write_profile_marker:
            profile_dir.mkdir(parents=True, exist_ok=True)
            (profile_dir / "profile.marker").write_text("marker", encoding="utf-8")
        if self.error is not None:
            raise self.error
        session = FakeBrowserSession(observer, self.options, self.clock)
        self.sessions.append(session)
        return session


class RecordingObserver:
    """In-memory ``CaptureObserver`` recording raw calls for adapter tests."""

    def __init__(self) -> None:
        self.requests: list[RequestEvent] = []
        self.header_batches: list[tuple[tuple[str, str], ...]] = []
        self.certificates: list[tuple[str, ...] | None] = []
        self.cnames: list[tuple[str, str]] = []
        self.page_errors: list[str] = []

    def on_request(self, event: RequestEvent) -> None:
        self.requests.append(event)

    def on_response_headers(self, headers: Sequence[tuple[str, str]]) -> None:
        self.header_batches.append(tuple(headers))

    def on_certificate(self, san_names: Sequence[str] | None) -> None:
        self.certificates.append(None if san_names is None else tuple(san_names))

    def on_cname(self, hostname: str, detail: str) -> None:
        self.cnames.append((hostname, detail))

    def on_page_error(self, message: str) -> None:
        self.page_errors.append(message)


@dataclass
class FakeFrame:
    url: str = "about:blank"
    parent_frame: FakeFrame | None = None


class FakeRequest:
    def __init__(
        self,
        url: str,
        resource_type: str = "document",
        *,
        frame: FakeFrame | None = None,
        frame_error: bool = False,
    ) -> None:
        self.url = url
        self.resource_type = resource_type
        self._frame = frame or FakeFrame()
        self._frame_error = frame_error

    @property
    def frame(self) -> FakeFrame:
        if self._frame_error:
            raise RuntimeError("frame is unavailable")
        return self._frame


@dataclass
class FakeWebSocket:
    url: str


class FakeResponse:
    def __init__(
        self,
        *,
        headers_array: list[dict[str, str]] | None = None,
        headers: dict[str, str] | None = None,
        headers_array_error: bool = False,
    ) -> None:
        self._headers_array = headers_array or []
        self.headers = headers or {}
        self._headers_array_error = headers_array_error
        self.headers_array_calls = 0

    def headers_array(self) -> list[dict[str, str]]:
        self.headers_array_calls += 1
        if self._headers_array_error:
            raise RuntimeError("headers unavailable")
        return list(self._headers_array)


class FakeCDPSession:
    def __init__(self) -> None:
        self.handlers: dict[str, list[Callable[..., None]]] = {}
        self.sent: list[str] = []
        self.detach_calls = 0

    def on(self, event: str, handler: Callable[..., None]) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def send(self, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
        del params
        self.sent.append(method)
        return {}

    def detach(self) -> None:
        self.detach_calls += 1

    def emit(self, event: str, params: dict[str, object]) -> None:
        for handler in self.handlers.get(event, []):
            handler(params)


class FakePage:
    def __init__(self) -> None:
        self.handlers: dict[str, list[Callable[..., None]]] = {}
        self.url = "about:blank"
        self.main_frame = FakeFrame(url="about:blank")
        self._closed = False
        self.goto_calls: list[tuple[str, str | None, float | None]] = []
        self.load_state_calls: list[tuple[str, float | None]] = []
        self.wait_calls: list[float] = []
        self.evaluate_calls: list[str] = []
        self.close_calls = 0
        self.goto_error: Exception | None = None
        self.goto_url_after: str | None = None
        self.on_goto: Callable[[], None] | None = None
        self.load_state_error: Exception | None = None
        self.evaluate_error: Exception | None = None
        self.on_wait: Callable[[float], None] | None = None

    def on(self, event: str, handler: Callable[..., None]) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def emit(self, event: str, *args: object) -> None:
        for handler in list(self.handlers.get(event, [])):
            handler(*args)

    def is_closed(self) -> bool:
        return self._closed

    def mark_closed(self) -> None:
        self._closed = True

    def goto(
        self,
        url: str,
        *,
        wait_until: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self.goto_calls.append((url, wait_until, timeout))
        if self.on_goto is not None:
            self.on_goto()
        if self.goto_error is not None:
            raise self.goto_error
        self.url = self.goto_url_after if self.goto_url_after is not None else url
        self.main_frame.url = self.url

    def wait_for_load_state(self, state: str, *, timeout: float | None = None) -> None:
        self.load_state_calls.append((state, timeout))
        if self.load_state_error is not None:
            raise self.load_state_error

    def wait_for_timeout(self, ms: float) -> None:
        self.wait_calls.append(ms)
        if self.on_wait is not None:
            self.on_wait(ms)

    def evaluate(self, script: str) -> object:
        self.evaluate_calls.append(script)
        if self.evaluate_error is not None:
            raise self.evaluate_error
        return None

    def close(self) -> None:
        self.close_calls += 1
        self._closed = True


class FakeBrowser:
    def __init__(self, *, close_error: Exception | None = None) -> None:
        self.close_calls = 0
        self.close_error = close_error

    def close(self) -> None:
        self.close_calls += 1
        if self.close_error is not None:
            raise self.close_error


class FakeBrowserContext:
    def __init__(self, pages: list[FakePage] | None = None) -> None:
        self.handlers: dict[str, list[Callable[..., None]]] = {}
        self.pages: list[FakePage] = list(pages) if pages is not None else []
        self._closed = False
        self.close_calls = 0
        self.new_page_calls = 0
        self.new_page_error: Exception | None = None
        self.cdp_sessions: list[FakeCDPSession] = []
        self.cdp_requests: list[FakePage] = []
        self.cdp_error: Exception | None = None
        self.browser: FakeBrowser | None = FakeBrowser()

    def on(self, event: str, handler: Callable[..., None]) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def emit(self, event: str, *args: object) -> None:
        for handler in list(self.handlers.get(event, [])):
            handler(*args)

    def is_closed(self) -> bool:
        return self._closed

    def new_page(self) -> FakePage:
        self.new_page_calls += 1
        if self.new_page_error is not None:
            raise self.new_page_error
        page = FakePage()
        self.pages.append(page)
        return page

    def new_cdp_session(self, page: FakePage) -> FakeCDPSession:
        self.cdp_requests.append(page)
        if self.cdp_error is not None:
            raise self.cdp_error
        session = FakeCDPSession()
        self.cdp_sessions.append(session)
        return session

    def close(self) -> None:
        self.close_calls += 1
        self._closed = True


class FakeChromium:
    def __init__(
        self,
        context: FakeBrowserContext | None = None,
        *,
        launch_error: Exception | None = None,
    ) -> None:
        self.context = context
        self.launch_error = launch_error
        self.calls: list[dict[str, object]] = []

    def launch_persistent_context(
        self,
        user_data_dir: str | Path,
        **kwargs: object,
    ) -> FakeBrowserContext:
        self.calls.append({"user_data_dir": str(user_data_dir), **kwargs})
        if self.launch_error is not None:
            raise self.launch_error
        if self.context is None:
            self.context = FakeBrowserContext(pages=[FakePage()])
        return self.context


class FakePlaywright:
    def __init__(
        self,
        chromium: FakeChromium | None = None,
        *,
        stop_error: Exception | None = None,
    ) -> None:
        self.chromium = chromium or FakeChromium()
        self.stop_error = stop_error
        self.stop_calls = 0

    def stop(self) -> None:
        self.stop_calls += 1
        if self.stop_error is not None:
            raise self.stop_error


class FakePlaywrightStarter:
    def __init__(
        self,
        playwright: FakePlaywright,
        *,
        start_error: Exception | None = None,
    ) -> None:
        self.playwright = playwright
        self.start_error = start_error

    def start(self) -> FakePlaywright:
        if self.start_error is not None:
            raise self.start_error
        return self.playwright


class FakeSyncPlaywright:
    """Callable replacement for ``sync_playwright`` returning a fake runtime."""

    def __init__(
        self,
        playwright: FakePlaywright,
        *,
        start_error: Exception | None = None,
    ) -> None:
        self.playwright = playwright
        self.start_error = start_error
        self.calls = 0

    def __call__(self) -> FakePlaywrightStarter:
        self.calls += 1
        return FakePlaywrightStarter(self.playwright, start_error=self.start_error)
