"""Offline tests for the Playwright adapter using fake Playwright objects."""

from __future__ import annotations

from pathlib import Path
from typing import cast

import pytest
from playwright.sync_api import BrowserContext, Playwright
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
from pydantic import SecretStr

from ip_finder.contracts import ProxyConfig
from ip_finder.core.capture import playwright_adapter
from ip_finder.core.capture.playwright_adapter import (
    PlaywrightBrowserSession,
    PlaywrightBrowserSessionFactory,
)
from ip_finder.core.capture.protocols import (
    CaptureError,
    NavigationError,
    NavigationTimeoutError,
    PageClosedError,
    RequestEvent,
)
from tests.unit.capture_fakes import (
    FakeBrowser,
    FakeBrowserContext,
    FakeCDPSession,
    FakeChromium,
    FakeFrame,
    FakePage,
    FakePlaywright,
    FakeRequest,
    FakeResponse,
    FakeSyncPlaywright,
    FakeWebSocket,
    RecordingObserver,
)


def _make_session(
    *,
    context: FakeBrowserContext | None = None,
    observer: RecordingObserver | None = None,
) -> tuple[PlaywrightBrowserSession, RecordingObserver, FakeBrowserContext, FakePlaywright]:
    target_context = FakeBrowserContext(pages=[FakePage()]) if context is None else context
    target_observer = RecordingObserver() if observer is None else observer
    playwright = FakePlaywright(FakeChromium(target_context))
    session = PlaywrightBrowserSession(
        cast(Playwright, playwright),
        cast(BrowserContext, target_context),
        target_observer,
    )
    return session, target_observer, target_context, playwright


def _cdp(context: FakeBrowserContext) -> FakeCDPSession:
    assert len(context.cdp_sessions) == 1
    return context.cdp_sessions[0]


def test_session_attaches_existing_page_and_forwards_page_events() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    session, observer, _, _ = _make_session(context=context)

    assert context.new_page_calls == 0
    assert context.cdp_requests == [page]
    cdp = _cdp(context)
    assert cdp.sent == ["Network.enable"]

    sub_parent = FakeFrame(url="https://example.com/")
    sub_frame = FakeFrame(url="https://frame.example.net/embed", parent_frame=sub_parent)
    script_request = FakeRequest("https://cdn.example.com/app.js", "script")
    failed_request = FakeRequest("https://retry.example.com/poll", "xhr")

    page.emit(
        "request",
        FakeRequest("https://example.com/?x=1", "document", frame=FakeFrame()),
    )
    page.emit(
        "request",
        FakeRequest("https://frame.example.net/embed", "document", frame=sub_frame),
    )
    page.emit("request", script_request)
    page.emit("request", script_request)
    page.emit(
        "request",
        FakeRequest("https://broken.example.com/x", "xhr", frame_error=True),
    )
    page.emit("requestfailed", script_request)
    page.emit("requestfailed", failed_request)

    response = FakeResponse(
        headers_array=[
            {
                "name": "Content-Security-Policy",
                "value": "script-src https://csp.example.com",
            },
            {"name": "X-Ignored", "value": "value"},
        ]
    )
    page.emit("response", response)
    page.emit("websocket", FakeWebSocket("wss://socket.example.com/ws"))
    page.emit("pageerror", RuntimeError("raw error with secret"))
    page.emit("crash", page)

    assert observer.requests == [
        RequestEvent("https://example.com/?x=1", "document", False),
        RequestEvent("https://frame.example.net/embed", "document", True),
        RequestEvent("https://cdn.example.com/app.js", "script", False),
        RequestEvent("https://broken.example.com/x", "xhr", False),
        RequestEvent("https://retry.example.com/poll", "xhr", False),
        RequestEvent("wss://socket.example.com/ws", "websocket", False),
    ]
    assert observer.header_batches == [
        (
            ("Content-Security-Policy", "script-src https://csp.example.com"),
            ("X-Ignored", "value"),
        )
    ]
    assert observer.page_errors == ["page error", "page crashed"]
    assert session.final_url is None


def test_session_creates_page_when_context_has_none() -> None:
    context = FakeBrowserContext(pages=[])
    session, observer, _, _ = _make_session(context=context)

    assert context.new_page_calls == 1
    assert len(context.pages) == 1
    page = context.pages[0]
    assert context.cdp_requests == [page]

    page.emit("request", FakeRequest("https://example.com/", "document"))

    assert observer.requests == [RequestEvent("https://example.com/", "document", False)]
    assert session.is_closed is False


def test_session_attaches_popups_and_new_pages_once() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    session, observer, _, _ = _make_session(context=context)

    popup = FakePage()
    context.emit("page", popup)
    context.emit("page", popup)
    popup.emit("request", FakeRequest("https://popup.example.com/", "document"))

    nested_popup = FakePage()
    popup.emit("popup", nested_popup)
    nested_popup.emit("request", FakeRequest("https://nested.example.com/app.js", "script"))

    assert observer.requests == [
        RequestEvent("https://popup.example.com/", "document", False),
        RequestEvent("https://nested.example.com/app.js", "script", False),
    ]
    assert context.cdp_requests == [page]
    assert session.final_url is None


def test_session_response_headers_use_array_then_mapping_fallback() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    _, observer, _, _ = _make_session(context=context)

    page.emit(
        "response",
        FakeResponse(
            headers_array=[
                {
                    "name": "Content-Security-Policy-Report-Only",
                    "value": "default-src https://report.example.com",
                }
            ],
            headers={"Content-Security-Policy": "default-src https://fallback.example.com"},
        ),
    )
    page.emit(
        "response",
        FakeResponse(
            headers_array=[],
            headers={"Content-Security-Policy": "default-src https://fallback.example.com"},
        ),
    )
    page.emit(
        "response",
        FakeResponse(
            headers_array=[],
            headers_array_error=True,
            headers={"Content-Security-Policy": "default-src https://error.example.com"},
        ),
    )
    page.emit("response", FakeResponse(headers_array=[], headers={}))

    assert observer.header_batches == [
        (
            (
                "Content-Security-Policy-Report-Only",
                "default-src https://report.example.com",
            ),
        ),
        (("Content-Security-Policy", "default-src https://fallback.example.com"),),
        (("Content-Security-Policy", "default-src https://error.example.com"),),
    ]


def test_session_goto_maps_success_timeout_and_errors() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    session, observer, _, _ = _make_session(context=context)

    page.goto_url_after = "https://example.com/redirected"
    session.goto("https://example.com/", timeout_s=2.0)

    assert page.goto_calls == [("https://example.com/", "load", 2000.0)]
    assert session.final_url == "https://example.com/redirected"
    assert observer.certificates == [None]

    page.emit("framenavigated", FakeFrame(url="https://example.com/next"))
    assert session.final_url == "https://example.com/next"
    page.emit(
        "framenavigated",
        FakeFrame(
            url="https://frame.example.net/child",
            parent_frame=FakeFrame(url="https://example.com/next"),
        ),
    )
    assert session.final_url == "https://example.com/next"

    page.goto_error = PlaywrightTimeoutError("raw timeout secret")
    with pytest.raises(NavigationTimeoutError, match="Navigation timed out"):
        session.goto("https://example.com/slow", timeout_s=1.5)
    assert page.goto_calls[-1] == ("https://example.com/slow", "load", 1500.0)

    page.goto_error = PlaywrightError("raw navigation error secret")
    with pytest.raises(NavigationError, match="Navigation failed") as exc_info:
        session.goto("https://example.com/broken", timeout_s=3.0)
    assert "secret" not in str(exc_info.value)


def test_session_goto_maps_closed_page_to_page_closed_error() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    session, _, _, _ = _make_session(context=context)

    def close_during_navigation() -> None:
        page.mark_closed()

    page.on_goto = close_during_navigation
    page.goto_error = PlaywrightError("Target closed")

    with pytest.raises(PageClosedError, match="browser page is closed"):
        session.goto("https://example.com/", timeout_s=1.0)

    with pytest.raises(PageClosedError, match="browser page is closed"):
        session.goto("https://example.com/again", timeout_s=1.0)


def test_session_certificate_cdp_events_and_https_only_reporting() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    session, observer, _, _ = _make_session(context=context)
    cdp = _cdp(context)

    cdp.emit("Network.responseReceived", {"response": {"url": "https://example.com/"}})
    cdp.emit(
        "Network.responseReceived",
        {
            "response": {
                "securityDetails": {
                    "sanList": ["example.com", "*.cdn.example.net", "", 123],
                }
            }
        },
    )
    cdp.emit(
        "Network.responseReceived",
        {
            "response": {
                "securityDetails": {"sanList": ["ignored.example.org"]},
            }
        },
    )

    assert observer.certificates == [("example.com", "*.cdn.example.net")]
    session.goto("https://example.com/", timeout_s=1.0)
    assert observer.certificates == [("example.com", "*.cdn.example.net")]

    http_page = FakePage()
    http_context = FakeBrowserContext(pages=[http_page])
    http_session, http_observer, _, _ = _make_session(context=http_context)
    http_session.goto("http://example.com/", timeout_s=1.0)
    assert http_observer.certificates == []

    missing_page = FakePage()
    missing_context = FakeBrowserContext(pages=[missing_page])
    missing_session, missing_observer, _, _ = _make_session(context=missing_context)
    missing_session.goto("https://example.com/", timeout_s=1.0)
    missing_session.goto("https://example.com/again", timeout_s=1.0)
    assert missing_observer.certificates == [None]

    cdp_failure_page = FakePage()
    cdp_failure_context = FakeBrowserContext(pages=[cdp_failure_page])
    cdp_failure_context.cdp_error = RuntimeError("CDP unavailable")
    failure_session, failure_observer, _, _ = _make_session(context=cdp_failure_context)
    failure_session.goto("https://example.com/", timeout_s=1.0)
    assert failure_observer.certificates == [None]


def test_session_wait_scroll_and_close_polling_behavior() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    session, _, _, _ = _make_session(context=context)

    session.wait_for_network_settle(timeout_s=0)
    assert page.load_state_calls == []

    session.wait_for_network_settle(timeout_s=1.25)
    assert page.load_state_calls == [("networkidle", 1250.0)]

    page.load_state_error = PlaywrightTimeoutError("settle timeout")
    session.wait_for_network_settle(timeout_s=1.0)
    page.load_state_error = PlaywrightError("transient error")
    session.wait_for_network_settle(timeout_s=1.0)
    assert len(page.load_state_calls) == 3

    page.load_state_error = None
    session.scroll_step()
    assert page.evaluate_calls == ["window.scrollBy(0, window.innerHeight)"]
    page.evaluate_error = PlaywrightError("cannot evaluate")
    session.scroll_step()
    assert len(page.evaluate_calls) == 2

    session.wait(seconds=0)
    assert page.wait_calls == []
    session.wait(seconds=0.25)
    assert page.wait_calls == [250.0]

    assert session.wait_for_close(timeout_s=0.0) is False
    assert page.wait_calls == [250.0]
    page.on_wait = lambda _ms: page.mark_closed()
    assert session.wait_for_close(timeout_s=1.0) is True
    assert len(page.wait_calls) == 2
    assert 1 <= page.wait_calls[-1] <= 200
    assert session.wait_for_close(timeout_s=1.0) is True

    page.mark_closed()
    assert session.is_closed is True
    with pytest.raises(PageClosedError):
        session.wait_for_network_settle(timeout_s=1.0)
    with pytest.raises(PageClosedError):
        session.scroll_step()
    with pytest.raises(PageClosedError):
        session.wait(seconds=1.0)


def test_session_wait_for_close_handles_already_closed_context() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    session, _, _, _ = _make_session(context=context)

    context._closed = True
    assert session.is_closed is True
    assert session.wait_for_close(timeout_s=5.0) is True

    page.mark_closed()
    with pytest.raises(PageClosedError):
        session.goto("https://example.com/", timeout_s=1.0)


def test_session_close_cleans_pages_context_browser_and_playwright() -> None:
    page_one = FakePage()
    page_two = FakePage()
    context = FakeBrowserContext(pages=[page_one, page_two])
    browser = FakeBrowser()
    context.browser = browser
    session, _, _, playwright = _make_session(context=context)
    cdp = _cdp(context)

    session.close()

    assert cdp.detach_calls == 1
    assert page_one.close_calls == 1
    assert page_two.close_calls == 1
    assert context.close_calls == 1
    assert browser.close_calls == 1
    assert playwright.stop_calls == 1
    assert session.is_closed is True

    session.close()

    assert cdp.detach_calls == 1
    assert page_one.close_calls == 1
    assert page_two.close_calls == 1
    assert context.close_calls == 1
    assert browser.close_calls == 1
    assert playwright.stop_calls == 1


def test_session_close_suppresses_cleanup_errors() -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    context.browser = FakeBrowser(close_error=RuntimeError("browser close secret"))
    playwright = FakePlaywright(
        FakeChromium(context),
        stop_error=RuntimeError("playwright stop secret"),
    )
    observer = RecordingObserver()
    session = PlaywrightBrowserSession(
        cast(Playwright, playwright),
        cast(BrowserContext, context),
        observer,
    )

    session.close()

    assert context.browser.close_calls == 1
    assert playwright.stop_calls == 1
    assert context.close_calls == 1


def test_factory_opens_persistent_context_with_proxy_settings(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    page = FakePage()
    context = FakeBrowserContext(pages=[page])
    playwright = FakePlaywright(FakeChromium(context))
    sync_playwright = FakeSyncPlaywright(playwright)
    monkeypatch.setattr(playwright_adapter, "sync_playwright", sync_playwright)
    observer = RecordingObserver()
    proxy = ProxyConfig(
        server="socks5://127.0.0.1:1080",
        username="alice",
        password=SecretStr("s3cret-pass"),
    )
    profile = tmp_path / "profile"
    factory = PlaywrightBrowserSessionFactory()

    session = factory.open_session(
        headless=True,
        profile_dir=profile,
        proxy=proxy,
        observer=observer,
    )

    assert sync_playwright.calls == 1
    assert playwright.chromium.calls == [
        {
            "user_data_dir": str(profile),
            "headless": True,
            "proxy": {
                "server": "socks5://127.0.0.1:1080",
                "username": "alice",
                "password": "s3cret-pass",
            },
        }
    ]
    assert "s3cret-pass" not in repr(session)
    page.emit("request", FakeRequest("https://example.com/", "document"))
    assert observer.requests == [RequestEvent("https://example.com/", "document", False)]

    session.close()
    assert playwright.stop_calls == 1
    assert context.close_calls == 1


def test_factory_without_proxy_passes_none_and_headless_flag(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    context = FakeBrowserContext(pages=[FakePage()])
    playwright = FakePlaywright(FakeChromium(context))
    sync_playwright = FakeSyncPlaywright(playwright)
    monkeypatch.setattr(playwright_adapter, "sync_playwright", sync_playwright)
    factory = PlaywrightBrowserSessionFactory()

    session = factory.open_session(
        headless=False,
        profile_dir=tmp_path / "interactive-profile",
        proxy=None,
        observer=RecordingObserver(),
    )

    assert playwright.chromium.calls == [
        {
            "user_data_dir": str(tmp_path / "interactive-profile"),
            "headless": False,
            "proxy": None,
        }
    ]
    session.close()


def test_factory_wraps_start_launch_and_attach_failures(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    failing_start = FakeSyncPlaywright(
        FakePlaywright(),
        start_error=RuntimeError("start secret"),
    )
    monkeypatch.setattr(playwright_adapter, "sync_playwright", failing_start)
    factory = PlaywrightBrowserSessionFactory()
    with pytest.raises(CaptureError, match="Cannot start Playwright") as start_error:
        factory.open_session(
            headless=True,
            profile_dir=tmp_path / "p1",
            proxy=None,
            observer=RecordingObserver(),
        )
    assert "secret" not in str(start_error.value)

    launch_playwright = FakePlaywright(FakeChromium(launch_error=RuntimeError("launch secret")))
    failure_sync = FakeSyncPlaywright(launch_playwright)
    monkeypatch.setattr(playwright_adapter, "sync_playwright", failure_sync)
    with pytest.raises(CaptureError, match="Cannot launch Chromium") as launch_error:
        factory.open_session(
            headless=True,
            profile_dir=tmp_path / "p2",
            proxy=None,
            observer=RecordingObserver(),
        )
    assert launch_playwright.stop_calls == 1
    assert "secret" not in str(launch_error.value)

    empty_context = FakeBrowserContext(pages=[])
    empty_context.new_page_error = RuntimeError("attach secret")
    attach_playwright = FakePlaywright(FakeChromium(empty_context))
    attach_sync = FakeSyncPlaywright(attach_playwright)
    monkeypatch.setattr(playwright_adapter, "sync_playwright", attach_sync)
    with pytest.raises(CaptureError, match="Cannot attach Chromium session") as attach_error:
        factory.open_session(
            headless=True,
            profile_dir=tmp_path / "p3",
            proxy=None,
            observer=RecordingObserver(),
        )
    assert empty_context.close_calls == 1
    assert attach_playwright.stop_calls == 1
    assert "secret" not in str(attach_error.value)
