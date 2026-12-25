"""Offline orchestration tests for capture_scan using fake browser sessions."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import SecretStr

from ip_finder import __version__
from ip_finder.contracts import (
    CaptureOptions,
    EvidenceKind,
    EvidenceSource,
    ExportDisposition,
    HostCategory,
    HostRecord,
    ProxyConfig,
    RulesBundle,
    ScanMode,
    ScanRequest,
    ScanResult,
    ScanWarningCode,
)
from ip_finder.core import (
    CaptureError,
    HostCollapser,
    NavigationError,
    NavigationTimeoutError,
    PageClosedError,
    RequestEvent,
    capture_scan,
)
from tests.unit.capture_fakes import (
    FakeMonotonic,
    FakeSessionFactory,
    FakeSessionOptions,
)
from tests.unit.factories import FIXED_START, SCAN_ID

STABLE_NOW = FIXED_START + timedelta(seconds=7)


def _fixed_now() -> datetime:
    return STABLE_NOW


def _host_by_name(result: ScanResult, hostname: str) -> HostRecord:
    matches = [host for host in result.hosts if host.hostname == hostname]
    assert len(matches) == 1
    return matches[0]


def _capture(
    factory: FakeSessionFactory,
    *,
    rules: RulesBundle,
    collapser: HostCollapser,
    request: ScanRequest | None = None,
    monotonic: Callable[[], float] | None = None,
    now: Callable[[], datetime] | None = None,
    started_at: datetime | None = FIXED_START,
    engine_version: str | None = "test-engine",
) -> ScanResult:
    clock: Callable[[], float] = FakeMonotonic() if monotonic is None else monotonic
    return capture_scan(
        request if request is not None else ScanRequest(url="https://www.example.com/app"),
        rules=rules,
        collapser=collapser,
        scan_id=SCAN_ID,
        started_at=started_at,
        engine_version=engine_version,
        session_factory=factory,
        now=_fixed_now if now is None else now,
        monotonic=clock,
    )


def test_headless_capture_collects_evidence_classifies_hosts_and_keeps_urls_clean(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    options = CaptureOptions(
        navigation_timeout_s=12.0,
        settle_timeout_s=3.0,
        scroll_steps=2,
        scroll_pause_s=0.5,
        max_scan_s=30.0,
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        mode=ScanMode.HEADLESS,
        capture=options,
    )
    session_options = FakeSessionOptions(
        events=(
            RequestEvent("https://www.example.com/app?utm=secret", "document"),
            RequestEvent("https://www.example.com/static/app.js?cache=1", "script"),
            RequestEvent("https://www.example.com/static/app.js", "script"),
            RequestEvent(
                "https://www.example.com/embed?token=secret",
                "document",
                is_subframe=True,
            ),
            RequestEvent("https://i.ytimg.com/vi/thumb.jpg?token=secret#frag", "image"),
            RequestEvent(
                "https://www.google-analytics.com/collect?v=1&token=secret",
                "xhr",
            ),
            RequestEvent("https://widgets.other.example/widget.js", "script"),
            RequestEvent("wss://socket.example.com/ws?key=secret", "websocket"),
            RequestEvent("data:image/png;base64,secret", "image"),
            RequestEvent("blob:https://www.example.com/opaque", "xhr"),
            RequestEvent("https://93.184.216.34/pixel", "image"),
        ),
        header_batches=(
            (
                (
                    "Content-Security-Policy",
                    "default-src 'self'; connect-src https://api.example.com/v1?token=secret",
                ),
            ),
            (
                (
                    "Content-Security-Policy-Report-Only",
                    "script-src *.report.example.net 'self'",
                ),
            ),
        ),
        emit_certificate=True,
        certificate_event=("www.example.com", "*.san.example.com"),
        cnames=(("alias.example.com", "cname chain candidate"),),
        final_url="https://www.example.com/landing?utm=secret#frag",
    )
    factory = FakeSessionFactory(options=session_options)

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
    )

    assert result.scan_id == SCAN_ID
    assert result.site_key == "example.com"
    assert result.requested_url == "https://www.example.com/app"
    assert result.final_url == "https://www.example.com/landing"
    assert result.mode is ScanMode.HEADLESS
    assert result.started_at == FIXED_START
    assert result.finished_at == STABLE_NOW
    assert result.engine_version == "test-engine"
    assert result.ruleset_version == bundled_rules.version_label
    assert result.warnings == ()

    assert [host.hostname for host in result.hosts] == [
        "alias.example.com",
        "api.example.com",
        "i.ytimg.com",
        "report.example.net",
        "san.example.com",
        "socket.example.com",
        "widgets.other.example",
        "www.example.com",
        "www.google-analytics.com",
    ]
    assert all(host.ips == () and host.cname_chain == () for host in result.hosts)

    assert len(factory.calls) == 1
    assert factory.calls[0].headless is True
    assert factory.calls[0].proxy is None
    session = factory.sessions[0]
    assert session.goto_calls == [("https://www.example.com/app", 12.0)]
    assert session.settle_calls == [3.0]
    assert session.scroll_calls == 2
    assert session.wait_calls == [0.5, 0.5]
    assert session.close_calls == 1

    alias = _host_by_name(result, "alias.example.com")
    assert alias.category is HostCategory.CORE
    assert alias.disposition is ExportDisposition.PASSIVE_CANDIDATE
    assert alias.canonical_key == "example.com"
    assert alias.matched_rule is None
    assert len(alias.evidence) == 1
    assert alias.evidence[0].source is EvidenceSource.CNAME
    assert alias.evidence[0].kind is EvidenceKind.CNAME
    assert alias.evidence[0].detail == "cname chain candidate"

    api = _host_by_name(result, "api.example.com")
    assert api.category is HostCategory.CORE
    assert api.disposition is ExportDisposition.PASSIVE_CANDIDATE
    assert api.evidence[0].source is EvidenceSource.CSP
    assert api.evidence[0].detail == "connect-src https://api.example.com"

    report = _host_by_name(result, "report.example.net")
    assert report.category is HostCategory.THIRD_PARTY
    assert report.disposition is ExportDisposition.PASSIVE_CANDIDATE
    assert report.evidence[0].detail == "script-src *.report.example.net"

    san = _host_by_name(result, "san.example.com")
    assert san.disposition is ExportDisposition.PASSIVE_CANDIDATE
    assert san.evidence[0].source is EvidenceSource.SAN
    assert san.evidence[0].detail == "certificate SAN *.san.example.com"

    media = _host_by_name(result, "i.ytimg.com")
    assert media.category is HostCategory.MEDIA_CDN
    assert media.disposition is ExportDisposition.INCLUDED
    assert media.matched_rule == "youtube-images"
    assert media.canonical_key == "ytimg.com"
    assert media.evidence[0].kind is EvidenceKind.IMAGE
    assert media.evidence[0].url == "https://i.ytimg.com/vi/thumb.jpg"

    tracker = _host_by_name(result, "www.google-analytics.com")
    assert tracker.category is HostCategory.TRACKERS_ADS
    assert tracker.disposition is ExportDisposition.EXCLUDED_TRACKER
    assert tracker.matched_rule == "google-analytics"
    assert tracker.canonical_key == "google-analytics.com"
    assert tracker.evidence[0].kind is EvidenceKind.XHR
    assert tracker.evidence[0].url == "https://www.google-analytics.com/collect"

    socket = _host_by_name(result, "socket.example.com")
    assert socket.disposition is ExportDisposition.INCLUDED
    assert socket.evidence[0].kind is EvidenceKind.WEBSOCKET
    assert socket.evidence[0].url == "wss://socket.example.com/ws"

    third_party = _host_by_name(result, "widgets.other.example")
    assert third_party.category is HostCategory.THIRD_PARTY
    assert third_party.disposition is ExportDisposition.INCLUDED
    assert third_party.evidence[0].kind is EvidenceKind.SCRIPT

    site_host = _host_by_name(result, "www.example.com")
    assert site_host.category is HostCategory.CORE
    assert site_host.disposition is ExportDisposition.INCLUDED
    assert site_host.canonical_key == "example.com"
    assert [item.source for item in site_host.evidence] == [
        EvidenceSource.OBSERVED,
        EvidenceSource.OBSERVED,
        EvidenceSource.OBSERVED,
        EvidenceSource.SAN,
    ]
    observed = [item for item in site_host.evidence if item.source is EvidenceSource.OBSERVED]
    assert [item.kind for item in observed] == [
        EvidenceKind.DOCUMENT,
        EvidenceKind.IFRAME,
        EvidenceKind.SCRIPT,
    ]
    script = next(item for item in observed if item.kind is EvidenceKind.SCRIPT)
    assert script.url == "https://www.example.com/static/app.js"
    assert script.resource_type == "script"
    assert script.seen_count == 2
    assert site_host.evidence[-1].detail == "certificate SAN www.example.com"

    dumped = result.model_dump_json()
    for forbidden in ("secret", "token", "utm=", "cache=", "#frag", "?v=1"):
        assert forbidden not in dumped
    assert "?" not in dumped
    assert "#" not in dumped


def test_default_profile_is_disposable_and_explicit_profile_is_preserved(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
    tmp_path: Path,
) -> None:
    base = tmp_path

    disposable_factory = FakeSessionFactory(write_profile_marker=True)
    disposable = _capture(
        disposable_factory,
        rules=bundled_rules,
        collapser=host_collapser,
    )
    disposable_profile = disposable_factory.calls[0].profile_dir
    assert not disposable_profile.exists()
    assert str(disposable_profile) not in disposable.model_dump_json()
    assert disposable_factory.sessions[0].close_calls == 1

    persistent_dir = base / "persistent-profile"
    persistent_request = ScanRequest(
        url="https://www.example.com/app",
        profile_dir=str(persistent_dir),
    )
    persistent_factory = FakeSessionFactory(write_profile_marker=True)
    persistent = _capture(
        persistent_factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=persistent_request,
    )
    assert persistent_factory.calls[0].profile_dir == persistent_dir
    assert persistent_dir.is_dir()
    assert (persistent_dir / "profile.marker").read_text(encoding="utf-8") == "marker"
    assert persistent_factory.sessions[0].close_calls == 1
    serialized = persistent.model_dump_json()
    assert str(persistent_dir) not in serialized
    assert "persistent-profile" not in serialized


def test_proxy_config_is_forwarded_and_secret_never_reaches_result(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    proxy = ProxyConfig(
        server="socks5://127.0.0.1:1080",
        username="alice",
        password=SecretStr("s3cret-pass"),
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        proxy=proxy,
    )
    assert "s3cret-pass" not in repr(request)
    assert "s3cret-pass" not in request.model_dump_json()
    assert "s3cret-pass" not in repr(proxy)

    factory = FakeSessionFactory()
    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
    )

    assert factory.calls[0].proxy is proxy
    assert factory.calls[0].headless is True
    assert proxy.password is not None
    assert proxy.password.get_secret_value() == "s3cret-pass"
    dumped = result.model_dump_json()
    for forbidden in ("s3cret-pass", "alice", "127.0.0.1:1080"):
        assert forbidden not in dumped
        assert forbidden not in repr(result)


@pytest.mark.parametrize(
    ("target", "error", "expected_code", "expected_message", "expected_scrolls"),
    [
        (
            "navigation",
            NavigationTimeoutError("timed out"),
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Navigation timed out",
            0,
        ),
        (
            "navigation",
            PageClosedError("closed"),
            ScanWarningCode.PAGE_ERROR,
            "The page was closed during capture",
            0,
        ),
        (
            "navigation",
            NavigationError("failed"),
            ScanWarningCode.PAGE_ERROR,
            "Browser navigation failed",
            0,
        ),
        (
            "settle",
            NavigationTimeoutError("timed out"),
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Waiting for network stability timed out",
            0,
        ),
        (
            "settle",
            PageClosedError("closed"),
            ScanWarningCode.PAGE_ERROR,
            "The page was closed during capture",
            0,
        ),
        (
            "settle",
            NavigationError("failed"),
            ScanWarningCode.PAGE_ERROR,
            "Browser navigation failed",
            0,
        ),
    ],
)
def test_headless_navigation_and_settle_failures_produce_warnings(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
    target: str,
    error: Exception,
    expected_code: ScanWarningCode,
    expected_message: str,
    expected_scrolls: int,
) -> None:
    observed = (RequestEvent("https://www.example.com/app", "document"),)
    if target == "navigation":
        options = FakeSessionOptions(events=observed, nav_error=error)
    else:
        options = FakeSessionOptions(events=observed, settle_error=error)
    factory = FakeSessionFactory(options=options)
    request = ScanRequest(
        url="https://www.example.com/app",
        capture=CaptureOptions(scroll_steps=2),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
    )

    assert [(warning.code, warning.message) for warning in result.warnings] == [
        (expected_code, expected_message)
    ]
    session = factory.sessions[0]
    assert session.scroll_calls == expected_scrolls
    if target == "navigation":
        assert session.settle_calls == []
    else:
        assert len(session.settle_calls) == 1
    assert session.close_calls == 1
    assert [host.hostname for host in result.hosts] == ["www.example.com"]


def test_headless_empty_scan_adds_no_requests_and_static_page_error_warnings(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    factory = FakeSessionFactory(
        options=FakeSessionOptions(page_errors=("raw error token=secret",))
    )

    result = _capture(factory, rules=bundled_rules, collapser=host_collapser)

    assert result.hosts == ()
    assert result.final_url is None
    assert [(warning.code, warning.message) for warning in result.warnings] == [
        (ScanWarningCode.NO_REQUESTS_CAPTURED, "No network requests were captured"),
        (ScanWarningCode.PAGE_ERROR, "The page reported an error during capture"),
    ]
    dumped = result.model_dump_json()
    assert "secret" not in dumped
    assert "raw error" not in dumped


def test_headless_budget_exhaustion_after_navigation_skips_settle_and_scroll(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    clock = FakeMonotonic()
    factory = FakeSessionFactory(
        options=FakeSessionOptions(
            events=(RequestEvent("https://www.example.com/app", "document"),),
            nav_advance_s=30.0,
        ),
        clock=clock,
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        capture=CaptureOptions(scroll_steps=3, max_scan_s=30.0),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
        monotonic=clock,
    )

    assert [(warning.code, warning.message) for warning in result.warnings] == [
        (ScanWarningCode.CAPTURE_TIMEOUT, "Capture exceeded max_scan_s")
    ]
    session = factory.sessions[0]
    assert session.goto_calls == [("https://www.example.com/app", 30.0)]
    assert session.settle_calls == []
    assert session.scroll_calls == 0
    assert session.close_calls == 1


def test_headless_budget_exhaustion_during_settle_skips_scroll(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    clock = FakeMonotonic()
    factory = FakeSessionFactory(
        options=FakeSessionOptions(
            events=(RequestEvent("https://www.example.com/app", "document"),),
            nav_advance_s=25.0,
            settle_advance_s=10.0,
        ),
        clock=clock,
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        capture=CaptureOptions(
            navigation_timeout_s=30.0,
            settle_timeout_s=5.0,
            scroll_steps=3,
            max_scan_s=30.0,
        ),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
        monotonic=clock,
    )

    assert [(warning.code, warning.message) for warning in result.warnings] == [
        (ScanWarningCode.CAPTURE_TIMEOUT, "Capture exceeded max_scan_s")
    ]
    session = factory.sessions[0]
    assert session.goto_calls == [("https://www.example.com/app", 30.0)]
    assert session.settle_calls == [5.0]
    assert session.scroll_calls == 0
    assert session.close_calls == 1


def test_headless_scroll_pauses_are_capped_and_stop_at_deadline(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    clock = FakeMonotonic()
    factory = FakeSessionFactory(
        options=FakeSessionOptions(
            events=(RequestEvent("https://www.example.com/app", "document"),),
            nav_advance_s=1.0,
            settle_advance_s=1.0,
            scroll_advance_s=1.0,
            wait_advance_s=2.0,
        ),
        clock=clock,
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        capture=CaptureOptions(
            navigation_timeout_s=45.0,
            settle_timeout_s=5.0,
            scroll_steps=5,
            scroll_pause_s=2.0,
            max_scan_s=10.0,
        ),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
        monotonic=clock,
    )

    assert [(warning.code, warning.message) for warning in result.warnings] == [
        (ScanWarningCode.CAPTURE_TIMEOUT, "Capture exceeded max_scan_s")
    ]
    session = factory.sessions[0]
    assert session.goto_calls == [("https://www.example.com/app", 10.0)]
    assert session.settle_calls == [5.0]
    assert session.scroll_calls == 3
    assert session.wait_calls == [2.0, 2.0, 1.0]
    assert session.close_calls == 1


@pytest.mark.parametrize(
    ("target", "error", "expected_code", "expected_message", "expected_scrolls"),
    [
        (
            "scroll",
            NavigationError("failed"),
            ScanWarningCode.PAGE_ERROR,
            "Browser navigation failed",
            2,
        ),
        (
            "scroll",
            PageClosedError("closed"),
            ScanWarningCode.PAGE_ERROR,
            "The page was closed during capture",
            1,
        ),
        (
            "scroll",
            NavigationTimeoutError("timed out"),
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Capture exceeded max_scan_s",
            1,
        ),
        (
            "wait",
            PageClosedError("closed"),
            ScanWarningCode.PAGE_ERROR,
            "The page was closed during capture",
            1,
        ),
        (
            "wait",
            NavigationError("failed"),
            ScanWarningCode.PAGE_ERROR,
            "Browser navigation failed",
            1,
        ),
        (
            "wait",
            NavigationTimeoutError("timed out"),
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Capture exceeded max_scan_s",
            1,
        ),
    ],
)
def test_headless_scroll_failures_stop_capture_with_typed_warning(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
    target: str,
    error: Exception,
    expected_code: ScanWarningCode,
    expected_message: str,
    expected_scrolls: int,
) -> None:
    observed = (RequestEvent("https://www.example.com/app", "document"),)
    if target == "scroll":
        options = FakeSessionOptions(
            events=observed,
            scroll_error=error,
            scroll_error_at=2 if expected_scrolls == 2 else 1,
        )
    else:
        options = FakeSessionOptions(events=observed, wait_error=error)
    factory = FakeSessionFactory(options=options)
    request = ScanRequest(
        url="https://www.example.com/app",
        capture=CaptureOptions(scroll_steps=3, scroll_pause_s=0.5, max_scan_s=30.0),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
    )

    assert [(warning.code, warning.message) for warning in result.warnings] == [
        (expected_code, expected_message)
    ]
    session = factory.sessions[0]
    assert session.scroll_calls == expected_scrolls
    if target == "scroll" and expected_scrolls == 1:
        assert session.wait_calls == []
    elif target == "scroll":
        assert session.wait_calls == [0.5]
    else:
        assert session.wait_calls == [0.5]
    assert session.close_calls == 1


def test_interactive_mode_waits_for_user_close_without_scrolling(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    clock = FakeMonotonic()
    factory = FakeSessionFactory(
        options=FakeSessionOptions(
            events=(RequestEvent("https://www.example.com/app", "document"),),
            nav_advance_s=2.0,
            final_url="https://www.example.com/after?token=secret",
            closed_by_user=True,
        ),
        clock=clock,
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        mode=ScanMode.INTERACTIVE,
        capture=CaptureOptions(
            navigation_timeout_s=20.0,
            scroll_steps=5,
            scroll_pause_s=1.0,
            max_scan_s=60.0,
        ),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
        monotonic=clock,
    )

    assert factory.calls[0].headless is False
    assert result.mode is ScanMode.INTERACTIVE
    assert result.final_url == "https://www.example.com/after"
    assert result.warnings == ()
    session = factory.sessions[0]
    assert session.goto_calls == [("https://www.example.com/app", 20.0)]
    assert session.settle_calls == []
    assert session.scroll_calls == 0
    assert session.wait_calls == []
    assert session.wait_for_close_calls == [58.0]
    assert session.close_calls == 1
    assert "secret" not in result.model_dump_json()


def test_interactive_mode_timeout_adds_capture_timeout_warning(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    clock = FakeMonotonic()
    factory = FakeSessionFactory(
        options=FakeSessionOptions(
            events=(RequestEvent("https://www.example.com/app", "document"),),
            closed_by_user=False,
        ),
        clock=clock,
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        mode=ScanMode.INTERACTIVE,
        capture=CaptureOptions(max_scan_s=45.0),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
        monotonic=clock,
    )

    assert [(warning.code, warning.message) for warning in result.warnings] == [
        (ScanWarningCode.CAPTURE_TIMEOUT, "Interactive session reached max_scan_s")
    ]
    session = factory.sessions[0]
    assert session.wait_for_close_calls == [45.0]
    assert session.close_calls == 1


def test_interactive_navigation_timeout_still_waits_for_close(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    clock = FakeMonotonic()
    factory = FakeSessionFactory(
        options=FakeSessionOptions(
            events=(RequestEvent("https://www.example.com/app", "document"),),
            nav_error=NavigationTimeoutError("timed out"),
            nav_advance_s=5.0,
            closed_by_user=True,
        ),
        clock=clock,
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        mode=ScanMode.INTERACTIVE,
        capture=CaptureOptions(navigation_timeout_s=5.0, max_scan_s=60.0),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
        monotonic=clock,
    )

    assert [(warning.code, warning.message) for warning in result.warnings] == [
        (ScanWarningCode.CAPTURE_TIMEOUT, "Navigation timed out")
    ]
    session = factory.sessions[0]
    assert session.goto_calls == [("https://www.example.com/app", 5.0)]
    assert session.wait_for_close_calls == [55.0]
    assert session.close_calls == 1


def test_interactive_user_closing_during_navigation_is_not_an_error(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    clock = FakeMonotonic()
    factory = FakeSessionFactory(
        options=FakeSessionOptions(
            nav_error=PageClosedError("closed by user"),
            nav_advance_s=3.0,
        ),
        clock=clock,
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        mode=ScanMode.INTERACTIVE,
        capture=CaptureOptions(max_scan_s=30.0),
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
        monotonic=clock,
    )

    assert [warning.code for warning in result.warnings] == [ScanWarningCode.NO_REQUESTS_CAPTURED]
    session = factory.sessions[0]
    assert session.wait_for_close_calls == []
    assert session.close_calls == 1


@pytest.mark.parametrize(
    ("error", "expected_code", "expected_message"),
    [
        (
            NavigationError("failed"),
            ScanWarningCode.PAGE_ERROR,
            "Browser navigation failed",
        ),
        (
            PageClosedError("closed"),
            None,
            None,
        ),
    ],
)
def test_interactive_wait_for_close_errors(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
    error: Exception,
    expected_code: ScanWarningCode | None,
    expected_message: str | None,
) -> None:
    factory = FakeSessionFactory(
        options=FakeSessionOptions(
            events=(RequestEvent("https://www.example.com/app", "document"),),
            wait_for_close_error=error,
        )
    )
    request = ScanRequest(
        url="https://www.example.com/app",
        mode=ScanMode.INTERACTIVE,
    )

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        request=request,
    )

    if expected_code is None:
        assert result.warnings == ()
    else:
        assert [(w.code, w.message) for w in result.warnings] == [(expected_code, expected_message)]
    assert factory.sessions[0].close_calls == 1


def test_capture_suppresses_close_errors_and_cleans_disposable_profile(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    factory = FakeSessionFactory(
        options=FakeSessionOptions(close_error=RuntimeError("close secret")),
        write_profile_marker=True,
    )

    result = _capture(factory, rules=bundled_rules, collapser=host_collapser)

    assert factory.sessions[0].close_calls == 1
    profile_dir = factory.calls[0].profile_dir
    assert not profile_dir.exists()
    assert result.hosts == ()
    assert [warning.code for warning in result.warnings] == [ScanWarningCode.NO_REQUESTS_CAPTURED]
    assert "secret" not in result.model_dump_json()


def test_capture_factory_failure_wraps_error_and_cleans_profile(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    factory = FakeSessionFactory(
        error=RuntimeError("boom secret"),
        write_profile_marker=True,
    )

    with pytest.raises(CaptureError) as exc_info:
        _capture(factory, rules=bundled_rules, collapser=host_collapser)

    assert str(exc_info.value) == "Cannot start the browser session"
    assert "secret" not in str(exc_info.value)
    assert len(factory.calls) == 1
    profile_dir = factory.calls[0].profile_dir
    assert not profile_dir.exists()
    assert (profile_dir / "profile.marker").exists() is False

    explicit_factory = FakeSessionFactory(error=CaptureError("explicit failure"))
    with pytest.raises(CaptureError, match="explicit failure"):
        _capture(explicit_factory, rules=bundled_rules, collapser=host_collapser)


def test_capture_timestamps_are_utc_and_never_precede_started_at(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    started_input = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone(timedelta(hours=2)))
    earlier_finish = datetime(2026, 1, 2, 0, 0, 0, tzinfo=UTC)
    times = iter((started_input, earlier_finish))
    factory = FakeSessionFactory()

    result = _capture(
        factory,
        rules=bundled_rules,
        collapser=host_collapser,
        started_at=None,
        now=lambda: next(times),
        engine_version=None,
    )

    expected_start = datetime(2026, 1, 2, 1, 4, 5, tzinfo=UTC)
    assert result.started_at == expected_start
    assert result.started_at.tzinfo is UTC
    assert result.finished_at == expected_start
    assert result.finished_at.tzinfo is UTC
    assert result.engine_version == __version__
    assert result.ruleset_version == bundled_rules.version_label

    naive_factory = FakeSessionFactory()
    with pytest.raises(CaptureError, match="timezone-aware"):
        _capture(
            naive_factory,
            rules=bundled_rules,
            collapser=host_collapser,
            started_at=datetime(2026, 1, 2, 3, 4, 5),
        )
    assert naive_factory.calls == []

    naive_now_factory = FakeSessionFactory()
    with pytest.raises(CaptureError, match="timezone-aware"):
        _capture(
            naive_now_factory,
            rules=bundled_rules,
            collapser=host_collapser,
            started_at=None,
            now=lambda: datetime(2026, 1, 2, 3, 4, 5),
        )
    assert naive_now_factory.calls == []


def test_capture_is_deterministic_regardless_of_event_order(
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    events = (
        RequestEvent("https://www.example.com/app", "document"),
        RequestEvent("https://www.example.com/static/app.js?cache=1", "script"),
        RequestEvent("https://www.example.com/static/app.js", "script"),
        RequestEvent("https://www.example.com/embed", "document", is_subframe=True),
        RequestEvent("https://i.ytimg.com/vi/thumb.jpg", "image"),
        RequestEvent(
            "https://www.google-analytics.com/collect?token=secret",
            "xhr",
        ),
        RequestEvent("wss://socket.example.com/ws", "websocket"),
    )
    headers = (
        (
            (
                "Content-Security-Policy",
                "default-src 'self'; connect-src https://api.example.com/v1",
            ),
        ),
        (
            (
                "Content-Security-Policy-Report-Only",
                "script-src *.report.example.net 'self'",
            ),
        ),
    )

    def build_factory(*, reverse: bool) -> FakeSessionFactory:
        ordered_events = tuple(reversed(events)) if reverse else events
        ordered_headers = tuple(reversed(headers)) if reverse else headers
        return FakeSessionFactory(
            options=FakeSessionOptions(
                events=ordered_events,
                header_batches=ordered_headers,
                emit_certificate=True,
                certificate_event=("*.san.example.com", "www.example.com"),
                page_errors=("page error with secret",),
                final_url="https://www.example.com/landing?utm=secret#frag",
            )
        )

    first = _capture(
        build_factory(reverse=False),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    second = _capture(
        build_factory(reverse=True),
        rules=bundled_rules,
        collapser=host_collapser,
    )

    assert first.model_dump(mode="json") == second.model_dump(mode="json")
    assert "secret" not in first.model_dump_json()
