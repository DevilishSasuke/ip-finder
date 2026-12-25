"""Capture orchestration: browser lifecycle, timing, profile and result assembly."""

from __future__ import annotations

import contextlib
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from ip_finder.contracts import (
    HostRecord,
    RulesBundle,
    ScanMode,
    ScanRequest,
    ScanResult,
    ScanWarningCode,
)
from ip_finder.core.capture.evidence import EvidenceCollector
from ip_finder.core.capture.protocols import (
    BrowserSession,
    BrowserSessionFactory,
    CaptureError,
    NavigationError,
    NavigationTimeoutError,
    PageClosedError,
)
from ip_finder.core.collapse import HostCollapser
from ip_finder.core.normalize import (
    NormalizationError,
    normalize_domain_name,
    normalize_site_url,
)
from ip_finder.core.policy import build_host_record


@dataclass(frozen=True, slots=True)
class _Deadline:
    at: float

    def remaining(self, monotonic: Callable[[], float]) -> float:
        return max(self.at - monotonic(), 0.0)

    def expired(self, monotonic: Callable[[], float]) -> bool:
        return monotonic() >= self.at


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _require_aware_utc(value: datetime, label: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise CaptureError(f"{label} must be timezone-aware")
    return value.astimezone(UTC)


def _default_session_factory() -> BrowserSessionFactory:
    from ip_finder.core.capture.playwright_adapter import PlaywrightBrowserSessionFactory

    return PlaywrightBrowserSessionFactory()


def _prepare_profile(
    profile_dir: str | None,
) -> tuple[tempfile.TemporaryDirectory[str] | None, Path]:
    if profile_dir is None:
        temporary = tempfile.TemporaryDirectory(prefix="ip-finder-profile-")
        return temporary, Path(temporary.name)
    path = Path(profile_dir).expanduser()
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise CaptureError("Cannot prepare the browser profile directory") from None
    return None, path


def capture_scan(
    request: ScanRequest,
    *,
    rules: RulesBundle,
    collapser: HostCollapser,
    scan_id: UUID | None = None,
    started_at: datetime | None = None,
    engine_version: str | None = None,
    session_factory: BrowserSessionFactory | None = None,
    now: Callable[[], datetime] | None = None,
    monotonic: Callable[[], float] | None = None,
) -> ScanResult:
    """Capture one browser scan and assemble an immutable :class:`ScanResult`.

    The default Playwright Chromium adapter is used unless ``session_factory`` is
    supplied. A disposable profile is created and removed for normal scans;
    ``ScanRequest.profile_dir`` keeps the profile on disk for session reuse.
    DNS/ASN/CDN enrichment is intentionally left for Stage 5, so host records
    carry empty ``ips`` and ``cname_chain`` tuples here.
    """
    now_fn = _utc_now if now is None else now
    monotonic_fn = time.monotonic if monotonic is None else monotonic

    started = _require_aware_utc(now_fn(), "started_at") if started_at is None else started_at
    started = _require_aware_utc(started, "started_at")
    requested_url = _normalize_site_url(request.url)
    site_key = _site_key_for(requested_url, collapser)

    collector = EvidenceCollector()
    factory = _default_session_factory() if session_factory is None else session_factory
    deadline = _Deadline(at=monotonic_fn() + request.capture.max_scan_s)

    temp_profile: tempfile.TemporaryDirectory[str] | None = None
    session: BrowserSession | None = None
    try:
        temp_profile, profile_path = _prepare_profile(request.profile_dir)
        try:
            session = factory.open_session(
                headless=request.mode is ScanMode.HEADLESS,
                profile_dir=profile_path,
                proxy=request.proxy,
                observer=collector,
            )
        except CaptureError:
            raise
        except Exception:
            raise CaptureError("Cannot start the browser session") from None

        if request.mode is ScanMode.HEADLESS:
            _run_headless(
                session,
                requested_url,
                request,
                collector,
                deadline,
                monotonic_fn,
            )
        else:
            _run_interactive(
                session,
                requested_url,
                request,
                collector,
                deadline,
                monotonic_fn,
            )

        final_url = _normalize_final_url(_safe_final_url(session))
        if not collector.has_observed:
            collector.add_warning(
                ScanWarningCode.NO_REQUESTS_CAPTURED,
                "No network requests were captured",
            )

        hosts = _build_hosts(collector, site_key=site_key, rules=rules, collapser=collapser)
        finished = _require_aware_utc(now_fn(), "finished_at")
        if finished < started:
            finished = started
        return ScanResult(
            scan_id=scan_id if scan_id is not None else uuid4(),
            site_key=site_key,
            requested_url=requested_url,
            final_url=final_url,
            mode=request.mode,
            started_at=started,
            finished_at=finished,
            engine_version=engine_version if engine_version is not None else _engine_version(),
            ruleset_version=rules.version_label,
            hosts=hosts,
            warnings=collector.warnings(),
        )
    finally:
        if session is not None:
            with contextlib.suppress(Exception):
                session.close()
        if temp_profile is not None:
            with contextlib.suppress(OSError):
                temp_profile.cleanup()


def _engine_version() -> str:
    from ip_finder import __version__

    return __version__


def _normalize_site_url(raw: str) -> str:
    try:
        return normalize_site_url(raw)
    except NormalizationError as exc:
        raise CaptureError(f"Invalid site URL: {exc}") from None


def _site_key_for(requested_url: str, collapser: HostCollapser) -> str:
    hostname = urlsplit(requested_url).hostname
    if hostname is None:
        raise CaptureError("Site URL must contain a hostname")
    try:
        normalized = normalize_domain_name(hostname)
        return collapser.collapse(normalized)
    except NormalizationError as exc:
        raise CaptureError(f"Cannot derive site key: {exc}") from None


def _normalize_final_url(raw: str | None) -> str | None:
    if not raw:
        return None
    try:
        return normalize_site_url(raw)
    except (NormalizationError, ValueError):
        return None


def _build_hosts(
    collector: EvidenceCollector,
    *,
    site_key: str,
    rules: RulesBundle,
    collapser: HostCollapser,
) -> tuple[HostRecord, ...]:
    records: list[HostRecord] = []
    for hostname in collector.hostnames():
        records.append(
            build_host_record(
                hostname,
                collector.evidence_for(hostname),
                site_key=site_key,
                rules=rules,
                collapser=collapser,
            )
        )
    return tuple(records)


def _safe_final_url(session: BrowserSession) -> str | None:
    try:
        return session.final_url
    except Exception:
        return None


def _run_headless(
    session: BrowserSession,
    requested_url: str,
    request: ScanRequest,
    collector: EvidenceCollector,
    deadline: _Deadline,
    monotonic: Callable[[], float],
) -> None:
    options = request.capture
    remaining = deadline.remaining(monotonic)
    if remaining <= 0:
        collector.add_warning(
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Capture exceeded max_scan_s",
        )
        return

    navigation_timeout = min(options.navigation_timeout_s, remaining)
    try:
        session.goto(requested_url, timeout_s=navigation_timeout)
    except NavigationTimeoutError:
        collector.add_warning(ScanWarningCode.CAPTURE_TIMEOUT, "Navigation timed out")
        return
    except PageClosedError:
        collector.add_warning(ScanWarningCode.PAGE_ERROR, "The page was closed during capture")
        return
    except NavigationError:
        collector.add_warning(ScanWarningCode.PAGE_ERROR, "Browser navigation failed")
        return

    remaining = deadline.remaining(monotonic)
    if remaining <= 0:
        collector.add_warning(
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Capture exceeded max_scan_s",
        )
        return

    settle_timeout = min(options.settle_timeout_s, remaining)
    try:
        session.wait_for_network_settle(timeout_s=settle_timeout)
    except NavigationTimeoutError:
        collector.add_warning(
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Waiting for network stability timed out",
        )
        return
    except PageClosedError:
        collector.add_warning(ScanWarningCode.PAGE_ERROR, "The page was closed during capture")
        return
    except NavigationError:
        collector.add_warning(ScanWarningCode.PAGE_ERROR, "Browser navigation failed")
        return

    if deadline.expired(monotonic):
        collector.add_warning(
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Capture exceeded max_scan_s",
        )
        return

    for _step in range(options.scroll_steps):
        if deadline.expired(monotonic):
            collector.add_warning(
                ScanWarningCode.CAPTURE_TIMEOUT,
                "Capture exceeded max_scan_s",
            )
            return
        try:
            session.scroll_step()
        except NavigationTimeoutError:
            collector.add_warning(
                ScanWarningCode.CAPTURE_TIMEOUT,
                "Capture exceeded max_scan_s",
            )
            return
        except PageClosedError:
            collector.add_warning(ScanWarningCode.PAGE_ERROR, "The page was closed during capture")
            return
        except NavigationError:
            collector.add_warning(ScanWarningCode.PAGE_ERROR, "Browser navigation failed")
            return

        if options.scroll_pause_s > 0:
            remaining = deadline.remaining(monotonic)
            if remaining <= 0:
                collector.add_warning(
                    ScanWarningCode.CAPTURE_TIMEOUT,
                    "Capture exceeded max_scan_s",
                )
                return
            try:
                session.wait(seconds=min(options.scroll_pause_s, remaining))
            except NavigationTimeoutError:
                collector.add_warning(
                    ScanWarningCode.CAPTURE_TIMEOUT,
                    "Capture exceeded max_scan_s",
                )
                return
            except PageClosedError:
                collector.add_warning(
                    ScanWarningCode.PAGE_ERROR, "The page was closed during capture"
                )
                return
            except NavigationError:
                collector.add_warning(ScanWarningCode.PAGE_ERROR, "Browser navigation failed")
                return
        if deadline.expired(monotonic):
            collector.add_warning(
                ScanWarningCode.CAPTURE_TIMEOUT,
                "Capture exceeded max_scan_s",
            )
            return


def _run_interactive(
    session: BrowserSession,
    requested_url: str,
    request: ScanRequest,
    collector: EvidenceCollector,
    deadline: _Deadline,
    monotonic: Callable[[], float],
) -> None:
    options = request.capture
    remaining = deadline.remaining(monotonic)
    if remaining <= 0:
        collector.add_warning(
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Interactive session reached max_scan_s",
        )
        return

    navigation_timeout = min(options.navigation_timeout_s, remaining)
    navigation_timed_out = False
    try:
        session.goto(requested_url, timeout_s=navigation_timeout)
    except NavigationTimeoutError:
        collector.add_warning(ScanWarningCode.CAPTURE_TIMEOUT, "Navigation timed out")
        navigation_timed_out = True
    except PageClosedError:
        return
    except NavigationError:
        collector.add_warning(ScanWarningCode.PAGE_ERROR, "Browser navigation failed")

    remaining = deadline.remaining(monotonic)
    if remaining <= 0:
        if not navigation_timed_out:
            collector.add_warning(
                ScanWarningCode.CAPTURE_TIMEOUT,
                "Interactive session reached max_scan_s",
            )
        return

    try:
        closed_by_user = session.wait_for_close(timeout_s=remaining)
    except PageClosedError:
        closed_by_user = True
    except NavigationError:
        collector.add_warning(ScanWarningCode.PAGE_ERROR, "Browser navigation failed")
        closed_by_user = True
    if not closed_by_user:
        collector.add_warning(
            ScanWarningCode.CAPTURE_TIMEOUT,
            "Interactive session reached max_scan_s",
        )


# Re-exported for callers that need a typed error in documentation/tests.
__all__ = ["CaptureError", "capture_scan"]
