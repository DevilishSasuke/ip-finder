"""Live browser capture: Playwright adapter, event collection and scan assembly."""

from ip_finder.core.capture.evidence import EvidenceCollector
from ip_finder.core.capture.protocols import (
    BrowserSession,
    BrowserSessionFactory,
    CaptureError,
    CaptureObserver,
    NavigationError,
    NavigationTimeoutError,
    PageClosedError,
    RequestEvent,
)
from ip_finder.core.capture.service import capture_scan

__all__ = [
    "BrowserSession",
    "BrowserSessionFactory",
    "CaptureError",
    "CaptureObserver",
    "EvidenceCollector",
    "NavigationError",
    "NavigationTimeoutError",
    "PageClosedError",
    "RequestEvent",
    "capture_scan",
]
