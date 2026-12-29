"""Optional local web interface for ip-finder.

The optional FastAPI/Uvicorn dependencies are imported lazily so that importing
this package never requires the ``web`` extras to be installed.
"""

from __future__ import annotations

from ip_finder.web.app import create_app
from ip_finder.web.context import WebContext, default_web_context
from ip_finder.web.events import EventBroker
from ip_finder.web.jobs import (
    BrowserJobQueue,
    JobKind,
    JobSnapshot,
    JobState,
    QueueSnapshot,
)

__all__ = [
    "BrowserJobQueue",
    "EventBroker",
    "JobKind",
    "JobSnapshot",
    "JobState",
    "QueueSnapshot",
    "WebContext",
    "create_app",
    "default_web_context",
]
