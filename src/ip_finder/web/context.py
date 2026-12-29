"""Injectable application context for the local web server."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from ip_finder.config import AppConfig
from ip_finder.paths import RuntimePaths, detect_runtime_paths

if TYPE_CHECKING:
    from ip_finder.web.jobs import BrowserJobQueue

Clock = Callable[[], datetime]


def utc_clock() -> datetime:
    """Return the current timezone-aware UTC time."""
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class WebContext:
    """Dependencies injected into the web application and launcher."""

    paths: RuntimePaths
    config: AppConfig
    db_path: Path
    clock: Clock = utc_clock
    queue: BrowserJobQueue | None = None

    def now(self) -> datetime:
        return self.clock()


def default_web_context(
    *,
    config: AppConfig | None = None,
    db_path: Path | None = None,
    clock: Clock = utc_clock,
    queue: BrowserJobQueue | None = None,
) -> WebContext:
    """Build a context from the active runtime layout and configuration."""
    paths = detect_runtime_paths()
    return WebContext(
        paths=paths,
        config=AppConfig() if config is None else config,
        db_path=paths.db_path if db_path is None else db_path,
        clock=clock,
        queue=queue,
    )
