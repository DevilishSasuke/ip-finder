"""Serialized browser job queue backed by one dedicated worker thread."""

from __future__ import annotations

import asyncio
import logging
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any
from uuid import uuid4

from ip_finder.config import AppConfig
from ip_finder.contracts import ScanMode
from ip_finder.services.errors import ServiceError
from ip_finder.web.errors import WebRequestError
from ip_finder.web.events import (
    BENCHMARK_PROGRESS_EVENT,
    JOB_UPDATED_EVENT,
    QUEUE_UPDATED_EVENT,
    SITE_UPDATED_EVENT,
    EventBroker,
)

logger = logging.getLogger("ip_finder.web")

DEFAULT_MAX_JOB_HISTORY = 200
INTERACTIVE_RUNNING_MESSAGE = "Interactive scan is running. Close the browser window to finish."
BENCHMARK_RUNNING_MESSAGE = "Benchmark is running."
BENCHMARK_JOB_SITE_KEY = "benchmark"
_USERINFO_PATTERN = re.compile(r"(://)([^/\s@]+)@")
_URL_QUERY_PATTERN = re.compile(r"(?i)\b(https?://[^\s?#]+)[?#]\S*")
_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|authorization)\b(\s*[=:]\s*)(\S+)"
)
_WINDOWS_PATH_PATTERN = re.compile(r"(?i)(?<![\w])(?:[a-z]:\\|\\\\)[^\s'\"<>|]+")
_POSIX_PATH_PATTERN = re.compile(r"(?<![\w:/])/(?!/)(?:[^\s'\"<>]+)")


class JobKind(StrEnum):
    """Supported browser job kinds."""

    SCAN = "scan"
    INTERACTIVE = "interactive"
    BENCHMARK = "benchmark"


class JobState(StrEnum):
    """Lifecycle state of a browser job."""

    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


_TERMINAL_STATES = frozenset({JobState.SUCCEEDED, JobState.FAILED, JobState.CANCELLED})


def _default_job_id() -> str:
    return uuid4().hex


def _default_batch_id() -> str:
    return f"batch-{uuid4().hex[:16]}"


class JobQueueClosedError(WebRequestError):
    """Raised when the server is shutting down and no longer accepts jobs."""

    status_code = 503
    code = "queue_unavailable"
    default_message = "Job queue is not accepting new jobs."


class JobNotFoundError(WebRequestError):
    """Raised when a job id is unknown."""

    status_code = 404
    code = "job_not_found"
    default_message = "Job not found."


class JobNotCancellableError(WebRequestError):
    """Raised when a job is not in the queued state."""

    status_code = 409
    code = "job_not_cancellable"
    default_message = "Only queued jobs can be cancelled."


class InvalidJobRequestError(WebRequestError):
    """Raised when a job request is malformed."""

    status_code = 422
    code = "invalid_job_request"
    default_message = "Invalid job request."


class BenchmarkAlreadyActiveError(WebRequestError):
    """Raised when a benchmark job is already queued or running."""

    status_code = 409
    code = "benchmark_already_active"
    default_message = "A benchmark job is already active."

    def __init__(self, existing: JobSnapshot) -> None:
        super().__init__()
        self.existing = existing


class BenchmarkNotConfiguredError(WebRequestError):
    """Raised when the queue has no benchmark runner configured."""

    status_code = 503
    code = "benchmark_unavailable"
    default_message = "Benchmark execution is unavailable."


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _redact_text(raw: str) -> str:
    collapsed = " ".join(raw.split())
    redacted = _USERINFO_PATTERN.sub(r"\1***@", collapsed)
    redacted = _URL_QUERY_PATTERN.sub(r"\1?[redacted]", redacted)
    redacted = _SECRET_PATTERN.sub(r"\1\2[redacted]", redacted)
    redacted = _WINDOWS_PATH_PATTERN.sub("[path]", redacted)
    redacted = _POSIX_PATH_PATTERN.sub("[path]", redacted)
    if len(redacted) > 300:
        return redacted[:297] + "..."
    return redacted


def safe_error_message(exc: Exception) -> str:
    """Return a bounded, credential-free error summary safe to publish."""
    if isinstance(exc, ServiceError):
        raw = str(exc).strip() or type(exc).__name__
    else:
        raw = f"Unexpected job failure ({type(exc).__name__})."
    return _redact_text(raw)


def safe_progress_message(message: str) -> str:
    """Return a bounded, credential-free progress stage safe to publish."""
    return _redact_text(str(message))


def normalize_site_key(site_key: str) -> str:
    """Normalize a requested site key and reject malformed values."""
    if not isinstance(site_key, str):
        raise InvalidJobRequestError("Site key must be a string.")
    value = site_key.strip().lower()
    if not value or len(value) > 255 or any(char.isspace() for char in value):
        raise InvalidJobRequestError("Site key is invalid.")
    return value


@dataclass(frozen=True, slots=True)
class JobSnapshot:
    """Immutable public view of one browser job."""

    job_id: str
    kind: JobKind
    site_key: str
    state: JobState
    batch_id: str | None
    position: int | None
    enqueued_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    message: str | None

    @property
    def active(self) -> bool:
        return self.state in (JobState.QUEUED, JobState.RUNNING)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "kind": self.kind.value,
            "site_key": self.site_key,
            "state": self.state.value,
            "batch_id": self.batch_id,
            "position": self.position,
            "enqueued_at": self.enqueued_at.isoformat(),
            "started_at": None if self.started_at is None else self.started_at.isoformat(),
            "finished_at": None if self.finished_at is None else self.finished_at.isoformat(),
            "message": self.message,
        }


class DuplicateActiveJobError(WebRequestError):
    """Raised when a site already has a queued or running browser job."""

    status_code = 409
    code = "job_already_active"
    default_message = "A scan for this site is already active."

    def __init__(self, existing: JobSnapshot) -> None:
        super().__init__()
        self.existing = existing


@dataclass(frozen=True, slots=True)
class BenchmarkArtifacts:
    """In-memory HTML and JSON artifacts of the latest benchmark run."""

    html: str
    summary_json: str


@dataclass(frozen=True, slots=True)
class QueueSnapshot:
    """Immutable point-in-time view of the queue and retained jobs."""

    jobs: tuple[JobSnapshot, ...]
    accepting: bool
    active_job_id: str | None

    @property
    def pending_count(self) -> int:
        return sum(1 for job in self.jobs if job.state is JobState.QUEUED)

    @property
    def running_count(self) -> int:
        return sum(1 for job in self.jobs if job.state is JobState.RUNNING)

    def job(self, job_id: str) -> JobSnapshot | None:
        for job in self.jobs:
            if job.job_id == job_id:
                return job
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepting": self.accepting,
            "active_job_id": self.active_job_id,
            "pending": self.pending_count,
            "running": self.running_count,
            "jobs": [job.to_dict() for job in self.jobs],
        }


@dataclass(frozen=True, slots=True)
class RefreshEnqueueResult:
    """Jobs created for one bulk refresh request and skipped active jobs."""

    batch_id: str
    jobs: tuple[JobSnapshot, ...]
    skipped: tuple[JobSnapshot, ...]

    @property
    def skipped_site_keys(self) -> tuple[str, ...]:
        return tuple(job.site_key for job in self.skipped)

    def to_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "jobs": [job.to_dict() for job in self.jobs],
            "skipped": [job.to_dict() for job in self.skipped],
        }


@dataclass(slots=True)
class _Job:
    job_id: str
    kind: JobKind
    site_key: str
    batch_id: str | None
    state: JobState
    enqueued_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    message: str | None = None


JobRunner = Callable[[JobSnapshot], object]
BenchmarkProgress = Callable[[str], None]
BenchmarkRunner = Callable[[JobSnapshot, BenchmarkProgress], BenchmarkArtifacts | None]


def scan_mode_for_kind(kind: JobKind) -> ScanMode:
    """Return the ScanMode passed to ScanService for a browser job."""
    if kind is JobKind.INTERACTIVE:
        return ScanMode.INTERACTIVE
    return ScanMode.HEADLESS


def make_scan_runner(
    db_path: str | Path,
    config: AppConfig,
    clock: Callable[[], datetime],
) -> JobRunner:
    """Build the production runner that invokes ScanService via asyncio.run."""

    def run(job: JobSnapshot) -> object:
        from ip_finder.services.scan import ScanService

        mode = scan_mode_for_kind(job.kind)
        with ScanService(db_path, config=config, now=clock) as service:
            return asyncio.run(service.scan_site(job.site_key, mode=mode))

    return run


def make_site_keys_provider(
    db_path: str | Path,
    config: AppConfig,
) -> Callable[[], tuple[str, ...]]:
    """Build a read-only provider of library site keys for refresh-all."""

    def load() -> tuple[str, ...]:
        from ip_finder.services.library import LibraryService

        with LibraryService(db_path, config=config) as library:
            return tuple(item.site_key for item in library.library_overview())

    return load


class BrowserJobQueue:
    """FIFO queue executing at most one browser job at a time."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        config: AppConfig | None = None,
        clock: Callable[[], datetime] | None = None,
        runner: JobRunner | None = None,
        benchmark_runner: BenchmarkRunner | None = None,
        events: EventBroker | None = None,
        site_keys_provider: Callable[[], Iterable[str]] | None = None,
        max_history: int = DEFAULT_MAX_JOB_HISTORY,
        id_factory: Callable[[], str] | None = None,
        batch_id_factory: Callable[[], str] | None = None,
    ) -> None:
        if max_history < 1:
            raise ValueError("max_history must be positive")
        resolved_clock = _utc_now if clock is None else clock
        resolved_config = AppConfig() if config is None else config
        if runner is None:
            if db_path is None:
                raise ValueError("db_path is required when runner is not provided")
            resolved_runner = make_scan_runner(db_path, resolved_config, resolved_clock)
        else:
            resolved_runner = runner
        if site_keys_provider is None and db_path is not None:
            resolved_provider: Callable[[], Iterable[str]] | None = make_site_keys_provider(
                db_path,
                resolved_config,
            )
        else:
            resolved_provider = site_keys_provider

        self._clock = resolved_clock
        self._runner = resolved_runner
        self._benchmark_runner = benchmark_runner
        self._site_keys_provider = resolved_provider
        self._events = EventBroker() if events is None else events
        self._max_history = max_history
        self._id_factory = _default_job_id if id_factory is None else id_factory
        self._batch_id_factory = _default_batch_id if batch_id_factory is None else batch_id_factory

        self._condition = threading.Condition()
        self._jobs: dict[str, _Job] = {}
        self._benchmark_results: dict[str, BenchmarkArtifacts] = {}
        self._pending: deque[str] = deque()
        self._active_job_id: str | None = None
        self._accepting = True
        self._stopping = False
        self._worker_exited = False
        self._worker_thread: threading.Thread | None = None

    @property
    def events(self) -> EventBroker:
        return self._events

    @property
    def accepting(self) -> bool:
        with self._condition:
            return self._accepting

    def _now_locked(self) -> datetime:
        return _utc(self._clock())

    def _positions_locked(self) -> dict[str, int]:
        return {job_id: index for index, job_id in enumerate(self._pending, start=1)}

    def _job_snapshot_locked(
        self,
        job: _Job,
        positions: dict[str, int] | None = None,
    ) -> JobSnapshot:
        resolved_positions = self._positions_locked() if positions is None else positions
        return JobSnapshot(
            job_id=job.job_id,
            kind=job.kind,
            site_key=job.site_key,
            state=job.state,
            batch_id=job.batch_id,
            position=resolved_positions.get(job.job_id),
            enqueued_at=job.enqueued_at,
            started_at=job.started_at,
            finished_at=job.finished_at,
            message=job.message,
        )

    def _queue_snapshot_locked(self) -> QueueSnapshot:
        positions = self._positions_locked()
        return QueueSnapshot(
            jobs=tuple(self._job_snapshot_locked(job, positions) for job in self._jobs.values()),
            accepting=self._accepting,
            active_job_id=self._active_job_id,
        )

    def snapshot(self) -> QueueSnapshot:
        with self._condition:
            return self._queue_snapshot_locked()

    def get_job(self, job_id: str) -> JobSnapshot:
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None:
                raise JobNotFoundError()
            return self._job_snapshot_locked(job)

    def _events_for_jobs_locked(
        self,
        jobs: Iterable[_Job],
        *,
        site_updated_jobs: Iterable[_Job] = (),
    ) -> list[tuple[str, dict[str, Any]]]:
        positions = self._positions_locked()
        events: list[tuple[str, dict[str, Any]]] = [
            (JOB_UPDATED_EVENT, self._job_snapshot_locked(job, positions).to_dict()) for job in jobs
        ]
        events.append((QUEUE_UPDATED_EVENT, self._queue_snapshot_locked().to_dict()))
        for job in site_updated_jobs:
            if job.kind is JobKind.BENCHMARK:
                continue
            events.append(
                (
                    SITE_UPDATED_EVENT,
                    {
                        "site_key": job.site_key,
                        "job_id": job.job_id,
                        "state": job.state.value,
                    },
                )
            )
        return events

    def _publish(self, events: Iterable[tuple[str, dict[str, Any]]]) -> None:
        for event_name, payload in events:
            self._events.publish(event_name, payload)

    def _trim_history_locked(self) -> None:
        while len(self._jobs) > self._max_history:
            victim = next(
                (job_id for job_id, job in self._jobs.items() if job.state in _TERMINAL_STATES),
                None,
            )
            if victim is None:
                break
            del self._jobs[victim]
            self._benchmark_results.pop(victim, None)

    def _active_for_site_locked(self, site_key: str) -> _Job | None:
        for job in self._jobs.values():
            if (
                job.kind is not JobKind.BENCHMARK
                and job.site_key == site_key
                and job.state in (JobState.QUEUED, JobState.RUNNING)
            ):
                return job
        return None

    def _active_benchmark_locked(self) -> _Job | None:
        for job in self._jobs.values():
            if job.kind is JobKind.BENCHMARK and job.state in (
                JobState.QUEUED,
                JobState.RUNNING,
            ):
                return job
        return None

    def _ensure_worker_locked(self) -> None:
        if self._worker_thread is not None or self._stopping:
            return
        thread = threading.Thread(
            target=self._worker_loop,
            name="ip-finder-browser-worker",
            daemon=True,
        )
        self._worker_thread = thread
        self._worker_exited = False
        thread.start()

    def _add_job_locked(
        self,
        *,
        kind: JobKind,
        site_key: str,
        batch_id: str | None,
        enqueued_at: datetime,
    ) -> _Job:
        job = _Job(
            job_id=self._id_factory(),
            kind=kind,
            site_key=site_key,
            batch_id=batch_id,
            state=JobState.QUEUED,
            enqueued_at=enqueued_at,
        )
        self._jobs[job.job_id] = job
        self._pending.append(job.job_id)
        return job

    def enqueue_scan(
        self,
        site_key: str,
        *,
        mode: ScanMode = ScanMode.HEADLESS,
        batch_id: str | None = None,
    ) -> JobSnapshot:
        """Queue a headless or interactive scan unless the site is already active."""
        normalized = normalize_site_key(site_key)
        kind = JobKind.INTERACTIVE if mode is ScanMode.INTERACTIVE else JobKind.SCAN
        with self._condition:
            if not self._accepting:
                raise JobQueueClosedError()
            existing = self._active_for_site_locked(normalized)
            if existing is not None:
                raise DuplicateActiveJobError(self._job_snapshot_locked(existing))
            job = self._add_job_locked(
                kind=kind,
                site_key=normalized,
                batch_id=batch_id,
                enqueued_at=self._now_locked(),
            )
            self._trim_history_locked()
            self._ensure_worker_locked()
            self._condition.notify_all()
            snapshot = self._job_snapshot_locked(job)
            self._publish(self._events_for_jobs_locked([job]))
        return snapshot

    def enqueue_benchmark(self) -> JobSnapshot:
        """Queue one benchmark run on the shared single browser worker slot."""
        if self._benchmark_runner is None:
            raise BenchmarkNotConfiguredError()
        with self._condition:
            if not self._accepting:
                raise JobQueueClosedError()
            existing = self._active_benchmark_locked()
            if existing is not None:
                raise BenchmarkAlreadyActiveError(self._job_snapshot_locked(existing))
            self._benchmark_results.clear()
            job = self._add_job_locked(
                kind=JobKind.BENCHMARK,
                site_key=BENCHMARK_JOB_SITE_KEY,
                batch_id=None,
                enqueued_at=self._now_locked(),
            )
            self._trim_history_locked()
            self._ensure_worker_locked()
            self._condition.notify_all()
            snapshot = self._job_snapshot_locked(job)
            self._publish(self._events_for_jobs_locked([job]))
        return snapshot

    def latest_benchmark_result(self) -> tuple[JobSnapshot, BenchmarkArtifacts] | None:
        """Return the latest completed benchmark job and its in-memory artifacts."""
        with self._condition:
            for job_id in reversed(tuple(self._jobs)):
                artifacts = self._benchmark_results.get(job_id)
                if artifacts is not None:
                    return self._job_snapshot_locked(self._jobs[job_id]), artifacts
            return None

    def _publish_benchmark_progress(self, job_id: str, message: str) -> None:
        safe_message = safe_progress_message(message)
        if not safe_message:
            return
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None or job.state is not JobState.RUNNING:
                return
            job.message = safe_message
        self._events.publish(
            BENCHMARK_PROGRESS_EVENT,
            {"job_id": job_id, "message": safe_message},
        )

    def enqueue_refresh(
        self,
        site_keys: Iterable[str] = (),
        *,
        all_sites: bool = False,
    ) -> RefreshEnqueueResult:
        """Queue one scan job per refreshed site with a shared batch id."""
        requested = tuple(site_keys)
        if all_sites and requested:
            raise InvalidJobRequestError("Specify either site keys or all_sites, not both.")
        if not all_sites and not requested:
            raise InvalidJobRequestError("At least one site or all_sites is required.")
        normalized_requested = (
            () if all_sites else tuple(normalize_site_key(item) for item in requested)
        )
        with self._condition:
            if not self._accepting:
                raise JobQueueClosedError()
        if all_sites:
            if self._site_keys_provider is None:
                raise InvalidJobRequestError("Site library is unavailable.")
            targets = tuple(normalize_site_key(item) for item in self._site_keys_provider())
        else:
            targets = normalized_requested

        with self._condition:
            if not self._accepting:
                raise JobQueueClosedError()
            batch_id = self._batch_id_factory()
            created: list[_Job] = []
            enqueued: list[JobSnapshot] = []
            skipped: list[JobSnapshot] = []
            for target in targets:
                existing = self._active_for_site_locked(target)
                if existing is not None:
                    skipped.append(self._job_snapshot_locked(existing))
                    continue
                job = self._add_job_locked(
                    kind=JobKind.SCAN,
                    site_key=target,
                    batch_id=batch_id,
                    enqueued_at=self._now_locked(),
                )
                created.append(job)
                enqueued.append(self._job_snapshot_locked(job))
            if created:
                self._trim_history_locked()
                self._ensure_worker_locked()
                self._condition.notify_all()
                self._publish(self._events_for_jobs_locked(created))
        return RefreshEnqueueResult(
            batch_id=batch_id,
            jobs=tuple(enqueued),
            skipped=tuple(skipped),
        )

    def cancel(self, job_id: str) -> JobSnapshot:
        """Cancel a queued job; running and finished jobs cannot be interrupted."""
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None:
                raise JobNotFoundError()
            if job.state is not JobState.QUEUED:
                raise JobNotCancellableError()
            try:
                self._pending.remove(job_id)
            except ValueError:
                raise JobNotCancellableError() from None
            job.state = JobState.CANCELLED
            job.finished_at = self._now_locked()
            job.message = "Cancelled."
            self._condition.notify_all()
            snapshot = self._job_snapshot_locked(job)
            self._publish(self._events_for_jobs_locked([job]))
        return snapshot

    def wait_for_idle(self, timeout: float | None = None) -> bool:
        """Block until no job is queued or running, or the timeout expires."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._condition:
            while self._pending or self._active_job_id is not None:
                if deadline is None:
                    self._condition.wait()
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(remaining)
            return True

    def shutdown(self, timeout: float | None = None) -> None:
        """Stop accepting jobs, cancel queued ones and wait for the active job."""
        with self._condition:
            self._accepting = False
            cancelled_jobs: list[_Job] = []
            while self._pending:
                job_id = self._pending.popleft()
                job = self._jobs.get(job_id)
                if job is None or job.state is not JobState.QUEUED:
                    continue
                job.state = JobState.CANCELLED
                job.finished_at = self._now_locked()
                job.message = "Cancelled: server is shutting down."
                cancelled_jobs.append(job)
            self._stopping = True
            worker = self._worker_thread
            if worker is None:
                self._worker_exited = True
            self._condition.notify_all()
            if cancelled_jobs:
                self._publish(self._events_for_jobs_locked(cancelled_jobs))
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout)

    def _worker_loop(self) -> None:
        while True:
            with self._condition:
                while not self._pending and not self._stopping:
                    self._condition.wait()
                if not self._pending and self._stopping:
                    self._worker_exited = True
                    self._condition.notify_all()
                    return
                job_id = self._pending.popleft()
                job = self._jobs.get(job_id)
                if job is None or job.state is not JobState.QUEUED:
                    continue
                job.state = JobState.RUNNING
                job.started_at = self._now_locked()
                if job.kind is JobKind.INTERACTIVE:
                    job.message = INTERACTIVE_RUNNING_MESSAGE
                elif job.kind is JobKind.BENCHMARK:
                    job.message = BENCHMARK_RUNNING_MESSAGE
                self._active_job_id = job.job_id
                run_snapshot = self._job_snapshot_locked(job)
                self._publish(self._events_for_jobs_locked([job]))
                self._condition.notify_all()

            failure: Exception | None = None
            benchmark_artifacts: BenchmarkArtifacts | None = None
            try:
                if run_snapshot.kind is JobKind.BENCHMARK:
                    benchmark_runner = self._benchmark_runner
                    if benchmark_runner is None:
                        raise BenchmarkNotConfiguredError()
                    benchmark_artifacts = benchmark_runner(
                        run_snapshot,
                        partial(self._publish_benchmark_progress, run_snapshot.job_id),
                    )
                else:
                    self._runner(run_snapshot)
            except Exception as exc:
                failure = exc
                logger.exception("Browser job %s failed", run_snapshot.job_id)

            with self._condition:
                job.finished_at = self._now_locked()
                self._active_job_id = None
                if failure is None:
                    job.state = JobState.SUCCEEDED
                    job.message = None
                    if job.kind is JobKind.BENCHMARK and benchmark_artifacts is not None:
                        self._benchmark_results.clear()
                        self._benchmark_results[job.job_id] = benchmark_artifacts
                else:
                    job.state = JobState.FAILED
                    job.message = safe_error_message(failure)
                self._trim_history_locked()
                self._publish(
                    self._events_for_jobs_locked(
                        [job],
                        site_updated_jobs=[job],
                    )
                )
                self._condition.notify_all()


def _utc_now() -> datetime:
    return datetime.now(UTC)
