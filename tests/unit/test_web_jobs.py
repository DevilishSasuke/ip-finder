"""Offline tests for the serialized browser job queue and queue API."""

from __future__ import annotations

import builtins
import sys
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import ScanMode
from ip_finder.paths import detect_runtime_paths
from ip_finder.services.errors import ScanError
from ip_finder.web import WebContext, create_app
from ip_finder.web.jobs import (
    INTERACTIVE_RUNNING_MESSAGE,
    BrowserJobQueue,
    DuplicateActiveJobError,
    InvalidJobRequestError,
    JobKind,
    JobNotCancellableError,
    JobNotFoundError,
    JobQueueClosedError,
    JobSnapshot,
    JobState,
    QueueSnapshot,
    safe_error_message,
)

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
DEFAULT_ORIGIN = "http://127.0.0.1:8765"


def _clock() -> datetime:
    return FIXED_NOW


def _wait_for(predicate: Callable[[], bool], *, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("condition was not met in time")
        time.sleep(0.005)


@dataclass(frozen=True, slots=True)
class RunnerCall:
    site_key: str
    kind: JobKind
    message: str | None


class RecordingRunner:
    def __init__(
        self,
        *,
        gates: Mapping[str, threading.Event] | None = None,
        failures: Mapping[str, Exception] | None = None,
    ) -> None:
        self.gates = {} if gates is None else dict(gates)
        self.failures = {} if failures is None else dict(failures)
        self._lock = threading.Lock()
        self._calls: list[RunnerCall] = []
        self._finished: list[str] = []
        self._active = 0
        self._max_active = 0

    def __call__(self, job: JobSnapshot) -> object:
        with self._lock:
            self._active += 1
            self._max_active = max(self._max_active, self._active)
            self._calls.append(RunnerCall(job.site_key, job.kind, job.message))
        try:
            gate = self.gates.get(job.site_key)
            if gate is not None:
                assert gate.wait(5.0)
            failure = self.failures.get(job.site_key)
            if failure is not None:
                raise failure
            return None
        finally:
            with self._lock:
                self._active -= 1
                self._finished.append(job.site_key)

    def calls(self) -> tuple[RunnerCall, ...]:
        with self._lock:
            return tuple(self._calls)

    def started_sites(self) -> list[str]:
        return [call.site_key for call in self.calls()]

    def finished_sites(self) -> list[str]:
        with self._lock:
            return list(self._finished)

    def max_active(self) -> int:
        with self._lock:
            return self._max_active

    def message_for(self, site_key: str) -> str | None:
        for call in self.calls():
            if call.site_key == site_key:
                return call.message
        raise AssertionError(f"{site_key} has not started")


def _release_all(runner: RecordingRunner) -> None:
    for gate in runner.gates.values():
        gate.set()


def _job(snapshot: QueueSnapshot, job_id: str) -> JobSnapshot:
    job = snapshot.job(job_id)
    assert job is not None
    return job


def _context(tmp_path: Path, *, queue: BrowserJobQueue | None = None) -> WebContext:
    runtime = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    return WebContext(
        paths=runtime,
        config=AppConfig(),
        db_path=runtime.db_path,
        clock=_clock,
        queue=queue,
    )


def test_queue_runs_jobs_fifo_and_one_at_a_time() -> None:
    gates = {site: threading.Event() for site in ("a.example", "b.example", "c.example")}
    runner = RecordingRunner(gates=gates)
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    try:
        first = queue.enqueue_scan("a.example")
        _wait_for(lambda: runner.started_sites() == ["a.example"])
        second = queue.enqueue_scan("b.example")
        third = queue.enqueue_scan("c.example")

        snapshot = queue.snapshot()
        assert snapshot.accepting is True
        assert snapshot.active_job_id == first.job_id
        assert snapshot.running_count == 1
        assert snapshot.pending_count == 2
        first_snapshot = _job(snapshot, first.job_id)
        second_snapshot = _job(snapshot, second.job_id)
        third_snapshot = _job(snapshot, third.job_id)
        assert first_snapshot.state is JobState.RUNNING
        assert first_snapshot.position is None
        assert first_snapshot.started_at == FIXED_NOW
        assert first_snapshot.finished_at is None
        assert second_snapshot.state is JobState.QUEUED
        assert second_snapshot.position == 1
        assert third_snapshot.position == 2
        assert second_snapshot.to_dict()["enqueued_at"] == FIXED_NOW.isoformat()

        gates["a.example"].set()
        _wait_for(lambda: runner.started_sites() == ["a.example", "b.example"])
        snapshot = queue.snapshot()
        assert _job(snapshot, first.job_id).state is JobState.SUCCEEDED
        assert _job(snapshot, second.job_id).state is JobState.RUNNING
        assert _job(snapshot, third.job_id).state is JobState.QUEUED
        assert _job(snapshot, third.job_id).position == 1

        gates["b.example"].set()
        _wait_for(lambda: runner.started_sites() == ["a.example", "b.example", "c.example"])
        gates["c.example"].set()
        assert queue.wait_for_idle(3.0) is True

        final = queue.snapshot()
        assert final.active_job_id is None
        assert final.pending_count == 0
        assert final.running_count == 0
        assert [job.state for job in final.jobs] == [JobState.SUCCEEDED] * 3
        assert all(job.finished_at == FIXED_NOW for job in final.jobs)
        assert runner.started_sites() == ["a.example", "b.example", "c.example"]
        assert runner.max_active() == 1
    finally:
        _release_all(runner)
        queue.shutdown(timeout=3.0)


def test_concurrent_enqueues_serialize_and_deduplicate_same_site() -> None:
    sites = [f"site{index}.example" for index in range(8)]
    gates = {site: threading.Event() for site in (*sites, "same.example")}
    runner = RecordingRunner(gates=gates)
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    try:
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(queue.enqueue_scan, site) for site in sites]
            snapshots = [future.result(timeout=3.0) for future in futures]
        assert len({snapshot.job_id for snapshot in snapshots}) == 8
        _wait_for(lambda: len(runner.calls()) >= 1)
        assert queue.snapshot().running_count == 1
        assert queue.snapshot().pending_count == 7

        with ThreadPoolExecutor(max_workers=6) as executor:
            duplicate_futures = [
                executor.submit(queue.enqueue_scan, "same.example") for _ in range(6)
            ]
            accepted: list[JobSnapshot] = []
            duplicates: list[DuplicateActiveJobError] = []
            for future in duplicate_futures:
                try:
                    accepted.append(future.result(timeout=3.0))
                except DuplicateActiveJobError as exc:
                    duplicates.append(exc)
        assert len(accepted) == 1
        assert len(duplicates) == 5
        assert all(exc.existing.site_key == "same.example" for exc in duplicates)
        same_jobs = [job for job in queue.snapshot().jobs if job.site_key == "same.example"]
        assert len(same_jobs) == 1
        assert same_jobs[0].state is JobState.QUEUED

        gates["same.example"].set()
        for gate in gates.values():
            gate.set()
        assert queue.wait_for_idle(3.0) is True
        final = queue.snapshot()
        assert len(final.jobs) == 9
        assert all(job.state is JobState.SUCCEEDED for job in final.jobs)
        assert runner.max_active() == 1
    finally:
        _release_all(runner)
        queue.shutdown(timeout=3.0)


def test_duplicate_active_scan_is_rejected_until_job_finishes() -> None:
    gate = threading.Event()
    runner = RecordingRunner(gates={"example.com": gate})
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    try:
        first = queue.enqueue_scan("Example.COM")
        assert first.site_key == "example.com"
        _wait_for(lambda: runner.started_sites() == ["example.com"])

        with pytest.raises(DuplicateActiveJobError) as exc_info:
            queue.enqueue_scan("example.com")
        assert exc_info.value.status_code == 409
        assert exc_info.value.code == "job_already_active"
        assert exc_info.value.existing.job_id == first.job_id

        with pytest.raises(DuplicateActiveJobError):
            queue.enqueue_scan("example.com", mode=ScanMode.INTERACTIVE)

        gate.set()
        assert queue.wait_for_idle(3.0) is True
        second = queue.enqueue_scan("example.com")
        assert second.job_id != first.job_id
        assert queue.wait_for_idle(3.0) is True
        assert queue.get_job(second.job_id).state is JobState.SUCCEEDED
    finally:
        gate.set()
        queue.shutdown(timeout=3.0)


def test_cancel_only_queued_jobs_and_reindex_remaining_queue() -> None:
    gates = {site: threading.Event() for site in ("a.example", "c.example")}
    runner = RecordingRunner(gates=gates)
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    try:
        first = queue.enqueue_scan("a.example")
        _wait_for(lambda: runner.started_sites() == ["a.example"])
        second = queue.enqueue_scan("b.example")
        third = queue.enqueue_scan("c.example")

        cancelled = queue.cancel(second.job_id)
        assert cancelled.state is JobState.CANCELLED
        assert cancelled.position is None
        assert cancelled.finished_at == FIXED_NOW
        assert cancelled.message == "Cancelled."
        snapshot = queue.snapshot()
        assert _job(snapshot, third.job_id).position == 1
        assert snapshot.pending_count == 1

        with pytest.raises(JobNotCancellableError) as running_error:
            queue.cancel(first.job_id)
        assert running_error.value.status_code == 409
        assert running_error.value.code == "job_not_cancellable"
        assert _job(queue.snapshot(), first.job_id).state is JobState.RUNNING

        with pytest.raises(JobNotFoundError) as missing_error:
            queue.cancel("unknown-job")
        assert missing_error.value.status_code == 404

        gates["a.example"].set()
        _wait_for(lambda: runner.started_sites() == ["a.example", "c.example"])
        gates["c.example"].set()
        assert queue.wait_for_idle(3.0) is True
        final = queue.snapshot()
        assert _job(final, first.job_id).state is JobState.SUCCEEDED
        assert _job(final, second.job_id).state is JobState.CANCELLED
        assert _job(final, third.job_id).state is JobState.SUCCEEDED
        assert runner.started_sites() == ["a.example", "c.example"]
        assert "b.example" not in runner.finished_sites()

        with pytest.raises(JobNotCancellableError):
            queue.cancel(first.job_id)
    finally:
        _release_all(runner)
        queue.shutdown(timeout=3.0)


def test_failed_job_is_isolated_and_reports_safe_message() -> None:
    failures: dict[str, Exception] = {
        "boom.example": RuntimeError("password=super-secret Traceback (most recent call last)"),
        "service.example": ScanError("Scan failed password=service-secret token=abc123"),
    }
    runner = RecordingRunner(failures=failures)
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    try:
        boom = queue.enqueue_scan("boom.example")
        service = queue.enqueue_scan("service.example")
        good = queue.enqueue_scan("good.example")
        assert queue.wait_for_idle(3.0) is True
        snapshot = queue.snapshot()
        boom_job = _job(snapshot, boom.job_id)
        service_job = _job(snapshot, service.job_id)
        good_job = _job(snapshot, good.job_id)
        assert boom_job.state is JobState.FAILED
        assert service_job.state is JobState.FAILED
        assert good_job.state is JobState.SUCCEEDED
        assert boom_job.message is not None
        assert "super-secret" not in boom_job.message
        assert "Traceback" not in boom_job.message
        assert boom_job.message == "Unexpected job failure (RuntimeError)."
        assert service_job.message is not None
        assert "service-secret" not in service_job.message
        assert "abc123" not in service_job.message
        assert "[redacted]" in service_job.message
        assert runner.finished_sites() == ["boom.example", "service.example", "good.example"]

        after_failure = queue.enqueue_scan("after.example")
        assert queue.wait_for_idle(3.0) is True
        assert queue.get_job(after_failure.job_id).state is JobState.SUCCEEDED
    finally:
        _release_all(runner)
        queue.shutdown(timeout=3.0)


def test_bulk_refresh_creates_batch_jobs_and_skips_active_sites() -> None:
    gates = {site: threading.Event() for site in ("a.example", "b.example", "c.example")}
    runner = RecordingRunner(gates=gates)
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    try:
        existing = queue.enqueue_scan("a.example")
        _wait_for(lambda: runner.started_sites() == ["a.example"])

        result = queue.enqueue_refresh(["a.example", "b.example", "b.example", "c.example"])
        assert result.batch_id.startswith("batch-")
        assert [job.site_key for job in result.jobs] == ["b.example", "c.example"]
        assert [job.site_key for job in result.skipped] == ["a.example", "b.example"]
        assert all(job.kind is JobKind.SCAN for job in result.jobs)
        assert all(job.batch_id == result.batch_id for job in result.jobs)
        assert result.skipped[0].job_id == existing.job_id
        assert result.skipped_site_keys == ("a.example", "b.example")
        payload = result.to_dict()
        assert payload["batch_id"] == result.batch_id
        assert len(payload["jobs"]) == 2
        assert len(payload["skipped"]) == 2

        gates["a.example"].set()
        gates["b.example"].set()
        gates["c.example"].set()
        assert queue.wait_for_idle(3.0) is True
        assert runner.started_sites() == ["a.example", "b.example", "c.example"]
        for job in result.jobs:
            assert queue.get_job(job.job_id).state is JobState.SUCCEEDED
    finally:
        _release_all(runner)
        queue.shutdown(timeout=3.0)


def test_refresh_validates_all_targets_before_enqueueing_anything() -> None:
    runner = RecordingRunner()
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    try:
        with pytest.raises(InvalidJobRequestError):
            queue.enqueue_refresh(["a.example", "bad key", "b.example"])
        assert queue.snapshot().jobs == ()
        with pytest.raises(InvalidJobRequestError):
            queue.enqueue_refresh(["a.example", "   "])
        assert queue.snapshot().jobs == ()
        assert runner.calls() == ()
    finally:
        queue.shutdown(timeout=3.0)


def test_safe_error_message_removes_paths_url_queries_and_credentials() -> None:
    message = safe_error_message(
        ScanError(
            "Scan failed for example.com at C:\\Users\\secret\\profile "
            "and https://user:pass@example.com/path?token=abc#frag"
        )
    )
    assert "Users" not in message
    assert "secret" not in message
    assert "user:pass" not in message
    assert "token" not in message
    assert "abc" not in message
    assert "frag" not in message
    assert "[path]" in message
    assert "[redacted]" in message
    assert len(message) <= 300


def test_refresh_all_uses_site_keys_provider_and_validates_requests() -> None:
    provider_calls: list[str] = []

    def provider() -> tuple[str, ...]:
        provider_calls.append("called")
        return ("one.example", "two.example")

    runner = RecordingRunner()
    queue = BrowserJobQueue(runner=runner, site_keys_provider=provider, clock=_clock)
    try:
        result = queue.enqueue_refresh(all_sites=True)
        assert provider_calls == ["called"]
        assert [job.site_key for job in result.jobs] == ["one.example", "two.example"]
        assert len({job.batch_id for job in result.jobs}) == 1
        assert queue.wait_for_idle(3.0) is True
    finally:
        queue.shutdown(timeout=3.0)

    plain_runner = RecordingRunner()
    plain_queue = BrowserJobQueue(runner=plain_runner, clock=_clock)
    try:
        with pytest.raises(InvalidJobRequestError):
            plain_queue.enqueue_refresh()
        with pytest.raises(InvalidJobRequestError):
            plain_queue.enqueue_refresh(["a.example"], all_sites=True)
        with pytest.raises(InvalidJobRequestError):
            plain_queue.enqueue_refresh(all_sites=True)
    finally:
        plain_queue.shutdown(timeout=3.0)


def test_interactive_job_reports_close_window_hint_while_running() -> None:
    gate = threading.Event()
    runner = RecordingRunner(gates={"interactive.example": gate})
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    try:
        job = queue.enqueue_scan("interactive.example", mode=ScanMode.INTERACTIVE)
        assert job.kind is JobKind.INTERACTIVE
        _wait_for(lambda: runner.started_sites() == ["interactive.example"])
        snapshot = queue.snapshot()
        running = _job(snapshot, job.job_id)
        assert running.state is JobState.RUNNING
        assert running.message == INTERACTIVE_RUNNING_MESSAGE
        assert "Close the browser window" in INTERACTIVE_RUNNING_MESSAGE
        assert runner.message_for("interactive.example") == INTERACTIVE_RUNNING_MESSAGE
        assert runner.calls()[0].kind is JobKind.INTERACTIVE

        gate.set()
        assert queue.wait_for_idle(3.0) is True
        finished = queue.get_job(job.job_id)
        assert finished.state is JobState.SUCCEEDED
        assert finished.message is None
    finally:
        gate.set()
        queue.shutdown(timeout=3.0)


class _FakeScanService:
    instances: list[_FakeScanService] = []

    def __init__(
        self,
        db_path: str | Path,
        *,
        config: AppConfig,
        now: Callable[[], datetime] | None = None,
        **kwargs: Any,
    ) -> None:
        del kwargs
        self.db_path = db_path
        self.config = config
        self.now = now
        self.closed = False
        self.calls: list[tuple[str, ScanMode]] = []
        _FakeScanService.instances.append(self)

    def __enter__(self) -> _FakeScanService:
        return self

    def __exit__(self, *args: object) -> None:
        self.closed = True

    async def scan_site(
        self,
        site_key: str,
        *,
        mode: ScanMode = ScanMode.HEADLESS,
        **kwargs: Any,
    ) -> object:
        del kwargs
        self.calls.append((site_key, mode))
        return object()


def test_default_runner_uses_asyncio_and_interactive_mode_without_stdin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _FakeScanService.instances.clear()
    monkeypatch.setattr("ip_finder.services.scan.ScanService", _FakeScanService)

    class _NoStdin:
        def read(self, *args: object, **kwargs: object) -> str:
            raise AssertionError("stdin must not be read")

        def readline(self, *args: object, **kwargs: object) -> str:
            raise AssertionError("stdin must not be read")

        def __iter__(self) -> object:
            raise AssertionError("stdin must not be iterated")

    def _forbidden_input(*args: object, **kwargs: object) -> str:
        raise AssertionError("input() must not be called")

    monkeypatch.setattr(sys, "stdin", _NoStdin())
    monkeypatch.setattr(builtins, "input", _forbidden_input)

    queue = BrowserJobQueue(tmp_path / "scan.db", config=AppConfig(), clock=_clock)
    try:
        interactive = queue.enqueue_scan(
            "interactive.example",
            mode=ScanMode.INTERACTIVE,
        )
        assert interactive.kind is JobKind.INTERACTIVE
        assert queue.wait_for_idle(3.0) is True
        assert queue.get_job(interactive.job_id).state is JobState.SUCCEEDED
        assert len(_FakeScanService.instances) == 1
        first = _FakeScanService.instances[0]
        assert first.calls == [("interactive.example", ScanMode.INTERACTIVE)]
        assert first.closed is True
        assert first.now is not None

        headless = queue.enqueue_scan("headless.example")
        assert headless.kind is JobKind.SCAN
        assert queue.wait_for_idle(3.0) is True
        assert len(_FakeScanService.instances) == 2
        second = _FakeScanService.instances[1]
        assert second.calls == [("headless.example", ScanMode.HEADLESS)]
        assert second.closed is True
    finally:
        queue.shutdown(timeout=3.0)


def test_shutdown_cancels_pending_jobs_and_waits_for_active_job() -> None:
    gate = threading.Event()
    runner = RecordingRunner(gates={"a.example": gate})
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    shutdown_errors: list[BaseException] = []
    try:
        active = queue.enqueue_scan("a.example")
        _wait_for(lambda: runner.started_sites() == ["a.example"])
        queued_b = queue.enqueue_scan("b.example")
        queued_c = queue.enqueue_scan("c.example")

        def stop() -> None:
            try:
                queue.shutdown()
            except BaseException as exc:  # pragma: no cover - surfaced below
                shutdown_errors.append(exc)

        shutdown_thread = threading.Thread(target=stop, name="queue-shutdown-test")
        shutdown_thread.start()
        _wait_for(lambda: not queue.accepting)
        snapshot = queue.snapshot()
        assert snapshot.accepting is False
        assert _job(snapshot, active.job_id).state is JobState.RUNNING
        assert _job(snapshot, queued_b.job_id).state is JobState.CANCELLED
        assert _job(snapshot, queued_c.job_id).state is JobState.CANCELLED
        assert "shutting down" in (_job(snapshot, queued_b.job_id).message or "")
        assert shutdown_thread.is_alive()

        with pytest.raises(JobQueueClosedError):
            queue.enqueue_scan("d.example")
        with pytest.raises(JobQueueClosedError):
            queue.enqueue_refresh(["d.example"])

        gate.set()
        shutdown_thread.join(3.0)
        assert not shutdown_thread.is_alive()
        assert shutdown_errors == []
        final = queue.snapshot()
        assert _job(final, active.job_id).state is JobState.SUCCEEDED
        assert runner.started_sites() == ["a.example"]
        queue.shutdown(timeout=3.0)
    finally:
        gate.set()
        queue.shutdown(timeout=3.0)


def test_job_history_is_bounded() -> None:
    runner = RecordingRunner()
    queue = BrowserJobQueue(runner=runner, max_history=3, clock=_clock)
    try:
        for index in range(5):
            queue.enqueue_scan(f"site{index}.example")
            assert queue.wait_for_idle(3.0) is True
        snapshot = queue.snapshot()
        assert [job.site_key for job in snapshot.jobs] == [
            "site2.example",
            "site3.example",
            "site4.example",
        ]
    finally:
        queue.shutdown(timeout=3.0)


@pytest.mark.asyncio
async def test_queue_api_enforces_csrf_and_exposes_jobs(tmp_path: Path) -> None:
    gates = {site: threading.Event() for site in ("a.example", "b.example")}
    runner = RecordingRunner(gates=gates)
    queue = BrowserJobQueue(runner=runner, clock=_clock)
    app = create_app(_context(tmp_path, queue=queue))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
            session = await client.get("/api/session")
            assert session.status_code == 200
            csrf = session.json()["csrf_token"]
            headers = {"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf}

            missing_origin = await client.post(
                "/api/queue/scan",
                json={"site_key": "a.example"},
            )
            assert missing_origin.status_code == 403
            assert missing_origin.json()["error"]["code"] == "invalid_origin"
            missing_csrf = await client.post(
                "/api/queue/scan",
                json={"site_key": "a.example"},
                headers={"origin": DEFAULT_ORIGIN},
            )
            assert missing_csrf.status_code == 403
            assert missing_csrf.json()["error"]["code"] == "invalid_csrf"

            initial = await client.get("/api/queue")
            assert initial.status_code == 200
            assert initial.json() == {
                "accepting": True,
                "active_job_id": None,
                "pending": 0,
                "running": 0,
                "jobs": [],
            }
            assert initial.headers["cache-control"] == "no-store"
            assert "content-security-policy" in initial.headers

            created = await client.post(
                "/api/queue/scan",
                json={"site_key": "A.example"},
                headers=headers,
            )
            assert created.status_code == 202
            job = created.json()["job"]
            assert job["site_key"] == "a.example"
            assert job["kind"] == "scan"
            assert job["state"] in {"queued", "running"}
            _wait_for(lambda: runner.started_sites() == ["a.example"])

            duplicate = await client.post(
                "/api/queue/scan",
                json={"site_key": "a.example"},
                headers=headers,
            )
            assert duplicate.status_code == 409
            assert duplicate.json()["error"]["code"] == "job_already_active"

            interactive = await client.post(
                "/api/queue/interactive",
                json={"site_key": "b.example"},
                headers=headers,
            )
            assert interactive.status_code == 202
            interactive_job = interactive.json()["job"]
            assert interactive_job["kind"] == "interactive"
            assert interactive_job["state"] == "queued"
            assert interactive_job["position"] == 1

            cancel_queued = await client.post(
                f"/api/queue/jobs/{interactive_job['job_id']}/cancel",
                headers=headers,
            )
            assert cancel_queued.status_code == 200
            assert cancel_queued.json()["job"]["state"] == "cancelled"

            cancel_running = await client.post(
                f"/api/queue/jobs/{job['job_id']}/cancel",
                headers=headers,
            )
            assert cancel_running.status_code == 409
            assert cancel_running.json()["error"]["code"] == "job_not_cancellable"

            cancel_missing = await client.post(
                "/api/queue/jobs/unknown/cancel",
                headers=headers,
            )
            assert cancel_missing.status_code == 404
            assert cancel_missing.json()["error"]["code"] == "job_not_found"

            refresh = await client.post(
                "/api/queue/refresh",
                json={"site_keys": ["a.example", "c.example"]},
                headers=headers,
            )
            assert refresh.status_code == 202
            refresh_body = refresh.json()
            assert len(refresh_body["jobs"]) == 1
            assert refresh_body["jobs"][0]["site_key"] == "c.example"
            assert refresh_body["jobs"][0]["batch_id"] == refresh_body["batch_id"]
            assert len(refresh_body["skipped"]) == 1
            assert refresh_body["skipped"][0]["job_id"] == job["job_id"]

            invalid_key = await client.post(
                "/api/queue/scan",
                json={"site_key": "   "},
                headers=headers,
            )
            assert invalid_key.status_code == 422
            assert invalid_key.json()["error"]["code"] == "invalid_job_request"

            invalid_refresh = await client.post(
                "/api/queue/refresh",
                json={},
                headers=headers,
            )
            assert invalid_refresh.status_code == 422

            invalid_json = await client.post(
                "/api/queue/scan",
                content=b"{",
                headers={**headers, "content-type": "application/json"},
            )
            assert invalid_json.status_code == 400
            assert invalid_json.json()["error"]["code"] == "invalid_json"

            gates["a.example"].set()
            assert queue.wait_for_idle(3.0) is True
            final = await client.get("/api/queue")
            final_body = final.json()
            states = {item["site_key"]: item["state"] for item in final_body["jobs"]}
            assert states == {
                "a.example": "succeeded",
                "b.example": "cancelled",
                "c.example": "succeeded",
            }

            queue.shutdown(timeout=3.0)
            closed = await client.post(
                "/api/queue/scan",
                json={"site_key": "late.example"},
                headers=headers,
            )
            assert closed.status_code == 503
            assert closed.json()["error"]["code"] == "queue_unavailable"
    finally:
        _release_all(runner)
        queue.shutdown(timeout=3.0)


@pytest.mark.asyncio
async def test_refresh_api_supports_all_sites(tmp_path: Path) -> None:
    runner = RecordingRunner()
    queue = BrowserJobQueue(
        runner=runner,
        site_keys_provider=lambda: ("one.example", "two.example"),
        clock=_clock,
    )
    app = create_app(_context(tmp_path, queue=queue))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url=DEFAULT_ORIGIN) as client:
            session = await client.get("/api/session")
            csrf = session.json()["csrf_token"]
            headers = {"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf}
            response = await client.post(
                "/api/queue/refresh",
                json={"all": True},
                headers=headers,
            )
            assert response.status_code == 202
            body = response.json()
            assert [job["site_key"] for job in body["jobs"]] == [
                "one.example",
                "two.example",
            ]
            assert {job["batch_id"] for job in body["jobs"]} == {body["batch_id"]}
            assert body["skipped"] == []
            assert queue.wait_for_idle(3.0) is True
            assert runner.started_sites() == ["one.example", "two.example"]
    finally:
        queue.shutdown(timeout=3.0)
