"""Offline tests for benchmark availability, queueing and artifact downloads."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from ip_finder.config import AppConfig
from ip_finder.contracts import ScanMode
from ip_finder.paths import detect_runtime_paths
from ip_finder.services.errors import BenchmarkLoadError, BenchmarkOutputError
from ip_finder.web import BrowserJobQueue, WebContext, create_app
from ip_finder.web import benchmark as web_benchmark
from ip_finder.web.benchmark import (
    INVALID_SPEC_REASON,
    MISSING_SPEC_REASON,
    benchmark_spec_path,
    make_benchmark_runner,
)
from ip_finder.web.events import BENCHMARK_PROGRESS_EVENT
from ip_finder.web.jobs import BenchmarkArtifacts, JobKind, JobSnapshot, JobState

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
DEFAULT_ORIGIN = "http://127.0.0.1:8765"
VALID_SPEC = (
    "version: 1\n"
    "sites:\n"
    "  - id: example\n"
    "    url: https://example.com/\n"
    "    expected:\n"
    "      - example.com\n"
)


def _clock() -> datetime:
    return FIXED_NOW


def _context(
    tmp_path: Path,
    *,
    db_path: Path | None = None,
    config: AppConfig | None = None,
    queue: BrowserJobQueue | None = None,
    portable: bool = True,
) -> WebContext:
    if portable:
        runtime = detect_runtime_paths(
            env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
            cwd=tmp_path,
        )
    else:
        runtime = detect_runtime_paths(env={}, cwd=tmp_path)
    return WebContext(
        paths=runtime,
        config=AppConfig() if config is None else config,
        db_path=runtime.db_path if db_path is None else db_path,
        clock=_clock,
        queue=queue,
    )


def _write_spec(context: WebContext, text: str = VALID_SPEC) -> Path:
    path = benchmark_spec_path(context.paths)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _auth_headers(csrf: str) -> dict[str, str]:
    return {"origin": DEFAULT_ORIGIN, "x-csrf-token": csrf}


def _artifacts() -> BenchmarkArtifacts:
    return BenchmarkArtifacts(
        html="<!doctype html><html><body><h1>Benchmark</h1></body></html>",
        summary_json='{"sites_total": 1}\n',
    )


def test_benchmark_spec_path_uses_portable_root_or_system_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    portable = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    assert benchmark_spec_path(portable) == tmp_path / "portable-root" / "benchmarks.yaml"

    monkeypatch.chdir(tmp_path)
    system = detect_runtime_paths(env={}, cwd=tmp_path)
    assert benchmark_spec_path(system) == tmp_path / "benchmarks.yaml"


@pytest.mark.asyncio
async def test_missing_and_invalid_spec_return_safe_status_and_4xx_start(
    tmp_path: Path,
) -> None:
    context = _context(tmp_path)
    app = create_app(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=DEFAULT_ORIGIN,
    ) as client:
        session = await client.get("/api/session")
        headers = _auth_headers(session.json()["csrf_token"])

        missing = await client.get("/api/benchmark")
        assert missing.status_code == 200
        assert missing.headers["cache-control"] == "no-store"
        assert "content-security-policy" in missing.headers
        assert missing.json() == {
            "available": False,
            "reason": MISSING_SPEC_REASON,
            "sites": None,
            "job": None,
            "result": None,
        }
        assert str(tmp_path) not in missing.text
        assert "Traceback" not in missing.text

        start_missing = await client.post("/api/benchmark", headers=headers)
        assert start_missing.status_code == 404
        assert start_missing.json() == {
            "error": {
                "code": "benchmark_unavailable",
                "message": MISSING_SPEC_REASON,
            }
        }
        assert str(tmp_path) not in start_missing.text

        report_missing = await client.get("/api/benchmark/report")
        assert report_missing.status_code == 404
        assert report_missing.json()["error"]["code"] == "benchmark_result_unavailable"
        summary_missing = await client.get("/api/benchmark/summary")
        assert summary_missing.status_code == 404
        assert summary_missing.json()["error"]["code"] == "benchmark_result_unavailable"

        broken_path = _write_spec(context, "sites: [\n")
        broken = await client.get("/api/benchmark/status")
        assert broken.status_code == 200
        assert broken.json()["available"] is False
        assert broken.json()["reason"] == INVALID_SPEC_REASON
        assert str(broken_path) not in broken.text
        assert "Invalid YAML" not in broken.text
        assert "Traceback" not in broken.text

        start_broken = await client.post("/api/benchmark/run", headers=headers)
        assert start_broken.status_code == 404
        assert start_broken.json() == {
            "error": {
                "code": "benchmark_unavailable",
                "message": INVALID_SPEC_REASON,
            }
        }
        assert str(tmp_path) not in start_broken.text
        assert "Invalid YAML" not in start_broken.text


@pytest.mark.asyncio
async def test_benchmark_job_runs_through_queue_streams_progress_and_serves_artifacts(
    tmp_path: Path,
) -> None:
    started = threading.Event()
    release = threading.Event()
    scan_calls: list[str | None] = []

    def scan_runner(job: Any) -> object:
        scan_calls.append(job.site_key)
        return None

    def benchmark_runner(job: Any, progress: Callable[[str], None]) -> BenchmarkArtifacts:
        del job
        started.set()
        progress("Scanning https://example.com/?token=secret at C:\\Users\\private\\spec.yaml")
        assert release.wait(5.0)
        return _artifacts()

    queue = BrowserJobQueue(
        runner=scan_runner,
        benchmark_runner=benchmark_runner,
        clock=_clock,
    )
    context = _context(tmp_path, queue=queue)
    _write_spec(context)
    app = create_app(context)
    subscription = queue.events.subscribe(loop=asyncio.get_running_loop())
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=DEFAULT_ORIGIN,
        ) as client:
            session = await client.get("/api/session")
            headers = _auth_headers(session.json()["csrf_token"])

            status = await client.get("/api/benchmark")
            assert status.status_code == 200
            assert status.json()["available"] is True
            assert status.json()["reason"] is None
            assert status.json()["sites"] == 1
            assert status.json()["job"] is None
            assert status.json()["result"] is None

            queued = await client.post(
                "/api/benchmark",
                json={"path": "../../evil.yaml"},
                headers=headers,
            )
            assert queued.status_code == 202
            job = queued.json()["job"]
            assert job["kind"] == JobKind.BENCHMARK.value
            assert job["site_key"] == "benchmark"
            assert started.wait(2.0)

            duplicate = await client.post("/api/benchmark/run", headers=headers)
            assert duplicate.status_code == 409
            assert duplicate.json()["error"]["code"] == "benchmark_already_active"

            queue.enqueue_scan("queued.example")
            time.sleep(0.05)
            assert scan_calls == []

            release.set()
            assert queue.wait_for_idle(3.0) is True
            assert scan_calls == ["queued.example"]

            finished = await client.get("/api/benchmark")
            body = finished.json()
            assert body["job"]["job_id"] == job["job_id"]
            assert body["job"]["state"] == "succeeded"
            assert body["result"] == {
                "job_id": job["job_id"],
                "html_filename": "benchmark-report.html",
                "summary_filename": "benchmark-summary.json",
                "report_url": "/api/benchmark/report",
                "summary_url": "/api/benchmark/summary",
            }

            report = await client.get("/api/benchmark/report")
            assert report.status_code == 200
            assert report.text == _artifacts().html
            assert "text/html" in report.headers["content-type"]
            assert "sandbox allow-scripts" in report.headers["content-security-policy"]
            assert report.headers["cache-control"] == "no-store"

            summary = await client.get("/api/benchmark/summary")
            assert summary.status_code == 200
            assert summary.text == _artifacts().summary_json
            assert "benchmark-summary.json" in summary.headers["content-disposition"]
            assert summary.headers["cache-control"] == "no-store"

            summary_alias = await client.get("/api/benchmark/summary.json")
            assert summary_alias.status_code == 200
            assert summary_alias.text == _artifacts().summary_json

        progress_events: list[dict[str, Any]] = []
        while True:
            event = await asyncio.wait_for(subscription.queue.get(), timeout=1.0)
            if event.event == BENCHMARK_PROGRESS_EVENT:
                progress_events.append(event.data)
                break
        assert len(progress_events) == 1
        message = progress_events[0]["message"]
        assert progress_events[0]["job_id"] == job["job_id"]
        assert "secret" not in message
        assert "token" not in message
        assert "Users" not in message
        assert "private" not in message
        assert "[redacted]" in message
        assert "[path]" in message
    finally:
        release.set()
        queue.shutdown(timeout=3.0)
        queue.events.unsubscribe(subscription)


def test_failed_benchmark_does_not_break_queue_or_leak_details() -> None:
    fail = {"enabled": False}

    def scan_runner(job: Any) -> object:
        del job
        return None

    def benchmark_runner(job: Any, progress: Callable[[str], None]) -> BenchmarkArtifacts:
        del job
        if fail["enabled"]:
            raise BenchmarkOutputError("failed at C:\\Users\\private\\secret password=hidden-value")
        progress("stage")
        return _artifacts()

    queue = BrowserJobQueue(
        runner=scan_runner,
        benchmark_runner=benchmark_runner,
        clock=_clock,
    )
    try:
        first = queue.enqueue_benchmark()
        assert queue.wait_for_idle(3.0) is True
        assert queue.get_job(first.job_id).state is JobState.SUCCEEDED
        assert queue.latest_benchmark_result() is not None

        fail["enabled"] = True
        failed = queue.enqueue_benchmark()
        assert queue.latest_benchmark_result() is None
        assert queue.wait_for_idle(3.0) is True
        failed_job = queue.get_job(failed.job_id)
        assert failed_job.state is JobState.FAILED
        assert failed_job.message is not None
        assert "Traceback" not in failed_job.message
        assert "private" not in failed_job.message
        assert "hidden-value" not in failed_job.message
        assert "[path]" in failed_job.message
        assert "[redacted]" in failed_job.message

        after = queue.enqueue_scan("after.example")
        assert queue.wait_for_idle(3.0) is True
        assert queue.get_job(after.job_id).state is JobState.SUCCEEDED
    finally:
        queue.shutdown(timeout=3.0)


def test_production_runner_reads_artifacts_and_cleans_temp_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = _context(tmp_path)
    _write_spec(context)
    outputs: list[Path] = []
    progress_messages: list[str] = []

    class FakeBenchmarkService:
        def __init__(
            self,
            *,
            config: AppConfig | None = None,
            now: Callable[[], datetime] | None = None,
        ) -> None:
            self.config = config
            self.now = now

        async def benchmark(
            self,
            spec: Any,
            *,
            output: str | Path,
            progress: Callable[[str], None] | None = None,
            **kwargs: Any,
        ) -> Any:
            del kwargs
            assert spec.sites[0].id == "example"
            output_dir = Path(output)
            outputs.append(output_dir)
            if progress is not None:
                progress("[1/1] Scanning example")
                progress_messages.append("[1/1] Scanning example")
            html_path = output_dir / "benchmark-report.html"
            summary_path = output_dir / "benchmark-summary.json"
            html_path.write_text(_artifacts().html, encoding="utf-8")
            summary_path.write_text(_artifacts().summary_json, encoding="utf-8")
            return SimpleNamespace(html_path=html_path, summary_path=summary_path)

    monkeypatch.setattr(web_benchmark, "BenchmarkService", FakeBenchmarkService)
    portability_tmp = context.paths.tmp_dir
    assert portability_tmp is not None
    runner = make_benchmark_runner(
        paths=context.paths,
        config=context.config,
        clock=context.clock,
    )
    queue = BrowserJobQueue(
        runner=lambda job: None,
        benchmark_runner=runner,
        clock=_clock,
    )
    try:
        queue.enqueue_benchmark()
        assert queue.wait_for_idle(3.0) is True
        latest = queue.latest_benchmark_result()
        assert latest is not None
        job, artifacts = latest
        assert job.state is JobState.SUCCEEDED
        assert artifacts == _artifacts()
        assert len(outputs) == 1
        assert outputs[0].parent == portability_tmp
        assert not outputs[0].exists()
        assert list(portability_tmp.iterdir()) == []
        assert progress_messages == ["[1/1] Scanning example"]
    finally:
        queue.shutdown(timeout=3.0)


def test_production_runner_rejects_runtime_missing_spec_safely(tmp_path: Path) -> None:
    context = _context(tmp_path)
    runner = make_benchmark_runner(
        paths=context.paths,
        config=context.config,
        clock=context.clock,
    )
    progress_calls: list[str] = []
    job = JobSnapshot(
        job_id="benchmark-job",
        kind=JobKind.BENCHMARK,
        site_key="benchmark",
        state=JobState.QUEUED,
        batch_id=None,
        position=1,
        enqueued_at=FIXED_NOW,
        started_at=None,
        finished_at=None,
        message=None,
    )
    with pytest.raises(BenchmarkLoadError) as exc_info:
        runner(job, progress_calls.append)
    assert str(exc_info.value) == "Benchmark specification is unavailable."
    assert str(tmp_path) not in str(exc_info.value)
    assert progress_calls == []


def test_scan_mode_and_kind_helpers_still_describe_browser_jobs() -> None:
    from ip_finder.web.jobs import scan_mode_for_kind

    assert scan_mode_for_kind(JobKind.SCAN) is ScanMode.HEADLESS
    assert scan_mode_for_kind(JobKind.INTERACTIVE) is ScanMode.INTERACTIVE
    assert JobKind.BENCHMARK.value == "benchmark"
