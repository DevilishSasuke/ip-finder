"""Fixed benchmark specification access and background benchmark execution."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from ip_finder.config import AppConfig
from ip_finder.paths import RuntimePaths
from ip_finder.services.benchmark import BenchmarkService, load_benchmark_spec
from ip_finder.services.errors import BenchmarkLoadError, BenchmarkOutputError
from ip_finder.web.jobs import BenchmarkArtifacts, BenchmarkProgress, JobSnapshot
from ip_finder.web.tools import server_temp_dir

BENCHMARK_SPEC_FILENAME = "benchmarks.yaml"
BENCHMARK_HTML_FILENAME = "benchmark-report.html"
BENCHMARK_SUMMARY_FILENAME = "benchmark-summary.json"
BENCHMARK_REPORT_URL = "/api/benchmark/report"
BENCHMARK_SUMMARY_URL = "/api/benchmark/summary"

MISSING_SPEC_REASON = "Benchmark specification file was not found."
INVALID_SPEC_REASON = "Benchmark specification is invalid."


@dataclass(frozen=True, slots=True)
class BenchmarkAvailability:
    """Safe availability view of the fixed benchmark specification file."""

    available: bool
    reason: str | None
    sites: int | None


def benchmark_spec_path(paths: RuntimePaths) -> Path:
    """Resolve the fixed ``benchmarks.yaml`` location for portable or system mode."""
    if paths.is_portable and paths.root is not None:
        return paths.root / BENCHMARK_SPEC_FILENAME
    return Path.cwd() / BENCHMARK_SPEC_FILENAME


def inspect_benchmark_spec(path: Path) -> BenchmarkAvailability:
    """Check the fixed spec without exposing exception details or paths."""
    if not path.is_file():
        return BenchmarkAvailability(available=False, reason=MISSING_SPEC_REASON, sites=None)
    try:
        spec = load_benchmark_spec(path)
    except BenchmarkLoadError:
        return BenchmarkAvailability(available=False, reason=INVALID_SPEC_REASON, sites=None)
    return BenchmarkAvailability(available=True, reason=None, sites=len(spec.sites))


def serialize_benchmark_result(job: JobSnapshot) -> dict[str, Any]:
    """Serialize download links for the latest completed benchmark run."""
    return {
        "job_id": job.job_id,
        "html_filename": BENCHMARK_HTML_FILENAME,
        "summary_filename": BENCHMARK_SUMMARY_FILENAME,
        "report_url": BENCHMARK_REPORT_URL,
        "summary_url": BENCHMARK_SUMMARY_URL,
    }


def make_benchmark_runner(
    *,
    paths: RuntimePaths,
    config: AppConfig,
    clock: Callable[[], datetime],
    spec_path: Path | None = None,
) -> Callable[[JobSnapshot, BenchmarkProgress], BenchmarkArtifacts | None]:
    """Build the production benchmark runner using a server-owned temp directory."""
    resolved_spec_path = benchmark_spec_path(paths) if spec_path is None else spec_path

    def run(job: JobSnapshot, progress: BenchmarkProgress) -> BenchmarkArtifacts | None:
        del job
        try:
            spec = load_benchmark_spec(resolved_spec_path)
        except BenchmarkLoadError as exc:
            raise BenchmarkLoadError("Benchmark specification is unavailable.") from exc
        with server_temp_dir(paths, prefix="ip-finder-benchmark-") as directory:
            service = BenchmarkService(config=config, now=clock)
            result = asyncio.run(service.benchmark(spec, output=directory, progress=progress))
            try:
                html = result.html_path.read_text(encoding="utf-8")
                summary_json = result.summary_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise BenchmarkOutputError("Cannot read benchmark output") from exc
            return BenchmarkArtifacts(html=html, summary_json=summary_json)

    return run
