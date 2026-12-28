"""Offline CLI tests for the benchmark command."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from typer.testing import CliRunner, Result

from ip_finder.cli.app import app
from ip_finder.contracts import RulesBundle, ScanRequest, ScanResult
from ip_finder.core import BrowserSessionFactory, HostCollapser
from tests.unit.factories import (
    FIXED_END,
    FIXED_START,
    make_host_record,
    make_ip_record,
    make_scan_result,
)

runner = CliRunner()


def _text(result: Result) -> str:
    return result.output + str(getattr(result, "stderr", "") or "")


def _write_spec(path: Path, sites: list[dict[str, str | list[str]]]) -> Path:
    lines = ["version: 1", "sites:"]
    for site in sites:
        site_id = site["id"]
        url = site["url"]
        expected = site["expected"]
        assert isinstance(site_id, str)
        assert isinstance(url, str)
        assert isinstance(expected, list)
        lines.extend(
            [
                f"  - id: {site_id}",
                f"    name: {site_id.title()}",
                f"    url: {url}",
                "    expected:",
            ]
        )
        for pattern in expected:
            lines.append(f"      - pattern: {pattern}")
            lines.append("        required: true")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _fake_capture(
    request: ScanRequest,
    *,
    rules: RulesBundle,
    collapser: HostCollapser,
    session_factory: BrowserSessionFactory | None = None,
    now: Callable[[], datetime] | None = None,
) -> ScanResult:
    del rules, session_factory, now
    hostname = urlsplit(request.url).hostname
    assert hostname is not None
    if "broken" in hostname:
        raise RuntimeError("simulated capture failure")
    site_key = collapser.collapse(hostname)
    host = make_host_record(
        hostname,
        canonical_key=site_key,
        ips=(
            make_ip_record(
                "93.184.216.34",
                asn=15133,
                bgp_prefix="93.184.216.0/24",
            ),
        ),
    )
    return make_scan_result(
        hosts=(host,),
        site_key=site_key,
        requested_url=request.url,
        final_url=request.url,
        scan_id=uuid4(),
        started_at=FIXED_START,
        finished_at=FIXED_END,
    )


async def _fake_enrich(scan: ScanResult, **kwargs: object) -> ScanResult:
    del kwargs
    return scan


@pytest.fixture(autouse=True)
def _mock_benchmark_pipeline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ip_finder.services.benchmark.capture_scan", _fake_capture)
    monkeypatch.setattr("ip_finder.services.benchmark.enrich_scan_result", _fake_enrich)


def _invoke(*args: str) -> Result:
    return runner.invoke(app, ["benchmark", *args])


def test_cli_benchmark_writes_html_summary_and_prints_progress(tmp_path: Path) -> None:
    spec = _write_spec(
        tmp_path / "benchmarks.yaml",
        [
            {"id": "example", "url": "https://www.example.com/", "expected": ["example.com"]},
            {"id": "other", "url": "https://other.example/", "expected": ["other.example"]},
        ],
    )
    output = tmp_path / "benchmark.html"

    result = _invoke(str(spec), "--output", str(output))

    assert result.exit_code == 0, _text(result)
    text = _text(result)
    assert "[1/2] Scanning example (https://www.example.com/)..." in text
    assert "[1/2] example: completed (0 error(s))" in text
    assert "[2/2] Scanning other (https://other.example/)..." in text
    assert "Benchmark report" in text
    assert "Sites: 2 | completed 2 | failed 0" in text
    assert f"Benchmark HTML written to {output}" in text
    assert f"Benchmark summary written to {tmp_path / 'benchmark-summary.json'}" in text
    assert "Traceback" not in text
    assert output.is_file()
    summary_path = tmp_path / "benchmark-summary.json"
    assert summary_path.is_file()
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["sites_total"] == 2
    assert summary["sites_completed"] == 2
    assert summary["coverage_percent"] == 100.0
    assert "ip-finder benchmark" in output.read_text(encoding="utf-8")


def test_cli_benchmark_partial_failure_exits_nonzero_but_writes_artifacts(
    tmp_path: Path,
) -> None:
    spec = _write_spec(
        tmp_path / "benchmarks.yaml",
        [
            {"id": "good", "url": "https://good.example/", "expected": ["good.example"]},
            {"id": "broken", "url": "https://broken.example/", "expected": ["broken.example"]},
        ],
    )
    output = tmp_path / "out"

    result = _invoke(str(spec), "-o", str(output))

    assert result.exit_code == 1
    text = _text(result)
    assert "simulated capture failure" in text
    assert "unexpected_error" in text
    assert "Sites: 2 | completed 1 | failed 1" in text
    assert "Traceback" not in text
    html_path = output / "benchmark-report.html"
    summary_path = output / "benchmark-summary.json"
    assert html_path.is_file()
    assert summary_path.is_file()
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["sites_failed"] == 1
    assert summary["sites"][1]["errors"][0]["code"] == "unexpected_error"
    assert "simulated capture failure" in html_path.read_text(encoding="utf-8")


def test_cli_benchmark_invalid_or_missing_spec_is_clean(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.yaml"
    invalid.write_text(
        "version: 1\nsites:\n  - id: bad\n    url: https://example.com/\n    expected: []\n",
        encoding="utf-8",
    )
    result = _invoke(str(invalid), "-o", str(tmp_path / "out.html"))
    assert result.exit_code == 2
    text = _text(result)
    assert "Invalid benchmark spec" in text
    assert "Traceback" not in text

    missing = _invoke(str(tmp_path / "missing.yaml"), "-o", str(tmp_path / "out.html"))
    assert missing.exit_code == 2
    missing_text = _text(missing)
    assert "Cannot read benchmark spec" in missing_text
    assert "Traceback" not in missing_text
