from __future__ import annotations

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


def _fake_capture(
    request: ScanRequest,
    *,
    rules: RulesBundle,
    collapser: HostCollapser,
    session_factory: BrowserSessionFactory | None = None,
    now: object | None = None,
) -> ScanResult:
    del rules, session_factory, now
    hostname = urlsplit(request.url).hostname
    assert hostname is not None
    if "fail" in hostname or "broken" in hostname:
        raise RuntimeError("simulated capture failure")
    site_key = collapser.collapse(hostname)
    host = make_host_record(
        hostname,
        canonical_key=site_key,
        ips=(make_ip_record("93.184.216.34"),),
    )
    return make_scan_result(
        hosts=(host,),
        site_key=site_key,
        requested_url=request.url,
        final_url=request.url,
        mode=request.mode,
        scan_id=uuid4(),
        started_at=FIXED_START,
        finished_at=FIXED_END,
    )


async def _fake_enrich(scan: ScanResult, **kwargs: object) -> ScanResult:
    del kwargs
    return scan


@pytest.fixture(autouse=True)
def _mock_scan_pipeline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ip_finder.services.scan.capture_scan", _fake_capture)
    monkeypatch.setattr("ip_finder.services.scan.enrich_scan_result", _fake_enrich)


def _invoke(
    db_path: Path,
    *args: str,
    config: Path | None = None,
    verbose: bool = False,
) -> Result:
    cli_args = ["--db", str(db_path)]
    if config is not None:
        cli_args.extend(["--config", str(config)])
    if verbose:
        cli_args.append("--verbose")
    cli_args.extend(args)
    return runner.invoke(app, cli_args)


def _text(result: Result) -> str:
    return result.output + str(getattr(result, "stderr", "") or "")


def test_cli_add_scan_list_remove_flow(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.db"

    added = _invoke(
        db_path,
        "add",
        "HTTPS://WWW.Example.COM:443/App?token=secret#frag",
    )
    assert added.exit_code == 0, _text(added)
    added_text = _text(added)
    assert "example.com" in added_text
    assert "https://www.example.com/App" in added_text
    assert "secret" not in added_text
    assert "frag" not in added_text

    duplicate = _invoke(db_path, "add", "https://example.com/other")
    assert duplicate.exit_code == 1
    assert "already exists" in _text(duplicate), _text(duplicate)

    listed = _invoke(db_path, "list")
    assert listed.exit_code == 0, _text(listed)
    listed_text = _text(listed)
    assert "example.com" in listed_text
    assert "pending" in listed_text

    scanned = _invoke(db_path, "scan", "example.com", verbose=True)
    assert scanned.exit_code == 0, _text(scanned)
    scanned_text = _text(scanned)
    assert "Scan completed" in scanned_text
    assert "example.com" in scanned_text
    assert "Hosts: 1 (included 1)" in scanned_text
    assert "public IPs: 1" in scanned_text
    assert "Rulesets:" in scanned_text

    listed_after = _invoke(db_path, "list")
    assert listed_after.exit_code == 0
    listed_after_text = _text(listed_after)
    assert "example.com" in listed_after_text
    assert "ok" in listed_after_text

    removed = _invoke(db_path, "remove", "www.example.com")
    assert removed.exit_code == 0, _text(removed)
    assert "Removed site example.com" in _text(removed)

    empty = _invoke(db_path, "list")
    assert empty.exit_code == 0
    assert "No sites in library." in _text(empty)

    missing_remove = _invoke(db_path, "remove", "example.com")
    assert missing_remove.exit_code == 1
    assert "not found" in _text(missing_remove).lower()
    assert "Traceback" not in _text(missing_remove)


def test_cli_scan_missing_site_and_capture_failure(tmp_path: Path) -> None:
    db_path = tmp_path / "failure-cli.db"
    assert _invoke(db_path, "add", "https://fail.org/").exit_code == 0

    failed = _invoke(db_path, "scan", "fail.org")
    assert failed.exit_code == 1
    failed_text = _text(failed)
    assert "Scan failed" in failed_text
    assert "simulated capture failure" in failed_text
    assert "Traceback" not in failed_text

    listed = _invoke(db_path, "list")
    assert listed.exit_code == 0
    assert "error" in _text(listed)

    missing = _invoke(db_path, "scan", "missing.org")
    assert missing.exit_code == 1
    assert "Site not found" in _text(missing)
    assert "Traceback" not in _text(missing)


def test_cli_refresh_all_specific_and_validation(tmp_path: Path) -> None:
    db_path = tmp_path / "refresh-cli.db"
    for url in (
        "https://example.com/",
        "https://broken.org/",
        "https://okay.net/",
    ):
        assert _invoke(db_path, "add", url).exit_code == 0

    partial = _invoke(db_path, "refresh", "--all")
    assert partial.exit_code == 1
    partial_text = _text(partial)
    assert "Refreshed" in partial_text
    assert "Failed broken.org" in partial_text
    assert "Refresh completed: 2 succeeded, 1 failed." in partial_text
    assert "Traceback" not in partial_text

    one = _invoke(db_path, "refresh", "example.com")
    assert one.exit_code == 0
    one_text = _text(one)
    assert "Refreshed example.com" in one_text
    assert "Refresh completed: 1 succeeded, 0 failed." in one_text

    neither = _invoke(db_path, "refresh")
    assert neither.exit_code == 2
    assert "either a site key or --all" in _text(neither)

    both = _invoke(db_path, "refresh", "example.com", "--all")
    assert both.exit_code == 2
    assert "either a site key or --all" in _text(both)


def test_cli_config_error_does_not_leak_proxy_secret(tmp_path: Path) -> None:
    db_path = tmp_path / "config-cli.db"
    valid_config = tmp_path / "valid.toml"
    valid_config.write_text(
        """
schema_version = 1

[proxy]
server = "socks5://127.0.0.1:1080"
username = "proxy-user"
password = "super-secret-password"

[dns]
system_fallback = false
""",
        encoding="utf-8",
    )
    valid = _invoke(db_path, "list", config=valid_config)
    assert valid.exit_code == 0, _text(valid)
    valid_text = _text(valid)
    assert "super-secret-password" not in valid_text
    assert "proxy-user" not in valid_text

    invalid_config = tmp_path / "invalid.toml"
    invalid_config.write_text(
        """
schema_version = 1

[proxy]
server = "socks5://127.0.0.1:1080"
username = "proxy-user"
password = "super-secret-password"

[dns]
system_fallback = true
""",
        encoding="utf-8",
    )
    invalid = _invoke(db_path, "list", config=invalid_config)
    assert invalid.exit_code == 1
    invalid_text = _text(invalid)
    assert "dns.system_fallback" in invalid_text
    assert "super-secret-password" not in invalid_text
    assert "proxy-user" not in invalid_text
    assert "Traceback" not in invalid_text

    missing_config = _invoke(db_path, "list", config=tmp_path / "missing.toml")
    assert missing_config.exit_code == 1
    assert "Cannot read config file" in _text(missing_config)
    assert "Traceback" not in _text(missing_config)


def test_cli_database_unavailable_error_is_clean(tmp_path: Path) -> None:
    result = _invoke(tmp_path, "list")
    assert result.exit_code == 1
    text = _text(result)
    assert "Error:" in text
    assert "directory" in text
    assert "Traceback" not in text
