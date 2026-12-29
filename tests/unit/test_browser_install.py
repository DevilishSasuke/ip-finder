"""Offline tests for local Chromium provisioning and missing-browser hints."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from ip_finder.cli.app import app
from ip_finder.paths import RuntimeMode, detect_runtime_paths
from ip_finder.services.browser import install_browser, with_browser_install_hint
from ip_finder.services.errors import BrowserInstallError

runner = CliRunner()

_ENV_KEYS = (
    "IP_FINDER_HOME",
    "PLAYWRIGHT_BROWSERS_PATH",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CACHE_HOME",
)


def _protect_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", tempfile.tempdir)
    for key in _ENV_KEYS:
        if key in os.environ:
            monkeypatch.setenv(key, os.environ[key])
        else:
            monkeypatch.delenv(key, raising=False)


def _write_config(path: Path) -> Path:
    path.write_text("schema_version = 1\n", encoding="utf-8")
    return path


def _text(result: Result) -> str:
    return result.output + str(getattr(result, "stderr", "") or "")


def test_install_browser_portable_uses_local_browsers_and_propagates_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _protect_environment(monkeypatch)
    root = tmp_path / "portable-root"
    runtime = detect_runtime_paths(env={"IP_FINDER_HOME": str(root)}, cwd=tmp_path)
    assert runtime.mode is RuntimeMode.PORTABLE
    assert runtime.tmp_dir is not None
    assert runtime.cache_dir is not None

    captured: dict[str, object] = {}

    def fake_runner(command: tuple[str, ...], env: dict[str, str]) -> int:
        captured["command"] = command
        captured["env"] = env
        captured["process_browsers_path"] = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
        return 3

    code = install_browser(runtime, python_executable="test-python", runner=fake_runner)

    data_dir = root / "data"
    assert code == 3
    assert captured["command"] == (
        "test-python",
        "-m",
        "playwright",
        "install",
        "chromium",
    )
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["PLAYWRIGHT_BROWSERS_PATH"] == str(data_dir / "browsers")
    for key in ("TMPDIR", "TEMP", "TMP"):
        assert env[key] == str(data_dir / "tmp")
    assert env["XDG_CACHE_HOME"] == str(data_dir / "cache")
    assert captured["process_browsers_path"] == str(data_dir / "browsers")
    for name in ("browsers", "profiles", "tmp", "cache"):
        assert (data_dir / name).is_dir()


def test_install_browser_system_mode_keeps_playwright_defaults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _protect_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    for key in ("TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME"):
        monkeypatch.setenv(key, f"keep-{key}")
    system_tempdir = tempfile.tempdir

    runtime = detect_runtime_paths(env={}, cwd=tmp_path)
    assert runtime.mode is RuntimeMode.SYSTEM

    captured: dict[str, object] = {}

    def fake_runner(command: tuple[str, ...], env: dict[str, str]) -> int:
        captured["command"] = command
        captured["env"] = env
        return 0

    code = install_browser(runtime, python_executable="test-python", runner=fake_runner)

    assert code == 0
    assert captured["command"] == (
        "test-python",
        "-m",
        "playwright",
        "install",
        "chromium",
    )
    env = captured["env"]
    assert isinstance(env, dict)
    assert "PLAYWRIGHT_BROWSERS_PATH" not in env
    for key in ("TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME"):
        assert env[key] == f"keep-{key}"
    assert tempfile.tempdir == system_tempdir


def test_install_browser_start_failure_raises_clean_service_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _protect_environment(monkeypatch)
    runtime = detect_runtime_paths(env={}, cwd=tmp_path)

    def failing_runner(command: tuple[str, ...], env: dict[str, str]) -> int:
        del command, env
        raise FileNotFoundError("simulated installer launch failure")

    with pytest.raises(
        BrowserInstallError,
        match="Cannot start Playwright browser installer: simulated installer launch failure",
    ):
        install_browser(runtime, runner=failing_runner)


@pytest.mark.parametrize("portable", [True, False])
def test_cli_install_browser_mode_environment_output_and_exit_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    portable: bool,
) -> None:
    _protect_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    if portable:
        root = tmp_path / "portable-root"
        monkeypatch.setenv("IP_FINDER_HOME", str(root))
    else:
        root = tmp_path

    captured: dict[str, object] = {}

    def fake_runner(command: tuple[str, ...], env: dict[str, str]) -> int:
        captured["command"] = command
        captured["env"] = env
        print("fake installer output", flush=True)
        return 7

    monkeypatch.setattr("ip_finder.services.browser.run_browser_installer", fake_runner)
    config = _write_config(tmp_path / "config.toml")
    result = runner.invoke(app, ["--config", str(config), "install-browser"])

    assert result.exit_code == 7
    output = _text(result)
    assert "fake installer output" in output
    assert "Chromium installation failed with exit code 7." in output
    assert "Traceback" not in output
    assert captured["command"] == (
        sys.executable,
        "-m",
        "playwright",
        "install",
        "chromium",
    )
    env = captured["env"]
    assert isinstance(env, dict)
    if portable:
        assert env["PLAYWRIGHT_BROWSERS_PATH"] == str(root / "data" / "browsers")
    else:
        assert "PLAYWRIGHT_BROWSERS_PATH" not in env


def test_cli_install_browser_success_and_startup_failure_are_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _protect_environment(monkeypatch)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("IP_FINDER_HOME", raising=False)
    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    config = _write_config(tmp_path / "config.toml")

    def successful_runner(command: tuple[str, ...], env: dict[str, str]) -> int:
        del command, env
        return 0

    monkeypatch.setattr("ip_finder.services.browser.run_browser_installer", successful_runner)
    succeeded = runner.invoke(app, ["--config", str(config), "install-browser"])
    assert succeeded.exit_code == 0, _text(succeeded)
    assert "Chromium installation completed." in _text(succeeded)

    def broken_runner(command: tuple[str, ...], env: dict[str, str]) -> int:
        del command, env
        raise OSError("simulated installer launch failure")

    monkeypatch.setattr("ip_finder.services.browser.run_browser_installer", broken_runner)
    failed = runner.invoke(app, ["--config", str(config), "install-browser"])
    assert failed.exit_code == 1
    failed_text = _text(failed)
    assert "Error: Cannot start Playwright browser installer" in failed_text
    assert "simulated installer launch failure" in failed_text
    assert "Traceback" not in failed_text


def test_browser_install_hint_is_added_once_only_for_missing_browser_errors() -> None:
    missing = with_browser_install_hint("Executable doesn't exist at /opt/chromium/chrome")
    assert missing.startswith("Executable doesn't exist")
    assert "ip-finder install-browser" in missing

    launch = with_browser_install_hint("Cannot launch Chromium")
    assert "ip-finder install-browser" in launch

    assert with_browser_install_hint("simulated capture failure") == "simulated capture failure"
    already = with_browser_install_hint(
        "Executable doesn't exist. Run `ip-finder install-browser` to install Chromium."
    )
    assert already.count("ip-finder install-browser") == 1
