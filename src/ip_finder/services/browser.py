"""Browser provisioning: install Playwright Chromium for the active runtime mode."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Mapping

from ip_finder import paths as runtime_paths
from ip_finder.paths import RuntimePaths
from ip_finder.services.errors import BrowserInstallError

BrowserInstaller = Callable[[tuple[str, ...], dict[str, str]], int]

BROWSER_INSTALL_HINT = "Run `ip-finder install-browser` to install Chromium."
_MISSING_BROWSER_MARKERS = (
    "executable doesn't exist",
    "executable does not exist",
    "cannot launch chromium",
    "failed to launch chromium",
    "browser executable",
)


def run_browser_installer(command: tuple[str, ...], env: Mapping[str, str]) -> int:
    """Run the Playwright installer, streaming its output to the current terminal."""
    completed = subprocess.run(command, env=dict(env), check=False)
    return int(completed.returncode)


def install_browser(
    runtime: RuntimePaths | None = None,
    *,
    python_executable: str | None = None,
    runner: BrowserInstaller | None = None,
) -> int:
    """Install Playwright Chromium using the selected runtime environment.

    Portable mode redirects ``PLAYWRIGHT_BROWSERS_PATH`` to ``data/browsers``
    before the installer starts; system mode inherits the normal Playwright
    cache location. The installer's exit code is returned unchanged.
    """
    resolved = runtime_paths.detect_runtime_paths() if runtime is None else runtime
    try:
        runtime_paths.apply_runtime_environment(resolved)
    except (OSError, ValueError) as exc:
        raise BrowserInstallError(f"Cannot prepare runtime directories: {exc}") from exc

    executable = sys.executable if python_executable is None else python_executable
    command = (executable, "-m", "playwright", "install", "chromium")
    environment = dict(os.environ)
    install = run_browser_installer if runner is None else runner
    try:
        return int(install(command, environment))
    except (OSError, subprocess.SubprocessError) as exc:
        raise BrowserInstallError(f"Cannot start Playwright browser installer: {exc}") from exc


def with_browser_install_hint(message: str) -> str:
    """Append the local browser provisioning hint to missing-Chromium errors."""
    cleaned = message.strip()
    if not cleaned or "ip-finder install-browser" in cleaned:
        return cleaned
    lowered = cleaned.lower()
    if not any(marker in lowered for marker in _MISSING_BROWSER_MARKERS):
        return cleaned
    separator = " " if cleaned.endswith((".", "!", "?")) else ". "
    return f"{cleaned}{separator}{BROWSER_INSTALL_HINT}"
