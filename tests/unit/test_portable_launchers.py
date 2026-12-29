"""Static offline checks for the thin portable launcher scripts."""

from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PORTABLE_DIR = PROJECT_ROOT / "portable"
LAUNCHERS = (
    PORTABLE_DIR / "ip-finder.bat",
    PORTABLE_DIR / "install-browser.bat",
    PORTABLE_DIR / "ip-finder.sh",
    PORTABLE_DIR / "install-browser.sh",
)


def _read_launcher(path: Path) -> str:
    assert path.is_file(), f"missing portable launcher: {path}"
    return path.read_text(encoding="utf-8")


def test_portable_launchers_exist_and_use_only_relative_paths() -> None:
    forbidden_patterns = (
        re.compile(r"[A-Za-z]:[\\/]"),
        re.compile(r"/home/", re.IGNORECASE),
        re.compile(r"/Users/", re.IGNORECASE),
        re.compile(r"AppData", re.IGNORECASE),
    )
    for path in LAUNCHERS:
        content = _read_launcher(path)
        assert "IP_FINDER_HOME" in content
        assert ".portable" not in content
        assert "data" not in content.lower()
        assert "browsers" not in content.lower()
        for pattern in forbidden_patterns:
            assert pattern.search(content) is None, f"{path.name} contains {pattern.pattern}"


def test_portable_batch_launchers_choose_venv_and_propagate_exit_code() -> None:
    main = _read_launcher(PORTABLE_DIR / "ip-finder.bat")
    assert "%~dp0.." in main
    assert ".venv\\Scripts\\python.exe" in main
    assert "-m ip_finder %*" in main
    assert "exit /b %ERRORLEVEL%" in main

    wrapper = _read_launcher(PORTABLE_DIR / "install-browser.bat")
    assert "%~dp0ip-finder.bat" in wrapper
    assert "install-browser %*" in wrapper
    assert "exit /b %ERRORLEVEL%" in wrapper


def test_portable_shell_launchers_choose_venv_and_propagate_arguments() -> None:
    main = _read_launcher(PORTABLE_DIR / "ip-finder.sh")
    assert main.startswith("#!/bin/sh\n")
    assert 'dirname -- "$0"' in main
    assert "SCRIPT_DIR/.." in main
    assert ".venv/bin/python" in main
    assert '-m ip_finder "$@"' in main
    assert "exec " in main

    wrapper = _read_launcher(PORTABLE_DIR / "install-browser.sh")
    assert wrapper.startswith("#!/bin/sh\n")
    assert 'dirname -- "$0"' in wrapper
    assert "SCRIPT_DIR/ip-finder.sh" in wrapper
    assert 'install-browser "$@"' in wrapper
    assert "exec " in wrapper
