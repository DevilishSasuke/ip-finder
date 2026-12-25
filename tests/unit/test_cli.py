from __future__ import annotations

import subprocess
import sys

from typer.testing import CliRunner

from ip_finder import __version__
from ip_finder.cli.app import app

runner = CliRunner()


def test_help_shows_application_name_and_purpose() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0, result.output
    assert "ip-finder" in result.output
    assert "split-tunnel" in result.output


def test_version_option() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0, result.output
    assert result.output.strip() == f"ip-finder {__version__}"


def test_python_module_entrypoint() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "ip_finder", "--version"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == f"ip-finder {__version__}"
