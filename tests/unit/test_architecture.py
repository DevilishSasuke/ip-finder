from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_import_boundaries_are_respected() -> None:
    executable_name = "lint-imports.exe" if os.name == "nt" else "lint-imports"
    executable = Path(sys.executable).with_name(executable_name)

    completed = subprocess.run(
        [str(executable)],
        cwd=PROJECT_ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    output = f"{completed.stdout}\n{completed.stderr}"
    assert completed.returncode == 0, output
    for expected in (
        "Layers: cli -> services -> domain layers -> contracts KEPT",
        "Core, storage, exporters and reporters are independent KEPT",
        "CLI must not import domain layers directly KEPT",
        "Domain layers depend only on contracts KEPT",
        "Config depends only on contracts KEPT",
        "Ruleset data package has no ip_finder imports KEPT",
    ):
        assert expected in output
    assert "0 broken" in output
