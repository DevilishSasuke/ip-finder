from __future__ import annotations

import tomllib
from importlib import resources
from pathlib import Path

from ip_finder import __version__
from ip_finder.cli.app import main

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_pyproject_metadata_entrypoint_and_package_resources() -> None:
    data = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]

    assert project["name"] == "ip-finder"
    assert project["version"] == __version__
    assert project["requires-python"] == ">=3.11"
    assert project["scripts"]["ip-finder"] == "ip_finder.cli.app:main"
    assert callable(main)

    wheel_config = data["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel_config["packages"] == ["src/ip_finder"]

    package_root = resources.files("ip_finder")
    assert package_root.joinpath("py.typed").is_file()
    rulesets = resources.files("ip_finder.rulesets")
    for filename in (
        "public_suffix_list.dat",
        "psl.yaml",
        "trackers.yaml",
        "categories.yaml",
        "collapse.yaml",
        "cdn.yaml",
    ):
        assert rulesets.joinpath(filename).is_file()
