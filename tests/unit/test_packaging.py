from __future__ import annotations

import tomllib
from importlib import resources
from pathlib import Path

from ip_finder import __version__
from ip_finder.cli.app import main

PROJECT_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_RULESET_FILES = (
    "public_suffix_list.dat",
    "psl.yaml",
    "trackers.yaml",
    "categories.yaml",
    "collapse.yaml",
    "cdn.yaml",
)

EXPECTED_STATIC_FILES = (
    "index.html",
    "styles.css",
    "app.js",
    "api.js",
    "dom.js",
    "events.js",
    "export-ui.js",
    "tools-ui.js",
)


def test_pyproject_metadata_entrypoint_and_package_resources() -> None:
    data = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]

    assert project["name"] == "ip-finder"
    assert project["version"] == __version__
    assert project["requires-python"] == ">=3.11"
    assert project["scripts"]["ip-finder"] == "ip_finder.cli.app:main"
    assert callable(main)
    web_extra = project["optional-dependencies"]["web"]
    assert any(dep.startswith("fastapi") for dep in web_extra)
    assert any(dep.startswith("uvicorn") for dep in web_extra)
    assert any(dep.startswith("python-multipart") for dep in web_extra)

    wheel_config = data["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel_config["packages"] == ["src/ip_finder"]
    build_targets = data["tool"]["hatch"]["build"]["targets"]
    for target in ("wheel", "sdist"):
        config = build_targets.get(target, {})
        assert "exclude" not in config
        assert "packages" not in config.get("exclude", [])
    assert data["tool"]["hatch"]["build"].get("exclude") is None

    package_root = resources.files("ip_finder")
    assert package_root.joinpath("py.typed").is_file()
    assert callable(main)


def test_package_data_includes_rulesets_psl_snapshot_and_web_static() -> None:
    package_root = resources.files("ip_finder")
    rulesets = package_root.joinpath("rulesets")
    for filename in EXPECTED_RULESET_FILES:
        resource = rulesets.joinpath(filename)
        assert resource.is_file()
        assert resource.read_bytes()

    static = package_root.joinpath("web", "static")
    for filename in EXPECTED_STATIC_FILES:
        resource = static.joinpath(filename)
        assert resource.is_file()
        assert resource.read_bytes()

    static_dir = PROJECT_ROOT / "src" / "ip_finder" / "web" / "static"
    assert sorted(path.name for path in static_dir.iterdir()) == sorted(EXPECTED_STATIC_FILES)
    for path in static_dir.iterdir():
        assert path.suffix in {".html", ".css", ".js"}
        assert path.stat().st_size > 0
