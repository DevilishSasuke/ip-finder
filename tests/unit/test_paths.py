from __future__ import annotations

import os
import subprocess
import tempfile
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ip_finder import config as config_module
from ip_finder.cli.app import app
from ip_finder.paths import (
    RuntimeMode,
    RuntimePaths,
    apply_runtime_environment,
    cleanup_stale_temp,
    detect_runtime_paths,
    prepare_runtime,
)
from ip_finder.services.library import default_database_path


def _protect_runtime_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", tempfile.tempdir)
    for key in ("PLAYWRIGHT_BROWSERS_PATH", "TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME"):
        if key in os.environ:
            monkeypatch.setenv(key, os.environ[key])
        else:
            monkeypatch.delenv(key, raising=False)


def _make_directory_link(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except OSError:
        if os.name != "nt":
            raise
    completed = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr or completed.stdout)


def test_env_takes_priority_over_marker_and_relative_home_resolves_from_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / ".portable").write_text("", encoding="utf-8")
    env_root = tmp_path / "env-root"
    monkeypatch.chdir(project)
    monkeypatch.setenv("IP_FINDER_HOME", str(env_root))

    runtime = detect_runtime_paths()

    assert runtime.mode is RuntimeMode.PORTABLE
    assert runtime.root == env_root.resolve()
    assert runtime.data_dir == env_root.resolve() / "data"
    assert runtime.db_path == env_root.resolve() / "data" / "ip-finder.db"
    assert runtime.config_path == env_root.resolve() / "data" / "config.toml"
    assert runtime.browsers_dir == env_root.resolve() / "data" / "browsers"
    assert runtime.profiles_dir == env_root.resolve() / "data" / "profiles"
    assert runtime.tmp_dir == env_root.resolve() / "data" / "tmp"
    assert runtime.cache_dir == env_root.resolve() / "data" / "cache"

    monkeypatch.setenv("IP_FINDER_HOME", "relative-root")
    relative = detect_runtime_paths()
    assert relative.root == (project / "relative-root").resolve()

    monkeypatch.setenv("IP_FINDER_HOME", "   ")
    fallback = detect_runtime_paths()
    assert fallback.root == project.resolve()


def test_marker_only_in_current_directory_and_system_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parent = tmp_path / "parent"
    child = parent / "child"
    child.mkdir(parents=True)
    (parent / ".portable").write_text("", encoding="utf-8")
    monkeypatch.delenv("IP_FINDER_HOME", raising=False)
    monkeypatch.chdir(child)

    system = detect_runtime_paths()
    assert system.mode is RuntimeMode.SYSTEM
    assert system.root is None
    assert system.data_dir is None
    assert system.browsers_dir is None
    assert system.profiles_dir is None
    assert system.tmp_dir is None
    assert system.cache_dir is None
    assert system.config_path == config_module.default_config_path()
    assert system.db_path == default_database_path()
    assert system.config_path.name == "config.toml"
    assert system.db_path.name == "ip-finder.db"

    (child / ".portable").write_text("", encoding="utf-8")
    portable = detect_runtime_paths()
    assert portable.mode is RuntimeMode.PORTABLE
    assert portable.root == child.resolve()
    assert portable.data_dir == child.resolve() / "data"


def test_default_config_and_database_paths_delegate_to_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "portable-root"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("IP_FINDER_HOME", str(root))

    assert config_module.default_config_path() == root / "data" / "config.toml"
    assert default_database_path() == root / "data" / "ip-finder.db"


def test_ensure_directories_creates_portable_layout_only(tmp_path: Path) -> None:
    portable = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable")},
        cwd=tmp_path,
    )
    portable.ensure_directories()
    data_dir = tmp_path / "portable" / "data"
    assert data_dir.is_dir()
    for name in ("browsers", "profiles", "tmp", "cache"):
        assert (data_dir / name).is_dir()

    system_cwd = tmp_path / "system-cwd"
    system_cwd.mkdir()
    system = detect_runtime_paths(env={}, cwd=system_cwd)
    system.ensure_directories()
    assert list(system_cwd.iterdir()) == []


def test_apply_runtime_environment_redirects_portable_locations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", tempfile.tempdir)
    root = tmp_path / "portable"
    runtime = detect_runtime_paths(env={"IP_FINDER_HOME": str(root)}, cwd=tmp_path)
    env: dict[str, str] = {"KEEP": "1", "TEMP": "old"}

    result = apply_runtime_environment(runtime, environ=env)

    assert result == runtime
    data_dir = root / "data"
    assert env["PLAYWRIGHT_BROWSERS_PATH"] == str(data_dir / "browsers")
    for key in ("TMPDIR", "TEMP", "TMP"):
        assert env[key] == str(data_dir / "tmp")
    assert env["XDG_CACHE_HOME"] == str(data_dir / "cache")
    assert env["KEEP"] == "1"
    assert tempfile.tempdir == str(data_dir / "tmp")
    assert (data_dir / "browsers").is_dir()
    assert (data_dir / "profiles").is_dir()
    assert (data_dir / "tmp").is_dir()
    assert (data_dir / "cache").is_dir()

    with tempfile.TemporaryDirectory(prefix="ip-finder-profile-") as profile:
        assert Path(profile).parent == data_dir / "tmp"


def test_apply_runtime_environment_does_not_override_system_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", "keep-tempdir")
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", "keep-browsers")
    for key in ("TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME"):
        monkeypatch.setenv(key, f"keep-{key}")
    runtime = detect_runtime_paths(env={}, cwd=tmp_path)

    result = apply_runtime_environment(runtime)

    assert result == runtime
    assert os.environ["PLAYWRIGHT_BROWSERS_PATH"] == "keep-browsers"
    for key in ("TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME"):
        assert os.environ[key] == f"keep-{key}"
    assert tempfile.tempdir == "keep-tempdir"


def test_cleanup_stale_temp_removes_only_old_entries_inside_tmp(tmp_path: Path) -> None:
    root = tmp_path / "portable"
    runtime = detect_runtime_paths(env={"IP_FINDER_HOME": str(root)}, cwd=tmp_path)
    runtime.ensure_directories()
    assert runtime.tmp_dir is not None
    assert runtime.data_dir is not None
    tmp_dir = runtime.tmp_dir
    data_dir = runtime.data_dir
    now = 1_800_000_000.0
    old = now - 25 * 3600
    fresh = now - 3600

    old_file = tmp_dir / "old.tmp"
    old_file.write_text("old", encoding="utf-8")
    fresh_file = tmp_dir / "fresh.tmp"
    fresh_file.write_text("fresh", encoding="utf-8")
    old_dir = tmp_dir / "old-dir"
    old_dir.mkdir()
    nested_old = old_dir / "nested.txt"
    nested_old.write_text("nested", encoding="utf-8")
    old_mixed_dir = tmp_dir / "old-mixed"
    old_mixed_dir.mkdir()
    mixed_old = old_mixed_dir / "old.txt"
    mixed_old.write_text("old", encoding="utf-8")
    mixed_fresh = old_mixed_dir / "fresh.txt"
    mixed_fresh.write_text("fresh", encoding="utf-8")
    fresh_dir = tmp_dir / "fresh-dir"
    fresh_dir.mkdir()
    fresh_dir_child = fresh_dir / "child.txt"
    fresh_dir_child.write_text("child", encoding="utf-8")

    protected = (
        data_dir / "ip-finder.db",
        data_dir / "config.toml",
        data_dir / "browsers" / "browser.bin",
        data_dir / "profiles" / "profile.bin",
    )
    for path in protected:
        path.write_text("protected", encoding="utf-8")

    for path in (old_file, nested_old, mixed_old):
        os.utime(path, (old, old))
    for path in (fresh_file, mixed_fresh, fresh_dir_child):
        os.utime(path, (fresh, fresh))
    for path in (old_dir, old_mixed_dir):
        os.utime(path, (old, old))
    os.utime(fresh_dir, (fresh, fresh))
    for path in protected:
        os.utime(path, (old, old))

    deleted = cleanup_stale_temp(runtime, now=now)

    assert not old_file.exists()
    assert not old_dir.exists()
    assert not mixed_old.exists()
    assert old_file in deleted
    assert old_dir in deleted
    assert nested_old in deleted
    assert mixed_old in deleted
    assert fresh_file.exists()
    assert mixed_fresh.exists()
    assert old_mixed_dir.exists()
    assert fresh_dir.exists()
    assert fresh_dir_child.exists()
    for path in protected:
        assert path.exists()
    assert cleanup_stale_temp(detect_runtime_paths(env={}, cwd=tmp_path), now=now) == ()


def test_cleanup_stale_temp_does_not_follow_links_or_reparse_points(tmp_path: Path) -> None:
    root = tmp_path / "portable"
    runtime = detect_runtime_paths(env={"IP_FINDER_HOME": str(root)}, cwd=tmp_path)
    runtime.ensure_directories()
    assert runtime.tmp_dir is not None
    now = 1_800_000_000.0
    old = now - 25 * 3600
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_file = outside / "old.txt"
    outside_file.write_text("outside", encoding="utf-8")
    os.utime(outside_file, (old, old))
    os.utime(outside, (old, old))

    link = runtime.tmp_dir / "link-outside"
    _make_directory_link(link, outside)

    deleted = cleanup_stale_temp(runtime, now=now)

    assert deleted == ()
    assert link.exists()
    assert outside_file.exists()

    linked_root = tmp_path / "linked-root"
    linked_data = linked_root / "data"
    linked_data.mkdir(parents=True)
    linked_tmp = linked_data / "tmp"
    _make_directory_link(linked_tmp, outside)
    linked_runtime = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(linked_root)},
        cwd=tmp_path,
    )

    assert cleanup_stale_temp(linked_runtime, now=now) == ()
    assert outside_file.exists()


def test_cleanup_stale_temp_logs_errors_and_keeps_running(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "portable"
    runtime = detect_runtime_paths(env={"IP_FINDER_HOME": str(root)}, cwd=tmp_path)
    runtime.ensure_directories()
    assert runtime.tmp_dir is not None
    now = time.time()
    old = now - 25 * 3600
    blocked = runtime.tmp_dir / "blocked.tmp"
    removable = runtime.tmp_dir / "removable.tmp"
    blocked.write_text("blocked", encoding="utf-8")
    removable.write_text("removable", encoding="utf-8")
    os.utime(blocked, (old, old))
    os.utime(removable, (old, old))
    original_unlink = os.unlink

    def flaky_unlink(path: str | os.PathLike[str]) -> None:
        if Path(path).name == "blocked.tmp":
            raise PermissionError("file is busy")
        original_unlink(path)

    monkeypatch.setattr(os, "unlink", flaky_unlink)

    deleted = cleanup_stale_temp(runtime, now=now)

    assert removable in deleted
    assert blocked not in deleted
    assert not removable.exists()
    assert blocked.exists()


def test_cli_prepares_portable_runtime_before_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("IP_FINDER_HOME", raising=False)
    (tmp_path / ".portable").write_text("", encoding="utf-8")
    monkeypatch.setattr(tempfile, "tempdir", tempfile.tempdir)
    for key in ("PLAYWRIGHT_BROWSERS_PATH", "TMPDIR", "TEMP", "TMP", "XDG_CACHE_HOME"):
        monkeypatch.delenv(key, raising=False)
    runner = CliRunner()

    result = runner.invoke(app, ["list"])

    assert result.exit_code == 0, result.output
    data_dir = tmp_path / "data"
    for name in ("browsers", "profiles", "tmp", "cache"):
        assert (data_dir / name).is_dir()
    assert (data_dir / "ip-finder.db").is_file()
    assert os.environ["PLAYWRIGHT_BROWSERS_PATH"] == str(data_dir / "browsers")
    for key in ("TMPDIR", "TEMP", "TMP"):
        assert os.environ[key] == str(data_dir / "tmp")
    assert os.environ["XDG_CACHE_HOME"] == str(data_dir / "cache")
    assert tempfile.tempdir == str(data_dir / "tmp")

    (data_dir / "ip-finder.db").unlink()
    explicit_db = tmp_path / "explicit.db"
    explicit = runner.invoke(app, ["--db", str(explicit_db), "list"])
    assert explicit.exit_code == 0, explicit.output
    assert explicit_db.is_file()
    assert not (data_dir / "ip-finder.db").exists()


def test_prepare_runtime_cleans_stale_temp_at_startup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _protect_runtime_environment(monkeypatch)
    root = tmp_path / "portable"
    runtime = detect_runtime_paths(env={"IP_FINDER_HOME": str(root)}, cwd=tmp_path)
    runtime.ensure_directories()
    assert runtime.tmp_dir is not None
    stale = runtime.tmp_dir / "ip-finder-profile-old"
    stale.mkdir()
    old = time.time() - 25 * 3600
    os.utime(stale, (old, old))

    prepared = prepare_runtime(runtime)

    assert prepared == runtime
    assert not stale.exists()
    assert runtime.tmp_dir.is_dir()


def test_system_runtime_paths_cleanup_is_noop(tmp_path: Path) -> None:
    system = detect_runtime_paths(env={}, cwd=tmp_path)
    assert isinstance(system, RuntimePaths)
    assert cleanup_stale_temp(system) == ()
