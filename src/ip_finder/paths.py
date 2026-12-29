"""Runtime path resolution and portable-mode environment setup.

This module is a leaf module: it must not import other ``ip_finder`` modules.
"""

from __future__ import annotations

import logging
import os
import stat
import tempfile
import time
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from pathlib import Path

from platformdirs import user_config_path, user_data_path

APP_NAME: str = "ip-finder"
PORTABLE_MARKER: str = ".portable"
STALE_TEMP_MAX_AGE: timedelta = timedelta(hours=24)
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400

logger = logging.getLogger(__name__)


class RuntimeMode(StrEnum):
    """How application data locations are selected."""

    SYSTEM = "system"
    PORTABLE = "portable"


@dataclass(frozen=True, slots=True)
class RuntimePaths:
    """Resolved runtime locations for the current application mode."""

    mode: RuntimeMode
    root: Path | None
    data_dir: Path | None
    db_path: Path
    config_path: Path
    browsers_dir: Path | None
    profiles_dir: Path | None
    tmp_dir: Path | None
    cache_dir: Path | None

    @property
    def is_portable(self) -> bool:
        return self.mode is RuntimeMode.PORTABLE

    def ensure_directories(self) -> None:
        """Create portable data directories; system mode does not create anything."""
        if not self.is_portable:
            return
        for directory in (
            self.data_dir,
            self.browsers_dir,
            self.profiles_dir,
            self.tmp_dir,
            self.cache_dir,
        ):
            if directory is not None:
                directory.mkdir(parents=True, exist_ok=True)


def _system_config_path() -> Path:
    return Path(user_config_path(APP_NAME, appauthor=False)) / "config.toml"


def _system_database_path() -> Path:
    return Path(user_data_path(APP_NAME, appauthor=False)) / "ip-finder.db"


def detect_runtime_paths(
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> RuntimePaths:
    """Detect portable or system mode and resolve all runtime paths.

    Priority: non-empty ``IP_FINDER_HOME``, then a ``.portable`` marker in the
    current working directory, otherwise system mode. The marker is not searched
    in parent directories.
    """
    environ = os.environ if env is None else env
    base_cwd = (Path.cwd() if cwd is None else Path(cwd)).resolve()
    root: Path | None = None
    raw_home = environ.get("IP_FINDER_HOME")
    if raw_home is not None and raw_home.strip():
        candidate = Path(raw_home.strip())
        root = (base_cwd / candidate if not candidate.is_absolute() else candidate).resolve()
    elif (base_cwd / PORTABLE_MARKER).exists():
        root = base_cwd

    if root is not None:
        data_dir = root / "data"
        return RuntimePaths(
            mode=RuntimeMode.PORTABLE,
            root=root,
            data_dir=data_dir,
            db_path=data_dir / "ip-finder.db",
            config_path=data_dir / "config.toml",
            browsers_dir=data_dir / "browsers",
            profiles_dir=data_dir / "profiles",
            tmp_dir=data_dir / "tmp",
            cache_dir=data_dir / "cache",
        )

    return RuntimePaths(
        mode=RuntimeMode.SYSTEM,
        root=None,
        data_dir=None,
        db_path=_system_database_path(),
        config_path=_system_config_path(),
        browsers_dir=None,
        profiles_dir=None,
        tmp_dir=None,
        cache_dir=None,
    )


def default_config_path() -> Path:
    """Return the effective default config path for the current runtime mode."""
    return detect_runtime_paths().config_path


def default_database_path() -> Path:
    """Return the effective default database path for the current runtime mode."""
    return detect_runtime_paths().db_path


def apply_runtime_environment(
    runtime: RuntimePaths | None = None,
    *,
    environ: MutableMapping[str, str] | None = None,
) -> RuntimePaths:
    """Apply portable-mode environment variables and create data directories.

    System mode leaves the environment and ``tempfile.tempdir`` untouched.
    """
    resolved = detect_runtime_paths() if runtime is None else runtime
    if not resolved.is_portable:
        return resolved
    resolved.ensure_directories()
    tmp_dir = resolved.tmp_dir
    browsers_dir = resolved.browsers_dir
    cache_dir = resolved.cache_dir
    if tmp_dir is None or browsers_dir is None or cache_dir is None:
        raise ValueError("Portable runtime paths must define temp, browsers and cache directories")

    target_env: MutableMapping[str, str] = os.environ if environ is None else environ
    target_env["PLAYWRIGHT_BROWSERS_PATH"] = str(browsers_dir)
    for key in ("TMPDIR", "TEMP", "TMP"):
        target_env[key] = str(tmp_dir)
    target_env["XDG_CACHE_HOME"] = str(cache_dir)
    tempfile.tempdir = str(tmp_dir)
    return resolved


def _is_link_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attributes = int(getattr(st, "st_file_attributes", 0))
    reparse_flag = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", _FILE_ATTRIBUTE_REPARSE_POINT))
    return bool(attributes & reparse_flag)


def _cleanup_stale_entry(path: Path, cutoff: float, deleted: list[Path]) -> None:
    try:
        entry_stat = os.lstat(path)
    except OSError as exc:
        logger.debug("Skipping stale temp entry %s: %s", path, exc)
        return
    if _is_link_or_reparse(entry_stat):
        logger.debug("Skipping link or reparse point in portable temp: %s", path)
        return
    if entry_stat.st_mtime >= cutoff:
        return
    if stat.S_ISDIR(entry_stat.st_mode):
        try:
            with os.scandir(path) as entries:
                children = sorted((Path(entry.path) for entry in entries), key=lambda p: p.name)
        except OSError as exc:
            logger.warning("Cannot inspect stale temp directory %s: %s", path, exc)
            return
        for child in children:
            if child.parent != path:
                continue
            _cleanup_stale_entry(child, cutoff, deleted)
        try:
            os.rmdir(path)
        except OSError as exc:
            logger.debug("Keeping stale temp directory %s: %s", path, exc)
            return
        deleted.append(path)
        return
    if stat.S_ISREG(entry_stat.st_mode):
        try:
            os.unlink(path)
        except OSError as exc:
            logger.debug("Keeping stale temp file %s: %s", path, exc)
            return
        deleted.append(path)


def cleanup_stale_temp(
    runtime: RuntimePaths | None = None,
    *,
    max_age: timedelta = STALE_TEMP_MAX_AGE,
    now: float | None = None,
) -> tuple[Path, ...]:
    """Best-effort remove stale entries inside portable ``data/tmp``.

    Only regular files and directories older than ``max_age`` are removed.
    Links and reparse points are skipped without being followed. Errors are
    logged and never prevent application startup.
    """
    resolved = detect_runtime_paths() if runtime is None else runtime
    if not resolved.is_portable or resolved.tmp_dir is None or resolved.data_dir is None:
        return ()
    tmp_dir = resolved.tmp_dir
    if tmp_dir.name != "tmp" or tmp_dir.parent != resolved.data_dir:
        logger.warning("Skipping temp cleanup: unexpected portable temp directory layout")
        return ()
    try:
        root_stat = os.lstat(tmp_dir)
    except OSError as exc:
        logger.debug("Portable temp directory is not available for cleanup: %s", exc)
        return ()
    if _is_link_or_reparse(root_stat):
        logger.warning("Skipping temp cleanup: portable temp directory is a link or reparse point")
        return ()
    if not stat.S_ISDIR(root_stat.st_mode):
        logger.warning("Skipping temp cleanup: portable temp path is not a directory")
        return ()
    try:
        with os.scandir(tmp_dir) as entries:
            children = sorted((Path(entry.path) for entry in entries), key=lambda p: p.name)
    except OSError as exc:
        logger.warning("Cannot scan portable temp directory %s: %s", tmp_dir, exc)
        return ()

    cutoff = (time.time() if now is None else now) - max_age.total_seconds()
    deleted: list[Path] = []
    for child in children:
        if child.parent != tmp_dir:
            continue
        _cleanup_stale_entry(child, cutoff, deleted)
    return tuple(deleted)


def prepare_runtime(runtime: RuntimePaths | None = None) -> RuntimePaths:
    """Create directories, apply portable environment and clean stale temp data."""
    resolved = detect_runtime_paths() if runtime is None else runtime
    apply_runtime_environment(resolved)
    cleanup_stale_temp(resolved)
    return resolved
