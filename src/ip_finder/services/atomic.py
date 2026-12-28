"""Atomic file replacement helpers shared by later export/report stages."""

from __future__ import annotations

import contextlib
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path


class AtomicWriteError(Exception):
    """Raised when an atomic file write cannot be completed."""


def atomic_write_bytes(
    path: str | Path,
    data: bytes,
    *,
    create_parents: bool = True,
) -> Path:
    """Write bytes via a temp file in the target directory and os.replace."""
    target = Path(path)
    try:
        if create_parents:
            target.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=target.parent,
        )
    except OSError as exc:
        raise AtomicWriteError(f"Cannot create temporary file for {target}: {exc}") from exc
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
    except BaseException as exc:
        with contextlib.suppress(OSError):
            temp_path.unlink(missing_ok=True)
        if isinstance(exc, OSError):
            raise AtomicWriteError(f"Cannot atomically write {target}: {exc}") from exc
        raise
    return target


def atomic_write_text(
    path: str | Path,
    text: str,
    *,
    encoding: str = "utf-8",
    create_parents: bool = True,
) -> Path:
    """Write text atomically using UTF-8 (or an explicit encoding)."""
    return atomic_write_bytes(
        path,
        text.encode(encoding),
        create_parents=create_parents,
    )


def atomic_write_many(
    files: Mapping[str | Path, bytes],
    *,
    create_parents: bool = True,
) -> tuple[Path, ...]:
    """Stage every file as a sibling temp, then replace all targets together.

    No target is touched when staging fails. If replacement fails midway, targets
    already replaced in this call are restored to their previous bytes.
    """
    staged: list[tuple[Path, Path, bytes]] = []
    written_paths: list[Path] = []
    originals: dict[Path, bytes | None] = {}
    replaced: list[Path] = []
    try:
        seen: set[Path] = set()
        for raw_path, data in files.items():
            target = Path(raw_path)
            if target in seen:
                raise AtomicWriteError(f"Duplicate target path in atomic write: {target}")
            seen.add(target)
            if create_parents:
                target.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{target.name}.",
                suffix=".tmp",
                dir=target.parent,
            )
            temp_path = Path(temp_name)
            staged.append((target, temp_path, data))
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            written_paths.append(target)
        for target, _, _ in staged:
            originals[target] = target.read_bytes() if target.is_file() else None
        for target, temp_path, _ in staged:
            os.replace(temp_path, target)
            replaced.append(target)
    except BaseException as exc:
        for _, temp_path, _ in staged:
            with contextlib.suppress(OSError):
                temp_path.unlink(missing_ok=True)
        for target in reversed(replaced):
            original = originals.get(target)
            with contextlib.suppress(OSError):
                if original is None:
                    target.unlink(missing_ok=True)
                else:
                    target.write_bytes(original)
        if isinstance(exc, (OSError, AtomicWriteError)):
            if isinstance(exc, AtomicWriteError):
                raise
            raise AtomicWriteError(f"Cannot atomically write export artifacts: {exc}") from exc
        raise
    return tuple(written_paths)
