"""Atomic file replacement helpers shared by later export/report stages."""

from __future__ import annotations

import contextlib
import os
import tempfile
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
