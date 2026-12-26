"""Database opening helpers that map storage errors to service errors."""

from __future__ import annotations

from pathlib import Path

from ip_finder.services.errors import DatabaseError
from ip_finder.storage import Database, StorageError


def open_database(path: str | Path) -> Database:
    """Open and migrate a SQLite database, translating failures."""
    database = Database(path)
    try:
        database.migrate()
    except StorageError as exc:
        database.close()
        raise DatabaseError(str(exc)) from exc
    return database
