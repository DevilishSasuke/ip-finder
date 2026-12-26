"""Exceptions raised by the SQLite storage layer."""

from __future__ import annotations


class StorageError(Exception):
    """Base error for database connection, migration and persistence failures."""


class MigrationError(StorageError):
    """Raised when a schema migration cannot be applied."""


class SiteNotFoundError(StorageError):
    """Raised when a requested library site does not exist."""


class DuplicateSiteError(StorageError):
    """Raised when adding a site that already exists in the library."""


class DuplicateScanError(StorageError):
    """Raised when storing a scan whose scan_id already exists."""
