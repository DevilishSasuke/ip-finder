"""Service-layer exceptions with user-facing messages."""

from __future__ import annotations


class ServiceError(Exception):
    """Base error for application service scenarios."""


class DatabaseError(ServiceError):
    """Raised when the SQLite database is unavailable or an operation fails."""


class RulesetFailure(ServiceError):
    """Raised when bundled or overlay rulesets cannot be loaded."""


class LibraryError(ServiceError):
    """Base error for library site operations."""


class InvalidSiteError(LibraryError):
    """Raised when a site URL or site key is invalid."""


class SiteAlreadyExistsError(LibraryError):
    """Raised when adding a site that is already in the library."""


class SiteDoesNotExistError(LibraryError):
    """Raised when a referenced site is missing from the library."""


class LibraryTransferError(LibraryError):
    """Raised when a portable library export or import cannot be completed."""


class BackupError(ServiceError):
    """Raised when a SQLite backup or restore cannot be completed safely."""


class BrowserInstallError(ServiceError):
    """Raised when the Playwright browser installer cannot be started."""


class ScanError(ServiceError):
    """Raised when a browser capture or enrichment scan fails."""


class RefreshError(ServiceError):
    """Raised when a refresh request is malformed."""


class ExportError(ServiceError):
    """Raised when an export scenario cannot be completed."""


class ExportValidationError(ExportError):
    """Raised when export arguments or policy combinations are invalid."""


class ReportError(ServiceError):
    """Raised when a report cannot be selected, rendered or written."""


class ReportValidationError(ReportError):
    """Raised when report selection arguments are malformed."""


class BenchmarkLoadError(ServiceError):
    """Raised when a benchmark specification file is missing or invalid."""


class BenchmarkOutputError(ServiceError):
    """Raised when benchmark HTML or summary artifacts cannot be written."""
