"""Server-owned temporary files and serializers for the secondary tools API."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ip_finder.config import AppConfig
from ip_finder.paths import RuntimePaths
from ip_finder.services.backup import backup_database
from ip_finder.services.errors import BackupError, LibraryTransferError
from ip_finder.services.portability import LibraryImportReport, export_library
from ip_finder.web.errors import InvalidRestoreRequestError, ToolStorageError

LIBRARY_EXPORT_FILENAME = "ip-finder-library.json"
DATABASE_BACKUP_FILENAME = "ip-finder-backup.sqlite"


@contextmanager
def _server_temp_dir(paths: RuntimePaths, *, prefix: str) -> Iterator[Path]:
    parent: Path | None = None
    if paths.is_portable and paths.tmp_dir is not None:
        parent = paths.tmp_dir
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ToolStorageError() from exc
    try:
        directory = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    except OSError as exc:
        raise ToolStorageError() from exc
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def upload_temp_dir(paths: RuntimePaths) -> Path | None:
    """Return the portable temp directory, or None for the system temp dir."""
    if paths.is_portable and paths.tmp_dir is not None:
        return paths.tmp_dir
    return None


def build_library_export(
    paths: RuntimePaths,
    db_path: Path,
    config: AppConfig,
) -> bytes:
    """Export the library into a temporary file and return its bytes."""
    with _server_temp_dir(paths, prefix="ip-finder-library-") as directory:
        target = directory / LIBRARY_EXPORT_FILENAME
        export_library(db_path, target, config=config)
        try:
            return target.read_bytes()
        except OSError as exc:
            raise LibraryTransferError("Cannot read library export") from exc


def build_database_backup(paths: RuntimePaths, db_path: Path) -> bytes:
    """Create a SQLite backup in a temporary file and return its bytes."""
    with _server_temp_dir(paths, prefix="ip-finder-backup-") as directory:
        target = directory / DATABASE_BACKUP_FILENAME
        backup_database(db_path, target)
        try:
            return target.read_bytes()
        except OSError as exc:
            raise BackupError("Cannot read database backup") from exc


def require_restore_confirmation(fields: Mapping[str, str]) -> None:
    """Require an explicit ``force=true`` multipart field for restore."""
    raw = fields.get("force", "")
    if raw.strip().lower() != "true":
        raise InvalidRestoreRequestError()


def serialize_library_import_report(report: LibraryImportReport) -> dict[str, Any]:
    """Serialize the safe outcome of a library JSON import."""
    return {
        "added": list(report.added),
        "already_present": list(report.already_present),
        "policy_mismatches": [
            {
                "site_key": mismatch.site_key,
                "existing": mismatch.existing.value,
                "incoming": mismatch.incoming.value,
            }
            for mismatch in report.policy_mismatches
        ],
    }


def _optional_path(value: Path | None) -> str | None:
    return None if value is None else str(value)


def serialize_config(
    config: AppConfig,
    paths: RuntimePaths,
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Serialize allowed configuration fields without any proxy credentials."""
    resolved_db_path = paths.db_path if db_path is None else db_path
    return {
        "schema_version": config.schema_version,
        "mode": paths.mode.value,
        "paths": {
            "root": _optional_path(paths.root),
            "data_dir": _optional_path(paths.data_dir),
            "db_path": str(resolved_db_path),
            "config_path": str(paths.config_path),
            "browsers_dir": _optional_path(paths.browsers_dir),
            "profiles_dir": _optional_path(paths.profiles_dir),
            "tmp_dir": _optional_path(paths.tmp_dir),
            "cache_dir": _optional_path(paths.cache_dir),
        },
        "proxy_configured": config.proxy is not None,
        "rulesets_dir": _optional_path(config.rulesets_dir),
        "capture": config.capture.model_dump(mode="json"),
        "dns": {
            "doh_endpoints": [
                {
                    "name": endpoint.name,
                    "url": endpoint.url,
                    "format": endpoint.format,
                }
                for endpoint in config.dns.doh_endpoints
            ],
            "system_fallback": config.dns.system_fallback,
            "timeout_s": config.dns.timeout_s,
        },
        "asn": {
            "success_ttl_days": config.asn.success_ttl_days,
            "error_ttl_hours": config.asn.error_ttl_hours,
            "timeout_s": config.asn.timeout_s,
            "ripestat_url": config.asn.ripestat_url,
        },
        "export": config.export.model_dump(mode="json"),
    }
