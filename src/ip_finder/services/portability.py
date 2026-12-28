"""Portable JSON export and import of library sites (URL + policy)."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from ip_finder.config import AppConfig
from ip_finder.contracts import (
    LibraryExport,
    LibrarySiteRecord,
    RulesBundle,
    SitePolicy,
)
from ip_finder.core import HostCollapser
from ip_finder.services.atomic import AtomicWriteError, atomic_write_text
from ip_finder.services.database import open_database
from ip_finder.services.errors import (
    DatabaseError,
    LibraryTransferError,
)
from ip_finder.services.library import (
    LibraryService,
    collapser_context,
    normalize_site_target,
)
from ip_finder.storage import SiteRepository, StorageError


@dataclass(frozen=True, slots=True)
class PolicyMismatch:
    """An imported site whose existing library policy was not overwritten."""

    site_key: str
    existing: SitePolicy
    incoming: SitePolicy


@dataclass(frozen=True, slots=True)
class LibraryImportReport:
    """Outcome of importing a portable site list."""

    added: tuple[str, ...]
    already_present: tuple[str, ...]
    policy_mismatches: tuple[PolicyMismatch, ...]


def export_library(
    db_path: str | Path,
    destination: str | Path,
    *,
    config: AppConfig | None = None,
    rules: RulesBundle | None = None,
) -> Path:
    """Write a deterministic, versioned JSON list of library sites and policies."""
    resolved_config = AppConfig() if config is None else config
    with LibraryService(db_path, config=resolved_config, rules=rules) as service:
        summaries = service.list_sites()
    records = tuple(
        LibrarySiteRecord(url=summary.site.url, policy=summary.site.policy)
        for summary in sorted(summaries, key=lambda item: item.site.site_key)
    )
    document = LibraryExport(sites=records)
    payload = json.dumps(
        document.model_dump(mode="json"),
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    try:
        return atomic_write_text(destination, f"{payload}\n")
    except AtomicWriteError as exc:
        raise LibraryTransferError(str(exc)) from exc


def import_library(
    db_path: str | Path,
    source: str | Path,
    *,
    config: AppConfig | None = None,
    rules: RulesBundle | None = None,
    collapser: HostCollapser | None = None,
    now: Callable[[], datetime] | None = None,
) -> LibraryImportReport:
    """Validate and atomically import sites without overwriting existing policies."""
    source_path = Path(source)
    try:
        raw = source_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise LibraryTransferError(f"Cannot read library file {source_path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise LibraryTransferError(f"Library file {source_path} is not valid UTF-8: {exc}") from exc
    try:
        document = LibraryExport.model_validate_json(raw)
    except ValidationError as exc:
        raise LibraryTransferError(f"Invalid library file {source_path}: {exc}") from exc

    resolved_config = AppConfig() if config is None else config
    desired: dict[str, tuple[str, SitePolicy]] = {}
    with collapser_context(
        config=resolved_config,
        rules=rules,
        collapser=collapser,
    ) as active_collapser:
        for record in document.sites:
            site_key, normalized_url = normalize_site_target(record.url, active_collapser)
            previous = desired.get(site_key)
            if previous is not None:
                if previous[1] != record.policy:
                    raise LibraryTransferError(
                        f"Conflicting policies for site {site_key} in {source_path}"
                    )
                continue
            desired[site_key] = (normalized_url, record.policy)

    timestamp = datetime.now(UTC) if now is None else now()
    database = open_database(db_path)
    added: list[str] = []
    already_present: list[str] = []
    mismatches: list[PolicyMismatch] = []
    try:
        repository = SiteRepository(database)
        try:
            with database.transaction():
                existing = {site.site_key: site for site in repository.list_sites()}
                for site_key in sorted(desired):
                    normalized_url, policy = desired[site_key]
                    current = existing.get(site_key)
                    if current is None:
                        repository.add(
                            site_key,
                            normalized_url,
                            policy=policy,
                            now=timestamp,
                        )
                        added.append(site_key)
                    elif current.policy != policy:
                        mismatches.append(
                            PolicyMismatch(
                                site_key=site_key,
                                existing=current.policy,
                                incoming=policy,
                            )
                        )
                    else:
                        already_present.append(site_key)
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc
    finally:
        try:
            database.close()
        except StorageError as exc:
            raise DatabaseError(str(exc)) from exc
    return LibraryImportReport(
        added=tuple(added),
        already_present=tuple(already_present),
        policy_mismatches=tuple(mismatches),
    )
