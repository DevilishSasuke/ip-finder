"""Contracts for portable library site lists."""

from __future__ import annotations

from pydantic import Field, model_validator

from ip_finder.contracts.base import SCHEMA_VERSION, ContractModel
from ip_finder.contracts.enums import SitePolicy
from ip_finder.contracts.validators import SiteUrl


class LibrarySiteRecord(ContractModel):
    """One portable library entry: a sanitized URL and its routing policy."""

    url: SiteUrl
    policy: SitePolicy = SitePolicy.PROXY


class LibraryExport(ContractModel):
    """Versioned, human-readable transfer document for library sites only."""

    schema_version: int = Field(default=SCHEMA_VERSION, ge=1, le=SCHEMA_VERSION)
    sites: tuple[LibrarySiteRecord, ...] = ()

    @model_validator(mode="after")
    def _check_unique_urls(self) -> LibraryExport:
        urls = [site.url for site in self.sites]
        if len(set(urls)) != len(urls):
            raise ValueError("library export must not contain duplicate URLs")
        return self
