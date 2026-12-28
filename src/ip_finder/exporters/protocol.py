"""Exporter protocol, registry and shared result models."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from ip_finder.contracts import ExportArtifact, ExportBundle, ExportWarning


class ExporterError(Exception):
    """Base error raised by a format renderer."""


class UnknownExporterError(ExporterError):
    """Raised when an exporter name is not registered."""


class UnsupportedLayoutError(ExporterError):
    """Raised when an exporter cannot render the requested layout."""


@dataclass(frozen=True, slots=True)
class ExportRenderResult:
    """In-memory artifacts and format-specific warnings returned by an exporter."""

    artifacts: tuple[ExportArtifact, ...]
    warnings: tuple[ExportWarning, ...] = ()


@runtime_checkable
class Exporter(Protocol):
    """Render one validated ExportBundle without touching storage or the network."""

    name: str
    supports_combined: bool

    def render(
        self,
        bundle: ExportBundle,
        *,
        proxy_group: str = "PROXY",
    ) -> ExportRenderResult:
        """Return relative artifacts and warnings for ``bundle``."""
