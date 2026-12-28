"""Format renderers for validated export bundles."""

from __future__ import annotations

from ip_finder.exporters.clash import ClashExporter
from ip_finder.exporters.keenetic import KeeneticBatExporter
from ip_finder.exporters.plain import PlainExporter
from ip_finder.exporters.protocol import (
    Exporter,
    ExporterError,
    ExportRenderResult,
    UnknownExporterError,
    UnsupportedLayoutError,
)

_EXPORTERS: dict[str, Exporter] = {
    exporter.name: exporter
    for exporter in (ClashExporter(), KeeneticBatExporter(), PlainExporter())
}


def get_exporter(name: str) -> Exporter:
    """Return a registered exporter by its stable identifier."""
    try:
        return _EXPORTERS[name]
    except KeyError as exc:
        available = ", ".join(sorted(_EXPORTERS))
        raise UnknownExporterError(
            f"Unknown export format {name!r}; available formats: {available}"
        ) from exc


def list_exporter_names() -> tuple[str, ...]:
    """Return known exporter identifiers in deterministic order."""
    return tuple(sorted(_EXPORTERS))


__all__ = [
    "ClashExporter",
    "ExportRenderResult",
    "Exporter",
    "ExporterError",
    "KeeneticBatExporter",
    "PlainExporter",
    "UnknownExporterError",
    "UnsupportedLayoutError",
    "get_exporter",
    "list_exporter_names",
]
