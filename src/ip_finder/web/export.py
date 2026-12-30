"""Validation, serialization and staging helpers for the web export API."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ip_finder.contracts import (
    ExportLayout,
    ExportMode,
    ExportPolicy,
    ExportWarning,
    OverlapStrategy,
    RuleItem,
)
from ip_finder.paths import RuntimePaths
from ip_finder.services.errors import ExportError
from ip_finder.services.export import ExportPreview, ExportResult
from ip_finder.web.errors import (
    CommitRequiresDiffError,
    InvalidExportRequestError,
)

_EXPORT_FIELDS = frozenset(
    {
        "exporter",
        "policy",
        "mode",
        "layout",
        "overlap",
        "proxy_group",
        "include_passive",
        "include_bgp_prefixes",
        "force_shared_cdn",
        "sites",
    }
)
_MAX_EXPORTER_LENGTH = 64
_MAX_SITE_KEY_LENGTH = 255
_MAX_FINGERPRINT_LENGTH = 256


@dataclass(frozen=True, slots=True)
class ExportRequest:
    """Validated export parameters accepted from a web request."""

    exporter: str = "clash"
    mode: ExportMode = ExportMode.ALL
    policy: ExportPolicy = ExportPolicy.PROXY
    layout: ExportLayout = ExportLayout.SPLIT
    overlap: OverlapStrategy = OverlapStrategy.WARN
    include_passive: bool = False
    include_bgp_prefixes: bool = False
    force_shared_cdn: bool = False
    proxy_group: str | None = None
    sites: tuple[str, ...] = ()
    fingerprint: str | None = None

    def service_kwargs(self) -> dict[str, Any]:
        """Return keyword arguments matching ``ExportService`` preview/export."""
        return {
            "exporter": self.exporter,
            "mode": self.mode,
            "policy": self.policy,
            "layout": self.layout,
            "overlap": self.overlap,
            "include_passive": self.include_passive,
            "include_bgp_prefixes": self.include_bgp_prefixes,
            "force_shared_cdn": self.force_shared_cdn,
            "proxy_group": self.proxy_group,
            "sites": self.sites,
        }


def _parse_bool(payload: dict[str, Any], key: str, default: bool) -> bool:
    if key not in payload:
        return default
    value = payload[key]
    if not isinstance(value, bool):
        raise InvalidExportRequestError(f"{key} must be a boolean.")
    return value


def _parse_choice(
    payload: dict[str, Any],
    key: str,
    choices: tuple[str, ...],
    default: str,
) -> str:
    if key not in payload:
        return default
    raw = payload[key]
    if not isinstance(raw, str):
        raise InvalidExportRequestError(f"{key} must be a string.")
    value = raw.strip().lower()
    if value not in choices:
        raise InvalidExportRequestError(f"{key} must be one of: {', '.join(choices)}.")
    return value


def _parse_exporter(payload: dict[str, Any]) -> str:
    if "exporter" not in payload:
        return "clash"
    raw = payload["exporter"]
    if not isinstance(raw, str):
        raise InvalidExportRequestError("exporter must be a string.")
    value = raw.strip().lower()
    if not value or len(value) > _MAX_EXPORTER_LENGTH:
        raise InvalidExportRequestError("exporter must be a non-empty export name.")
    return value


def _parse_proxy_group(payload: dict[str, Any]) -> str | None:
    if "proxy_group" not in payload or payload["proxy_group"] is None:
        return None
    raw = payload["proxy_group"]
    if not isinstance(raw, str):
        raise InvalidExportRequestError("proxy_group must be a string or null.")
    if not raw or raw != raw.strip() or any(char in raw for char in ",\r\n"):
        raise InvalidExportRequestError(
            "proxy_group must be non-empty, trimmed and contain no comma or newline."
        )
    return raw


def _parse_sites(payload: dict[str, Any]) -> tuple[str, ...]:
    if "sites" not in payload:
        return ()
    raw = payload["sites"]
    if not isinstance(raw, list):
        raise InvalidExportRequestError("sites must be a list of site keys.")
    sites: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise InvalidExportRequestError("sites must be a list of strings.")
        value = item.strip().lower()
        if not value or len(value) > _MAX_SITE_KEY_LENGTH or any(char.isspace() for char in value):
            raise InvalidExportRequestError("sites must contain valid site keys.")
        sites.append(value)
    return tuple(sites)


def _parse_fingerprint(payload: dict[str, Any]) -> str:
    if "fingerprint" not in payload:
        raise InvalidExportRequestError("fingerprint is required for export commit.")
    raw = payload["fingerprint"]
    if not isinstance(raw, str) or not raw or len(raw) > _MAX_FINGERPRINT_LENGTH:
        raise InvalidExportRequestError("fingerprint must be a non-empty string.")
    return raw


def parse_export_payload(
    payload: dict[str, Any],
    *,
    require_fingerprint: bool = False,
) -> ExportRequest:
    """Validate export parameters without accepting paths or file names."""
    allowed = _EXPORT_FIELDS | ({"fingerprint"} if require_fingerprint else set())
    if set(payload) - allowed:
        raise InvalidExportRequestError("Request contains unexpected fields.")

    mode = ExportMode(
        _parse_choice(
            payload, "mode", tuple(item.value for item in ExportMode), ExportMode.ALL.value
        )
    )
    policy = ExportPolicy(
        _parse_choice(
            payload,
            "policy",
            tuple(item.value for item in ExportPolicy),
            ExportPolicy.PROXY.value,
        )
    )
    layout = ExportLayout(
        _parse_choice(
            payload,
            "layout",
            tuple(item.value for item in ExportLayout),
            ExportLayout.SPLIT.value,
        )
    )
    overlap = OverlapStrategy(
        _parse_choice(
            payload,
            "overlap",
            tuple(item.value for item in OverlapStrategy),
            OverlapStrategy.WARN.value,
        )
    )
    request = ExportRequest(
        exporter=_parse_exporter(payload),
        mode=mode,
        policy=policy,
        layout=layout,
        overlap=overlap,
        include_passive=_parse_bool(payload, "include_passive", False),
        include_bgp_prefixes=_parse_bool(payload, "include_bgp_prefixes", False),
        force_shared_cdn=_parse_bool(payload, "force_shared_cdn", False),
        proxy_group=_parse_proxy_group(payload),
        sites=_parse_sites(payload),
    )
    if require_fingerprint:
        if request.mode is not ExportMode.DIFF:
            raise CommitRequiresDiffError()
        fingerprint = _parse_fingerprint(payload)
        return ExportRequest(
            exporter=request.exporter,
            mode=request.mode,
            policy=request.policy,
            layout=request.layout,
            overlap=request.overlap,
            include_passive=request.include_passive,
            include_bgp_prefixes=request.include_bgp_prefixes,
            force_shared_cdn=request.force_shared_cdn,
            proxy_group=request.proxy_group,
            sites=request.sites,
            fingerprint=fingerprint,
        )
    return request


def serialize_export_warning(warning: ExportWarning) -> dict[str, Any]:
    return {
        "code": warning.code.value,
        "message": warning.message,
        "severity": warning.severity.value,
        "rule": warning.rule,
    }


def serialize_export_rule(item: RuleItem) -> dict[str, Any]:
    return item.model_dump(mode="json")


def serialize_export_preview(preview: ExportPreview) -> dict[str, Any]:
    """Serialize in-memory export artifacts, warnings and state fingerprint."""
    return {
        "artifacts": [
            {"relative_name": artifact.relative_name, "content": artifact.content}
            for artifact in preview.artifacts
        ],
        "warnings": [serialize_export_warning(warning) for warning in preview.warnings],
        "removed": [serialize_export_rule(item) for item in preview.removed],
        "fingerprint": preview.fingerprint,
    }


def serialize_export_commit(result: ExportResult) -> dict[str, Any]:
    """Serialize the safe outcome of a committed diff export without paths."""
    return {
        "committed": True,
        "exporter": result.exporter,
        "mode": result.mode.value,
        "policies": [
            {
                "policy": exported.policy.value,
                "export_id": str(exported.manifest.export_id),
                "item_count": exported.manifest.item_count,
                "removed_count": exported.manifest.removed_count,
                "artifacts": [artifact.relative_name for artifact in exported.artifacts],
                "removed_artifact": (
                    None
                    if exported.removed_artifact is None
                    else exported.removed_artifact.relative_name
                ),
            }
            for exported in result.policies
        ],
        "warnings": [serialize_export_warning(warning) for warning in result.warnings],
    }


@contextmanager
def export_staging(paths: RuntimePaths) -> Iterator[Path]:
    """Create a server-owned staging directory and always remove it afterwards."""
    parent: Path | None = None
    if paths.is_portable and paths.tmp_dir is not None:
        parent = paths.tmp_dir
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ExportError("Cannot prepare export staging directory") from exc
    try:
        directory = Path(tempfile.mkdtemp(prefix="ip-finder-export-", dir=parent))
    except OSError as exc:
        raise ExportError("Cannot create export staging directory") from exc
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)
