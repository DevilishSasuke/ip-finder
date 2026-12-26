"""Deterministic deduplication and ordering helpers for scan warnings."""

from __future__ import annotations

from collections.abc import Iterable

from ip_finder.contracts import ScanWarning, ScanWarningCode, WarningSeverity


def warning_key(
    warning: ScanWarning,
) -> tuple[ScanWarningCode, str, str | None, str | None]:
    return (warning.code, warning.message, warning.host, warning.address)


def merge_warnings(*groups: Iterable[ScanWarning]) -> tuple[ScanWarning, ...]:
    """Deduplicate warnings and return them in stable report order."""
    unique: dict[
        tuple[ScanWarningCode, str, str | None, str | None],
        ScanWarning,
    ] = {}
    for group in groups:
        for warning in group:
            unique.setdefault(warning_key(warning), warning)
    return tuple(
        sorted(
            unique.values(),
            key=lambda warning: (
                warning.host or "",
                warning.code.value,
                warning.address or "",
                warning.message,
                warning.severity.value,
            ),
        )
    )


def make_warning(
    code: ScanWarningCode,
    message: str,
    *,
    host: str | None = None,
    address: str | None = None,
    severity: WarningSeverity = WarningSeverity.WARNING,
) -> ScanWarning:
    return ScanWarning(
        code=code,
        message=message,
        severity=severity,
        host=host,
        address=address,
    )
