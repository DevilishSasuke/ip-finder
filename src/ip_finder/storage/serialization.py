"""Canonical JSON serialization for stored contract documents."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from ip_finder.storage.errors import StorageError

ModelT = TypeVar("ModelT", bound=BaseModel)

SCHEMA_VERSION_FIELD = "schema_version"


def format_utc(value: datetime) -> str:
    """Format an aware datetime in one stable, sortable UTC representation."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise StorageError("stored timestamps must be timezone-aware")
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def parse_utc(value: str) -> datetime:
    """Parse a timestamp stored by :func:`format_utc`."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise StorageError(f"stored timestamp is invalid: {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise StorageError(f"stored timestamp is not timezone-aware: {value!r}")
    return parsed.astimezone(UTC)


def canonical_json(model: BaseModel) -> str:
    """Serialize a contract model deterministically for storage."""
    data = model.model_dump(mode="json")
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def parse_model(model_type: type[ModelT], text: str) -> ModelT:
    """Validate a stored JSON document back into its contract model."""
    try:
        return model_type.model_validate_json(text)
    except ValidationError as exc:
        raise StorageError(f"stored {model_type.__name__} document is invalid: {exc}") from exc


def schema_version_of(model: BaseModel) -> int:
    """Return the model's schema_version (1 for models without the field)."""
    value = getattr(model, SCHEMA_VERSION_FIELD, 1)
    if not isinstance(value, int):
        raise StorageError("model schema_version must be an integer")
    return value
