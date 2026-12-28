"""Tests for shared contract base behavior and serialization."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from ip_finder.contracts import (
    SCHEMA_VERSION,
    ContractModel,
    ExportBundle,
    UtcDatetime,
)
from tests.unit.factories import FIXED_GENERATED, make_bundle, make_scan_result


class TimestampModel(ContractModel):
    at: UtcDatetime


def test_schema_version_is_policy_aware_release() -> None:
    assert SCHEMA_VERSION == 2


def test_naive_datetime_is_rejected() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        TimestampModel(at=datetime(2026, 1, 2, 3, 4, 5))


def test_offset_datetime_is_normalized_to_utc() -> None:
    source = datetime(2026, 1, 2, 6, 4, 5, tzinfo=timezone(timedelta(hours=3)))

    model = TimestampModel(at=source)

    assert model.at == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert model.at.utcoffset() == timedelta(0)


def test_models_are_frozen_and_forbid_extra_fields() -> None:
    model = TimestampModel(at=datetime(2026, 1, 2, tzinfo=UTC))

    with pytest.raises(ValidationError, match="frozen"):
        model.at = datetime(2026, 1, 3, tzinfo=UTC)

    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        TimestampModel.model_validate({"at": datetime(2026, 1, 2, tzinfo=UTC), "unexpected": True})


def test_utc_timestamps_serialize_in_iso8601_with_z_suffix() -> None:
    bundle = make_bundle(generated_at=FIXED_GENERATED)

    payload = json.loads(bundle.model_dump_json())

    assert payload["generated_at"] == "2026-01-02T03:04:11Z"
    restored = ExportBundle.model_validate_json(bundle.model_dump_json())
    assert restored == bundle


def test_scan_result_round_trips_through_json() -> None:
    result = make_scan_result()

    dumped = result.model_dump(mode="json")
    restored = type(result).model_validate_json(result.model_dump_json())

    assert dumped["schema_version"] == SCHEMA_VERSION
    assert restored == result
    assert restored.started_at.tzinfo is not None
