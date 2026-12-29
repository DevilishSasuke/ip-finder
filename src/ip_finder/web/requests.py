"""Small bounded JSON body helpers for mutating web routes."""

from __future__ import annotations

import json
from typing import Any

from ip_finder.web.errors import InvalidJsonError
from ip_finder.web.uploads import read_limited_body

MAX_JSON_BODY_BYTES = 1024 * 1024


async def read_json_object(
    request: Any,
    *,
    max_bytes: int = MAX_JSON_BODY_BYTES,
) -> dict[str, Any]:
    """Read a bounded JSON object body, rejecting malformed or oversized input."""
    body = await read_limited_body(request, max_bytes)
    if not body:
        raise InvalidJsonError()
    try:
        decoded = body.decode("utf-8")
        payload = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidJsonError() from exc
    if not isinstance(payload, dict):
        raise InvalidJsonError()
    return payload
