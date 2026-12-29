"""Bounded request-body and streaming multipart upload helpers."""

from __future__ import annotations

import logging
import os
import tempfile
from collections.abc import AsyncIterator, Collection, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from ip_finder.web.errors import PayloadTooLargeError, UploadValidationError

logger = logging.getLogger("ip_finder.web")

MAX_LIBRARY_JSON_BYTES = 1024 * 1024
MAX_SQLITE_RESTORE_BYTES = 64 * 1024 * 1024
MAX_FORM_FIELD_BYTES = 64 * 1024
MAX_PART_HEADERS = 8
MAX_PART_HEADER_BYTES = 4096


def _header_list(headers_or_request: Any, name: str) -> list[str]:
    headers = (
        headers_or_request.headers if hasattr(headers_or_request, "headers") else headers_or_request
    )
    if hasattr(headers, "getlist"):
        return list(headers.getlist(name))
    value = headers.get(name)
    return [] if value is None else [str(value)]


def validate_content_length(headers_or_request: Any, max_bytes: int) -> int | None:
    """Validate Content-Length against a byte limit, if the header is present."""
    values = _header_list(headers_or_request, "content-length")
    if not values:
        return None
    if len(values) != 1:
        raise UploadValidationError("Invalid Content-Length header.")
    raw = values[0].strip()
    if not raw.isdigit():
        raise UploadValidationError("Invalid Content-Length header.")
    length = int(raw)
    if length > max_bytes:
        raise PayloadTooLargeError()
    return length


async def read_limited_body(request: Any, max_bytes: int) -> bytes:
    """Read a request body while enforcing the limit on declared and actual bytes."""
    validate_content_length(request, max_bytes)
    chunks = bytearray()
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError()
        chunks.extend(chunk)
    return bytes(chunks)


@dataclass(frozen=True, slots=True)
class UploadedFile:
    """A server-owned temporary file produced by a single-file upload."""

    field_name: str
    temp_path: Path
    size: int
    content_type: str | None


@dataclass(frozen=True, slots=True)
class SingleFileUpload:
    """Result of a streaming single-file multipart upload."""

    file: UploadedFile
    fields: Mapping[str, str]


def _multipart_boundary(headers_or_request: Any) -> bytes:
    from python_multipart.multipart import parse_options_header

    values = _header_list(headers_or_request, "content-type")
    if len(values) != 1:
        raise UploadValidationError("A multipart/form-data body is required.")
    content_type, options = parse_options_header(values[0])
    if content_type != b"multipart/form-data":
        raise UploadValidationError("A multipart/form-data body is required.")
    boundary = options.get(b"boundary")
    if not boundary or len(boundary) > 256:
        raise UploadValidationError("Multipart boundary is missing or invalid.")
    return boundary


@asynccontextmanager
async def single_file_upload(
    request: Any,
    *,
    allowed_fields: Collection[str],
    max_bytes: int,
    temp_dir: Path | None = None,
) -> AsyncIterator[SingleFileUpload]:
    """Stream exactly one multipart file into a server-generated temporary file.

    The client filename is ignored, unexpected or duplicate fields are
    rejected, and the temporary file is always removed when the context exits.
    """
    from python_multipart.exceptions import MultipartParseError
    from python_multipart.multipart import MultipartParser, parse_options_header

    allowed = frozenset(allowed_fields)
    boundary = _multipart_boundary(request)
    validate_content_length(request, max_bytes)

    target_dir: Path | None = Path(temp_dir) if temp_dir is not None else None
    if target_dir is not None:
        target_dir.mkdir(parents=True, exist_ok=True)
    fd, raw_path = tempfile.mkstemp(
        prefix="ip-finder-upload-",
        suffix=".tmp",
        dir=None if target_dir is None else str(target_dir),
    )
    temp_path = Path(raw_path)
    handle = os.fdopen(fd, "wb")

    headers: dict[bytes, bytes] = {}
    header_field: list[bytes] = []
    header_value: list[bytes] = []
    used_names: set[str] = set()
    fields: dict[str, str] = {}
    field_data = bytearray()
    current_kind: str | None = None
    current_name: str = ""
    file_count = 0
    file_size = 0
    file_field_name = ""
    file_content_type: str | None = None

    def on_part_begin() -> None:
        nonlocal current_kind, current_name
        headers.clear()
        del header_field[:]
        del header_value[:]
        current_kind = None
        current_name = ""

    def on_header_field(data: bytes, start: int, end: int) -> None:
        header_field.append(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        header_value.append(data[start:end])

    def on_header_end() -> None:
        name = b"".join(header_field).lower()
        value = b"".join(header_value).strip(b" \t")
        del header_field[:]
        del header_value[:]
        if not name:
            raise UploadValidationError("Malformed multipart part headers.")
        if name in headers:
            raise UploadValidationError("Duplicate multipart part header.")
        headers[name] = value

    def on_headers_finished() -> None:
        nonlocal current_kind, current_name, file_count, file_field_name, file_content_type
        disposition = headers.get(b"content-disposition")
        if disposition is None:
            raise UploadValidationError("Multipart part is missing Content-Disposition.")
        disposition_type, options = parse_options_header(disposition)
        if disposition_type != b"form-data":
            raise UploadValidationError("Unsupported multipart disposition.")
        raw_name = options.get(b"name")
        if raw_name is None:
            raise UploadValidationError("Multipart part is missing a field name.")
        try:
            part_name = raw_name.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UploadValidationError("Invalid multipart field name.") from exc
        if part_name not in allowed:
            raise UploadValidationError("Unexpected multipart field.")
        if part_name in used_names:
            raise UploadValidationError("Duplicate multipart field.")
        used_names.add(part_name)

        content_type = headers.get(b"content-type")
        part_content_type = None if content_type is None else content_type.decode("latin-1")
        if b"filename" in options:
            file_count += 1
            if file_count > 1:
                raise UploadValidationError("Exactly one file is allowed.")
            current_kind = "file"
            current_name = part_name
            file_field_name = part_name
            file_content_type = part_content_type
        else:
            current_kind = "field"
            current_name = part_name
            field_data.clear()

    def on_part_data(data: bytes, start: int, end: int) -> None:
        nonlocal file_size
        chunk = data[start:end]
        if current_kind == "file":
            handle.write(chunk)
            file_size += len(chunk)
        elif current_kind == "field":
            if len(field_data) + len(chunk) > MAX_FORM_FIELD_BYTES:
                raise PayloadTooLargeError("Form field is too large.")
            field_data.extend(chunk)
        else:
            raise UploadValidationError("Malformed multipart part data.")

    def on_part_end() -> None:
        nonlocal current_kind, current_name
        if current_kind == "field":
            try:
                fields[current_name] = field_data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise UploadValidationError("Form field is not valid UTF-8.") from exc
            field_data.clear()
        elif current_kind != "file":
            raise UploadValidationError("Malformed multipart part.")
        current_kind = None
        current_name = ""

    parser = MultipartParser(
        boundary,
        {
            "on_part_begin": on_part_begin,
            "on_header_field": on_header_field,
            "on_header_value": on_header_value,
            "on_header_end": on_header_end,
            "on_headers_finished": on_headers_finished,
            "on_part_data": on_part_data,
            "on_part_end": on_part_end,
        },
        max_size=max_bytes,
        max_header_count=MAX_PART_HEADERS,
        max_header_size=MAX_PART_HEADER_BYTES,
    )

    try:
        total = 0
        try:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise PayloadTooLargeError()
                parser.write(chunk)
            parser.finalize()
        except MultipartParseError as exc:
            raise UploadValidationError("Malformed multipart upload.") from exc
        if file_count != 1:
            raise UploadValidationError("Exactly one file is required.")
        handle.flush()
        handle.close()
        upload = SingleFileUpload(
            file=UploadedFile(
                field_name=file_field_name,
                temp_path=temp_path,
                size=file_size,
                content_type=file_content_type,
            ),
            fields=MappingProxyType(dict(fields)),
        )
        yield upload
    finally:
        if not handle.closed:
            try:
                handle.close()
            except OSError:
                logger.debug("Could not close temporary upload file", exc_info=True)
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            logger.warning("Could not remove temporary upload file")
