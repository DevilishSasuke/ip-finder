"""FastAPI application factory for the local ip-finder web interface."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from ip_finder import __version__
from ip_finder.contracts import ScanMode
from ip_finder.services.backup import restore_database
from ip_finder.services.export import ExportService
from ip_finder.services.library import LibraryService
from ip_finder.services.portability import import_library
from ip_finder.services.report import ReportService
from ip_finder.web.benchmark import (
    BENCHMARK_SUMMARY_FILENAME,
    benchmark_spec_path,
    inspect_benchmark_spec,
    make_benchmark_runner,
    serialize_benchmark_result,
)
from ip_finder.web.context import WebContext, default_web_context
from ip_finder.web.csp import report_html_response
from ip_finder.web.errors import (
    BenchmarkResultUnavailableError,
    BenchmarkUnavailableError,
    ExportStateConflictError,
    RestoreBlockedError,
    WebDependencyError,
    error_response,
    register_error_handlers,
)
from ip_finder.web.events import (
    DEFAULT_HEARTBEAT_INTERVAL_S,
    SITE_UPDATED_EVENT,
    STATE_UPDATED_EVENT,
    event_stream,
)
from ip_finder.web.export import (
    export_staging,
    parse_export_payload,
    serialize_export_commit,
    serialize_export_preview,
)
from ip_finder.web.jobs import (
    BenchmarkArtifacts,
    BrowserJobQueue,
    InvalidJobRequestError,
    JobKind,
    normalize_site_key,
)
from ip_finder.web.library import (
    parse_add_site_payload,
    parse_policy_payload,
    parse_policy_query,
    parse_url_check_payload,
    serialize_site_details,
    serialize_site_entry,
    serialize_site_overview,
    serialize_url_check,
)
from ip_finder.web.requests import read_json_object
from ip_finder.web.security import (
    SecurityConfig,
    SecurityMiddleware,
    SessionManager,
    parse_host_values,
    read_session_cookie,
    same_origin_token_allowed,
    session_cookie_header,
)
from ip_finder.web.server import DEFAULT_HOST, DEFAULT_PORT
from ip_finder.web.tools import (
    DATABASE_BACKUP_FILENAME,
    LIBRARY_EXPORT_FILENAME,
    build_database_backup,
    build_library_export,
    require_restore_confirmation,
    serialize_config,
    serialize_library_import_report,
    upload_temp_dir,
)
from ip_finder.web.uploads import (
    MAX_LIBRARY_JSON_BYTES,
    MAX_SQLITE_RESTORE_BYTES,
    single_file_upload,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _site_key_from_payload(payload: dict[str, Any]) -> str:
    if set(payload) != {"site_key"}:
        raise InvalidJobRequestError("Request must contain only site_key.")
    raw = payload.get("site_key")
    if not isinstance(raw, str):
        raise InvalidJobRequestError("site_key must be a string.")
    return normalize_site_key(raw)


def _refresh_options_from_payload(
    payload: dict[str, Any],
) -> tuple[tuple[str, ...], bool]:
    allowed = {"site_keys", "all", "all_sites"}
    if set(payload) - allowed:
        raise InvalidJobRequestError("Request contains unexpected fields.")
    if "all" in payload and "all_sites" in payload:
        raise InvalidJobRequestError("Specify all only once.")
    all_value = payload.get("all", payload.get("all_sites", False))
    if not isinstance(all_value, bool):
        raise InvalidJobRequestError("all must be a boolean.")
    raw_sites = payload.get("site_keys", [])
    if not isinstance(raw_sites, list) or any(not isinstance(item, str) for item in raw_sites):
        raise InvalidJobRequestError("site_keys must be a list of strings.")
    site_keys = tuple(normalize_site_key(item) for item in raw_sites)
    return site_keys, all_value


def create_app(
    context: WebContext | None = None,
    *,
    static_dir: Path | None = None,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL_S,
) -> Any:
    """Create the local web application with an injected context.

    FastAPI is imported lazily so importing this module does not require the
    optional ``web`` extras.
    """
    if heartbeat_interval <= 0:
        raise ValueError("heartbeat_interval must be positive")
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
        from fastapi.staticfiles import StaticFiles
    except ImportError as exc:
        raise WebDependencyError(
            'Web UI dependencies are not installed. Install them with `pip install -e ".[web]"`.'
        ) from exc

    resolved_context = default_web_context() if context is None else context
    assets_dir = STATIC_DIR if static_dir is None else static_dir
    security_config = SecurityConfig(bind_host=host, bind_port=port)
    sessions = SessionManager(resolved_context.now)
    if resolved_context.queue is None:
        benchmark_runner = make_benchmark_runner(
            paths=resolved_context.paths,
            config=resolved_context.config,
            clock=resolved_context.now,
        )
        queue = BrowserJobQueue(
            resolved_context.db_path,
            config=resolved_context.config,
            clock=resolved_context.now,
            benchmark_runner=benchmark_runner,
        )
    else:
        queue = resolved_context.queue

    @asynccontextmanager
    async def lifespan(_app: Any) -> AsyncIterator[None]:
        queue.events.bind_loop(asyncio.get_running_loop())
        try:
            yield
        finally:
            await asyncio.to_thread(queue.shutdown)

    app = FastAPI(
        title="ip-finder",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.web_context = resolved_context
    app.state.security_config = security_config
    app.state.web_sessions = sessions
    app.state.job_queue = queue
    app.state.web_events = queue.events
    register_error_handlers(app)
    app.add_middleware(SecurityMiddleware, config=security_config, sessions=sessions)

    def json_response(content: Any, *, status_code: int = 200) -> Any:
        response = JSONResponse(content=content, status_code=status_code)
        response.headers["Cache-Control"] = "no-store"
        return response

    def open_library() -> LibraryService:
        return LibraryService(
            resolved_context.db_path,
            config=resolved_context.config,
            now=resolved_context.now,
        )

    def publish_site_event(site_key: str, **fields: Any) -> None:
        queue.events.publish(SITE_UPDATED_EVENT, {"site_key": site_key, **fields})

    @app.get("/", include_in_schema=False)
    async def index() -> Any:
        return FileResponse(assets_dir / "index.html", media_type="text/html; charset=utf-8")

    @app.get("/api/health")
    async def health() -> Any:
        return {
            "status": "ok",
            "version": __version__,
            "mode": resolved_context.paths.mode.value,
            "time": resolved_context.now().isoformat(),
        }

    async def session(request: Any) -> Any:
        parsed_host = getattr(request.state, "parsed_host", None)
        if parsed_host is None:
            try:
                parsed_host = parse_host_values(request.headers.getlist("host"))
            except ValueError:
                return error_response(
                    403,
                    code="invalid_host",
                    message="Host header is not allowed.",
                )
        if not same_origin_token_allowed(request.headers, parsed_host, security_config):
            return error_response(
                403,
                code="invalid_origin",
                message="Origin header is not allowed.",
            )
        record, created = sessions.resolve_or_create(read_session_cookie(request.headers))
        response = JSONResponse(
            content={
                "status": "ok",
                "authenticated": True,
                "csrf_token": record.csrf_token,
            }
        )
        response.headers["Cache-Control"] = "no-store"
        if created:
            response.headers.append("set-cookie", session_cookie_header(record.session_id))
        return response

    # Resolve FastAPI's Request annotation without importing Starlette eagerly.
    session.__annotations__["request"] = Request
    app.add_api_route("/api/session", session, methods=["GET"], include_in_schema=False)

    async def queue_snapshot() -> Any:
        response = JSONResponse(content=queue.snapshot().to_dict())
        response.headers["Cache-Control"] = "no-store"
        return response

    app.add_api_route("/api/queue", queue_snapshot, methods=["GET"], include_in_schema=False)

    async def enqueue_scan(request: Any) -> Any:
        payload = await read_json_object(request)
        site_key = _site_key_from_payload(payload)
        snapshot = queue.enqueue_scan(site_key, mode=ScanMode.HEADLESS)
        return {"job": snapshot.to_dict()}

    enqueue_scan.__annotations__["request"] = Request
    app.add_api_route(
        "/api/queue/scan",
        enqueue_scan,
        methods=["POST"],
        status_code=202,
        include_in_schema=False,
    )

    async def enqueue_interactive(request: Any) -> Any:
        payload = await read_json_object(request)
        site_key = _site_key_from_payload(payload)
        snapshot = queue.enqueue_scan(site_key, mode=ScanMode.INTERACTIVE)
        return {"job": snapshot.to_dict()}

    enqueue_interactive.__annotations__["request"] = Request
    app.add_api_route(
        "/api/queue/interactive",
        enqueue_interactive,
        methods=["POST"],
        status_code=202,
        include_in_schema=False,
    )

    async def enqueue_refresh(request: Any) -> Any:
        payload = await read_json_object(request)
        site_keys, all_sites = _refresh_options_from_payload(payload)
        result = queue.enqueue_refresh(site_keys, all_sites=all_sites)
        return result.to_dict()

    enqueue_refresh.__annotations__["request"] = Request
    app.add_api_route(
        "/api/queue/refresh",
        enqueue_refresh,
        methods=["POST"],
        status_code=202,
        include_in_schema=False,
    )

    async def cancel_job(job_id: str) -> Any:
        snapshot = queue.cancel(job_id)
        return {"job": snapshot.to_dict()}

    app.add_api_route(
        "/api/queue/jobs/{job_id}/cancel",
        cancel_job,
        methods=["POST"],
        include_in_schema=False,
    )

    async def events() -> Any:
        return StreamingResponse(
            event_stream(
                queue,
                queue.events,
                heartbeat_interval=heartbeat_interval,
                now=resolved_context.now,
            ),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    app.add_api_route("/api/events", events, methods=["GET"], include_in_schema=False)

    async def list_sites(policy: str | None = None) -> Any:
        selected = parse_policy_query(policy)
        with open_library() as library:
            overviews = library.library_overview(policy=selected)
        return json_response({"sites": [serialize_site_overview(item) for item in overviews]})

    app.add_api_route("/api/sites", list_sites, methods=["GET"], include_in_schema=False)

    async def check_site(request: Any) -> Any:
        payload = await read_json_object(request)
        url = parse_url_check_payload(payload)
        with open_library() as library:
            check = library.check_site_url(url)
        return json_response(serialize_url_check(check))

    check_site.__annotations__["request"] = Request
    app.add_api_route("/api/sites/check", check_site, methods=["POST"], include_in_schema=False)

    async def add_site(request: Any) -> Any:
        payload = await read_json_object(request)
        url, policy = parse_add_site_payload(payload)
        with open_library() as library:
            entry = library.add_site(url, policy=policy)
        publish_site_event(entry.site_key, action="added", policy=entry.policy.value)
        return json_response({"site": serialize_site_entry(entry)}, status_code=201)

    add_site.__annotations__["request"] = Request
    app.add_api_route("/api/sites", add_site, methods=["POST"], include_in_schema=False)

    async def get_site(site_key: str) -> Any:
        with open_library() as library:
            details = library.site_details(site_key)
        return json_response(serialize_site_details(details))

    app.add_api_route("/api/sites/{site_key}", get_site, methods=["GET"], include_in_schema=False)

    async def set_site_policy(site_key: str, request: Any) -> Any:
        payload = await read_json_object(request)
        policy = parse_policy_payload(payload)
        with open_library() as library:
            entry = library.set_policy(site_key, policy)
        publish_site_event(
            entry.site_key,
            action="policy_changed",
            policy=entry.policy.value,
        )
        return json_response({"site": serialize_site_entry(entry)})

    set_site_policy.__annotations__["request"] = Request
    app.add_api_route(
        "/api/sites/{site_key}/policy",
        set_site_policy,
        methods=["PATCH"],
        include_in_schema=False,
    )

    async def remove_site(site_key: str) -> Any:
        with open_library() as library:
            removed = library.remove_site(site_key)
        publish_site_event(removed, action="removed")
        return json_response({"removed": True, "site_key": removed})

    app.add_api_route(
        "/api/sites/{site_key}",
        remove_site,
        methods=["DELETE"],
        include_in_schema=False,
    )

    async def report_html(site_key: str | None = None, scan_id: str | None = None) -> Any:
        with ReportService(
            resolved_context.db_path,
            config=resolved_context.config,
            now=resolved_context.now,
        ) as service:
            result = service.report(site_key=site_key, scan_id=scan_id, output=None)
        response = report_html_response(result.html)
        response.headers["Cache-Control"] = "no-store"
        return response

    app.add_api_route("/api/reports", report_html, methods=["GET"], include_in_schema=False)

    def open_export() -> ExportService:
        return ExportService(
            resolved_context.db_path,
            config=resolved_context.config,
            now=resolved_context.now,
        )

    async def preview_export(request: Any) -> Any:
        payload = await read_json_object(request)
        parsed = parse_export_payload(payload)
        with open_export() as service:
            preview = service.preview_export(**parsed.service_kwargs())
        return json_response(serialize_export_preview(preview))

    preview_export.__annotations__["request"] = Request
    app.add_api_route(
        "/api/export/preview",
        preview_export,
        methods=["POST"],
        include_in_schema=False,
    )

    async def commit_export(request: Any) -> Any:
        payload = await read_json_object(request)
        parsed = parse_export_payload(payload, require_fingerprint=True)
        with open_export() as service:
            preview = service.preview_export(**parsed.service_kwargs())
            if preview.fingerprint != parsed.fingerprint:
                raise ExportStateConflictError()
            with export_staging(resolved_context.paths) as staging:
                result = service.export(
                    output_dir=staging,
                    **parsed.service_kwargs(),
                )
        return json_response(serialize_export_commit(result))

    commit_export.__annotations__["request"] = Request
    app.add_api_route(
        "/api/export/commit",
        commit_export,
        methods=["POST"],
        include_in_schema=False,
    )

    def download_response(content: bytes, *, media_type: str, filename: str) -> Any:
        response = Response(content=content, media_type=media_type)
        response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        response.headers["Cache-Control"] = "no-store"
        return response

    async def download_library_export() -> Any:
        payload = build_library_export(
            resolved_context.paths,
            resolved_context.db_path,
            resolved_context.config,
        )
        return download_response(
            payload,
            media_type="application/json; charset=utf-8",
            filename=LIBRARY_EXPORT_FILENAME,
        )

    app.add_api_route(
        "/api/library/export",
        download_library_export,
        methods=["GET"],
        include_in_schema=False,
    )

    async def upload_library_import(request: Any) -> Any:
        async with single_file_upload(
            request,
            allowed_fields={"file"},
            max_bytes=MAX_LIBRARY_JSON_BYTES,
            temp_dir=upload_temp_dir(resolved_context.paths),
        ) as upload:
            report = import_library(
                resolved_context.db_path,
                upload.file.temp_path,
                config=resolved_context.config,
                now=resolved_context.now,
            )
        for site_key in report.added:
            publish_site_event(site_key, action="imported")
        return json_response(serialize_library_import_report(report))

    upload_library_import.__annotations__["request"] = Request
    app.add_api_route(
        "/api/library/import",
        upload_library_import,
        methods=["POST"],
        include_in_schema=False,
    )

    async def download_database_backup() -> Any:
        payload = build_database_backup(resolved_context.paths, resolved_context.db_path)
        return download_response(
            payload,
            media_type="application/octet-stream",
            filename=DATABASE_BACKUP_FILENAME,
        )

    app.add_api_route(
        "/api/backup",
        download_database_backup,
        methods=["GET"],
        include_in_schema=False,
    )

    def ensure_restore_queue_idle() -> None:
        snapshot = queue.snapshot()
        if snapshot.pending_count > 0 or snapshot.running_count > 0:
            raise RestoreBlockedError()

    async def upload_restore(request: Any) -> Any:
        ensure_restore_queue_idle()
        async with single_file_upload(
            request,
            allowed_fields={"file", "force"},
            max_bytes=MAX_SQLITE_RESTORE_BYTES,
            temp_dir=upload_temp_dir(resolved_context.paths),
        ) as upload:
            require_restore_confirmation(upload.fields)
            ensure_restore_queue_idle()
            restore_database(upload.file.temp_path, resolved_context.db_path, force=True)
        queue.events.publish(STATE_UPDATED_EVENT, {"reason": "restore"})
        return json_response({"restored": True})

    upload_restore.__annotations__["request"] = Request
    app.add_api_route(
        "/api/restore",
        upload_restore,
        methods=["POST"],
        include_in_schema=False,
    )

    async def current_config() -> Any:
        return json_response(
            serialize_config(
                resolved_context.config,
                resolved_context.paths,
                db_path=resolved_context.db_path,
            )
        )

    app.add_api_route(
        "/api/config",
        current_config,
        methods=["GET"],
        include_in_schema=False,
    )

    async def benchmark_status() -> Any:
        availability = inspect_benchmark_spec(benchmark_spec_path(resolved_context.paths))
        snapshot = queue.snapshot()
        latest_job = next(
            (job for job in reversed(snapshot.jobs) if job.kind is JobKind.BENCHMARK),
            None,
        )
        latest_result = queue.latest_benchmark_result()
        return json_response(
            {
                "available": availability.available,
                "reason": availability.reason,
                "sites": availability.sites,
                "job": None if latest_job is None else latest_job.to_dict(),
                "result": (
                    None if latest_result is None else serialize_benchmark_result(latest_result[0])
                ),
            }
        )

    app.add_api_route(
        "/api/benchmark",
        benchmark_status,
        methods=["GET"],
        include_in_schema=False,
    )
    app.add_api_route(
        "/api/benchmark/status",
        benchmark_status,
        methods=["GET"],
        include_in_schema=False,
    )

    async def run_benchmark() -> Any:
        availability = inspect_benchmark_spec(benchmark_spec_path(resolved_context.paths))
        if not availability.available:
            raise BenchmarkUnavailableError(availability.reason)
        snapshot = queue.enqueue_benchmark()
        return json_response({"job": snapshot.to_dict()}, status_code=202)

    app.add_api_route(
        "/api/benchmark",
        run_benchmark,
        methods=["POST"],
        include_in_schema=False,
    )
    app.add_api_route(
        "/api/benchmark/run",
        run_benchmark,
        methods=["POST"],
        include_in_schema=False,
    )

    def require_benchmark_artifacts() -> BenchmarkArtifacts:
        latest = queue.latest_benchmark_result()
        if latest is None:
            raise BenchmarkResultUnavailableError()
        return latest[1]

    async def benchmark_report() -> Any:
        artifacts = require_benchmark_artifacts()
        response = report_html_response(artifacts.html)
        response.headers["Cache-Control"] = "no-store"
        return response

    app.add_api_route(
        "/api/benchmark/report",
        benchmark_report,
        methods=["GET"],
        include_in_schema=False,
    )

    async def benchmark_summary() -> Any:
        artifacts = require_benchmark_artifacts()
        return download_response(
            artifacts.summary_json.encode("utf-8"),
            media_type="application/json; charset=utf-8",
            filename=BENCHMARK_SUMMARY_FILENAME,
        )

    app.add_api_route(
        "/api/benchmark/summary",
        benchmark_summary,
        methods=["GET"],
        include_in_schema=False,
    )
    app.add_api_route(
        "/api/benchmark/summary.json",
        benchmark_summary,
        methods=["GET"],
        include_in_schema=False,
    )

    app.mount("/static", StaticFiles(directory=str(assets_dir)), name="static")
    return app
