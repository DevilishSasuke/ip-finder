"""Offline tests for thread-safe SSE publication, snapshots and disconnects."""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from ip_finder.config import AppConfig
from ip_finder.paths import detect_runtime_paths
from ip_finder.web import WebContext, create_app
from ip_finder.web.events import (
    HEARTBEAT_EVENT,
    JOB_UPDATED_EVENT,
    QUEUE_UPDATED_EVENT,
    SITE_UPDATED_EVENT,
    SNAPSHOT_EVENT,
    EventBroker,
    event_stream,
    format_sse_event,
)
from ip_finder.web.jobs import BrowserJobQueue, JobKind, JobSnapshot

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _clock() -> datetime:
    return FIXED_NOW


def _parse_sse(chunk: str) -> tuple[str, dict[str, Any]]:
    lines = chunk.rstrip("\n").split("\n")
    assert len(lines) == 2, chunk
    assert lines[0].startswith("event: ")
    assert lines[1].startswith("data: ")
    event_name = lines[0].removeprefix("event: ")
    payload = json.loads(lines[1].removeprefix("data: "))
    assert isinstance(payload, dict)
    return event_name, payload


def _noop_runner(job: JobSnapshot) -> object:
    del job
    return None


def _context(tmp_path: Path, *, queue: BrowserJobQueue) -> WebContext:
    runtime = detect_runtime_paths(
        env={"IP_FINDER_HOME": str(tmp_path / "portable-root")},
        cwd=tmp_path,
    )
    return WebContext(
        paths=runtime,
        config=AppConfig(),
        db_path=runtime.db_path,
        clock=_clock,
        queue=queue,
    )


@pytest.mark.asyncio
async def test_event_stream_sends_initial_snapshot_and_heartbeat_with_cleanup() -> None:
    queue = BrowserJobQueue(runner=_noop_runner, clock=_clock)
    stream = event_stream(
        queue,
        queue.events,
        heartbeat_interval=0.01,
        now=_clock,
    )
    try:
        first = await anext(stream)
        event_name, payload = _parse_sse(first)
        assert event_name == SNAPSHOT_EVENT
        assert payload == {
            "accepting": True,
            "active_job_id": None,
            "pending": 0,
            "running": 0,
            "jobs": [],
        }
        assert queue.events.subscriber_count == 1

        second = await asyncio.wait_for(anext(stream), timeout=1.0)
        heartbeat_name, heartbeat_payload = _parse_sse(second)
        assert heartbeat_name == HEARTBEAT_EVENT
        assert heartbeat_payload == {"time": FIXED_NOW.isoformat()}
    finally:
        await stream.aclose()
        queue.shutdown(timeout=3.0)
    assert queue.events.subscriber_count == 0


@pytest.mark.asyncio
async def test_event_stream_delivers_worker_events_and_reconnect_snapshot() -> None:
    queue = BrowserJobQueue(runner=_noop_runner, clock=_clock)
    first_stream = event_stream(queue, queue.events, heartbeat_interval=1.0, now=_clock)
    try:
        snapshot_name, _ = _parse_sse(await anext(first_stream))
        assert snapshot_name == SNAPSHOT_EVENT
        assert queue.events.subscriber_count == 1
    finally:
        await first_stream.aclose()
    assert queue.events.subscriber_count == 0

    stream = event_stream(queue, queue.events, heartbeat_interval=1.0, now=_clock)
    try:
        snapshot_name, snapshot_payload = _parse_sse(await anext(stream))
        assert snapshot_name == SNAPSHOT_EVENT
        assert snapshot_payload["jobs"] == []
        assert queue.events.subscriber_count == 1

        queue.enqueue_scan("example.com")
        received: list[tuple[str, dict[str, Any]]] = []
        for _ in range(10):
            chunk = await asyncio.wait_for(anext(stream), timeout=2.0)
            received.append(_parse_sse(chunk))
            if received[-1][0] == SITE_UPDATED_EVENT:
                break

        names = [name for name, _payload in received]
        assert JOB_UPDATED_EVENT in names
        assert QUEUE_UPDATED_EVENT in names
        assert SITE_UPDATED_EVENT in names
        assert any(
            name == JOB_UPDATED_EVENT and payload["state"] == "succeeded"
            for name, payload in received
        )
        site_event = next(payload for name, payload in received if name == SITE_UPDATED_EVENT)
        assert site_event["site_key"] == "example.com"
        assert site_event["state"] == "succeeded"
        assert queue.wait_for_idle(3.0) is True
    finally:
        await stream.aclose()
    assert queue.events.subscriber_count == 0

    reconnect = event_stream(queue, queue.events, heartbeat_interval=1.0, now=_clock)
    try:
        snapshot_name, snapshot_payload = _parse_sse(await anext(reconnect))
        assert snapshot_name == SNAPSHOT_EVENT
        assert len(snapshot_payload["jobs"]) == 1
        job_payload = snapshot_payload["jobs"][0]
        assert job_payload["site_key"] == "example.com"
        assert job_payload["state"] == "succeeded"
        assert job_payload["kind"] == JobKind.SCAN.value
    finally:
        await reconnect.aclose()
        queue.shutdown(timeout=3.0)
    assert queue.events.subscriber_count == 0


@pytest.mark.asyncio
async def test_broker_publish_is_thread_safe_bounded_and_cleans_up() -> None:
    broker = EventBroker(max_buffer=2)
    subscription = broker.subscribe()
    assert broker.subscriber_count == 1
    assert subscription.max_buffer == 2

    def publish_many() -> None:
        for index in range(5):
            broker.publish("test.event", {"index": index})
        broker.publish("test.event", {"index": 5})

    publisher = threading.Thread(target=publish_many, name="sse-publisher-test")
    publisher.start()
    publisher.join(3.0)
    assert not publisher.is_alive()

    for _ in range(100):
        if subscription.queue.qsize() == 2:
            break
        await asyncio.sleep(0.005)
    assert subscription.queue.qsize() == 2

    delivered: list[dict[str, Any]] = []
    while not subscription.queue.empty():
        event = subscription.queue.get_nowait()
        delivered.append(event.data)
    assert delivered == [{"index": 4}, {"index": 5}]
    assert subscription.queue.qsize() == 0

    broker.unsubscribe(subscription)
    assert broker.subscriber_count == 0
    broker.publish("test.event", {"index": 6})
    await asyncio.sleep(0.01)
    assert subscription.queue.empty()


def test_format_sse_event_escapes_into_single_data_line() -> None:
    formatted = format_sse_event("job.updated", {"message": "line1\nline2", "ok": True})
    assert formatted.startswith("event: job.updated\ndata: ")
    assert formatted.endswith("\n\n")
    data_line = formatted.splitlines()[1]
    assert data_line.startswith("data: ")
    assert json.loads(data_line.removeprefix("data: ")) == {
        "message": "line1\nline2",
        "ok": True,
    }


@pytest.mark.asyncio
async def test_events_route_streams_snapshot_and_cleans_up_on_disconnect(
    tmp_path: Path,
) -> None:
    queue = BrowserJobQueue(runner=_noop_runner, clock=_clock)
    app = create_app(_context(tmp_path, queue=queue))
    sent: list[dict[str, Any]] = []
    disconnect = asyncio.Event()
    request_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal request_sent
        if not request_sent:
            request_sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await disconnect.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)
        if message["type"] == "http.response.body":
            body = message.get("body", b"")
            if b"event: snapshot" in body:
                disconnect.set()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/api/events",
        "raw_path": b"/api/events",
        "query_string": b"",
        "headers": [(b"host", b"127.0.0.1:8765")],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8765),
        "root_path": "",
    }
    try:
        await asyncio.wait_for(app(scope, receive, send), timeout=3.0)
        assert queue.events.subscriber_count == 0
    finally:
        disconnect.set()
        queue.shutdown(timeout=3.0)

    start = next(message for message in sent if message["type"] == "http.response.start")
    assert start["status"] == 200
    headers = {
        key.decode("latin-1").lower(): value.decode("latin-1") for key, value in start["headers"]
    }
    assert headers["content-type"].startswith("text/event-stream")
    assert headers["cache-control"] == "no-cache"
    assert headers["x-accel-buffering"] == "no"
    assert "content-security-policy" in headers
    body = b"".join(
        message.get("body", b"") for message in sent if message["type"] == "http.response.body"
    ).decode("utf-8")
    event_name, payload = _parse_sse(body)
    assert event_name == SNAPSHOT_EVENT
    assert payload["jobs"] == []
