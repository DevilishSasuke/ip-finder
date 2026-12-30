"""Thread-safe event broker and Server-Sent Events streaming helpers."""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from collections.abc import AsyncGenerator, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ip_finder.web.jobs import BrowserJobQueue

JOB_UPDATED_EVENT = "job.updated"
QUEUE_UPDATED_EVENT = "queue.updated"
SITE_UPDATED_EVENT = "site.updated"
STATE_UPDATED_EVENT = "state.updated"
BENCHMARK_PROGRESS_EVENT = "benchmark.progress"
HEARTBEAT_EVENT = "heartbeat"
SNAPSHOT_EVENT = "snapshot"

DEFAULT_SUBSCRIBER_BUFFER = 128
DEFAULT_HEARTBEAT_INTERVAL_S = 15.0


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class BrokerEvent:
    """One event published to connected SSE subscribers."""

    event: str
    data: dict[str, Any]


@dataclass(eq=False, slots=True)
class Subscription:
    """Bounded per-subscriber buffer owned by a single asyncio loop."""

    queue: asyncio.Queue[BrokerEvent]
    loop: asyncio.AbstractEventLoop
    active: bool = field(default=True, repr=False)

    @property
    def max_buffer(self) -> int:
        return self.queue.maxsize


class EventBroker:
    """Publish queue events from worker threads to asyncio subscribers safely."""

    def __init__(self, *, max_buffer: int = DEFAULT_SUBSCRIBER_BUFFER) -> None:
        if max_buffer < 1:
            raise ValueError("max_buffer must be positive")
        self._max_buffer = max_buffer
        self._lock = threading.Lock()
        self._subscribers: set[Subscription] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def max_buffer(self) -> int:
        return self._max_buffer

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Bind the publishing loop ahead of the first subscription."""
        with self._lock:
            self._loop = loop

    def subscribe(
        self,
        *,
        loop: asyncio.AbstractEventLoop | None = None,
        max_buffer: int | None = None,
    ) -> Subscription:
        resolved_loop = loop
        if resolved_loop is None:
            try:
                resolved_loop = asyncio.get_running_loop()
            except RuntimeError:
                with self._lock:
                    resolved_loop = self._loop
        if resolved_loop is None or resolved_loop.is_closed():
            raise RuntimeError("No active event loop is available for subscriptions.")
        buffer_size = self._max_buffer if max_buffer is None else max_buffer
        if buffer_size < 1:
            raise ValueError("max_buffer must be positive")
        subscription = Subscription(
            queue=asyncio.Queue(maxsize=buffer_size),
            loop=resolved_loop,
        )
        with self._lock:
            if self._loop is None or self._loop.is_closed():
                self._loop = resolved_loop
            self._subscribers.add(subscription)
        return subscription

    def unsubscribe(self, subscription: Subscription) -> None:
        subscription.active = False
        with self._lock:
            self._subscribers.discard(subscription)

    def _deliver(self, subscription: Subscription, event: BrokerEvent) -> None:
        if not subscription.active:
            return
        try:
            subscription.queue.put_nowait(event)
        except asyncio.QueueFull:
            # Keep the newest events when a slow subscriber falls behind.
            with contextlib.suppress(asyncio.QueueEmpty):
                subscription.queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                subscription.queue.put_nowait(event)

    def publish(self, event: str, data: Mapping[str, Any]) -> None:
        """Publish an event from any thread to every active subscriber."""
        broker_event = BrokerEvent(event=event, data=dict(data))
        with self._lock:
            subscribers = tuple(
                subscription for subscription in self._subscribers if subscription.active
            )
        for subscription in subscribers:
            loop = subscription.loop
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._deliver, subscription, broker_event)
            except RuntimeError:
                # The subscriber loop closed between the check and publication.
                continue


def format_sse_event(event: str, data: Mapping[str, Any]) -> str:
    """Serialize one event in the Server-Sent Events wire format."""
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return f"event: {event}\ndata: {payload}\n\n"


async def event_stream(
    queue: BrowserJobQueue,
    broker: EventBroker,
    *,
    heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL_S,
    now: Callable[[], datetime] = _utc_now,
) -> AsyncGenerator[str, None]:
    """Yield the initial queue snapshot followed by live queue events."""
    if heartbeat_interval <= 0:
        raise ValueError("heartbeat_interval must be positive")
    subscription = broker.subscribe()
    try:
        yield format_sse_event(SNAPSHOT_EVENT, queue.snapshot().to_dict())
        while True:
            try:
                event = await asyncio.wait_for(
                    subscription.queue.get(),
                    timeout=heartbeat_interval,
                )
            except TimeoutError:
                yield format_sse_event(HEARTBEAT_EVENT, {"time": now().isoformat()})
                continue
            yield format_sse_event(event.event, event.data)
    finally:
        broker.unsubscribe(subscription)
