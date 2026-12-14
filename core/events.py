import asyncio
from collections.abc import Callable
from enum import StrEnum
from typing import Any

import structlog

logger = structlog.get_logger(__name__)


class EventType(StrEnum):
    SESSION_STARTED = "session_started"
    SESSION_STOPPED = "session_stopped"
    SESSION_PAUSED = "session_paused"
    SESSION_RESUMED = "session_resumed"
    STATS_UPDATED = "stats_updated"
    ATTACK_STARTED = "attack_started"
    ATTACK_PROGRESS = "attack_progress"
    ATTACK_COMPLETED = "attack_completed"
    DEFENSE_ALERT = "defense_alert"
    DEFENSE_BLOCKED = "defense_blocked"
    DETECT_ANOMALY = "detect_anomaly"
    DETECT_ALERT = "detect_alert"
    TRAFFIC_SAMPLE = "traffic_sample"
    DETECT_ENTROPY = "detect_entropy"
    DETECT_FINGERPRINT = "detect_fingerprint"
    CONFIG_CHANGED = "config_changed"
    UI_REFRESH = "ui_refresh"
    SHUTDOWN = "shutdown"


EventHandler = Callable[..., Any]


class EventBus:
    """Small in-process event bus.

    ``publish_sync`` is safe to call from threads (Scapy's sniffer runs in one):
    when the caller is outside the loop thread, dispatch is marshalled back with
    ``call_soon_threadsafe``. Handler failures are logged with their real cause.
    """

    def __init__(self) -> None:
        self._subscribers: dict[EventType, list[EventHandler]] = {event: [] for event in EventType}
        self._queue: asyncio.Queue[tuple[EventType, dict[str, Any]]] = asyncio.Queue()
        self._running = False
        self._loop: asyncio.AbstractEventLoop | None = None

    def subscribe(self, event_type: EventType, handler: EventHandler) -> None:
        self._subscribers[event_type].append(handler)

    def unsubscribe(self, event_type: EventType, handler: EventHandler) -> None:
        if handler in self._subscribers[event_type]:
            self._subscribers[event_type].remove(handler)

    async def publish(self, event_type: EventType, **data: Any) -> None:
        await self._queue.put((event_type, data))

    def _remember_loop(self) -> asyncio.AbstractEventLoop | None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return self._loop
        self._loop = loop
        return loop

    def publish_sync(self, event_type: EventType, **data: Any) -> None:
        handlers = list(self._subscribers[event_type])
        if not handlers:
            return
        loop = self._remember_loop()
        try:
            current = asyncio.get_running_loop()
        except RuntimeError:
            current = None
        if current is not None and current is loop:
            self._dispatch(event_type, data, loop)
        elif loop is not None and loop.is_running():
            loop.call_soon_threadsafe(self._dispatch, event_type, data, loop)
        else:
            self._dispatch(event_type, data, None)

    def _dispatch(
        self,
        event_type: EventType,
        data: dict[str, Any],
        loop: asyncio.AbstractEventLoop | None,
    ) -> None:
        for handler in list(self._subscribers[event_type]):
            try:
                result = handler(**data)
                if asyncio.iscoroutine(result):
                    if loop is not None:
                        asyncio.ensure_future(result, loop=loop)
                    else:
                        asyncio.ensure_future(result)
            except Exception as exc:
                logger.warning("event_handler_error", event_type=event_type.value, error=str(exc))

    async def _process_events(self) -> None:
        while self._running:
            try:
                event_type, data = await asyncio.wait_for(self._queue.get(), timeout=0.1)
            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            for handler in list(self._subscribers[event_type]):
                try:
                    result = handler(**data)
                    if asyncio.iscoroutine(result):
                        await result
                except Exception as exc:
                    logger.warning("event_handler_error", event_type=event_type.value, error=str(exc))

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._running = True
        self._task = asyncio.create_task(self._process_events())

    async def stop(self) -> None:
        self._running = False
        task = getattr(self, "_task", None)
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


event_bus = EventBus()
