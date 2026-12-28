"""Asynchronous internal event bus for simulator lifecycle and telemetry events."""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable


logger = logging.getLogger(__name__)

EventHandler = Callable[["SimulatorEvent"], Awaitable[None] | None]


@dataclass(slots=True, frozen=True)
class SimulatorEvent:
    """Immutable domain event emitted by simulator components."""

    event_type: str
    source: str
    payload: dict[str, Any] = field(default_factory=dict)
    gateway_id: str | None = None
    device_id: str | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class EventBus:
    """In-process pub/sub bus decoupling runtime modules from UI/WebSocket streaming."""

    def __init__(self) -> None:
        self._subscribers: dict[str, list[EventHandler]] = defaultdict(list)

    def subscribe(self, event_type: str, handler: EventHandler) -> None:
        """Register a handler for a specific event type or '*' for all events."""
        if handler not in self._subscribers[event_type]:
            self._subscribers[event_type].append(handler)

    def unsubscribe(self, event_type: str, handler: EventHandler) -> None:
        """Remove a previously registered handler."""
        handlers = self._subscribers.get(event_type)
        if handlers and handler in handlers:
            handlers.remove(handler)

    async def publish(self, event: SimulatorEvent) -> None:
        """Dispatch an event to matching subscribers and wildcard listeners."""
        targets = [
            *self._subscribers.get(event.event_type, ()),
            *self._subscribers.get("*", ()),
        ]
        for handler in targets:
            try:
                result = handler(event)
                if asyncio.iscoroutine(result):
                    await result
            except Exception:
                logger.exception(
                    "EventBus handler %r failed for event %s",
                    handler,
                    event.event_type,
                )
