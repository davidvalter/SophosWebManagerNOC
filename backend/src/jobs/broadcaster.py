"""In-memory pub/sub queue broadcaster for per-job SSE updates."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from typing import Any


class JobEventBroadcaster:
    """Manages active `asyncio.Queue` subscribers for running batch jobs."""

    def __init__(self, *, max_queue_size: int = 256) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: dict[int, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)

    def subscribe(self, job_id: int) -> asyncio.Queue[dict[str, Any]]:
        """Register and return a bounded queue receiving events for `job_id`."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._max_queue_size)
        self._subscribers[job_id].add(queue)
        return queue

    def unsubscribe(self, job_id: int, queue: asyncio.Queue[dict[str, Any]]) -> None:
        """Remove a subscriber queue cleanly."""
        queues = self._subscribers.get(job_id)
        if not queues:
            return
        queues.discard(queue)
        if not queues:
            self._subscribers.pop(job_id, None)

    def publish(self, job_id: int, payload: dict[str, Any]) -> None:
        """Broadcast an event payload to all subscribers of `job_id`."""
        queues = list(self._subscribers.get(job_id, ()))
        for queue in queues:
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:
                pass


job_broadcaster = JobEventBroadcaster()
