from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any


class ScanEventBus:
    """In-memory pub/sub event bus with replay for SSE progress streaming."""

    def __init__(self, max_history_per_job: int = 250, max_jobs: int = 200):
        self._history: dict[str, list[dict[str, Any]]] = {}
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = {}
        self._closed: set[str] = set()
        self._max_history = max_history_per_job
        self._max_jobs = max_jobs

    def publish(
        self,
        job_id: str,
        event_type: str,
        message: str,
        progress: int | None = None,
        tier: int | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "event": event_type,
            "message": message,
            "progress": progress,
            "tier": tier,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data or {},
        }
        buf = self._history.setdefault(job_id, [])
        if len(buf) < self._max_history:
            buf.append(payload)
        else:
            # Always keep the latest event when terminal
            if event_type in {"done", "error"}:
                buf[-1] = payload

        if event_type in {"done", "error"}:
            self._closed.add(job_id)

        for queue in list(self._subscribers.get(job_id, set())):
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:
                pass

        self._evict_old_jobs()
        return payload

    def _evict_old_jobs(self) -> None:
        if len(self._history) <= self._max_jobs:
            return
        for jid in list(self._history.keys()):
            if len(self._history) <= self._max_jobs:
                break
            if jid in self._closed and not self._subscribers.get(jid):
                self._history.pop(jid, None)
                self._closed.discard(jid)

    def get_history(self, job_id: str) -> list[dict[str, Any]]:
        return list(self._history.get(job_id, []))

    async def subscribe(self, job_id: str, heartbeat_seconds: float = 15.0) -> AsyncIterator[str]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=300)
        history = self.get_history(job_id)
        already_closed = job_id in self._closed

        if not already_closed:
            self._subscribers.setdefault(job_id, set()).add(queue)

        try:
            for item in history:
                yield _format_sse(item)
                if item.get("event") in {"done", "error"}:
                    return

            if already_closed:
                return

            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=heartbeat_seconds)
                    yield _format_sse(item)
                    if item.get("event") in {"done", "error"}:
                        return
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            subs = self._subscribers.get(job_id)
            if subs:
                subs.discard(queue)
                if not subs:
                    self._subscribers.pop(job_id, None)


def _format_sse(item: dict[str, Any]) -> str:
    event_name = item.get("event", "progress")
    return f"event: {event_name}\ndata: {json.dumps(item, ensure_ascii=False)}\n\n"
