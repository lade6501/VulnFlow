"""
api/routes/events.py
Server-Sent Events (SSE) and realtime config helpers for lightweight event-driven invalidation.
"""

from __future__ import annotations

import asyncio
import json
import os
import queue
from typing import Any, AsyncIterator, Iterator

from vulnflow.api.events import default_event_bus
from vulnflow.store.supabase_store import SupabaseStore


def get_events_config() -> dict[str, Any]:
    """Return non-secret realtime transport capabilities for the frontend."""
    supabase_configured = SupabaseStore.from_env() is not None
    public_url = os.getenv("VITE_SUPABASE_URL", "").strip().rstrip("/") or None
    public_anon = os.getenv("VITE_SUPABASE_ANON_KEY", "").strip() or None
    return {
        "sse_enabled": True,
        "supabase_realtime_bridge": supabase_configured,
        "supabase_url": public_url,
        "supabase_anon_key": public_anon,
    }


def parse_last_event_id(raw_value: str | None) -> int | None:
    if not raw_value:
        return None
    text = raw_value.strip()
    if text.isdigit():
        return int(text)
    return None


def format_sse_event(event: dict[str, Any]) -> bytes:
    payload = json.dumps(event, separators=(",", ":"), default=str)
    event_id = event.get("id", "")
    event_name = event.get("event", "message")
    return f"id: {event_id}\nevent: {event_name}\ndata: {payload}\n\n".encode("utf-8")


def iter_sse_events(
    last_event_id: int | None = None,
    *,
    heartbeat_seconds: float = 20.0,
) -> Iterator[bytes]:
    """Yield SSE bytes for synchronous WSGI/HTTPServer handlers."""
    sub, missed = default_event_bus.subscribe(last_event_id)
    try:
        yield b"retry: 3000\n: connected\n\n"
        for event in missed:
            yield format_sse_event(event)
        while True:
            try:
                event = sub.get(timeout=heartbeat_seconds)
                yield format_sse_event(event)
            except queue.Empty:
                yield b": keepalive\n\n"
    finally:
        default_event_bus.unsubscribe(sub)


async def async_iter_sse_events(
    last_event_id: int | None = None,
    *,
    heartbeat_seconds: float = 20.0,
) -> AsyncIterator[bytes]:
    """Yield SSE bytes for FastAPI/ASGI handlers."""
    sub, missed = default_event_bus.subscribe(last_event_id)
    try:
        yield b"retry: 3000\n: connected\n\n"
        for event in missed:
            yield format_sse_event(event)
        loop = asyncio.get_running_loop()
        while True:
            try:
                event = await loop.run_in_executor(None, sub.get, True, heartbeat_seconds)
                yield format_sse_event(event)
            except queue.Empty:
                yield b": keepalive\n\n"
    finally:
        default_event_bus.unsubscribe(sub)
