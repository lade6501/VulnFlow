"""
src/vulnflow/api/events.py
Lightweight in-process EventBus and optional Supabase Realtime WebSocket bridge
for event-driven approval and run-status cache invalidation.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import queue
import socket
import ssl
import struct
import threading
import time
from collections import deque
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger("vulnflow.api.events")


class EventBus:
    """Thread-safe pub/sub bus with bounded replay buffer for SSE reconnect recovery."""

    def __init__(self, replay_size: int = 200) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._history: deque[dict[str, Any]] = deque(maxlen=replay_size)
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()
        self._bridge_started = False
        self._bridge_stop = threading.Event()

    def publish(
        self,
        event_type: str,
        *,
        entity_type: str,
        entity_id: str,
        status: str | None = None,
        repo: str | None = None,
        organization_slug: str | None = None,
    ) -> dict[str, Any]:
        """Publish a compact invalidation event without full run or diff payloads."""
        with self._lock:
            self._seq += 1
            event: dict[str, Any] = {
                "id": self._seq,
                "event": event_type,
                "entity_type": entity_type,
                "entity_id": entity_id,
                "status": status,
                "repo": repo,
                "organization_slug": organization_slug,
                "ts": int(time.time() * 1000),
            }
            self._history.append(event)
            subscribers = list(self._subscribers)

        for sub in subscribers:
            try:
                sub.put_nowait(event)
            except queue.Full:
                try:
                    sub.get_nowait()
                    sub.put_nowait(event)
                except queue.Empty:
                    pass
        return event

    def subscribe(
        self, last_event_id: int | None = None
    ) -> tuple[queue.Queue[dict[str, Any]], list[dict[str, Any]]]:
        """Register an SSE subscriber and return any missed events since last_event_id."""
        sub: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=128)
        missed: list[dict[str, Any]] = []
        with self._lock:
            if last_event_id is not None:
                missed = [ev for ev in self._history if ev["id"] > last_event_id]
            self._subscribers.add(sub)
            should_start_bridge = not self._bridge_started
            if should_start_bridge:
                self._bridge_started = True
                self._bridge_stop.clear()

        if should_start_bridge:
            self._start_realtime_bridge_if_configured()
        return sub, missed

    def unsubscribe(self, sub: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(sub)
            if not self._subscribers:
                self._bridge_stop.set()
                self._bridge_started = False

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def _start_realtime_bridge_if_configured(self) -> None:
        url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
        key = (
            os.getenv("SUPABASE_SECRET_KEY", "").strip()
            or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
            or os.getenv("SUPABASE_KEY", "").strip()
        )
        enabled = os.getenv("VULNFLOW_SUPABASE_REALTIME_BRIDGE", "true").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        if not url or not key or not enabled:
            return
        thread = threading.Thread(
            target=_run_supabase_realtime_bridge,
            args=(self, url, key, self._bridge_stop),
            name="vulnflow-supabase-realtime",
            daemon=True,
        )
        thread.start()


def _ws_send_frame(sock: ssl.SSLSocket | socket.socket, text: str, opcode: int = 0x1) -> None:
    payload = text.encode("utf-8")
    mask_key = os.urandom(4)
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _ws_recv_exact(sock: ssl.SSLSocket | socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("WebSocket closed")
        buf.extend(chunk)
    return bytes(buf)


def _ws_recv_frame(sock: ssl.SSLSocket | socket.socket) -> tuple[int, bytes]:
    first, second = _ws_recv_exact(sock, 2)
    opcode = first & 0x0F
    masked = bool(second & 0x80)
    length = second & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", _ws_recv_exact(sock, 2))
    elif length == 127:
        (length,) = struct.unpack("!Q", _ws_recv_exact(sock, 8))
    mask_key = _ws_recv_exact(sock, 4) if masked else b""
    payload = _ws_recv_exact(sock, length) if length else b""
    if masked:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def _run_supabase_realtime_bridge(
    bus: EventBus,
    supabase_url: str,
    api_key: str,
    stop_event: threading.Event,
) -> None:
    """Maintain one lightweight Phoenix WebSocket to Supabase Realtime while UI clients listen."""
    parsed = urlparse(supabase_url)
    host = parsed.hostname
    if not host:
        return
    use_tls = parsed.scheme != "http"
    port = parsed.port or (443 if use_tls else 80)
    ws_path = f"/realtime/v1/websocket?apikey={api_key}&vsn=1.0.0"

    backoff = 1.0
    while not stop_event.is_set():
        sock: socket.socket | ssl.SSLSocket | None = None
        try:
            raw_sock = socket.create_connection((host, port), timeout=15.0)
            if use_tls:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            else:
                sock = raw_sock

            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            handshake = (
                f"GET {ws_path} HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            )
            sock.sendall(handshake.encode("ascii"))
            response_head = b""
            while b"\r\n\r\n" not in response_head:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("Supabase Realtime handshake closed")
                response_head += chunk
                if len(response_head) > 16384:
                    raise ConnectionError("Handshake headers too large")
            if b"101" not in response_head.split(b"\r\n", 1)[0]:
                raise ConnectionError("Supabase Realtime upgrade rejected")

            sock.settimeout(25.0)
            join_msg = json.dumps({
                "topic": "realtime:public:vulnflow_realtime_notifications",
                "event": "phx_join",
                "payload": {
                    "config": {
                        "broadcast": {"self": False},
                        "presence": {"key": ""},
                        "postgres_changes": [
                            {
                                "event": "INSERT",
                                "schema": "public",
                                "table": "vulnflow_realtime_notifications",
                            }
                        ],
                    },
                    **({"access_token": api_key} if api_key.count(".") == 2 else {}),
                },
                "ref": "1",
            })
            _ws_send_frame(sock, join_msg)
            backoff = 1.0
            last_hb = time.monotonic()

            while not stop_event.is_set():
                now = time.monotonic()
                if now - last_hb >= 20.0:
                    hb_msg = json.dumps({
                        "topic": "phoenix",
                        "event": "heartbeat",
                        "payload": {},
                        "ref": str(int(now)),
                    })
                    _ws_send_frame(sock, hb_msg)
                    last_hb = now
                try:
                    opcode, payload = _ws_recv_frame(sock)
                except TimeoutError:
                    continue
                if opcode == 0x8:  # close
                    break
                if opcode == 0x9:  # ping -> pong
                    _ws_send_frame(sock, payload.decode("utf-8", errors="replace"), opcode=0xA)
                    continue
                if opcode != 0x1 or not payload:
                    continue

                msg = json.loads(payload.decode("utf-8"))
                if msg.get("event") == "postgres_changes":
                    data = (msg.get("payload") or {}).get("data") or {}
                    record = data.get("record") or {}
                    entity_type = record.get("entity_type")
                    entity_id = record.get("entity_id")
                    if entity_type and entity_id:
                        ev_name = "approval_changed" if entity_type == "approval" else "run_changed"
                        bus.publish(
                            ev_name,
                            entity_type=str(entity_type),
                            entity_id=str(entity_id),
                            status=record.get("status"),
                            repo=record.get("repository_key"),
                            organization_slug=record.get("organization_slug"),
                        )
        except Exception as exc:
            if not stop_event.is_set():
                logger.debug("Supabase Realtime bridge disconnected (%s); retrying in %.1fs", exc, backoff)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if stop_event.wait(backoff):
            break
        backoff = min(backoff * 2.0, 30.0)


default_event_bus = EventBus()
