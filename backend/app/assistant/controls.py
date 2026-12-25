import json
import math
import threading
import time
from collections import deque
from contextlib import contextmanager

from app.assistant.errors import AssistantError


class ChatLimiter:
    def __init__(self, settings, clock=time.monotonic):
        self.settings, self.clock = settings, clock
        self._clients = {}
        self._global = deque()
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(settings.chat_max_concurrent)

    @contextmanager
    def admit(self, client: str):
        now = self.clock()
        with self._lock:
            self._clients = {
                key: deque(stamp for stamp in stamps if stamp > now - 60)
                for key, stamps in self._clients.items()
                if stamps and stamps[-1] > now - 60
            }
            while self._global and self._global[0] <= now - 60:
                self._global.popleft()
            if client not in self._clients and len(self._clients) >= 1024:
                raise AssistantError(
                    "rate_limited",
                    "Local development request capacity reached. Try again later.",
                    429,
                    60,
                )
            stamps = self._clients.setdefault(client, deque())
            if (
                len(stamps) >= self.settings.chat_requests_per_minute
                or len(self._global) >= self.settings.chat_global_requests_per_minute
            ):
                oldest = (
                    stamps[0]
                    if len(stamps) >= self.settings.chat_requests_per_minute
                    else self._global[0]
                )
                raise AssistantError(
                    "rate_limited",
                    "Too many assistant requests. Try again shortly.",
                    429,
                    max(1, math.ceil(60 - (now - oldest))),
                )
            if not self._slots.acquire(blocking=False):
                raise AssistantError(
                    "assistant_busy", "Assistant is busy. Try again shortly.", 429, 5
                )
            stamps.append(now)
            self._global.append(now)
        try:
            yield
        finally:
            self._slots.release()


class ChatBodyLimit:
    """Bound request bytes before JSON parsing, including chunked uploads."""

    def __init__(self, app, maximum: int):
        self.app, self.maximum = app, maximum

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope.get("method") not in ("POST", "PUT", "PATCH")
            or not scope.get("path", "").startswith("/api/")
        ):
            return await self.app(scope, receive, send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.maximum:
                payload = json.dumps(
                    {
                        "error": {
                            "code": "request_too_large",
                            "message": "Assistant request body exceeds the configured size limit.",
                        }
                    }
                ).encode()
                await send(
                    {
                        "type": "http.response.start",
                        "status": 413,
                        "headers": [(b"content-type", b"application/json")],
                    }
                )
                await send({"type": "http.response.body", "body": payload})
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)
