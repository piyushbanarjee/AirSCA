"""Pure-ASGI request body cap.

The body is read while streaming and rejected with 413 as soon as the running total passes
the limit, so a chunked request without ``Content-Length`` cannot be buffered in full first.
On success the buffered body is replayed to the application as a single message, so memory
use is bounded by the limit and downstream handlers are unchanged.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Awaitable, Callable, MutableMapping

from core.config import get_settings

__all__ = ["BodySizeLimitMiddleware", "SCAN_PATH", "MULTIPART_OVERHEAD"]

logger = logging.getLogger("airsca")

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

SCAN_PATH = "/api/scans"
#: Allowance for multipart framing on top of ``MAX_UPLOAD_BYTES``.
MULTIPART_OVERHEAD = 65536
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})


class BodySizeLimitMiddleware:
    """Reject oversized request bodies with the standard JSON error envelope."""

    def __init__(self, app: Callable[[Scope, Receive, Send], Awaitable[None]]) -> None:
        self.app = app

    @staticmethod
    def _limit_for(path: str) -> int:
        settings = get_settings()
        normalized = path.rstrip("/")
        if normalized == SCAN_PATH or (
            normalized.startswith(f"{SCAN_PATH}/") and normalized.endswith("/report.pdf")
        ):
            return settings.MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD
        return settings.MAX_REQUEST_BYTES

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method", "GET") not in _BODY_METHODS:
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        limit = self._limit_for(path)

        declared = None
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    declared = None
                break
        if declared is not None and declared > limit:
            await self._reject(scope, send, path, limit)
            return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"") or b""
            total += len(body)
            if total > limit:
                await self._reject(scope, send, path, limit)
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _reject(scope: Scope, send: Send, path: str, limit: int) -> None:
        logger.info("request body over limit on %s (limit %d bytes)", path, limit)
        payload = json.dumps(
            {
                "detail": f"request body exceeds the {limit} byte limit for this route",
                "error": "RequestTooLarge",
                "path": path,
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})
