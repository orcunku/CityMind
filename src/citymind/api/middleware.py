"""Central API transport security middleware."""

import asyncio
import logging

from starlette.responses import JSONResponse

from citymind.api.rate_limit import api_rate_limiter
from citymind.api.audit import record_api_security_violation


MAX_REQUEST_BYTES = 16 * 1024
REQUEST_BODY_TIMEOUT_SECONDS = 10.0

SECURITY_HEADERS = {
    b"x-content-type-options": b"nosniff",
    b"x-frame-options": b"DENY",
    b"referrer-policy": b"no-referrer",
    b"cache-control": b"no-store",
    b"permissions-policy": (
        b"camera=(), microphone=(), geolocation=()"
    ),
}


class APISecurityMiddleware:

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):

        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "")
        client = scope.get("client")
        client_id = client[0] if client else "unknown"

        async def secure_send(message):

            if message["type"] == "http.response.start":

                if message.get("status") in {401, 403, 413, 429}:
                    try:
                        record_api_security_violation()
                    except Exception:
                        logging.getLogger("citymind.api").error(
                            "API security audit recording failed"
                        )

                headers = [
                    (key, value)
                    for key, value
                    in message.get("headers", [])
                    if key.lower() not in SECURITY_HEADERS
                ]

                headers.extend(SECURITY_HEADERS.items())

                message = {
                    **message,
                    "headers": headers,
                }

            await send(message)

        async def reject(status, detail, headers=None):

            response = JSONResponse(
                status_code=status,
                content={"detail": detail},
                headers=headers,
            )

            await response(
                scope,
                receive,
                secure_send,
            )

        if path not in {"/health", "/ready"}:

            if not api_rate_limiter.allow(
                client_id,
                "general",
                120,
            ):
                await reject(
                    429,
                    "API rate limit exceeded",
                    {"Retry-After": "60"},
                )
                return

        if method == "POST":

            bucket = None
            limit = None

            if path.rstrip("/") == "/api/v1/investigations":
                bucket = "investigation"
                limit = 5

            elif path.rstrip("/") == "/api/v1/anomalies/analyze":
                bucket = "analysis"
                limit = 20

            if bucket is not None:

                if not api_rate_limiter.allow(
                    client_id,
                    bucket,
                    limit,
                ):
                    await reject(
                        429,
                        "Operation rate limit exceeded",
                        {"Retry-After": "60"},
                    )
                    return

        lengths = [
            value
            for key, value in scope.get("headers", [])
            if key.lower() == b"content-length"
        ]

        if lengths:

            try:
                if len(lengths) != 1:
                    raise ValueError

                if not lengths[0].isdigit():
                    raise ValueError

                declared_length = int(lengths[0])

            except ValueError:
                await reject(400, "Invalid content length")
                return

            if declared_length > MAX_REQUEST_BYTES:
                await reject(413, "Request body too large")
                return

        if path.startswith("/api/"):

            body = bytearray()
            loop = asyncio.get_running_loop()
            deadline = loop.time() + REQUEST_BODY_TIMEOUT_SECONDS

            while True:

                if loop.time() >= deadline:
                    await reject(408, "Request body timed out")
                    return

                timeout = asyncio.timeout_at(deadline)
                try:
                    async with timeout:
                        message = await receive()
                except TimeoutError:
                    if not timeout.expired():
                        raise
                    await reject(408, "Request body timed out")
                    return

                if message["type"] == "http.disconnect":
                    return

                if message["type"] != "http.request":
                    continue

                chunk = message.get("body", b"")

                if len(body) + len(chunk) > MAX_REQUEST_BYTES:
                    await reject(413, "Request body too large")
                    return

                body.extend(chunk)

                if not message.get("more_body", False):
                    break

            delivered = False

            async def bounded_receive():

                nonlocal delivered

                if not delivered:
                    delivered = True

                    return {
                        "type": "http.request",
                        "body": bytes(body),
                        "more_body": False,
                    }

                return await receive()

            await self.app(
                scope,
                bounded_receive,
                secure_send,
            )

        else:

            await self.app(
                scope,
                receive,
                secure_send,
            )
