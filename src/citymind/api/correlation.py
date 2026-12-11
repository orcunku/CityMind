"""Outer HTTP correlation, including errors rendered by Starlette."""

import asyncio
import json
import logging
import os
import sys
from threading import Event
from time import monotonic

from fastapi import FastAPI

from citymind.audit.schemas import new_identifier
from citymind.observability.request import active_request_id


_HEADER = b"x-request-id"
_completion_logging_failure = Event()


def _record_completion_failure():
    _completion_logging_failure.set()
    # Report through stderr independently of the completion stream. Never
    # include the failed record or exception and never retry the lost event.
    try:
        os.write(2, b"citymind: HTTP completion log write failed\n")
    except OSError:
        return  # The process-local latch survives an unavailable diagnostic sink.


class CompletionLogHandler(logging.StreamHandler):
    def handleError(self, record):
        _record_completion_failure()


_LOGGER = logging.getLogger("citymind.api.request")
_LOGGER.setLevel(logging.INFO)
_LOGGER.propagate = False
_LOGGER.addHandler(CompletionLogHandler(sys.stdout))


def completion_logging_failed() -> bool:
    """Report a process-local completion log failure without using the failing sink."""
    return _completion_logging_failure.is_set()


class RequestCorrelationMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = new_identifier()
        token = active_request_id.set(request_id)
        started = monotonic()
        status = None
        complete = False
        failure = None

        async def correlated_send(message):
            nonlocal status, complete
            kind = message["type"]
            if kind == "http.response.start":
                headers = [
                    (key, value)
                    for key, value in message.get("headers", ())
                    if key.lower() != _HEADER
                ]
                headers.append((_HEADER, request_id.encode("ascii")))
                await send({**message, "headers": headers})
                status = message["status"]
                return

            await send(message)
            if kind == "http.response.body" and not message.get("more_body", False):
                complete = True

        try:
            await self.app(scope, receive, correlated_send)
        except asyncio.CancelledError:
            failure = "cancelled"
            raise
        except Exception:
            failure = "application_error"
            # Starlette re-raises after rendering the sanitized 500. Keep the
            # server's failure signal without forwarding sensitive exception text.
            raise RuntimeError("HTTP request failed") from None
        finally:
            try:
                _log_completion(request_id, status, complete, failure, started)
            finally:
                active_request_id.reset(token)


def _log_completion(request_id, status, complete, failure, started):
    if failure is not None:
        outcome = failure
    elif not complete or status is None:
        outcome = "incomplete_response"
    elif status >= 500:
        outcome = "server_error"
    elif status >= 400:
        outcome = "client_error"
    else:
        outcome = "success"

    event = {
        "event": "http.request.finished",
        "component": "http",
        "request_id": request_id,
        "status": status,
        "outcome": outcome,
        "duration_ms": max(0, int((monotonic() - started) * 1000)),
    }
    try:
        level = logging.ERROR if outcome in {"application_error", "server_error"} else logging.INFO
        _LOGGER.log(level, json.dumps(event, separators=(",", ":"), ensure_ascii=True))
    except Exception:
        _record_completion_failure()


class CorrelatedFastAPI(FastAPI):
    def build_middleware_stack(self):
        return RequestCorrelationMiddleware(super().build_middleware_stack())
