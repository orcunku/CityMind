"""Completion sink fault coverage outside the pinned offline inventory."""

import asyncio
from threading import Event
from uuid import UUID

import httpx

from citymind.api import correlation
from citymind.api.correlation import CorrelatedFastAPI
from citymind.observability.request import active_request_id


def test_owned_completion_handler_reports_internal_stream_failure(monkeypatch, capfd):
    class BrokenStream:
        def write(self, text):
            raise OSError("private sink error")

    handler = correlation.CompletionLogHandler(BrokenStream())
    monkeypatch.setattr(correlation._LOGGER, "handlers", [handler])
    monkeypatch.setattr(correlation, "_completion_logging_failure", Event())
    app = CorrelatedFastAPI()

    @app.get("/")
    async def route():
        assert active_request_id.get() is not None
        return {"ok": True}

    async def exercise():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test",
        ) as client:
            response = await client.get("/")
            assert response.status_code == 200 and response.json() == {"ok": True}
            identifier = response.headers["x-request-id"]
            assert UUID(identifier).version == 4
            assert active_request_id.get() is None

    asyncio.run(exercise())
    assert correlation.completion_logging_failed()
    captured = capfd.readouterr()
    assert captured.err == "citymind: HTTP completion log write failed\n"
    assert "private sink error" not in captured.out
