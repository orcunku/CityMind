import asyncio
import sqlite3
from contextlib import closing

from fastapi import Response
import pytest

from citymind.api import middleware
from citymind.api.routers.health import readiness
from citymind.memory.database import initialize_database


def test_readiness_probes_configured_incident_db_without_initializing(monkeypatch, tmp_path):
    target = tmp_path / "incidents?test.db"
    monkeypatch.setenv("CITYMIND_DB_PATH", str(target))

    assert readiness(Response()).status == "ready"
    assert not target.exists()

    target.write_bytes(b"corrupt")
    response = Response()
    assert readiness(response).checks["incident_database_available"] is False
    assert response.status_code == 503
    assert target.read_bytes() == b"corrupt"


def test_readiness_requires_incident_schema(monkeypatch, tmp_path):
    target = tmp_path / "incidents.db"
    monkeypatch.setenv("CITYMIND_DB_PATH", str(target))
    with closing(sqlite3.connect(target)) as db:
        db.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
    assert readiness(Response()).status == "not_ready"
    initialize_database(target)
    assert readiness(Response()).status == "ready"


def test_request_body_timeout_does_not_call_application(monkeypatch):
    monkeypatch.setattr(middleware, "REQUEST_BODY_TIMEOUT_SECONDS", 0.02)

    async def exercise():
        messages = []
        calls = 0

        async def receive():
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"type": "http.request", "body": b"first", "more_body": True}
            await asyncio.Event().wait()

        async def downstream(*args):
            pytest.fail("downstream received the incomplete request")

        async def send(message):
            messages.append(message)

        await middleware.APISecurityMiddleware(downstream)(
            {"type": "http", "method": "PUT", "path": "/api/v1/test", "headers": []},
            receive, send,
        )
        assert calls == 2
        assert messages[0]["status"] == 408
        assert len(messages) == 2

    asyncio.run(exercise())


def test_complete_body_is_replayed_without_modification():
    async def exercise():
        chunks = iter([
            {"type": "http.request", "body": b"alpha", "more_body": True},
            {"type": "http.request", "body": b"beta", "more_body": False},
            {"type": "http.disconnect"},
        ])

        async def receive():
            return next(chunks)

        async def downstream(scope, wrapped, send):
            assert await wrapped() == {"type": "http.request", "body": b"alphabeta", "more_body": False}
            assert await wrapped() == {"type": "http.disconnect"}

        async def send(_message):
            pytest.fail("transport rejected a complete request")

        await middleware.APISecurityMiddleware(downstream)(
            {"type": "http", "method": "PUT", "path": "/api/v1/test", "headers": []},
            receive, send,
        )

    asyncio.run(exercise())
