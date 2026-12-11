"""Request identities stay outside authority, payloads and operation budgets."""

import asyncio
import builtins
import json
from threading import Event, get_ident
from unittest.mock import Mock
from uuid import UUID

import httpx
import pytest

from api_http_test_support import (
    INVESTIGATIONS,
    OPERATOR_HEADERS,
    VALID_PM,
    VIEWER_KEY,
    api_http_app,
    api_http_client,
    enabled_investigations,
    fixed_measurement_clock,
    investigation_context,
)
from citymind.api import correlation
from citymind.api.correlation import CorrelatedFastAPI, RequestCorrelationMiddleware
from citymind.api.schemas import PM25Measurement
from citymind.observability import tracing
from citymind.observability.context import get_active_trace_context
from citymind.observability.metrics import aggregate_metrics
from citymind.observability.request import active_request_id
from citymind.runtime.context import active_runtime, get_active_budget, operation_scope
from citymind.runtime.errors import RuntimeDeadlineExceeded


@pytest.fixture(autouse=True)
def capture_completion_records(caplog):
    logger = correlation._LOGGER
    logger.addHandler(caplog.handler)
    try:
        yield
    finally:
        logger.removeHandler(caplog.handler)


def request_id(response):
    (identifier,) = response.headers.get_list("x-request-id")
    parsed = UUID(identifier)
    assert parsed.version == 4 and str(parsed) == identifier
    return identifier


def request_events(caplog):
    return [
        json.loads(record.getMessage())
        for record in caplog.records
        if record.name == "citymind.api.request"
    ]


def test_http_rejections_keep_existing_contract(api_http_client):
    responses = [
        api_http_client.post(INVESTIGATIONS, json=VALID_PM),
        api_http_client.post(INVESTIGATIONS, json=VALID_PM, headers={"X-API-Key": VIEWER_KEY}),
        api_http_client.post(INVESTIGATIONS, json={}, headers=OPERATOR_HEADERS),
        api_http_client.post(INVESTIGATIONS, json=VALID_PM, headers=OPERATOR_HEADERS),
        api_http_client.post(INVESTIGATIONS, json=VALID_PM, headers=OPERATOR_HEADERS),
        api_http_client.post(INVESTIGATIONS, json=VALID_PM, headers=OPERATOR_HEADERS),
    ]
    assert [response.status_code for response in responses] == [401, 403, 422, 503, 503, 429]
    assert len({request_id(response) for response in responses}) == len(responses)
    assert responses[0].headers["www-authenticate"] == "APIKey"
    assert responses[-1].headers["retry-after"] == "60"
    assert active_request_id.get() is None


def test_admission_rejection_has_header_without_executing_application(api_http_app):
    async def exercise():
        transport = httpx.ASGITransport(app=api_http_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.post(INVESTIGATIONS, headers={"Content-Length": "16385"})
        assert response.status_code == 413
        assert response.json() == {"detail": "Request body too large"}
        request_id(response)
        assert active_request_id.get() is None

    asyncio.run(exercise())


def test_unhandled_error_is_correlated_and_secret_free(api_http_app, caplog):
    from citymind.api import middleware

    canary = "secret-canary\r\nforged-log-line"

    class BrokenAdmission:
        def allow(self, *_):
            raise ValueError(canary)

    async def exercise(raise_app_exceptions):
        transport = httpx.ASGITransport(
            app=api_http_app, raise_app_exceptions=raise_app_exceptions,
        )
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return await client.post(
                INVESTIGATIONS, content=canary,
                headers=[
                    ("x-request-id", "malicious-id"), ("x-request-id", "other-id"),
                    ("x-api-key", "api-key-canary"), ("idempotency-key", "idempotency-canary"),
                ],
            )

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(middleware, "api_rate_limiter", BrokenAdmission())
        response = asyncio.run(exercise(False))
        with pytest.raises(RuntimeError, match="^HTTP request failed$") as exc:
            asyncio.run(exercise(True))
        assert exc.value.__suppress_context__
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error"}
    event, raised_event = request_events(caplog)
    assert event["request_id"] == request_id(response)
    assert raised_event["request_id"] != event["request_id"]
    assert event["outcome"] == "application_error" and event["status"] == 500
    assert set(event) == {"event", "component", "request_id", "status", "outcome", "duration_ms"}
    for secret in ("secret-canary", "malicious-id", "api-key-canary", "idempotency-canary"):
        assert secret not in caplog.text


def test_hostile_request_ids_are_ignored_and_outgoing_duplicates_replaced(caplog, monkeypatch):
    messages = []
    observed = []

    async def app(scope, receive, send):
        observed.append(active_request_id.get())
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"X-Request-ID", b"untrusted-output")]})
        await send({"type": "http.response.body", "body": b"unchanged"})

    async def send(message):
        messages.append(message)

    async def exercise():
        middleware = RequestCorrelationMiddleware(app)
        await middleware({"type": "http", "headers": [
            (b"x-request-id", b"canary\r\nforged-log"), (b"x-request-id", b"x" * 8192),
        ]}, None, send)
        assert active_request_id.get() is None

    asyncio.run(exercise())
    assert messages[0]["headers"] == [(b"x-request-id", observed[0].encode("ascii"))]
    assert messages[1]["body"] == b"unchanged"
    assert request_events(caplog)[0]["request_id"] == observed[0]
    assert "forged-log" not in caplog.text

    monkeypatch.setattr(correlation, "_completion_logging_failure", Event())
    assert not correlation.completion_logging_failed()
    monkeypatch.setattr(correlation._LOGGER, "log", Mock(side_effect=RuntimeError("log secret")))
    asyncio.run(exercise())
    assert messages[-1]["body"] == b"unchanged"
    assert correlation.completion_logging_failed()
    assert "log secret" not in caplog.text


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
            request_id(response)
            assert active_request_id.get() is None

    asyncio.run(exercise())
    assert correlation.completion_logging_failed()
    captured = capfd.readouterr()
    assert captured.err == "citymind: HTTP completion log write failed\n"
    assert "private sink error" not in captured.out


def test_concurrent_requests_and_cancelled_scope_cleanup(caplog):
    async def exercise():
        app = CorrelatedFastAPI()
        entered = asyncio.Event()
        observed = {}

        @app.get("/{branch}")
        async def route(branch: str):
            identifier = active_request_id.get()
            observed[branch] = identifier
            if branch == "cancel":
                entered.set()
                await asyncio.Future()
            assert active_request_id.get() == identifier
            return {"ok": True}

        async def cancelled_request(client):
            try:
                await client.get("/cancel")
            finally:
                assert active_request_id.get() is None

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            worker = asyncio.create_task(cancelled_request(client))
            await entered.wait()
            first = await client.get("/concurrent")
            worker.cancel()
            with pytest.raises(asyncio.CancelledError):
                await worker
            next_response = await client.get("/next")
            assert active_request_id.get() is None

        assert first.json() == next_response.json() == {"ok": True}
        assert request_id(first) == observed["concurrent"]
        assert request_id(next_response) == observed["next"]
        assert len(set(observed.values())) == 3
        cancelled = next(event for event in request_events(caplog) if event["outcome"] == "cancelled")
        assert cancelled["request_id"] == observed["cancel"]
        assert cancelled["status"] is None

    asyncio.run(exercise())


@pytest.mark.parametrize("value, history_status", [(42.0, "saved"), (8.0, "not_applicable")])
def test_real_investigation_worker_graph_and_persistence(
    value, history_status, api_http_app, enabled_investigations, investigation_context,
    monkeypatch, tmp_path,
):
    from citymind.agents import graph, memory_node
    from citymind.api.routers import investigations

    observed = []
    caller = get_ident()

    def observe(label, real):
        def wrapped(*args, **kwargs):
            observed.append((label, active_request_id.get(), get_active_budget(), get_ident()))
            return real(*args, **kwargs)
        return wrapped

    monkeypatch.setattr(graph, "build_citymind_graph", observe("build", graph.build_citymind_graph))
    monkeypatch.setattr(investigations, "save_investigation",
                        observe("history", investigations.save_investigation))
    monkeypatch.setattr(memory_node, "save_incident", observe("incident", memory_node.save_incident))
    monkeypatch.setattr(
        memory_node, "index_sqlite_incident", lambda **_: {"index_status": "unavailable"}
    )

    async def exercise():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api_http_app), base_url="http://test"
        ) as client:
            response = await client.post(
                INVESTIGATIONS, headers=OPERATOR_HEADERS, json={**VALID_PM, "value": value},
            )
        assert active_request_id.get() is None
        return response

    response = asyncio.run(exercise())
    assert response.status_code == 200 and response.json()["history_status"] == history_status
    identifier = request_id(response)
    assert [item[0] for item in observed] == ["build", "history" if value == 42 else "incident"]
    assert all(item[1] == identifier and item[2] is observed[0][2] and item[3] != caller
               for item in observed)
    assert observed[0][2] is not None
    records = [
        json.loads(line) for line in (tmp_path / "data/audit/audit.jsonl").read_text().splitlines()
    ]
    (workflow,) = [row for row in records if row["event_type"] == "workflow.completed"]
    assert workflow["request_id"] == identifier != workflow["correlation_id"]
    assert identifier not in response.text
    assert active_request_id.get() is None


def test_deadline_response_and_next_request(api_http_client, enabled_investigations, monkeypatch):
    from citymind.agents import graph

    observed = []

    def deadline(**_):
        assert get_active_budget() is not None
        observed.append(active_request_id.get())
        raise RuntimeDeadlineExceeded()

    monkeypatch.setattr(graph, "build_citymind_graph", deadline)
    stopped = api_http_client.post(INVESTIGATIONS, headers=OPERATOR_HEADERS, json=VALID_PM)
    assert stopped.status_code == 503
    assert stopped.json() == {"detail": "Investigation runtime limit reached"}
    assert request_id(stopped) == observed[0]
    next_response = api_http_client.get("/health")
    assert next_response.status_code == 200
    assert request_id(next_response) != observed[0]
    assert active_request_id.get() is None


def test_telemetry_disabled_does_not_import_sdk(monkeypatch):
    monkeypatch.delenv("CITYMIND_OBSERVABILITY_ENABLED", raising=False)
    real_import = builtins.__import__
    attempted = []

    def watch_import(name, *args, **kwargs):
        if name.split(".")[0] in {"langfuse", "opentelemetry"}:
            attempted.append(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", watch_import)
    with tracing.trace_operation("workflow", "f7d017db-fe53-41a3-a967-1d5e18af195c") as span:
        assert span is None
    assert not attempted


@pytest.mark.parametrize("stage", ["start", "finish"])
def test_failed_exporter_cannot_change_operation_result(
    fixed_measurement_clock, monkeypatch, caplog, stage,
):
    from citymind.agents.graph import build_citymind_graph

    canary = "fake-exporter-private-payload"
    span = Mock(trace_id="a" * 32, id="b" * 16)
    span.update.side_effect = RuntimeError(canary)
    span.end.side_effect = RuntimeError(canary)
    exporter = Mock()
    exporter.create_trace_id.return_value = "a" * 32
    if stage == "start":
        exporter.start_observation.side_effect = RuntimeError(canary)
    else:
        exporter.start_observation.return_value = span
    monkeypatch.setattr(tracing, "get_observability_client", lambda: exporter)

    async def exercise():
        app = CorrelatedFastAPI()

        @app.get("/")
        async def operation():
            with operation_scope():
                correlation_id = active_runtime.get().correlation_id
                workflow = build_citymind_graph(
                    enable_tools=False, enable_actions=False, enable_replanning=True,
                )
                result = workflow.invoke({
                    "measurement": PM25Measurement.model_validate(VALID_PM).to_core_measurement()
                })
            assert get_active_trace_context(correlation_id) is None
            return {"decision": result["decision"]}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            return await client.get("/")

    response = asyncio.run(exercise())
    assert response.status_code == 200 and response.json() == {"decision": "insufficient_evidence"}
    assert exporter.start_observation.call_count > 1
    exporter.flush.assert_not_called()
    if stage == "finish":
        identifier = request_id(response)
        assert all(
            call.kwargs["metadata"]["request_id"] == identifier for call in span.update.call_args_list
        )
        assert span.end.call_count == exporter.start_observation.call_count
    assert canary not in caplog.text
    assert active_request_id.get() is None


def test_request_id_is_not_a_metric_dimension():
    record = {
        "schema_version": "1.0", "event_type": "tool.completed", "component": "tool",
        "severity": "info", "outcome": "success",
        "correlation_id": "f7d017db-fe53-41a3-a967-1d5e18af195c",
        "event_id": "a9b32d38-7ef7-41af-a45c-1dcedf763d3f",
        "timestamp": "2025-01-15T12:00:00+00:00",
    }
    assert aggregate_metrics([record]) == aggregate_metrics([
        {**record, "request_id": "b20d9943-870c-4c1b-8fc9-0514e865e0bd"}
    ])


def test_mcp_owned_dispatch_retains_context_without_sending_request_id(monkeypatch):
    from citymind.mcp import client as bridge

    calls = []

    async def transport(parameters, tool_name, arguments):
        calls.append(active_request_id.get())
        assert tool_name == "get_city_information"
        assert arguments == {"city_id": "vienna"}
        assert calls[-1] not in parameters.env.values()
        return {"city": "vienna"}

    monkeypatch.setattr(bridge, "_call_stdio", transport)

    async def exercise():
        app = CorrelatedFastAPI()

        @app.get("/")
        async def route():
            return await bridge.call_citymind_mcp_tool("get_city_information", {"city_id": "vienna"})

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.get("/")
        assert active_request_id.get() is None
        return response

    response = asyncio.run(exercise())
    assert response.json() == {"city": "vienna"}
    assert calls == [request_id(response)]
