"""Cooperative operation deadlines across the trusted HTTP and SQLite boundaries."""

import asyncio
import gc
import sqlite3
from contextlib import closing
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from api_http_test_support import (
    INVESTIGATIONS,
    OPERATOR_HEADERS,
    VALID_PM,
    api_http_app,
    enabled_investigations,
    fixed_measurement_clock,
    investigation_context,
)
from citymind.memory import database
from citymind.runtime import RuntimeDeadlineExceeded, RuntimeLimits
from citymind.runtime import budget as budget_module
from citymind.runtime.context import get_active_budget, operation_scope
from citymind.runtime.graph import RuntimeGraph
from citymind.runtime.sqlite import SQLiteCommitUncertain


@pytest.fixture
def clock(monkeypatch, tmp_path):
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(
        budget_module, "time", SimpleNamespace(monotonic=lambda: clock.now)
    )
    monkeypatch.chdir(tmp_path)
    return clock


def test_nested_graph_cannot_extend_deadline(clock):
    def invoke(*args, **kwargs):
        assert get_active_budget().remaining_seconds() == 1
        clock.now = 160.0

    with operation_scope() as budget:
        clock.now = 159.0
        graph = RuntimeGraph(
            SimpleNamespace(invoke=invoke),
            limits=RuntimeLimits(max_runtime_seconds=120),
        )
        with pytest.raises(RuntimeDeadlineExceeded):
            graph.invoke({"deadline": 900}, config={"metadata": {"deadline": 900}})
        assert get_active_budget() is budget


@pytest.mark.usefixtures("enabled_investigations")
def test_deadline_before_construction(monkeypatch, clock):
    from citymind.agents import graph
    from citymind.api.routers.investigations import run_investigation
    from citymind.api.schemas import PM25Measurement
    from citymind.runtime import context

    create = context.create_runtime_context

    def expired_context():
        runtime = create()
        clock.now = 160.0
        return runtime

    builder = Mock()
    monkeypatch.setattr(context, "create_runtime_context", expired_context)
    monkeypatch.setattr(graph, "build_citymind_graph", builder)
    with pytest.raises(HTTPException) as error:
        run_investigation(PM25Measurement.model_validate(VALID_PM))
    assert error.value.status_code == 503
    builder.assert_not_called()


@pytest.mark.parametrize("commit", [False, True])
@pytest.mark.usefixtures("enabled_investigations", "investigation_context")
def test_post_graph_history_shares_deadline(monkeypatch, tmp_path, clock, commit):
    from citymind.agents import graph
    from citymind.api.routers import investigations
    from citymind.api.schemas import PM25Measurement

    build = graph.build_citymind_graph
    save = investigations.save_investigation

    def slow_build(**kwargs):
        budget = get_active_budget()
        assert budget.remaining_seconds() == 60
        clock.now = 159.0
        return build(raw_directory=tmp_path / "data" / "raw", **kwargs)

    def history(record):
        assert get_active_budget().remaining_seconds() == 1
        if commit:
            history_id = save(record)
            clock.now = 160.0
            return history_id
        clock.now = 160.0
        return save(record)

    monkeypatch.setattr(graph, "build_citymind_graph", slow_build)
    monkeypatch.setattr(investigations, "save_investigation", history)
    with pytest.raises(HTTPException) as error:
        investigations.run_investigation(PM25Measurement.model_validate(VALID_PM))
    assert error.value.status_code == 503
    rows = investigations.list_investigations(db_path=tmp_path / "investigations.db")
    assert len(rows) == int(commit)


def _save(path):
    return database.save_incident(
        10, "2026-01-01", "fresh", "normal", "no_action_required", path
    )


def test_sqlite_lock_clamped_to_remaining_budget(tmp_path, clock, monkeypatch):
    path = tmp_path / "locked.db"
    database.initialize_database(path)
    connect = sqlite3.connect
    waits = []

    class ObserveWait(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql == "BEGIN IMMEDIATE":
                waits.append(self.execute("PRAGMA busy_timeout").fetchone()[0])
            return super().execute(sql, *args)

    with closing(connect(path)) as holder:
        holder.execute("BEGIN IMMEDIATE")
        monkeypatch.setattr(
            sqlite3, "connect", lambda path: connect(path, factory=ObserveWait)
        )
        with operation_scope():
            clock.now = 159.975
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                _save(path)
    assert len(waits) == 1 and 0 < waits[0] <= 25
    assert database.list_recent_incidents(db_path=path) == []


@pytest.mark.parametrize("failure", ["expiry", "uncertain"])
def test_sqlite_commit_fence_outcome_and_connection_close(
    tmp_path, clock, monkeypatch, failure
):
    path = tmp_path / "incidents.db"
    connect = sqlite3.connect
    opened = []

    class InjectOutcome(sqlite3.Connection):
        def execute(self, sql, *args):
            cursor = super().execute(sql, *args)
            if failure == "expiry" and "INSERT INTO incidents" in sql:
                clock.now = 160.0
            return cursor

        def commit(self):
            super().commit()
            if failure == "uncertain" and len(opened) == 2:
                raise sqlite3.OperationalError("injected acknowledgement loss")

    def connect_and_track(path):
        connection = connect(path, factory=InjectOutcome)
        opened.append(connection)
        return connection

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", connect_and_track)
        with operation_scope(), pytest.raises(
            RuntimeDeadlineExceeded if failure == "expiry" else SQLiteCommitUncertain
        ):
            _save(path)
    for connection in opened:
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            connection.execute("SELECT 1")
    rows = database.list_recent_incidents(db_path=path)
    assert len(rows) == (failure == "uncertain")


def test_cancelled_async_writer_retains_ownership_and_fences_late_write(
    tmp_path, monkeypatch
):
    from citymind.agents.graph import _owned_sync_node
    from citymind.runtime.errors import RuntimeOperationCancelled

    async def exercise():
        reached = asyncio.Event()
        cancelled = asyncio.Event()
        finish = Event()
        loop = asyncio.get_running_loop()
        path = tmp_path / "late.db"

        def writer(state):
            loop.call_soon_threadsafe(reached.set)
            assert finish.wait(5)
            with pytest.raises(RuntimeOperationCancelled):
                _save(path)

        with operation_scope() as budget:
            cancel = budget.cancel

            def observe_cancel():
                cancel()
                cancelled.set()

            monkeypatch.setattr(budget, "cancel", observe_cancel)
            task = asyncio.create_task(_owned_sync_node(writer).ainvoke({}))
            try:
                await asyncio.wait_for(reached.wait(), 5)
                task.cancel()
                await asyncio.wait_for(cancelled.wait(), 5)
                assert not task.done()
            finally:
                finish.set()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert not path.exists()

    asyncio.run(exercise())


@pytest.mark.usefixtures("enabled_investigations")
def test_cancelled_http_waiter_keeps_slot_until_worker_finishes(
    api_http_app,
    monkeypatch,
    tmp_path,
    clock,
):
    from threading import BoundedSemaphore

    from httpx import ASGITransport, AsyncClient

    from citymind.agents import graph
    from citymind.api.routers import investigations

    async def exercise():
        reached = asyncio.Event()
        released = asyncio.Event()
        finish = Event()
        loop = asyncio.get_running_loop()
        path = tmp_path / "worker.db"
        calls = 0

        class ObservedSlot(BoundedSemaphore):
            releases = 0

            def release(self, n=1):
                super().release(n)
                self.releases += 1
                loop.call_soon_threadsafe(released.set)

        slot = ObservedSlot(1)
        monkeypatch.setattr(investigations, "_execution_slot", slot)

        def invoke(state):
            nonlocal calls
            calls += 1
            if calls == 1:
                loop.call_soon_threadsafe(reached.set)
                assert finish.wait(10)
                with pytest.raises(RuntimeDeadlineExceeded):
                    _save(path)
            return {}

        monkeypatch.setattr(
            graph,
            "build_citymind_graph",
            lambda **kwargs: SimpleNamespace(invoke=invoke),
        )
        async with AsyncClient(
            transport=ASGITransport(app=api_http_app), base_url="http://test"
        ) as client:

            def post():
                return client.post(
                    INVESTIGATIONS, headers=OPERATOR_HEADERS, json=VALID_PM
                )

            first = asyncio.create_task(post())
            try:
                await asyncio.wait_for(reached.wait(), 5)
                first.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(first, 5)
                clock.now = 160.0
                busy = await post()
                assert busy.status_code == 429
                assert busy.json()["detail"] == "Investigation already running"
                assert slot.releases == 0
            finally:
                finish.set()
                await asyncio.wait_for(released.wait(), 5)
            assert slot.releases == 1
            assert not path.exists()
            assert (await post()).status_code == 200
            assert slot.releases == 2

    asyncio.run(exercise())


def test_cancelled_selector_keeps_worker_slot_and_never_dispatches(
    monkeypatch, tmp_path
):
    from citymind.agents import tool_investigation

    monkeypatch.chdir(tmp_path)

    async def exercise():
        entered = asyncio.Event()
        cancelling = asyncio.Event()
        release = Event()
        loop = asyncio.get_running_loop()
        owned = tool_investigation.await_owned
        dispatch = Mock()
        monkeypatch.setattr(tool_investigation, "dispatch_advisory_tool", dispatch)

        async def observe_ownership(task, *, on_cancel):
            await owned(task, on_cancel=cancelling.set)

        def select(*args, **kwargs):
            loop.call_soon_threadsafe(entered.set)
            assert release.wait(5)
            return object()

        monkeypatch.setattr(tool_investigation, "await_owned", observe_ownership)
        monkeypatch.setattr(tool_investigation, "select_tool", select)
        task = asyncio.create_task(tool_investigation.run_advisory_tool({}, object()))
        try:
            await asyncio.wait_for(entered.wait(), 5)
            task.cancel()
            await asyncio.wait_for(cancelling.wait(), 5)
            assert not task.done()
            busy = await tool_investigation.run_advisory_tool({}, object())
            assert busy["tool_reason"] == "selection_failed"
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        dispatch.assert_not_called()
        assert tool_investigation._selector_slot.acquire(blocking=False)
        tool_investigation._selector_slot.release()

    asyncio.run(exercise())


@pytest.mark.parametrize("global_limit", [False, True])
def test_optional_tool_timeout_preserves_hard_limits_and_accounting(
    clock, monkeypatch, global_limit
):
    from citymind.llm.schemas import ToolSelectionOutput
    from citymind.tools.executor import dispatch_advisory_tool

    selection = ToolSelectionOutput(
        tool_name="get_city_information", reason="city context"
    )
    state = {"decision": "insufficient_evidence"}
    cancellations = []
    monkeypatch.setenv("CITYMIND_TOOL_TIMEOUT_SECONDS", "0.001")

    async def transport(name, arguments):
        assert name == "get_city_information"
        assert arguments == {"city_id": "izmir"}
        if global_limit:
            clock.now = 160.0
            raise TimeoutError
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            cancellations.append(name)
            raise

    async def exercise():
        with operation_scope() as budget:
            operation = dispatch_advisory_tool(
                selection, state, city_id="izmir", transport=transport
            )
            if global_limit:
                with pytest.raises(RuntimeDeadlineExceeded):
                    await operation
            else:
                assert (await operation)["tool_reason"] == "timeout"
                assert cancellations == ["get_city_information"]
                assert budget.remaining_seconds() == 60
            assert budget.snapshot()["tool_calls"] == 1
            assert state == {"decision": "insufficient_evidence"}

    asyncio.run(exercise())


@pytest.mark.parametrize("fails", [False, True])
def test_selector_releases_slot_on_worker_exit(monkeypatch, fails):
    from citymind.agents import tool_investigation as tool

    async def inline(function):
        return function()

    def select(*args, **kwargs):
        if fails:
            raise RuntimeError("controlled failure")
        return "selection"

    async def dispatch(*args, **kwargs):
        return {"tool_reason": "dispatched"}

    monkeypatch.setattr(tool.asyncio, "to_thread", inline)
    monkeypatch.setattr(tool, "select_tool", select)
    monkeypatch.setattr(tool, "dispatch_advisory_tool", dispatch)
    assert asyncio.run(tool.run_advisory_tool({}, object()))["tool_reason"] == (
        "selection_failed" if fails else "dispatched"
    )
    assert tool._selector_slot.acquire(blocking=False)
    tool._selector_slot.release()


def test_selector_queued_cancellation_revokes_late_start(monkeypatch):
    from citymind.agents import tool_investigation as tool

    retained = []
    worker_scheduled = None
    owner_task = None

    async def enqueue(function):
        retained.append(function)
        worker_scheduled.set()
        await asyncio.Future()

    def forbidden(*args, **kwargs):
        pytest.fail("cancelled queued selector executed")

    monkeypatch.setattr(tool.asyncio, "to_thread", enqueue)
    monkeypatch.setattr(tool, "select_tool", forbidden)
    monkeypatch.setattr(tool, "dispatch_advisory_tool", forbidden)

    async def shut_down():
        nonlocal owner_task, worker_scheduled
        worker_scheduled = asyncio.Event()
        owner_task = asyncio.create_task(tool.run_advisory_tool({}, object()))
        await worker_scheduled.wait()
        assert (await tool.run_advisory_tool({}, object()))["tool_reason"] == "selection_failed"
        gc.collect()
        # asyncio.run shuts down and cancels both the owner and queued task.

    asyncio.run(shut_down())
    assert owner_task is not None and owner_task.cancelled()
    assert retained[0]() is None  # The old queued callback cannot take ownership back.
    assert tool._selector_slot.acquire(blocking=False)
    tool._selector_slot.release()

    async def inline(function):
        return function()

    monkeypatch.setattr(tool.asyncio, "to_thread", inline)
    monkeypatch.setattr(tool, "select_tool", Mock(side_effect=RuntimeError("controlled failure")))
    assert asyncio.run(tool.run_advisory_tool({}, object()))["tool_reason"] == "selection_failed"
    assert tool._selector_slot.acquire(blocking=False)
    tool._selector_slot.release()


def test_selector_releases_saturated_executor_queue_on_loop_shutdown(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from citymind.agents import tool_investigation as tool

    release = Event()
    submitted = 0

    class SaturatedExecutor(ThreadPoolExecutor):
        def submit(self, *args, **kwargs):
            nonlocal submitted
            future = super().submit(*args, **kwargs)
            submitted += 1
            if submitted == 2:
                queued.set()
            return future

    select = Mock(side_effect=RuntimeError("controlled failure"))
    monkeypatch.setattr(tool, "select_tool", select)

    async def shut_down():
        nonlocal queued
        queued = asyncio.Event()
        loop = asyncio.get_running_loop()
        loop.set_default_executor(SaturatedExecutor(max_workers=1))
        loop.run_in_executor(None, release.wait, 10)
        asyncio.create_task(tool.run_advisory_tool({}, object()))
        await queued.wait()
        assert (await tool.run_advisory_tool({}, object()))["tool_reason"] == "selection_failed"
        worker = next(task for task in asyncio.all_tasks() if task.get_coro().__name__ == "to_thread")
        worker.add_done_callback(lambda _: release.set())

    queued = None
    try:
        asyncio.run(shut_down())
    finally:
        release.set()
    select.assert_not_called()
    assert tool._selector_slot.acquire(blocking=False)
    tool._selector_slot.release()
    result = asyncio.run(tool.run_advisory_tool({}, object()))
    assert result["tool_reason"] == "selection_failed"
    select.assert_called_once()
