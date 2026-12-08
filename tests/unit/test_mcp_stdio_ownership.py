"""Controlled local stdio tests using the installed SDK process owner."""

import asyncio
import importlib
import os
import signal
import sys

import pytest

from citymind.mcp import client

stdio = importlib.import_module("mcp.client.stdio")
CHILD = """
import json
import signal
import sys

stage = sys.argv[1]
if stage == "stubborn":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)

for line in sys.stdin:
    message = json.loads(line)
    method = message.get("method")
    if method == "initialize":
        if stage == "init":
            continue
        result = {
            "protocolVersion": message["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "local fixture", "version": "1"},
        }
    elif method == "tools/list":
        # ClientSession fetches the catalog to validate the first tool result.
        result = {"tools": [{
            "name": "check_measurement_quality",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "value": {"type": "number"},
                    "measured_at": {"type": "string"},
                },
                "required": ["value", "measured_at"],
            },
            "outputSchema": {
                "type": "object",
                "properties": {"fixture": {"const": True}},
                "required": ["fixture"],
            },
        }]}
    elif method == "tools/call":
        if stage in {"tool", "stubborn"}:
            continue
        result = {"content": [], "structuredContent": {"fixture": True}}
    else:
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)

if stage == "stubborn":
    signal.pause()
"""


def assert_reaped(process, returncode):
    assert process.returncode == returncode
    with pytest.raises(ChildProcessError):
        os.waitpid(process.pid, os.WNOHANG)
    with pytest.raises(ProcessLookupError):
        os.kill(process.pid, 0)


@pytest.mark.skipif(
    sys.platform != "linux", reason="Exercises Linux child process reaping"
)
@pytest.mark.parametrize(
    ("stage", "interrupt"),
    [
        ("normal", None),
        ("init", "timeout"),
        ("tool", "timeout"),
        ("init", "cancel"),
        ("tool", "cancel"),
        ("stubborn", "cancel"),
    ],
)
def test_local_mcp_process_exit_and_reaping(tmp_path, monkeypatch, stage, interrupt):
    script = tmp_path / "child.py"
    script.write_text(CHILD, encoding="utf-8")
    params_type = client.StdioServerParameters
    processes = []
    spawn = stdio._create_platform_compatible_process

    async def observe_spawn(*args, **kwargs):
        process = await spawn(*args, **kwargs)
        processes.append(process)
        return process

    parameters = {"stage": stage}

    def local_parameters(**kwargs):
        return params_type(
            command=sys.executable,
            args=["-B", str(script), parameters["stage"]],
            env=kwargs["env"],
        )

    monkeypatch.setattr(stdio, "_create_platform_compatible_process", observe_spawn)
    monkeypatch.setattr(client, "StdioServerParameters", local_parameters)

    async def exercise():
        reached = asyncio.Event()
        phase = "initialize" if stage == "init" else "call_tool"
        original = getattr(client.ClientSession, phase)

        async def observe_phase(self, *args, **kwargs):
            reached.set()
            return await original(self, *args, **kwargs)

        monkeypatch.setattr(client.ClientSession, phase, observe_phase)
        operation_timeout = asyncio.timeout(None)

        async def call():
            async with operation_timeout:
                return await client.call_citymind_mcp_tool(
                    "check_measurement_quality",
                    {"value": 10, "measured_at": "2026-01-01T00:00:00+00:00"},
                )

        task = asyncio.create_task(call())
        try:
            if interrupt is None:
                assert await asyncio.wait_for(task, 10) == {"fixture": True}
            else:
                await asyncio.wait_for(reached.wait(), 10)
                if interrupt == "cancel":
                    task.cancel()
                    expected = asyncio.CancelledError
                else:
                    operation_timeout.reschedule(asyncio.get_running_loop().time())
                    expected = TimeoutError
                with pytest.raises(expected):
                    await asyncio.wait_for(asyncio.shield(task), 10)

            (process,) = processes
            assert_reaped(process, -signal.SIGKILL if stage == "stubborn" else 0)
            if interrupt is not None:
                # The same client entry point can start and reap another owned child.
                parameters["stage"] = "normal"
                assert await asyncio.wait_for(
                    client.call_citymind_mcp_tool(
                        "check_measurement_quality",
                        {"value": 10, "measured_at": "2026-01-01T00:00:00+00:00"},
                    ),
                    10,
                ) == {"fixture": True}
                assert len(processes) == 2
                assert_reaped(processes[-1], 0)
        finally:
            if not task.done():
                task.cancel()
            for process in processes:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
            if not task.done():
                await asyncio.gather(task, return_exceptions=True)

    asyncio.run(exercise())


def test_repeated_waiter_cancellation_does_not_interrupt_owned_cleanup(monkeypatch):
    async def exercise():
        entered = asyncio.Event()
        cleaning = asyncio.Event()
        release_cleanup = asyncio.Event()
        completed = asyncio.Event()

        async def fake_stdio(*args):
            try:
                entered.set()
                await asyncio.Future()
            finally:
                cleaning.set()
                await release_cleanup.wait()
                completed.set()

        monkeypatch.setattr(client, "_call_stdio", fake_stdio)
        task = asyncio.create_task(
            client.call_citymind_mcp_tool(
                "check_measurement_quality",
                {"value": 10, "measured_at": "2026-01-01T00:00:00+00:00"},
            )
        )
        try:
            await asyncio.wait_for(entered.wait(), 5)
            task.cancel()
            await asyncio.wait_for(cleaning.wait(), 5)
            task.cancel()
            assert not task.done()
        finally:
            release_cleanup.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert completed.is_set()

    asyncio.run(exercise())


def test_supported_stdio_handlers_have_no_direct_process_creation():
    import ast
    from pathlib import Path

    root = Path(client.__file__).resolve().parents[1]
    modules = (
        "mcp/server", "detection/anomaly", "ingestion/data_quality",
        "tools/measurement_quality", "tools/city_information", "tools/registry",
        "tools/result_validation", "ingestion/pollutant_analysis", "city_registry",
    )
    prohibited = {
        "subprocess", "multiprocessing", "fork", "forkpty", "system", "popen",
        "Popen", "posix_spawn", "posix_spawnp", "create_subprocess_exec",
        "create_subprocess_shell", "open_process", "run_process",
    }
    for module in modules:
        path = root / (module + ".py")
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        names = {
            node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)
        } | {
            node.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.alias)
        }
        assert not prohibited.intersection(names), module
