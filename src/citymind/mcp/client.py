"""
CITYMIND MCP Client Bridge.

Calls tools through the CityMind MCP server
using the standard MCP protocol.
"""

import asyncio
import json
import os
import sys
from pathlib import Path

from citymind.runtime.ownership import await_owned
from citymind.tools.validation import validate_tool_arguments
from anyio import BrokenResourceError, ClosedResourceError, EndOfStream
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError
from citymind.mcp.errors import (
    MCPError,
    MCPConnectionError,
    MCPInvalidResponseError,
    MCPToolExecutionError,
)

_CONNECTION_ERRORS = (OSError, BrokenResourceError, ClosedResourceError, EndOfStream, McpError)


async def call_citymind_mcp_tool(
    tool_name: str,
    arguments: dict,
) -> dict:
    """
    Start the local MCP server, call a tool,
    and return its result as a dictionary.

    Does not send live alerts.
    """

    arguments = validate_tool_arguments(tool_name, arguments)

    allowed_env = (
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
    )

    env = {
        key: os.environ[key]
        for key in allowed_env
        if key in os.environ
    }

    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2])

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "citymind.mcp.server"],
        env=env,
    )

    task = asyncio.create_task(_call_stdio(server_params, tool_name, arguments))
    return await await_owned(task, on_cancel=task.cancel)


async def _call_stdio(server_params, tool_name, arguments):
    try:
        async with stdio_client(server_params) as (
            read,
            write,
        ):
            return await _call_tool_with_session(
                read, write, tool_name, arguments
            )
    except TimeoutError:
        raise
    except _CONNECTION_ERRORS:
        raise MCPConnectionError("MCP connection failed") from None
    except ExceptionGroup as group:
        # MCP/AnyIO task groups may wrap errors raised inside the session.
        _, unexpected = group.split((MCPError, *_CONNECTION_ERRORS))
        if unexpected is not None:
            raise
        for error_type in (TimeoutError, MCPInvalidResponseError, MCPToolExecutionError):
            if group.subgroup(error_type) is not None:
                raise error_type("MCP operation failed") from None
        raise MCPConnectionError("MCP connection failed") from None


async def _call_tool_with_session(
    read, write, tool_name, arguments
):
    async with ClientSession(read, write) as session:
        await session.initialize()

        result = await session.call_tool(
            tool_name,
            arguments=arguments,
        )

        if result.isError:
            raise MCPToolExecutionError(
                f"MCP tool failed: {tool_name}"
            )

        if result.structuredContent is not None:
            data = result.structuredContent
        else:
            if not result.content:
                raise MCPInvalidResponseError(
                    "MCP tool returned no content"
                )

            if result.content[0].type != "text":
                raise MCPInvalidResponseError(
                    "Unexpected MCP response type"
                )

            try:
                data = json.loads(
                    result.content[0].text
                )
            except (json.JSONDecodeError, TypeError) as exc:
                raise MCPInvalidResponseError(
                    "Invalid MCP JSON response"
                ) from exc

        if not isinstance(data, dict):
            raise MCPInvalidResponseError(
                "MCP tool must return a dictionary"
            )

        if tool_name == "get_city_information":
            from citymind.tools.result_validation import (
                validate_city_information_result,
            )

            return validate_city_information_result(
                data,
                arguments["city_id"],
            )

        return data
