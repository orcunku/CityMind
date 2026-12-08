"""
CITYMIND MCP Server.

Exposes environmental monitoring tools
through the Model Context Protocol.

The supported stdio server and its tool handlers must not spawn subprocesses.
The SDK owns direct-child cleanup and may leave descendants alive when the
server exits normally. The stdio contract does not include process-tree cleanup.
"""

from mcp.server.fastmcp import FastMCP

from citymind.detection.anomaly import (
    detect_pm25_anomaly,
)
from citymind.tools.measurement_quality import (
    measurement_quality_tool,
)
from citymind.tools.registry import get_tool_spec, read_only_tools


mcp = FastMCP("CityMind")


def build_measurement(
    value: float,
    measured_at: str,
) -> dict:
    """
    Build a measurement dictionary compatible
    with CityMind's ingestion layer.
    """
    return {
        "value": value,
        "period": {
            "datetimeTo": {
                "utc": measured_at,
            }
        },
    }


def analyze_pm25(
    value: float,
    measured_at: str,
) -> dict:
    """
    Analyze a PM2.5 measurement.

    Returns severity, freshness and alert eligibility.

    Does not create or send live alerts.
    """
    measurement = build_measurement(
        value,
        measured_at,
    )
    return detect_pm25_anomaly(measurement)


def check_measurement_quality(
    value: float,
    measured_at: str,
) -> dict:
    """
    Check measurement freshness.

    Returns the measurement quality tool result.

    Does not create or send live alerts.
    """
    measurement = build_measurement(
        value,
        measured_at,
    )
    return measurement_quality_tool(measurement)


def get_city_information(city_id: str) -> dict:
    """Return static city capabilities, not current measurements."""
    from citymind.tools.city_information import (
        get_city_information as read_city_information,
    )

    return read_city_information(city_id)


_handlers = {
    handler.__name__: handler
    for handler in (analyze_pm25, check_measurement_quality, get_city_information)
}
_catalog = read_only_tools()
if set(_handlers) != set(_catalog):
    raise RuntimeError("MCP handlers do not match the read-only tool registry")

for _name in _catalog:
    mcp.add_tool(_handlers[_name], name=_name, description=get_tool_spec(_name).description)


if __name__ == "__main__":
    mcp.run(transport="stdio")
