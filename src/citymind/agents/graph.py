
from citymind.runtime.graph import RuntimeGraph
from citymind.runtime.nodes import runtime_node
from citymind.runtime.context import get_active_budget
from citymind.runtime.ownership import await_owned
from citymind.investigation.state import InvestigationState
from citymind.investigation.config import InvestigationLimits
from citymind.investigation.controller import (
    initialize_investigation,
    investigation_step,
    route_investigation,
)
from citymind.investigation.reporting import (
    investigation_stop_node,
    route_investigation_outcome,
)
import asyncio
import os
from typing import Any, TypedDict

from citymind.agents.coordinator import (
    coordinator_node,
    route_after_coordination,
)
from citymind.agents.memory_node import memory_node
from citymind.agents.executor import execute_agent

from langchain_core.runnables import RunnableLambda
from langgraph.graph import END, START, StateGraph

from citymind.detection.anomaly import detect_pm25_anomaly
from citymind.tools.measurement_quality import (
    measurement_quality_tool,
)


# ============================================================
# CITYMIND - LANGGRAPH AGENT STATE
# ============================================================

class CityMindInput(TypedDict, total=False):
    """Allowed external workflow input."""

    measurement: dict[str, Any]


class CityMindState(InvestigationState, total=False):

    llm_status: str
    llm_investigation: dict | None

    tool_status: str
    tool_result: dict | None

    coordination_status: str
    assigned_task: str
    measurement: dict[str, Any]
    monitoring_status: str
    quality_result: dict[str, Any]
    analysis: dict[str, Any]
    decision: str
    report: dict[str, Any]
    memory_status: str
    incident_id: int | None
    vector_status: str
    proposal_status: str
    action_proposal_id: str | None


# ============================================================
# NODE 1 - MONITORING
# ============================================================

def monitoring_node(state: CityMindState) -> dict:
    """
    Receive and validate the measurement input.
    """

    measurement = state.get("measurement")

    if not isinstance(measurement, dict):
        raise ValueError(
            "A valid measurement dictionary is required"
        )

    return {
        "monitoring_status": "measurement_received"
    }


# ============================================================
# NODE 2 - INVESTIGATION
# ============================================================

def investigation_node(state: CityMindState) -> dict:
    """
    Call the measurement quality tool once.

    Reuse the quality result during PM2.5
    anomaly detection.

    Store both results in LangGraph State.
    """

    measurement = state["measurement"]

    quality = measurement_quality_tool(
        measurement
    )

    analysis = detect_pm25_anomaly(
        measurement,
        quality=quality,
    )

    return {
        "quality_result": quality,
        "analysis": analysis,
    }


# ============================================================
# CONDITIONAL ROUTING
# ============================================================

def route_after_investigation(
    state: CityMindState,
) -> str:
    """
    Route measurements based on data freshness.
    """

    quality = state["quality_result"]

    if quality["data_status"] != "fresh":
        return "historical"

    return "current"


# ============================================================
# NODE 3A - HISTORICAL
# ============================================================

def historical_node(state: CityMindState) -> dict:
    """
    Handle stale measurements safely.

    Historical measurements must never
    generate live alerts.
    """

    return {
        "decision": "historical_analysis_only"
    }


# ============================================================
# NODE 3B - DECISION
# ============================================================

def decision_node(state: CityMindState) -> dict:
    """
    Evaluate current measurements.
    """

    analysis = state["analysis"]

    if analysis["eligible_for_live_alert"]:
        decision = "requires_investigation"

    elif analysis["severity"] == "review":
        decision = "monitor_closely"

    else:
        decision = "no_action_required"

    return {
        "decision": decision
    }


# ============================================================
# NODE 4 - ACTION
# ============================================================

def action_node(state: CityMindState) -> dict:
    """
    Generate a safe evaluation report.

    No real live alerts are created yet.
    """

    analysis = state["analysis"]

    report = {
        "pollutant": analysis["pollutant"],
        "value": analysis["value"],
        "unit": analysis["unit"],
        "severity": analysis["severity"],
        "data_status": analysis["data_status"],
        "decision": state["decision"],
        "live_alert_created": False,
        "message": (
            "Historical data: no live alert permitted."
            if analysis["data_status"] != "fresh"
            else "Measurement evaluated; further checks may be needed."
        ),
    }

    return {
        "report": report
    }


def persist_memory_node(state: CityMindState) -> dict:
    """
    Persist the completed analysis without creating alerts.
    """
    db_path = os.getenv(
        "CITYMIND_DB_PATH",
        "data/citymind_incidents.db",
    )

    chroma_path = os.getenv(
        "CITYMIND_CHROMA_PATH",
        "chroma",
    )

    return memory_node(
        state,
        db_path=db_path,
        chroma_path=chroma_path,
    )


# ============================================================
# BUILD LANGGRAPH WORKFLOW
# ============================================================

def _investigation_stages(
    *,
    enable_replanning: bool,
    investigation_limits: InvestigationLimits,
    raw_directory,
    state_schema=CityMindState,
    output_schema=None,
    safe_stop_next=END,
    rejected_next=END,
    completed_next="action",
) -> StateGraph:
    """Share deterministic stages between the operational and replay graphs."""
    builder = StateGraph(
        state_schema,
        input_schema=CityMindInput,
        output_schema=output_schema,
    )

    # Register nodes
    builder.add_node(
        "coordinator",
        lambda state: execute_agent(
            "coordinator",
            coordinator_node,
            state,
        ),
    )

    builder.add_node(
        "monitoring",
        lambda state: execute_agent(
            "monitoring",
            monitoring_node,
            state,
        ),
    )

    builder.add_node(
        "investigation",
        lambda state: execute_agent(
            "investigation",
            investigation_node,
            state,
        ),
    )

    builder.add_node(
        "historical",
        lambda state: execute_agent(
            "historical",
            historical_node,
            state,
        ),
    )

    builder.add_node(
        "decision",
        lambda state: execute_agent(
            "decision",
            decision_node,
            state,
        ),
    )

    # Entry point
    builder.add_edge(
        START,
        "coordinator",
    )

    builder.add_conditional_edges(
        "coordinator",
        route_after_coordination,
        {
            "investigate": "monitoring",
            "reject": rejected_next,
        },
    )

    builder.add_edge(
        "monitoring",
        "investigation",
    )

    # Conditional routing
    if enable_replanning:
        builder.add_node(
            "evidence_initialization",
            runtime_node(
                lambda state: initialize_investigation(
                    state,
                    limits=investigation_limits,
                )
            ),
        )

        builder.add_node(
            "evidence_collection",
            runtime_node(
                lambda state: investigation_step(
                    state,
                    limits=investigation_limits,
                    raw_directory=raw_directory,
                )
            ),
        )

        builder.add_node(
            "investigation_safe_stop",
            runtime_node(investigation_stop_node),
        )

        builder.add_edge(
            "investigation",
            "evidence_initialization",
        )

        def route_evidence(state):
            if route_investigation(state) == "collect":
                return "collect"

            return route_investigation_outcome(state)

        routes = {
            "collect": "evidence_collection",
            "safe_stop": "investigation_safe_stop",
            "historical": "historical",
            "current": "decision",
        }

        builder.add_conditional_edges(
            "evidence_initialization",
            route_evidence,
            routes,
        )

        builder.add_conditional_edges(
            "evidence_collection",
            route_evidence,
            routes,
        )

        builder.add_edge(
            "investigation_safe_stop",
            safe_stop_next,
        )

    else:
        builder.add_conditional_edges(
            "investigation",
            route_after_investigation,
            {
                "historical": "historical",
                "current": "decision",
            },
        )

    builder.add_edge(
        "historical",
        completed_next,
    )

    builder.add_edge(
        "decision",
        completed_next,
    )

    return builder


def _owned_sync_node(function):
    """Keep synchronous writers and optional providers owned by async graphs."""
    async def run(state):
        budget = get_active_budget()
        task = asyncio.create_task(asyncio.to_thread(function, state))
        return await await_owned(task, on_cancel=budget.cancel if budget else lambda: None)

    return RunnableLambda(function, afunc=run)


def build_citymind_graph(
    *,
    llm_provider=None,
    embedding_provider=None,
    persist_directory="chroma",
    enable_tools: bool = False,
    enable_actions: bool = False,
    enable_replanning: bool = False,
    investigation_limits: InvestigationLimits | None = None,
    raw_directory="data/raw",
):
    """
    Build and compile the CITYMIND agent graph.
    """

    if (llm_provider is None) != (embedding_provider is None):
        raise ValueError("Both investigation providers are required")

    if type(enable_tools) is not bool:
        raise ValueError("Invalid tool configuration")

    if enable_tools and llm_provider is None:
        raise ValueError("Tool selection requires an LLM provider")

    if type(enable_actions) is not bool:
        raise ValueError("Invalid action configuration")

    if type(enable_replanning) is not bool:
        raise ValueError("Invalid replanning configuration")

    if investigation_limits is None:
        investigation_limits = InvestigationLimits()

    if type(investigation_limits) is not InvestigationLimits:
        raise ValueError("Invalid investigation limits")

    llm_enabled = llm_provider is not None

    builder = _investigation_stages(
        enable_replanning=enable_replanning,
        investigation_limits=investigation_limits,
        raw_directory=raw_directory,
    )
    builder.add_node(
        "action",
        lambda state: execute_agent("action", action_node, state),
    )
    builder.add_node(
        "memory",
        _owned_sync_node(lambda state: execute_agent(
            "memory",
            persist_memory_node,
            state,
        )),
    )

    # Finish workflow
    builder.add_edge(
        "action",
        "memory",
    )

    previous_node = "memory"

    if enable_actions:
        from citymind.agents.proposal_node import action_proposal_node

        builder.add_node(
            "action_proposal",
            _owned_sync_node(lambda state: execute_agent(
                "action_proposal",
                lambda isolated_state: action_proposal_node(
                    isolated_state,
                    db_path=os.getenv(
                        "CITYMIND_DB_PATH",
                        "data/citymind_incidents.db",
                    ),
                ),
                state,
            )),
        )

        builder.add_edge(previous_node, "action_proposal")
        previous_node = "action_proposal"

    if enable_tools:
        from citymind.agents.executor import execute_async_agent
        from citymind.agents.tool_investigation import run_tool_investigation

        async def tool_node(state):
            return await execute_async_agent(
                "tool_investigation",
                lambda isolated_state: run_tool_investigation(
                    isolated_state,
                    llm_provider,
                ),
                state,
            )

        builder.add_node("tool_investigation", tool_node)
        builder.add_edge(previous_node, "tool_investigation")
        previous_node = "tool_investigation"

    if llm_enabled:
        from citymind.agents.llm_fallback import (
            run_safe_llm_investigation,
        )

        builder.add_node(
            "llm_investigation",
            _owned_sync_node(lambda state: execute_agent(
                "llm_investigation",
                lambda isolated_state: run_safe_llm_investigation(
                    isolated_state,
                    llm_provider,
                    embedding_provider,
                    persist_directory,
                    db_path=os.getenv(
                        "CITYMIND_DB_PATH",
                        "data/citymind_incidents.db",
                    ),
                ),
                state,
            )),
        )

        builder.add_edge(previous_node, "llm_investigation")
        builder.add_edge("llm_investigation", END)
    else:
        builder.add_edge(previous_node, END)

    return RuntimeGraph(builder.compile())


# ============================================================
# COMPILED CITYMIND AGENT
# ============================================================

citymind_graph = build_citymind_graph()



def _build_keyed_investigation_graph(raw_directory="data/raw"):
    """Build the HTTP analysis and report stages without any business writer."""
    builder = _investigation_stages(
        enable_replanning=True,
        investigation_limits=InvestigationLimits(),
        raw_directory=raw_directory,
    )
    builder.add_node("action", lambda state: execute_agent("action", action_node, state))
    builder.add_edge("action", END)
    return RuntimeGraph(builder.compile())
