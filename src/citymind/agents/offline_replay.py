"""Compose CityMind's investigation stages with caller-supplied offline fixtures."""

import json
from pathlib import Path
from tempfile import gettempdir
from typing import Literal, TypedDict

from langgraph.graph import END

from citymind.agents.evidence import build_investigation_evidence
from citymind.agents.graph import CityMindState, _investigation_stages
from citymind.agents.replay_fixtures import ReplayEmbeddingFixture, ReplayModelFixture, ReplayToolFixture
from citymind.agents.tool_investigation import run_advisory_tool
from citymind.city_registry import get_city_config
from citymind.investigation.config import InvestigationLimits
from citymind.investigation.state import CollectionAttempt, EvidenceGap, StopReason
from citymind.llm.errors import LLMResponseError
from citymind.llm.grounding import GroundedClaim, generate_grounded_claims
from citymind.llm.provider import LLMProvider
from citymind.rag.city_context import retrieve_city_knowledge
from citymind.rag.context import build_rag_context
from citymind.runtime import RuntimeLimitExceeded, RuntimeLimits
from citymind.runtime.context import get_active_budget
from citymind.runtime.graph import RuntimeGraph
from citymind.runtime.nodes import runtime_node
from citymind.tools.executor import ToolDispatch, ToolReason, ToolStatus


class _DocumentProvenance(TypedDict):
    document_id: str
    source_type: str
    source_id: str
    source_reference: str


class _GroundingState(TypedDict, total=False):
    llm_status: Literal["completed", "unavailable", "skipped"]
    grounding_reason: Literal[
        "validated", "invalid_response", "provider_unavailable", "invalid_measurement",
    ]
    claims: list[dict[str, str]]
    documents: list[_DocumentProvenance]


class _ReplayReceipt(TypedDict):
    execution_mode: Literal["offline_fixture_replay"]
    operational_authority: Literal[False]
    live_alert_created: Literal[False]
    simulated_decision: str
    stop_reason: StopReason | None
    remaining_gaps: list[EvidenceGap]
    collection_attempts: list[CollectionAttempt]
    runtime_counts: dict[str, int]


class ReplayOutput(_GroundingState, _ReplayReceipt, total=False):
    rag_status: Literal["completed", "empty", "unavailable"]
    tool_status: ToolStatus
    tool_name: str | None
    tool_reason: ToolReason


class _ReplayState(CityMindState, _ReplayReceipt, total=False):
    tool_name: str | None
    tool_reason: ToolReason
    retrieved_context: str
    rag_status: str
    grounding_reason: str
    claims: list[dict[str, str]]
    documents: list[_DocumentProvenance]


def _ground(state: _ReplayState, provider: LLMProvider) -> _GroundingState:
    try:
        measurement = build_investigation_evidence(state)
    except (ValueError, TypeError, KeyError):
        return {
            "llm_status": "skipped", "grounding_reason": "invalid_measurement",
            "claims": [], "documents": [],
        }

    measurement_claims = [
        GroundedClaim(kind="measurement_value", evidence_id="fixture:measurement",
                      value=str(measurement["value"])),
        GroundedClaim(kind="measurement_time", evidence_id="fixture:measurement",
                      value=measurement["measured_at"]),
        GroundedClaim(kind="measurement_status", evidence_id="fixture:measurement",
                      value=measurement["data_status"]),
    ]
    supported = list(measurement_claims)

    tool_fields = {
        "get_city_information": ("tool_city", "city_id"),
        "analyze_pm25": ("tool_severity", "severity"),
        "check_measurement_quality": ("tool_data_status", "data_status"),
    }
    tool_name = state.get("tool_name")
    tool_result = state.get("tool_result")
    if tool_name is not None and tool_result is not None:
        kind, field = tool_fields[tool_name]
        supported.append(GroundedClaim(
            kind=kind, evidence_id=f"fixture:tool:{tool_name}", value=tool_result[field],
        ))

    context = state["retrieved_context"]
    documents = [
        {key: doc[key] for key in ("document_id", "source_type", "source_id", "source_reference")}
        for doc in json.loads(context)["documents"]
    ]
    supported.extend(
        GroundedClaim(kind="document_retrieved", evidence_id=f"rag:{doc['document_id']}",
                      value=doc["document_id"])
        for doc in documents
    )

    try:
        claims = generate_grounded_claims(provider, supported, context)
    except RuntimeLimitExceeded:
        raise
    except LLMResponseError:
        reason = "invalid_response"
    except Exception:
        reason = "provider_unavailable"
    else:
        return {
            "llm_status": "completed", "grounding_reason": "validated",
            "claims": [claim.model_dump() for claim in claims], "documents": documents,
        }

    return {
        "llm_status": "unavailable", "grounding_reason": reason,
        "claims": [claim.model_dump() for claim in measurement_claims], "documents": documents,
    }


def _receipt(state: _ReplayState) -> _ReplayReceipt:
    budget = get_active_budget()
    if budget is None:
        raise RuntimeError("Replay receipt requires an active runtime budget")
    snapshot = budget.snapshot()
    return {
        "execution_mode": "offline_fixture_replay",
        "operational_authority": False,
        "live_alert_created": False,
        "simulated_decision": state.get("decision", "invalid_input"),
        "stop_reason": state.get("investigation_stop_reason"),
        "remaining_gaps": state.get("investigation_gaps", []),
        "collection_attempts": state.get("investigation_attempts", []),
        "runtime_counts": {
            name: snapshot[name] for name in (
                "agent_steps", "tool_calls", "llm_calls", "retries",
                "total_tokens", "consecutive_failures",
            )
        },
    }


def build_offline_replay_graph(
    *,
    city_id: str,
    llm_provider: ReplayModelFixture,
    embedding_provider: ReplayEmbeddingFixture,
    transport: ReplayToolFixture,
    persist_directory: str | Path,
    fixture_evidence_directory: str | Path | None = None,
    limits: RuntimeLimits | None = None,
) -> RuntimeGraph:
    """Build an async replay with a seeded corpus and an optional synthetic Izmir cache."""
    if type(llm_provider) is not ReplayModelFixture:
        raise ValueError("Replay requires a ReplayModelFixture")
    if type(embedding_provider) is not ReplayEmbeddingFixture:
        raise ValueError("Replay requires a ReplayEmbeddingFixture")
    if type(transport) is not ReplayToolFixture:
        raise ValueError("Replay requires a ReplayToolFixture")
    city = get_city_config(city_id)
    raw_directory = None
    if fixture_evidence_directory is not None:
        if not city.is_core:
            raise ValueError("The fixture evidence collector supports Izmir only")
        try:
            raw_directory = Path(fixture_evidence_directory).resolve(strict=True)
        except (OSError, RuntimeError, TypeError, ValueError):
            raise ValueError("Replay requires an existing synthetic fixture directory") from None
        temp_root = Path(gettempdir()).resolve()
        source_root = Path(__file__).resolve().parents[3]
        if (
            not raw_directory.is_dir() or temp_root not in raw_directory.parents
            or raw_directory.is_relative_to(source_root)
        ):
            raise ValueError("Replay fixture directory must be under temporary storage outside the checkout")
    city_id = city.city_id

    builder = _investigation_stages(
        enable_replanning=True,
        investigation_limits=InvestigationLimits(),
        raw_directory=raw_directory,
        state_schema=_ReplayState,
        output_schema=ReplayOutput,
        safe_stop_next="tool_selection_dispatch",
        rejected_next="replay_receipt",
        completed_next="tool_selection_dispatch",
    )

    @runtime_node
    async def tool_selection_dispatch(state: _ReplayState) -> ToolDispatch:
        return await run_advisory_tool(
            state, llm_provider, city_id=city_id, transport=transport,
        )

    @runtime_node
    def retrieve(_state: _ReplayState) -> dict:
        try:
            context = retrieve_city_knowledge(city_id, embedding_provider, persist_directory)
        except RuntimeLimitExceeded:
            raise
        except Exception:
            return {"rag_status": "unavailable", "retrieved_context": build_rag_context([])}
        status = "completed" if json.loads(context)["documents"] else "empty"
        return {"rag_status": status, "retrieved_context": context}

    builder.add_node("tool_selection_dispatch", tool_selection_dispatch)
    builder.add_node("retrieve_context", retrieve)
    builder.add_node("ground_advisory", runtime_node(lambda state: _ground(state, llm_provider)))
    builder.add_node("replay_receipt", _receipt)
    builder.add_edge("tool_selection_dispatch", "retrieve_context")
    builder.add_edge("retrieve_context", "ground_advisory")
    builder.add_edge("ground_advisory", "replay_receipt")
    builder.add_edge("replay_receipt", END)
    return RuntimeGraph(builder.compile(), limits=limits)
