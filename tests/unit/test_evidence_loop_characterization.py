"""Characterize the deterministic evidence loop with synthetic local inputs."""

import json
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from citymind.actions import executor as action_executor, repository as actions
from citymind.agents import graph, memory_node, proposal_node
from citymind.api.routers import investigations
from citymind.api.schemas import PM25Measurement
from citymind.audit import logger as audit_logger
from citymind.ingestion import data_quality
from citymind.investigation import collector, controller, normalizer, repository, service
from citymind.investigation.config import InvestigationLimits
from citymind.investigation.reporting import route_investigation_outcome
from citymind.memory import indexer, semantic_indexer, semantic_store
from citymind.memory.database import get_incident
from citymind.network.client import SecureHTTPClient
from citymind.runtime import budget, graph as runtime_graph
from citymind.runtime import context as runtime_context
from citymind.runtime.config import RuntimeLimits
from citymind.runtime.errors import (
    AgentStepLimitExceeded,
    RuntimeDeadlineExceeded,
    ToolCallLimitExceeded,
)


NOW = datetime(2025, 1, 15, 12, tzinfo=timezone.utc)
MEASURED_AT = NOW - timedelta(minutes=15)
INDEPENDENT = "independent_measurement"
WEATHER = "meteorological_context"
TEMPORAL = "temporal_context"
ALL_GAPS = [INDEPENDENT, WEATHER, TEMPORAL]
SOURCES = ["weather", "pm25_history"]


class FixedUTC(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW.astimezone(tz) if tz is not None else NOW.replace(tzinfo=None)


def measurement(value=42.0, measured_at=MEASURED_AT):
    return {"value": value, "period": {"datetimeTo": {"utc": measured_at.isoformat()}}}


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(data_quality, "datetime", FixedUTC)
    monkeypatch.setattr(normalizer, "datetime", FixedUTC)
    monkeypatch.setenv("CITYMIND_OBSERVABILITY_ENABLED", "false")
    monkeypatch.setenv("CITYMIND_INVESTIGATION_DB_PATH", str(tmp_path / "history.db"))
    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "False")
    for field in RuntimeLimits.__dataclass_fields__:
        monkeypatch.delenv(f"CITYMIND_{field.upper()}", raising=False)

    # Keep any audit handler from another test outside this test's log.
    previous = audit_logger._HANDLER
    if previous is not None:
        audit_logger._LOGGER.removeHandler(previous)
    with monkeypatch.context() as audit_patch:
        audit_patch.setattr(audit_logger, "_HANDLER", None)
        try:
            audit_logger.configure_audit_logger(tmp_path / "audit")
            yield tmp_path
        finally:
            audit_logger.close_audit_logger()
            if previous is not None:
                audit_logger._LOGGER.addHandler(previous)


@pytest.fixture
def cache(workspace):
    directory = workspace / "data" / "raw"
    directory.mkdir(parents=True)
    return directory


@pytest.fixture
def weather_document():
    return {
        "source": "Open-Meteo",
        "data_type": "modeled_weather",
        "location": "Izmir, Turkiye",
        "retrieved_at": NOW.isoformat(),
        "validated_data": {
            "time": MEASURED_AT.isoformat(),
            "temperature_2m": 14.0,
            "relative_humidity_2m": 63.0,
            "wind_speed_10m": 8.0,
        },
    }


@pytest.fixture
def history_document():
    return {
        "source": "OpenAQ",
        "data_type": "historical_station_measurements",
        "retrieved_at": NOW.isoformat(),
        "pollutant": "pm25",
        "unit": "µg/m³",
        "station_id": 2946,
        "sensor_id": 2078778,
        "data": {"results": [
            measurement(41.0, MEASURED_AT - timedelta(hours=hours))
            for hours in (1, 2, 3, 4)
        ]},
    }


def write_document(cache, name, document):
    (cache / name).write_text(json.dumps(document), encoding="utf-8")


@pytest.fixture
def populated_cache(cache, weather_document, history_document):
    write_document(cache, "weather_synthetic.json", weather_document)
    write_document(cache, "openaq_pm25_synthetic.json", history_document)
    return cache


@pytest.fixture
def runtime_trace(monkeypatch):
    create_context = runtime_context.create_runtime_context
    contexts = []

    def record_context(limits=None):
        context = create_context(limits)
        contexts.append(context)
        return context

    collect = Mock(wraps=controller.collect_evidence)
    monkeypatch.setattr(runtime_context, "create_runtime_context", record_context)
    monkeypatch.setattr(runtime_graph, "create_runtime_context", record_context)
    monkeypatch.setattr(controller, "collect_evidence", collect)
    return contexts, collect


def assert_usage(trace, *, steps, tools, sources=SOURCES, error=None):
    contexts, collect = trace
    (context,) = contexts
    assert runtime_context.active_runtime.get() is None
    snapshot = context.budget.snapshot()
    assert snapshot["agent_steps"] == steps
    assert snapshot["tool_calls"] == tools
    assert snapshot["llm_calls"] == 0
    assert snapshot["terminated"] is (error is not None)
    assert snapshot["termination_reason"] == (error().to_dict() if error else None)
    assert [call.args[0] for call in collect.call_args_list] == sources
    return context.budget


@pytest.fixture
def isolated_side_effects(monkeypatch, workspace):
    def forbidden(label):
        return Mock(side_effect=AssertionError(f"Unexpected {label}"))

    boundaries = (
        (graph, "persist_memory_node"),
        (memory_node, "save_incident"),
        (memory_node, "index_sqlite_incident"),
        (indexer, "save_incident_vector"),
        (proposal_node, "action_proposal_node"),
        (actions, "save_action_proposal"),
        # Guard against future routing. Current graph paths never reach
        # either operation, so these spies exercise no denial policy.
        (action_executor, "execute_approved_action"),
        (semantic_indexer, "index_semantic_incident"),
        (semantic_store, "save_semantic_document"),
        (SecureHTTPClient, "__init__"),
    )
    spies = []
    for owner, name in boundaries:
        spy = forbidden(name)
        monkeypatch.setattr(owner, name, spy)
        spies.append(spy)

    # These stand-ins record calls but have no provider methods. Missing
    # attribute access is unrecorded. The graph update sequence verifies
    # that execution bypassed the advisory node.
    llm = Mock(spec=[], name="llm")
    embedding = Mock(spec=[], name="embedding")
    yield llm, embedding

    for spy in spies:
        spy.assert_not_called()
    assert llm.mock_calls == embedding.mock_calls == []
    assert not (workspace / "citymind_test_incidents.db").exists()
    assert not (workspace / "citymind_test_chroma").exists()


@pytest.mark.parametrize(
    "value, measured_at, severity, freshness, decision",
    [
        pytest.param(10.0, MEASURED_AT, "normal", "fresh", "no_action_required", id="normal"),
        pytest.param(
            42.0, NOW - timedelta(hours=25), "high", "stale",
            "historical_analysis_only", id="historical",
        ),
    ],
)
def test_replanning_preserves_ordinary_decision(
    workspace, cache, runtime_trace, value, measured_at, severity, freshness, decision
):
    workflow = graph.build_citymind_graph(enable_replanning=True, raw_directory=cache)
    result = workflow.invoke({"measurement": measurement(value, measured_at)})

    assert result["decision"] == result["report"]["decision"] == decision
    assert result["report"]["severity"] == severity
    assert result["report"]["data_status"] == freshness
    assert result["report"]["live_alert_created"] is False
    assert result["investigation_status"] == "not_required"
    assert result["investigation_stop_reason"] == "investigation_not_required"
    assert result["investigation_gaps"] == result["investigation_evidence"] == []
    assert result["investigation_round"] == 0
    assert result["investigation_attempted_sources"] == []
    assert result["investigation_attempts"] == []
    assert result["investigation_gap_assessments"] == {}
    assert_usage(runtime_trace, steps=7, tools=0, sources=[])

    assert result["memory_status"] == "saved"
    incident_id = result["incident_id"]
    assert type(incident_id) is int and incident_id > 0
    row = get_incident(incident_id, db_path=workspace / "citymind_test_incidents.db")
    assert row is not None
    assert row["id"] == incident_id
    assert row["decision"] == decision
    assert row["measurement_value"] == value
    assert row["measured_at"] == measured_at.isoformat()
    assert row["severity"] == severity
    assert row["data_status"] == freshness


def test_invalid_initial_evidence_stops_the_controller(populated_cache, runtime_trace):
    state = {"measurement": measurement()}
    state.update(graph.investigation_node(state))
    state["analysis"]["value"] = 99.0

    result = controller.run_bounded_investigation(state, raw_directory=populated_cache)

    assert result == {
        "investigation_status": "insufficient",
        "investigation_round": 0,
        "investigation_evidence": [],
        "investigation_attempts": [],
        "investigation_attempted_sources": [],
        "investigation_gap_assessments": {"validated_initial_evidence": "open"},
        "investigation_gaps": ["validated_initial_evidence"],
        "investigation_stop_reason": "invalid_initial_evidence",
    }
    assert controller.route_investigation(result) == "finish"
    runtime_trace[1].assert_not_called()


def test_invalid_initial_evidence_routes_to_real_graph_safe_stop(
    populated_cache, runtime_trace, isolated_side_effects,
):
    class NumericReading(IntEnum):
        ELEVATED = 42

    # The graph's Python measurement input accepts an int subclass. The
    # evidence validator requires an exact built-in numeric type.
    workflow = graph.build_citymind_graph(
        enable_replanning=True, enable_actions=True, raw_directory=populated_cache,
    )
    updates = list(workflow.stream(
        {"measurement": measurement(NumericReading.ELEVATED)}, stream_mode="updates",
    ))

    assert [next(iter(update)) for update in updates] == [
        "coordinator", "monitoring", "investigation", "evidence_initialization",
        "investigation_safe_stop",
    ]
    terminal = updates[-1]["investigation_safe_stop"]
    assert terminal["decision"] == "insufficient_evidence"
    assert terminal["report"]["live_alert_created"] is False
    assert terminal["report"]["investigation"] == {
        "status": "insufficient",
        "rounds": 0,
        "stop_reason": "invalid_initial_evidence",
        "attempted_sources": [],
        "remaining_gaps": ["validated_initial_evidence"],
        "evidence": [],
    }
    assert_usage(runtime_trace, steps=5, tools=0, sources=[])


def test_malformed_measurement_is_rejected_before_evidence_initialization(
    populated_cache, runtime_trace, isolated_side_effects,
):
    workflow = graph.build_citymind_graph(
        enable_replanning=True, enable_actions=True, raw_directory=populated_cache,
    )

    result = workflow.invoke({"measurement": measurement("42")})

    assert result["coordination_status"] == "rejected"
    assert result["assigned_task"] == "reject_invalid_measurement"
    assert "investigation_status" not in result
    assert "decision" not in result
    assert_usage(runtime_trace, steps=1, tools=0, sources=[])


@pytest.mark.parametrize("value,severity", [(25.0, "review"), (42.0, "high")])
def test_elevated_graph_settles_context_and_bypasses_authority_nodes(
    populated_cache, runtime_trace, isolated_side_effects, value, severity
):
    llm, embedding = isolated_side_effects
    workflow = graph.build_citymind_graph(
        enable_replanning=True,
        enable_actions=True,
        llm_provider=llm,
        embedding_provider=embedding,
        raw_directory=populated_cache,
    )

    updates = list(workflow.stream({"measurement": measurement(value)}, stream_mode="updates"))

    assert [next(iter(update)) for update in updates] == [
        "coordinator", "monitoring", "investigation", "evidence_initialization",
        "evidence_collection", "evidence_collection", "investigation_safe_stop",
    ]
    initial = updates[3]["evidence_initialization"]
    assert initial["investigation_status"] == "insufficient"
    assert initial["investigation_gaps"] == ALL_GAPS
    assert initial["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable", WEATHER: "open", TEMPORAL: "open",
    }
    assert initial["investigation_attempted_sources"] == []
    assert initial["investigation_stop_reason"] is None

    weather = updates[4]["evidence_collection"]
    assert weather["investigation_gaps"] == [INDEPENDENT, TEMPORAL]
    assert weather["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable", WEATHER: "resolved", TEMPORAL: "open",
    }
    assert weather["investigation_round"] == 1
    assert weather["investigation_attempted_sources"] == ["weather"]
    assert weather["investigation_stop_reason"] is None
    (modeled,) = weather["investigation_evidence"]
    assert (modeled["source"], modeled["kind"]) == ("Open-Meteo", "modeled_weather")

    history = updates[5]["evidence_collection"]
    assert history["investigation_gaps"] == [INDEPENDENT]
    assert history["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable", WEATHER: "resolved", TEMPORAL: "resolved",
    }
    assert history["investigation_attempts"] == [
        {"source": source, "status": "accepted", "reason": "evidence_admitted"}
        for source in SOURCES
    ]
    additional = history["investigation_evidence"]
    assert additional[0] == modeled
    assert len(additional) == len({item["evidence_id"] for item in additional}) == 4
    for item in additional[1:]:
        assert (item["source"], item["kind"]) == ("OpenAQ", "historical_measurements")
        assert item["payload"]["sensor_id"] == 2078778
        assert datetime.fromisoformat(item["observed_at"]) < MEASURED_AT

    terminal = updates[-1]["investigation_safe_stop"]
    assert terminal["decision"] == terminal["report"]["decision"] == "insufficient_evidence"
    assert terminal["report"]["severity"] == severity
    assert terminal["report"]["live_alert_created"] is False
    assert terminal["report"]["investigation"] == {
        "status": "insufficient",
        "rounds": 2,
        "stop_reason": "round_limit_reached",
        "attempted_sources": SOURCES,
        "remaining_gaps": [INDEPENDENT],
        "evidence": additional,
    }
    assert_usage(runtime_trace, steps=7, tools=2)


@pytest.mark.parametrize(
    "scenario, gaps, count",
    [
        ("missing_weather", [INDEPENDENT, WEATHER], 3),
        ("missing_history", [INDEPENDENT, TEMPORAL], 1),
        ("malformed_json", [INDEPENDENT, WEATHER], 3),
        ("duplicate", [INDEPENDENT], 2),
        ("conflict", [INDEPENDENT, TEMPORAL], 1),
        ("partial_conflict", [INDEPENDENT], 2),
        ("rejected_weather", [INDEPENDENT, WEATHER], 3),
        ("rejected_history", [INDEPENDENT, TEMPORAL], 1),
        ("unavailable", ALL_GAPS, 0),
        ("scan_limit", ALL_GAPS, 0),
    ],
)
def test_context_admission_and_source_exhaustion(
    cache, weather_document, history_document, monkeypatch, runtime_trace,
    isolated_side_effects, scenario, gaps, count
):
    if scenario == "rejected_weather":
        weather_document["validated_data"]["relative_humidity_2m"] = 101.0
    if scenario == "rejected_history":
        history_document["sensor_id"] = 123
    if scenario in ("duplicate", "conflict", "partial_conflict"):
        first = history_document["data"]["results"][0]
        second = measurement(
            first["value"] if scenario == "duplicate" else 60.0,
            MEASURED_AT - timedelta(hours=1),
        )
        unaffected = history_document["data"]["results"][1]
        history_document["data"]["results"] = [first, second]
        if scenario == "partial_conflict":
            history_document["data"]["results"].append(unaffected)
    if scenario == "malformed_json":
        (cache / "weather_broken.json").write_text("{ invalid", encoding="utf-8")
    elif scenario != "missing_weather":
        write_document(cache, "weather_synthetic.json", weather_document)
    if scenario != "missing_history":
        write_document(cache, "openaq_pm25_synthetic.json", history_document)
    if scenario == "unavailable":
        scan = Mock(side_effect=PermissionError("Synthetic cache denial"))
        monkeypatch.setattr(collector, "os", SimpleNamespace(scandir=scan))
    if scenario == "scan_limit":
        monkeypatch.setattr(collector, "MAX_DIRECTORY_ENTRIES", 1)

    workflow = graph.build_citymind_graph(
        enable_replanning=True,
        investigation_limits=InvestigationLimits(max_rounds=3),
        raw_directory=cache,
    )
    result = workflow.invoke({"measurement": measurement()})

    assert result["decision"] == "insufficient_evidence"
    assert result["investigation_status"] == "insufficient"
    assert result["investigation_stop_reason"] == "no_additional_source"
    assert result["investigation_gaps"] == gaps
    assert result["investigation_round"] == 2
    assert result["investigation_attempted_sources"] == SOURCES
    accepted = ("accepted", "evidence_admitted")
    empty = ("empty", "no_local_records")
    rejected = ("rejected", "no_eligible_evidence")
    unavailable = ("unavailable", "cache_read_failed")
    outcomes = {
        "missing_weather": (empty, accepted),
        "missing_history": (accepted, empty),
        "malformed_json": (("rejected", "invalid_local_records"), accepted),
        "duplicate": (accepted, accepted),
        "conflict": (accepted, ("conflicting", "conflicting_observations")),
        "partial_conflict": (accepted, accepted),
        "rejected_weather": (rejected, accepted),
        "rejected_history": (accepted, rejected),
        "unavailable": (unavailable, unavailable),
        "scan_limit": (("unavailable", "cache_scan_limit"),) * 2,
    }
    assert result["investigation_attempts"] == [
        {"source": source, "status": status, "reason": reason}
        for source, (status, reason) in zip(SOURCES, outcomes[scenario], strict=True)
    ]
    assert result["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable",
        WEATHER: "open" if WEATHER in gaps else "resolved",
        TEMPORAL: "open" if TEMPORAL in gaps else "resolved",
    }
    evidence = result["investigation_evidence"]
    assert len(evidence) == len({item["evidence_id"] for item in evidence}) == count
    assert_usage(runtime_trace, steps=7, tools=2)
    if scenario == "unavailable":
        assert scan.call_count == 2
    if scenario == "partial_conflict":
        # The accepted attempt summarizes the surviving record. The conflicting
        # group is excluded from evidence and has no separate outcome reason.
        assert evidence[1]["observed_at"] == (MEASURED_AT - timedelta(hours=2)).isoformat()


@pytest.mark.parametrize("readable_neighbor", [False, True], ids=["unreadable-only", "partial-read"])
def test_weather_file_open_failure(
    cache, weather_document, monkeypatch, runtime_trace, isolated_side_effects,
    readable_neighbor,
):
    denied_path = cache / "weather_z_denied.json"
    write_document(cache, denied_path.name, weather_document)
    if readable_neighbor:
        write_document(cache, "weather_a_readable.json", weather_document)

    original_open = collector.os.open
    deny = Mock(side_effect=PermissionError("Synthetic weather file denial"))

    def open_candidate(path, *args, **kwargs):
        if path == denied_path:
            return deny(path, *args, **kwargs)
        return original_open(path, *args, **kwargs)

    workflow = graph.build_citymind_graph(
        enable_replanning=True, enable_actions=True, raw_directory=cache,
    )
    with monkeypatch.context() as file_open:
        file_open.setattr(collector.os, "open", open_candidate)
        result = workflow.invoke({"measurement": measurement()})

    deny.assert_called_once_with(
        denied_path, collector.os.O_RDONLY | collector.os.O_NOFOLLOW | collector.os.O_NONBLOCK,
    )
    # A surviving file can produce an accepted summary without a separate
    # diagnostic for the file that could not be opened.
    weather_outcome = (
        {"status": "accepted", "reason": "evidence_admitted"}
        if readable_neighbor
        else {"status": "unavailable", "reason": "cache_read_failed"}
    )
    assert result["investigation_attempts"] == [
        {"source": "weather", **weather_outcome},
        {"source": "pm25_history", "status": "empty", "reason": "no_local_records"},
    ]
    assert [item["kind"] for item in result["investigation_evidence"]] == (
        ["modeled_weather"] if readable_neighbor else []
    )
    assert result["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable",
        WEATHER: "resolved" if readable_neighbor else "open",
        TEMPORAL: "open",
    }
    assert result["investigation_gaps"] == ([INDEPENDENT, TEMPORAL] if readable_neighbor else ALL_GAPS)
    assert result["decision"] == "insufficient_evidence"
    assert result["report"]["live_alert_created"] is False
    assert_usage(runtime_trace, steps=7, tools=2)


@pytest.mark.parametrize(
    "provider, kind, duplicate_id",
    [
        pytest.param("OpenAQ", "historical_measurements", True, id="duplicate-id"),
        pytest.param("Open-Meteo", "historical_measurements", False, id="wrong-provider"),
        pytest.param("OpenAQ", "modeled_weather", False, id="wrong-kind"),
    ],
)
def test_wrong_source_and_duplicate_candidates_do_not_settle_history(
    populated_cache, monkeypatch, isolated_side_effects, provider, kind, duplicate_id,
):
    state = {"measurement": measurement()}
    state.update(graph.investigation_node(state))
    initial = controller.initialize_investigation(state)
    after_weather = controller.investigation_step(
        {**state, **initial}, raw_directory=populated_cache,
    )
    (modeled,) = after_weather["investigation_evidence"]
    history = collector.collect_evidence("pm25_history", MEASURED_AT, raw_directory=populated_cache)
    assert isinstance(history, list)
    sample = history[0]
    candidate = normalizer.make_record(
        provider, kind, normalizer.parse_utc(sample["observed_at"]), sample["payload"],
    )
    # Recompute the ID for a mismatched provider or kind so deduplication
    # cannot mask a regression in either source-matching check.
    if duplicate_id:
        assert candidate == sample
        candidate["evidence_id"] = modeled["evidence_id"]
    else:
        assert candidate["evidence_id"] != modeled["evidence_id"]
    collect = Mock(return_value=[candidate])
    monkeypatch.setattr(controller, "collect_evidence", collect)

    result = controller.investigation_step({**state, **after_weather}, raw_directory=populated_cache)

    assert result["investigation_evidence"] == [modeled]
    assert result["investigation_round"] == 2
    assert result["investigation_gaps"] == [INDEPENDENT, TEMPORAL]
    assert result["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable", WEATHER: "resolved", TEMPORAL: "open",
    }
    assert result["investigation_status"] == "insufficient"
    assert result["investigation_attempts"][-1] == {
        "source": "pm25_history", "status": "rejected", "reason": "no_new_eligible_evidence",
    }
    assert route_investigation_outcome(result) == "safe_stop"
    collect.assert_called_once_with(
        "pm25_history", MEASURED_AT, raw_directory=populated_cache, max_records=3,
    )


def test_controller_caps_oversized_candidate_batch(
    populated_cache, monkeypatch, runtime_trace, isolated_side_effects,
):
    limits = InvestigationLimits(max_evidence_records=2)
    collect = controller.collect_evidence
    history_batch = []

    def collect_candidates(source, reference_time, *, raw_directory, max_records):
        if source == "pm25_history":
            # One record slot remains after weather. Simulate a collector
            # returning three valid candidates despite the smaller request.
            assert max_records == 1
            candidates = collect(source, reference_time, raw_directory=raw_directory, max_records=3)
            assert isinstance(candidates, list)
            history_batch.extend(candidates)
            return candidates
        return collect(source, reference_time, raw_directory=raw_directory, max_records=max_records)

    monkeypatch.setattr(controller, "collect_evidence", collect_candidates)
    workflow = graph.build_citymind_graph(
        enable_replanning=True, enable_actions=True, investigation_limits=limits,
        raw_directory=populated_cache,
    )
    result = workflow.invoke({"measurement": measurement()})

    assert len({item["evidence_id"] for item in history_batch}) == len(history_batch) == 3
    evidence = result["investigation_evidence"]
    assert len(evidence) == limits.max_evidence_records == 2
    assert evidence[0]["kind"] == "modeled_weather"
    assert evidence[1:] == history_batch[:1]
    assert result["investigation_attempts"] == [
        {"source": source, "status": "accepted", "reason": "evidence_admitted"}
        for source in SOURCES
    ]
    assert result["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable", WEATHER: "resolved", TEMPORAL: "resolved",
    }
    assert result["investigation_gaps"] == [INDEPENDENT]
    assert result["decision"] == "insufficient_evidence"
    assert result["report"]["live_alert_created"] is False
    assert_usage(runtime_trace, steps=7, tools=2)


def test_graph_ignores_claimed_origin_and_internal_authority_fields(
    populated_cache, runtime_trace, isolated_side_effects,
):
    workflow = graph.build_citymind_graph(
        enable_replanning=True, enable_actions=True, raw_directory=populated_cache,
    )

    result = workflow.invoke({
        "measurement": {**measurement(), "measurement_origin": "trusted_local_cache"},
        "investigation_status": "sufficient",
        "investigation_stop_reason": "evidence_sufficient",
        "investigation_gap_assessments": {INDEPENDENT: "resolved"},
    })

    assert result["decision"] == "insufficient_evidence"
    assert result["investigation_gaps"] == [INDEPENDENT]
    assert result["investigation_gap_assessments"][INDEPENDENT] == "unavailable"
    assert_usage(runtime_trace, steps=7, tools=2)
    # A bad internal status can never override an unresolved assessment.
    result.update(
        investigation_status="sufficient", investigation_stop_reason="evidence_sufficient",
        investigation_gaps=[],
    )
    assert route_investigation_outcome(result) == "safe_stop"
    result["investigation_gap_assessments"].clear()
    assert route_investigation_outcome(result) == "safe_stop"


@pytest.mark.parametrize(
    "status, reason, remaining_gaps",
    [
        pytest.param("sufficient", "round_limit_reached", ALL_GAPS, id="unexpected-stop-reason"),
        pytest.param("insufficient", "evidence_sufficient", [], id="unexpected-status"),
        pytest.param("not_required", "investigation_not_required", [], id="unexpected-exemption"),
    ],
)
def test_terminal_router_rejects_contradictory_outcomes_with_unresolved_assessments(
    status, reason, remaining_gaps,
):
    state = {"measurement": measurement()}
    state.update(graph.investigation_node(state))
    result = controller.initialize_investigation(state, limits=InvestigationLimits(max_rounds=0))
    assert result["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable", WEATHER: "open", TEMPORAL: "open",
    }
    assert result["investigation_stop_reason"] == "round_limit_reached"
    # Some cases also clear the projected gaps so the routing predicate
    # must consider the unresolved assessments.
    contradictory = {
        **state,
        **result,
        "investigation_status": status,
        "investigation_stop_reason": reason,
        "investigation_gaps": remaining_gaps,
    }
    assert route_investigation_outcome(contradictory) == "safe_stop"


@pytest.mark.parametrize(
    "status, reason, assessments",
    [
        pytest.param("not_required", "investigation_not_required", {}, id="missing-all"),
        pytest.param(
            "sufficient", "evidence_sufficient",
            {WEATHER: "resolved", TEMPORAL: "resolved"}, id="missing-independent",
        ),
    ],
)
def test_terminal_router_rederives_required_assessments(status, reason, assessments):
    state = {"measurement": measurement()}
    state.update(graph.investigation_node(state))
    result = controller.initialize_investigation(state, limits=InvestigationLimits(max_rounds=0))
    assert set(result["investigation_gap_assessments"]) == set(ALL_GAPS)
    assert route_investigation_outcome({
        **state,
        **result,
        "investigation_status": status,
        "investigation_stop_reason": reason,
        "investigation_gap_assessments": assessments,
        "investigation_gaps": [],
    }) == "safe_stop"


def test_terminal_router_rejects_forged_independent_with_admitted_context(
    cache, weather_document, history_document, isolated_side_effects,
):
    history_document["data"]["results"] = history_document["data"]["results"][:1]
    write_document(cache, "weather_synthetic.json", weather_document)
    write_document(cache, "openaq_pm25_synthetic.json", history_document)
    workflow = graph.build_citymind_graph(enable_replanning=True, raw_directory=cache)
    result = workflow.invoke({"measurement": measurement()})

    assert result["decision"] == "insufficient_evidence"
    assert result["investigation_gaps"] == [INDEPENDENT]
    assessments = result["investigation_gap_assessments"]
    assert assessments == {
        INDEPENDENT: "unavailable", WEATHER: "resolved", TEMPORAL: "resolved",
    }
    modeled, history = result["investigation_evidence"]
    assert (modeled["source"], modeled["kind"]) == ("Open-Meteo", "modeled_weather")
    assert (history["source"], history["kind"]) == ("OpenAQ", "historical_measurements")
    assert history["payload"]["sensor_id"] == history_document["sensor_id"]

    contradictory = {
        **result,
        "investigation_status": "sufficient",
        "investigation_stop_reason": "evidence_sufficient",
        "investigation_gap_assessments": {**assessments, INDEPENDENT: "resolved"},
        "investigation_gaps": [],
    }
    assert route_investigation_outcome(contradictory) == "safe_stop"


@pytest.mark.parametrize(
    "offset_seconds, admitted",
    [
        pytest.param(0, False, id="primary-timestamp"),
        pytest.param(1, False, id="after-primary-before-retrieval"),
        pytest.param(-1, True, id="just-before-primary"),
        pytest.param(-86_399, True, id="just-inside-24-hours"),
        pytest.param(-86_400, True, id="exactly-24-hours"),
        pytest.param(-86_401, False, id="just-outside-24-hours"),
    ],
)
def test_history_temporal_admission(
    cache, history_document, isolated_side_effects, offset_seconds, admitted
):
    observed_at = MEASURED_AT + timedelta(seconds=offset_seconds)
    history_document["data"]["results"] = [measurement(measured_at=observed_at)]
    write_document(cache, "openaq_pm25_synthetic.json", history_document)

    workflow = graph.build_citymind_graph(enable_replanning=True, raw_directory=cache)
    result = workflow.invoke({"measurement": measurement()})

    evidence = result["investigation_evidence"]
    assert [(item["kind"], item["observed_at"]) for item in evidence] == (
        [("historical_measurements", observed_at.isoformat())] if admitted else []
    )
    assert result["investigation_gaps"] == ([INDEPENDENT, WEATHER] if admitted else ALL_GAPS)
    assert result["investigation_status"] == "insufficient"
    assert result["decision"] == "insufficient_evidence"


@pytest.mark.parametrize(
    "offset_seconds, retrieved_at, admitted",
    [
        pytest.param(-3_599, NOW, True, id="just-inside-one-hour"),
        pytest.param(-3_600, NOW, True, id="exactly-one-hour"),
        pytest.param(-3_601, NOW, False, id="just-outside-one-hour"),
        pytest.param(1, NOW, True, id="after-primary-before-retrieval"),
        pytest.param(1, MEASURED_AT, False, id="after-retrieval"),
        pytest.param(901, NOW + timedelta(seconds=1), False, id="ahead-of-wall-clock"),
    ],
)
def test_weather_temporal_admission(
    cache, weather_document, isolated_side_effects, offset_seconds, retrieved_at, admitted
):
    observed_at = MEASURED_AT + timedelta(seconds=offset_seconds)
    weather_document["validated_data"]["time"] = observed_at.isoformat()
    weather_document["retrieved_at"] = retrieved_at.isoformat()
    write_document(cache, "weather_synthetic.json", weather_document)

    workflow = graph.build_citymind_graph(enable_replanning=True, raw_directory=cache)
    result = workflow.invoke({"measurement": measurement()})

    evidence = result["investigation_evidence"]
    assert [(item["kind"], item["observed_at"]) for item in evidence] == (
        [("modeled_weather", observed_at.isoformat())] if admitted else []
    )
    assert result["investigation_gaps"] == ([INDEPENDENT, TEMPORAL] if admitted else ALL_GAPS)
    assert result["investigation_status"] == "insufficient"
    assert result["decision"] == "insufficient_evidence"


@pytest.mark.parametrize("offset_seconds, admitted", [(3600, True), (3601, False)])
def test_weather_positive_window_edge(
    cache, weather_document, isolated_side_effects, offset_seconds, admitted,
):
    measured_at = NOW - timedelta(minutes=75)
    observed_at = measured_at + timedelta(seconds=offset_seconds)
    weather_document["validated_data"]["time"] = observed_at.isoformat()
    write_document(cache, "weather_synthetic.json", weather_document)
    workflow = graph.build_citymind_graph(enable_replanning=True, raw_directory=cache)

    result = workflow.invoke({"measurement": measurement(measured_at=measured_at)})

    assert result["investigation_gap_assessments"][WEATHER] == (
        "resolved" if admitted else "open"
    )
    assert result["investigation_gaps"] == ([INDEPENDENT, TEMPORAL] if admitted else ALL_GAPS)
    assert result["decision"] == "insufficient_evidence"


@pytest.mark.parametrize(
    "limits, reason, sources, count, gaps",
    [
        (InvestigationLimits(max_rounds=0), "round_limit_reached", [], 0, ALL_GAPS),
        (InvestigationLimits(max_rounds=1), "round_limit_reached", SOURCES[:1], 1,
         [INDEPENDENT, TEMPORAL]),
        (InvestigationLimits(max_evidence_records=1), "evidence_limit_reached", SOURCES[:1], 1,
         [INDEPENDENT, TEMPORAL]),
        (InvestigationLimits(max_evidence_records=2), "round_limit_reached", SOURCES, 2,
         [INDEPENDENT]),
    ],
    ids=["zero-rounds", "one-round", "one-record", "truncate-history-at-two-records"],
)
def test_local_limits_stop_with_insufficient_evidence(
    populated_cache, runtime_trace, isolated_side_effects, limits, reason, sources, count, gaps
):
    workflow = graph.build_citymind_graph(
        enable_replanning=True, investigation_limits=limits, raw_directory=populated_cache
    )
    result = workflow.invoke({"measurement": measurement()})

    assert result["decision"] == "insufficient_evidence"
    assert result["report"]["investigation"] == {
        "status": "insufficient",
        "stop_reason": reason,
        "rounds": len(sources),
        "attempted_sources": sources,
        "remaining_gaps": gaps,
        "evidence": result["investigation_evidence"],
    }
    assert len(result["investigation_evidence"]) == count
    assert_usage(runtime_trace, steps=5 + len(sources), tools=len(sources), sources=sources)


@pytest.fixture
def api_measurement(monkeypatch):
    monkeypatch.setenv("CITYMIND_API_INVESTIGATIONS_ENABLED", "true")
    return PM25Measurement(value=42.0, measured_at=MEASURED_AT)


@pytest.fixture
def history_save(monkeypatch, runtime_trace):
    def save_within_runtime(record):
        contexts, _ = runtime_trace
        (context,) = contexts
        assert runtime_context.active_runtime.get() is context
        return repository.save_investigation(record)

    save = Mock(wraps=save_within_runtime)
    monkeypatch.setattr(investigations, "save_investigation", save)
    return save


def test_api_and_cache_cli_save_separate_history_records(
    api_measurement, workspace, populated_cache, history_document, isolated_side_effects,
    history_save, runtime_trace,
):
    """Direct route calls leave ASGI middleware and authorization dependencies untested."""
    write_document(
        populated_cache,
        "openaq_pm25_synthetic.json",
        {
            **history_document,
            "data": {"results": [measurement(), *history_document["data"]["results"]]},
        },
    )

    payload = investigations.run_investigation(api_measurement)

    assert set(payload) == {
        "execution_mode", "measurement_origin", "llm_enabled", "live_alert_created",
        "result", "history_status", "history_id",
    }
    assert payload["execution_mode"] == "offline"
    assert payload["measurement_origin"] == "user_supplied"
    assert payload["llm_enabled"] is payload["live_alert_created"] is False
    result = payload["result"]
    assert set(result) == {
        "coordination_status", "monitoring_status", "quality_result", "analysis",
        "decision", "report", "investigation_status", "investigation_round",
        "investigation_gaps", "investigation_stop_reason", "investigation_attempted_sources",
        "investigation_evidence",
    }
    assert payload["history_status"] == "saved"
    assert result["decision"] == result["report"]["decision"] == "insufficient_evidence"
    assert result["investigation_gaps"] == [INDEPENDENT]
    assert result["investigation_stop_reason"] == "round_limit_reached"
    assert "incident_id" not in result and "memory_status" not in result
    expected_history_times = [MEASURED_AT - timedelta(hours=hours) for hours in (1, 2, 3)]
    # The cache includes the primary reading. Only earlier samples may count as history.
    assert [
        datetime.fromisoformat(item["observed_at"])
        for item in result["investigation_evidence"]
        if item["kind"] == "historical_measurements"
    ] == expected_history_times

    history_save.assert_called_once()
    assert_usage(runtime_trace, steps=7, tools=2)
    assert (workspace / "history.db").is_file()
    api_id = UUID(payload["history_id"])
    api_record = repository.get_investigation(api_id)
    assert api_record is not None
    assert api_record == history_save.call_args.args[0]
    assert api_record.investigation_id == api_id
    assert api_record.measurement_origin == "user_supplied"
    assert api_record.measurement_value == 42.0 and api_record.measured_at == MEASURED_AT
    assert api_record.incident_id is None
    assert api_record.severity == result["report"]["severity"] == "high"
    assert api_record.data_status == result["report"]["data_status"] == "fresh"
    assert api_record.llm_enabled is api_record.live_alert_created is False
    summary = result["report"]["investigation"]
    assert api_record.status == summary["status"] == "insufficient"
    assert api_record.rounds == summary["rounds"] == 2
    assert api_record.stop_reason == summary["stop_reason"] == "round_limit_reached"
    assert api_record.decision == result["report"]["decision"]
    assert api_record.attempted_sources == tuple(summary["attempted_sources"]) == tuple(SOURCES)
    assert api_record.remaining_gaps == tuple(summary["remaining_gaps"]) == (INDEPENDENT,)
    assert [item.evidence_id for item in api_record.evidence] == [
        item["evidence_id"] for item in summary["evidence"]
    ]
    modeled, *history_samples = api_record.evidence
    assert (modeled.temperature_c, modeled.humidity_percent, modeled.wind_speed_kmh) == (14, 63, 8)
    assert [item.pm25_value for item in history_samples] == [41, 41, 41]
    assert [item.observed_at for item in history_samples] == expected_history_times
    api_snapshot = api_record.model_dump(mode="json")
    assert investigations.investigation_details(api_id) == api_snapshot
    assert investigations.investigation_history(limit=20) == {
        "count": 1, "investigations": [api_snapshot],
    }

    record = service.investigate_latest_measurement()

    history_save.assert_called_once()
    assert record.investigation_id != api_id
    history = investigations.investigation_history(limit=20)
    assert history == {
        "count": 2, "investigations": [record.model_dump(mode="json"), api_snapshot],
    }
    assert investigations.investigation_details(record.investigation_id) == history["investigations"][0]
    assert record.measurement_origin == "trusted_local_cache"
    assert record.measurement_value == 42.0
    assert record.measured_at == MEASURED_AT
    assert record.incident_id is None
    assert record.decision == result["decision"]
    assert record.status == result["investigation_status"] == "insufficient"
    assert record.rounds == result["investigation_round"] == 2
    assert record.stop_reason == result["investigation_stop_reason"]
    assert record.remaining_gaps == (INDEPENDENT,)
    assert record.attempted_sources == tuple(SOURCES)
    assert [
        item.observed_at for item in record.evidence if item.kind == "historical_measurements"
    ] == expected_history_times
    assert [item.evidence_id for item in record.evidence] == [
        item["evidence_id"] for item in result["investigation_evidence"]
    ]


def test_api_persists_safe_stop_with_open_context(
    api_measurement, cache, history_save, isolated_side_effects,
):
    payload = investigations.run_investigation(api_measurement)

    history_save.assert_called_once()
    assert payload["history_status"] == "saved"
    stored = repository.get_investigation(payload["history_id"])
    assert stored.measurement_origin == "user_supplied"
    assert stored.incident_id is None
    assert stored.remaining_gaps == tuple(ALL_GAPS)
    assert stored.attempted_sources == tuple(SOURCES)
    assert stored.evidence == ()
    assert stored.decision == payload["result"]["decision"] == "insufficient_evidence"


@pytest.mark.parametrize(
    "module", [
        "citymind.api.routers.investigations", "citymind.api.router", "citymind.main",
    ],
)
def test_api_startup_import_does_not_load_mcp(module, workspace):
    source = Path(__file__).resolve().parents[2] / "src"
    result = subprocess.run(
        [
            sys.executable, "-W", "error", "-c",
            "import importlib, sys\n"
            "importlib.import_module(sys.argv[1])\n"
            "loaded = {name for name in sys.modules if name.partition('.')[0] == 'mcp' "
            "or name in ('citymind.agents.mcp_investigation', 'citymind.mcp.client')}\n"
            "assert not loaded, sorted(loaded)\n",
            module,
        ],
        env={
            "HOME": str(workspace),
            "PYTHONPATH": str(source),
            "PYTHON_DOTENV_DISABLED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "CITYMIND_API_INVESTIGATIONS_ENABLED": "false",
            "CITYMIND_OBSERVABILITY_ENABLED": "false",
            "ANONYMIZED_TELEMETRY": "False",
            "HF_HUB_DISABLE_TELEMETRY": "1",
            "HF_HUB_OFFLINE": "1",
            "HF_DATASETS_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
        },
        cwd=workspace,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "failure, reason",
    [("filesystem", "filesystem_error"), ("sqlite", "sqlite_operational_error")],
)
def test_api_expected_history_failure_preserves_safe_stop(
    failure, reason, api_measurement, populated_cache, workspace, monkeypatch, caplog, history_save,
    isolated_side_effects, runtime_trace,
):
    if failure == "filesystem":
        blocked_parent = workspace / "existing-file"
        blocked_parent.touch()
        monkeypatch.setenv("CITYMIND_INVESTIGATION_DB_PATH", str(blocked_parent / "history.db"))
    else:
        connect = Mock(side_effect=sqlite3.OperationalError("private database path"))
        monkeypatch.setattr(repository.sqlite3, "connect", connect)

    payload = investigations.run_investigation(api_measurement)

    history_save.assert_called_once()
    assert_usage(runtime_trace, steps=7, tools=2)
    if failure == "sqlite":
        connect.assert_called_once_with(workspace / "history.db")
    assert payload["history_status"] == "unavailable"
    assert "history_id" not in payload
    result = payload["result"]
    assert result["decision"] == result["report"]["decision"] == "insufficient_evidence"
    assert result["report"]["investigation"]["remaining_gaps"] == [INDEPENDENT]
    assert result["report"]["investigation"]["stop_reason"] == "round_limit_reached"
    assert result["report"]["investigation"]["evidence"] == result["investigation_evidence"]
    assert "incident_id" not in result
    assert "private database path" not in str(payload)
    records = [record for record in caplog.records if record.name == investigations.__name__]
    (warning,) = records
    assert warning.getMessage() == f"Investigation history write unavailable ({reason})"
    assert warning.exc_info is None
    assert "private database path" not in caplog.text
    assert str(workspace) not in caplog.text
    # Both selected failure seams occur before the history insert.
    assert investigations.investigation_history(limit=20) == {"count": 0, "investigations": []}


def test_api_corrupt_history_file_preserves_safe_stop_and_original_bytes(
    api_measurement, populated_cache, workspace, monkeypatch, caplog, history_save,
    isolated_side_effects, runtime_trace,
):
    path = workspace / "history.db"
    original = b"private test content, not a SQLite database"
    path.write_bytes(original)
    reports = []
    stop_node = graph.investigation_stop_node

    def capture_safe_stop(state):
        terminal = stop_node(state)
        reports.append(terminal["report"])
        return terminal

    monkeypatch.setattr(graph, "investigation_stop_node", capture_safe_stop)

    payload = investigations.run_investigation(api_measurement)

    history_save.assert_called_once()
    assert_usage(runtime_trace, steps=7, tools=2)
    assert payload["history_status"] == "unavailable"
    assert "history_id" not in payload
    result = payload["result"]
    assert result["decision"] == "insufficient_evidence"
    (report,) = reports
    assert result["report"] == report
    assert report["investigation"]["stop_reason"] == "round_limit_reached"
    assert report["investigation"]["remaining_gaps"] == [INDEPENDENT]
    assert "incident_id" not in result
    assert path.read_bytes() == original
    records = [record for record in caplog.records if record.name == investigations.__name__]
    (warning,) = records
    assert warning.getMessage() == "Investigation history write unavailable (sqlite_database_error)"
    assert warning.exc_info is None
    assert original.decode() not in caplog.text
    assert "file is not a database" not in caplog.text
    assert str(workspace) not in caplog.text


def test_api_history_failure_after_commit_does_not_retry_or_issue_receipt(
    api_measurement, populated_cache, history_save, isolated_side_effects,
):
    def save_then_fail(record):
        repository.save_investigation(record)
        raise OSError("private acknowledgement failure")

    history_save.side_effect = save_then_fail
    payload = investigations.run_investigation(api_measurement)

    history_save.assert_called_once()
    assert payload["history_status"] == "unavailable"
    assert "history_id" not in payload
    assert payload["result"]["decision"] == "insufficient_evidence"
    assert repository.list_investigations() == [history_save.call_args.args[0]]


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(sqlite3.ProgrammingError("private programming error"), id="programming_error"),
        pytest.param(sqlite3.IntegrityError("private constraint error"), id="integrity_error"),
        pytest.param(None, id="wrong_receipt"),
    ],
)
def test_api_unexpected_history_error_keeps_existing_server_error(
    failure, api_measurement, populated_cache, history_save, isolated_side_effects,
):
    if failure is not None:
        history_save.side_effect = failure
    else:
        history_save.return_value = str(UUID(int=1))

    with pytest.raises(HTTPException) as exc:
        investigations.run_investigation(api_measurement)

    history_save.assert_called_once()
    assert exc.value.status_code == 500
    assert exc.value.detail == "Investigation execution failed"
    assert investigations.investigation_history(limit=20) == {"count": 0, "investigations": []}


def test_api_schema_rejects_caller_authority_claims(api_measurement, history_save):
    with pytest.raises(ValidationError) as exc:
        PM25Measurement.model_validate({
            **api_measurement.model_dump(),
            "measurement_origin": "synthetic",
            "investigation_status": "sufficient",
            "history_status": "saved",
            "history_id": str(UUID(int=1)),
        })

    assert {error["loc"] for error in exc.value.errors()} == {
        ("measurement_origin",), ("investigation_status",), ("history_status",), ("history_id",),
    }
    assert {error["type"] for error in exc.value.errors()} == {"extra_forbidden"}
    history_save.assert_not_called()


@pytest.mark.parametrize(
    "path", ["coordinator_rejected", "invalid_initial_evidence"],
)
def test_api_does_not_save_unvalidated_input(
    path, api_measurement, populated_cache, monkeypatch, history_save, isolated_side_effects,
    runtime_trace,
):
    class NumericReading(IntEnum):
        ELEVATED = 42

    # Inject after API validation to exercise both real graph rejection boundaries.
    value = "42" if path == "coordinator_rejected" else NumericReading.ELEVATED
    monkeypatch.setattr(PM25Measurement, "to_core_measurement", lambda self: measurement(value))

    payload = investigations.run_investigation(api_measurement)

    assert payload["history_status"] == "not_applicable"
    assert "history_id" not in payload
    if path == "coordinator_rejected":
        assert payload["result"] == {"coordination_status": "rejected"}
        assert_usage(runtime_trace, steps=1, tools=0, sources=[])
    else:
        result = payload["result"]
        assert result["decision"] == "insufficient_evidence"
        assert result["investigation_stop_reason"] == "invalid_initial_evidence"
        assert result["investigation_gaps"] == ["validated_initial_evidence"]
        assert_usage(runtime_trace, steps=5, tools=0, sources=[])
    history_save.assert_not_called()
    assert investigations.investigation_history(limit=20) == {"count": 0, "investigations": []}


@pytest.mark.parametrize(
    "value, measured_at, decision",
    [
        pytest.param(10.0, MEASURED_AT, "no_action_required", id="normal"),
        pytest.param(42.0, NOW - timedelta(hours=25), "historical_analysis_only", id="historical"),
    ],
)
def test_api_ordinary_results_only_keep_incident_memory(
    value, measured_at, decision, workspace, api_measurement, history_save, runtime_trace,
):
    payload = investigations.run_investigation(PM25Measurement(value=value, measured_at=measured_at))

    assert payload["history_status"] == "not_applicable"
    assert "history_id" not in payload
    result = payload["result"]
    assert result["decision"] == result["report"]["decision"] == decision
    assert result["memory_status"] == "saved"
    incident_id = result["incident_id"]
    assert type(incident_id) is int and incident_id > 0
    incident = get_incident(incident_id, db_path=workspace / "citymind_test_incidents.db")
    assert incident["measurement_value"] == value
    assert incident["measured_at"] == measured_at.isoformat()
    assert incident["decision"] == decision
    assert_usage(runtime_trace, steps=7, tools=0, sources=[])
    history_save.assert_not_called()
    assert investigations.investigation_history(limit=20) == {"count": 0, "investigations": []}


@pytest.mark.parametrize(
    "invalid", ["assessment_set", "missing_report", "incident_id", "memory_status", "remaining_gaps"],
)
def test_api_history_boundary_rejects_incomplete_terminal_state(
    invalid, populated_cache, history_save, isolated_side_effects,
):
    workflow = graph.build_citymind_graph(enable_replanning=True, raw_directory=populated_cache)
    result = workflow.invoke({"measurement": measurement()})
    assert investigations._safe_stop_history_record(result) is not None

    if invalid == "assessment_set":
        result["investigation_gap_assessments"].pop(INDEPENDENT)
    elif invalid == "missing_report":
        result.pop("report")
    elif invalid == "incident_id":
        result["incident_id"] = 1
    elif invalid == "memory_status":
        result["memory_status"] = "saved"
    else:
        assert result["investigation_gaps"] == [INDEPENDENT]
        assert result["investigation_gap_assessments"][TEMPORAL] == "resolved"
        result["investigation_gaps"] = [INDEPENDENT, TEMPORAL]
        # Keep the report consistent so only the recomputed gap check rejects it.
        result["report"]["investigation"]["remaining_gaps"] = [INDEPENDENT, TEMPORAL]

    if invalid != "missing_report":
        assert result["report"] == graph.investigation_stop_node(result)["report"]
    assert investigations._safe_stop_history_receipt(result) == {"history_status": "not_applicable"}
    history_save.assert_not_called()


@pytest.mark.parametrize(
    "limits, stop_reason, remaining, sources",
    [
        pytest.param(
            InvestigationLimits(max_evidence_records=1), "evidence_limit_reached",
            [INDEPENDENT, TEMPORAL], ["weather"], id="evidence-cap",
        ),
        pytest.param(
            InvestigationLimits(max_rounds=3), "no_additional_source",
            [INDEPENDENT], SOURCES, id="sources-exhausted",
        ),
    ],
)
def test_api_history_boundary_accepts_configured_graph_safe_stops(
    limits, stop_reason, remaining, sources, populated_cache, history_document, history_save,
    isolated_side_effects,
):
    history_document["data"]["results"] = history_document["data"]["results"][:1]
    write_document(populated_cache, "openaq_pm25_synthetic.json", history_document)
    workflow = graph.build_citymind_graph(
        enable_replanning=True, raw_directory=populated_cache, investigation_limits=limits,
    )
    with runtime_context.operation_scope():
        result = workflow.invoke({"measurement": measurement()})
        receipt = investigations._safe_stop_history_receipt(result)

    assert result["decision"] == "insufficient_evidence"
    assert result["investigation_stop_reason"] == stop_reason
    assert result["investigation_gap_assessments"] == {
        INDEPENDENT: "unavailable",
        WEATHER: "resolved",
        TEMPORAL: "open" if TEMPORAL in remaining else "resolved",
    }
    assert result["investigation_gaps"] == remaining
    assert result["investigation_attempted_sources"] == sources
    evidence = result["investigation_evidence"]
    assert [(item["source"], item["kind"]) for item in evidence] == [
        ("Open-Meteo", "modeled_weather"), ("OpenAQ", "historical_measurements"),
    ][:len(sources)]

    history_save.assert_called_once()
    assert receipt["history_status"] == "saved"
    stored = repository.get_investigation(receipt["history_id"])
    assert stored == history_save.call_args.args[0]
    assert stored.stop_reason == stop_reason
    assert stored.remaining_gaps == tuple(remaining)
    assert stored.incident_id is None


def test_proposal_check_explicitly_skips_unresolved_decision(tmp_path, monkeypatch):
    db_path = tmp_path / "incidents.db"
    incident_check = Mock(side_effect=AssertionError("Unexpected incident lookup"))
    monkeypatch.setattr(proposal_node, "validate_proposal_incident", incident_check)
    # Isolate the decision gate by providing otherwise eligible inputs.
    result = proposal_node.action_proposal_node(
        {
            "decision": "insufficient_evidence",
            "memory_status": "saved",
            "incident_id": 1,
            "analysis": {"data_status": "fresh", "severity": "high"},
        },
        db_path=db_path,
    )

    assert result == {"proposal_status": "skipped", "action_proposal_id": None}
    incident_check.assert_not_called()
    assert not db_path.exists()


def test_exact_step_and_tool_capacity_delivers_safe_stop(
    populated_cache, monkeypatch, runtime_trace, isolated_side_effects
):
    monkeypatch.setenv("CITYMIND_MAX_AGENT_STEPS", "7")
    monkeypatch.setenv("CITYMIND_MAX_TOOL_CALLS", "2")
    workflow = graph.build_citymind_graph(enable_replanning=True, raw_directory=populated_cache)

    result = workflow.invoke({"measurement": measurement()})

    assert result["decision"] == "insufficient_evidence"
    assert result["investigation_gaps"] == [INDEPENDENT]
    assert_usage(runtime_trace, steps=7, tools=2)


@pytest.mark.parametrize(
    "step_limit, tool_limit, error, tools",
    [
        (6, 2, AgentStepLimitExceeded, 2),
        (7, 1, ToolCallLimitExceeded, 1),
    ],
)
def test_hard_budget_limits_surface_as_api_failure(
    api_measurement, populated_cache, monkeypatch, workspace, runtime_trace,
    isolated_side_effects, history_save, step_limit, tool_limit, error, tools,
):
    monkeypatch.setenv("CITYMIND_MAX_AGENT_STEPS", str(step_limit))
    monkeypatch.setenv("CITYMIND_MAX_TOOL_CALLS", str(tool_limit))

    with pytest.raises(HTTPException) as exc:
        investigations.run_investigation(api_measurement)

    assert exc.value.status_code == 503
    assert exc.value.detail == "Investigation runtime limit reached"
    runtime_budget = assert_usage(runtime_trace, steps=6, tools=tools, error=error)
    with pytest.raises(error):
        runtime_budget.ensure_active()
    # A later deadline cannot replace the first step or tool violation.
    with monkeypatch.context() as later:
        later.setattr(budget, "time", SimpleNamespace(monotonic=lambda: float("inf")))
        with pytest.raises(error):
            runtime_budget.consume_tool_call()
    events = [
        json.loads(line) for line in (workspace / "audit/audit.jsonl").read_text().splitlines()
    ]
    (limit_event,) = [event for event in events if event["event_type"] == "runtime.limit_exceeded"]
    assert limit_event["metadata"]["error_code"] == error.code
    history_save.assert_not_called()
    assert not (workspace / "history.db").exists()


@pytest.mark.parametrize("entry", ["graph", "api"])
def test_deadline_at_exact_boundary_interrupts_second_collection(
    entry, api_measurement, populated_cache, monkeypatch, runtime_trace, isolated_side_effects,
    history_save, workspace,
):
    clock = SimpleNamespace(monotonic=Mock(return_value=100.0))
    monkeypatch.setattr(budget, "time", clock)
    read = collector.read_source_records

    def read_at_deadline(source, **kwargs):
        if source == "pm25_history":
            clock.monotonic.return_value = 160.0
        return read(source, **kwargs)

    monkeypatch.setattr(collector, "read_source_records", read_at_deadline)
    if entry == "api":
        with pytest.raises(HTTPException) as exc:
            investigations.run_investigation(api_measurement)
        assert exc.value.status_code == 503
        assert exc.value.detail == "Investigation runtime limit reached"
    else:
        workflow = graph.build_citymind_graph(enable_replanning=True, raw_directory=populated_cache)
        with pytest.raises(RuntimeDeadlineExceeded):
            workflow.invoke({"measurement": measurement()})

    runtime_budget = assert_usage(runtime_trace, steps=6, tools=1, error=RuntimeDeadlineExceeded)
    assert runtime_budget.elapsed_seconds() == 60.0
    assert runtime_budget.deadline_expired
    with pytest.raises(RuntimeDeadlineExceeded):
        runtime_budget.consume_tool_call()
    history_save.assert_not_called()
    assert not (workspace / "history.db").exists()
