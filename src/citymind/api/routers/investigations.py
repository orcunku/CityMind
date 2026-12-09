"""Controlled agentic investigation endpoint."""

import logging
import os
import sqlite3

from threading import BoundedSemaphore
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from citymind.agents.coordinator import route_after_coordination
from citymind.api.config import load_investigation_idempotency_config
from citymind.api.idempotency import (
    PUBLIC_FIELDS, InvalidKeyedMeasurement, KeyedFailure, Plan, fingerprint_measurement, http_failure,
    json_bytes, parse_idempotency_key,
)
from citymind.api.schemas import PM25Measurement
from citymind.api.security import require_operator
from citymind.investigation.records import InvestigationRecord, snapshot_evidence
from citymind.investigation.repository import (
    get_investigation,
    list_investigations,
    save_investigation,
)
from citymind.runtime.context import ensure_active, operation_scope
from citymind.runtime.errors import RuntimeLimitExceeded
from citymind.runtime.sqlite import SQLiteCommitUncertain
from citymind.observability.request import active_request_id


router = APIRouter(
    prefix="/investigations",
    tags=["Investigations"],
)

_execution_slot = BoundedSemaphore(1)
_logger = logging.getLogger(__name__)
_HISTORY_ELIGIBLE_STOP_REASONS = frozenset({
    "round_limit_reached", "evidence_limit_reached", "no_additional_source",
})


def _safe_stop_history_record(result: object) -> InvestigationRecord | None:
    """Project a completed safe stop from the internal operational graph."""
    if (
        not isinstance(result, dict)
        or route_after_coordination(result) != "investigate"
        or result.get("decision") != "insufficient_evidence"
        or result.get("investigation_status") != "insufficient"
        or result.get("investigation_stop_reason") not in _HISTORY_ELIGIBLE_STOP_REASONS
        or "incident_id" in result
        or "memory_status" in result
    ):
        return None

    from citymind.investigation.evaluator import assess_gaps, evaluate_initial_evidence
    from citymind.investigation.reporting import investigation_stop_node

    required = evaluate_initial_evidence(result).gaps
    evidence = result.get("investigation_evidence")
    if "independent_measurement" not in required or not isinstance(evidence, list):
        return None

    assessments = assess_gaps(required, evidence)
    remaining = [gap for gap, status in assessments.items() if status != "resolved"]
    if (
        assessments["independent_measurement"] != "unavailable"
        or result.get("investigation_gap_assessments") != assessments
        or result.get("investigation_gaps") != remaining
        or result.get("report") != investigation_stop_node(result)["report"]
    ):
        return None

    report = result["report"]
    investigation = report["investigation"]
    return InvestigationRecord(
        measurement_origin="user_supplied",
        measurement_value=report["value"],
        measured_at=result["quality_result"]["measured_at"],
        status=investigation["status"],
        rounds=investigation["rounds"],
        decision=report["decision"],
        severity=report["severity"],
        data_status=report["data_status"],
        stop_reason=investigation["stop_reason"],
        attempted_sources=tuple(investigation["attempted_sources"]),
        remaining_gaps=tuple(investigation["remaining_gaps"]),
        evidence=tuple(snapshot_evidence(item) for item in evidence),
        incident_id=None,
    )


def _safe_stop_history_receipt(result: object) -> dict[str, str]:
    ensure_active()
    record = _safe_stop_history_record(result)
    if record is None:
        return {"history_status": "not_applicable"}

    try:
        ensure_active()
        history_id = save_investigation(record)
    except (OSError, sqlite3.DatabaseError, SQLiteCommitUncertain) as error:
        if isinstance(error, SQLiteCommitUncertain):
            reason = "commit_outcome_uncertain"
        elif isinstance(error, OSError):
            reason = "filesystem_error"
        elif isinstance(error, sqlite3.OperationalError):
            reason = "sqlite_operational_error"
        elif type(error) is sqlite3.DatabaseError:
            reason = "sqlite_database_error"
        else:
            raise

        _logger.warning(
            "Investigation history write unavailable (%s)", reason,
            extra={"request_id": active_request_id.get()},
        )
        return {"history_status": "unavailable"}

    if history_id != str(record.investigation_id):
        raise RuntimeError("Unexpected investigation history receipt")
    return {"history_status": "saved", "history_id": history_id}


def _public_response(result, history_receipt):
    return {
        "execution_mode": "offline",
        "measurement_origin": "user_supplied",
        "llm_enabled": False,
        "live_alert_created": False,
        "result": {key: result[key] for key in PUBLIC_FIELDS if key in result},
        **history_receipt,
    }


def _prepare_keyed(measurement):
    from citymind.agents.graph import _build_keyed_investigation_graph

    result = _build_keyed_investigation_graph().invoke({
        "measurement": measurement.to_core_measurement(),
    })
    history = _safe_stop_history_record(result)
    if history is not None:
        candidate = dict(
            destination="history", history=history.model_dump(mode="json"),
            reply=_public_response(result, {"history_status": "saved", "history_id": str(history.investigation_id)}),
        )
    else:
        candidate = dict(destination="none", reply=_public_response(result, {"history_status": "not_applicable"}))
        if result.get("coordination_status") != "rejected":
            if result.get("decision") not in {"historical_analysis_only", "no_action_required"}:
                raise RuntimeError("Unexpected keyed investigation outcome")
            analysis = result["analysis"]
            candidate.update(
                destination="incident",
                incident={
                    **{field: analysis[field] for field in ("pollutant", "value", "unit", "severity", "data_status")},
                    "measured_at": result["quality_result"]["measured_at"],
                    "decision": result["decision"],
                },
                reply=_public_response(
                    {**result, "memory_status": "saved", "incident_id": 1}, {"history_status": "not_applicable"},
                ),
            )
    return Plan.model_validate_json(json_bytes(candidate))


def _project_keyed(incident_id, path):
    from citymind.memory.indexer import index_sqlite_incident

    try:
        index_sqlite_incident(incident_id, path, os.getenv("CITYMIND_CHROMA_PATH", "chroma"))
    except RuntimeLimitExceeded:
        raise
    except Exception:
        _logger.warning(
            "Investigation projection unavailable",
            extra={"request_id": active_request_id.get()},
        )


def _run_keyed(measurement, key):
    from citymind.investigation.idempotency import execute_keyed
    from citymind.investigation.idempotency_migrate import open_store_pair, StoreUnavailable
    from citymind.investigation.repository import resolve_database_path
    from citymind.memory.database import DEFAULT_DB_PATH

    pair_id = load_investigation_idempotency_config()
    if pair_id is None:
        raise KeyedFailure("idempotency_unavailable")
    fingerprint, normalized = fingerprint_measurement(measurement)
    try:
        stores = open_store_pair(
            os.getenv("CITYMIND_DB_PATH", str(DEFAULT_DB_PATH)), resolve_database_path(), pair_id,
        )
    except (sqlite3.Error, OSError, StoreUnavailable):
        ensure_active()
        raise KeyedFailure("idempotency_unavailable") from None
    body, replayed = execute_keyed(
        stores, key, fingerprint, lambda: _prepare_keyed(normalized), _project_keyed,
    )
    ensure_active()
    return Response(
        content=body, media_type="application/json",
        headers={"Idempotency-Replayed": "true"} if replayed else None,
    )


@router.post(
    "",
    dependencies=[Depends(require_operator)],
    operation_id="run_investigation_api_v1_investigations_post",
    summary="Run Investigation",
    responses={
        400: {"description": "Invalid Idempotency-Key header"},
        409: {"description": "Idempotency conflict or investigation in progress"},
        503: {"description": "Investigation, runtime or idempotency unavailable"},
    },
    openapi_extra={"parameters": [{
        "name": "Idempotency-Key",
        "in": "header",
        "required": False,
        "schema": {"type": "string", "minLength": 16, "maxLength": 128, "pattern": "^[A-Za-z0-9._~-]+$"},
        "description": "Optional case-sensitive key. Supply at most one header.",
    }]},
)
def _post_investigation(measurement: PM25Measurement, request: Request):
    return run_investigation(measurement, request=request)


def run_investigation(measurement: PM25Measurement, *, request: Request | None = None):
    if os.getenv(
        "CITYMIND_API_INVESTIGATIONS_ENABLED",
        "false",
    ) != "true":
        raise HTTPException(
            status_code=503,
            detail="Investigation execution is disabled",
        )

    if not _execution_slot.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="Investigation already running",
        )

    try:
        with operation_scope() as budget:
            key = parse_idempotency_key(request.scope["headers"]) if request is not None else None
            if key is not None:
                return _run_keyed(measurement, key)

            from citymind.agents.graph import build_citymind_graph

            ensure_active()
            graph = build_citymind_graph(
                llm_provider=None,
                embedding_provider=None,
                enable_tools=False,
                enable_actions=False,
                enable_replanning=True,
            )

            ensure_active()
            result = graph.invoke({
                "measurement": measurement.to_core_measurement(),
            })

            response = _public_response(result, _safe_stop_history_receipt(result))
            budget.ensure_active()
            return response

    except InvalidKeyedMeasurement:
        raise HTTPException(422, detail="Invalid measurement timestamp") from None

    except KeyedFailure as error:
        raise http_failure(error) from None

    except RuntimeLimitExceeded:
        raise HTTPException(
            status_code=503,
            detail="Investigation runtime limit reached",
        ) from None

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Investigation execution failed",
        ) from None

    finally:
        _execution_slot.release()


@router.get("")
def investigation_history(
    limit: int = Query(default=20, ge=1, le=100),
):

    try:

        records = list_investigations(limit=limit)

        return {
            "count": len(records),
            "investigations": [
                record.model_dump(mode="json")
                for record in records
            ],
        }

    except (sqlite3.Error, OSError, ValueError):

        raise HTTPException(
            status_code=503,
            detail="Investigation history unavailable",
        ) from None


@router.get("/{investigation_id}")
def investigation_details(
    investigation_id: UUID,
):

    try:

        record = get_investigation(
            investigation_id
        )

    except (sqlite3.Error, OSError, ValueError):

        raise HTTPException(
            status_code=503,
            detail="Investigation record unavailable",
        ) from None

    if record is None:

        raise HTTPException(
            status_code=404,
            detail="Investigation not found",
        )

    return record.model_dump(mode="json")
