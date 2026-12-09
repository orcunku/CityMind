"""Public keyed contract and deterministic parity, with isolated native stores."""

import json
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi import HTTPException, Request

from api_http_test_support import (
    INVESTIGATIONS,
    MEASURED_AT,
    NOW,
    OPERATOR_HEADERS,
    VALID_PM,
    VIEWER_KEY,
    api_http_app,
    api_http_client,
    enabled_investigations,
    fixed_measurement_clock,
    investigation_context,
)
from citymind.api import idempotency as codec
from citymind.api.routers import investigations
from citymind.api.schemas import PM25Measurement
from citymind.investigation import idempotency as ledger
from citymind.investigation.idempotency_migrate import provision_store_pair

HEADER = b"idempotency-key"
KEY = b"citymind-operator-test-key"
HEADERS = {**OPERATOR_HEADERS, "Idempotency-Key": KEY.decode()}


@pytest.fixture
def keyed_pair(tmp_path, enabled_investigations, monkeypatch):
    pair_id = str(uuid4())
    stores = provision_store_pair(
        tmp_path / "incidents.db",
        tmp_path / "investigations.db",
        pair_id,
        str(uuid4()),
        str(uuid4()),
    )
    monkeypatch.setenv("CITYMIND_API_IDEMPOTENCY_ENABLED", "true")
    monkeypatch.setenv("CITYMIND_IDEMPOTENCY_PAIR_ID", pair_id)
    return stores


def _direct(payload=VALID_PM, headers=((HEADER, KEY),)):
    return investigations.run_investigation(
        PM25Measurement.model_validate(payload),
        request=Request({"type": "http", "headers": list(headers)}),
    )


@pytest.mark.parametrize(
    ("value", "timestamp"),
    [
        (8.0, MEASURED_AT),
        (42.0, NOW - timedelta(hours=25)),
        (42.0, MEASURED_AT),
        (22.0, MEASURED_AT),
    ],
    ids=["ordinary", "historical", "elevated", "review"],
)
def test_graph_parity_and_exact_replay(
    keyed_pair,
    investigation_context,
    monkeypatch,
    value,
    timestamp,
):
    from citymind.memory import indexer
    from citymind.agents import memory_node

    projections = []
    monkeypatch.setattr(
        indexer, "index_sqlite_incident", lambda *args: projections.append(args)
    )
    monkeypatch.setattr(
        memory_node, "index_sqlite_incident", lambda **_: {"index_status": "indexed"}
    )
    payload = {"value": value, "measured_at": timestamp.isoformat()}
    legacy = _direct(payload, ())
    response = _direct(payload)
    replayed = _direct(payload)
    assert response.status_code == replayed.status_code == 200
    assert response.body == replayed.body
    assert (
        response.headers["content-type"]
        == replayed.headers["content-type"]
        == "application/json"
    )
    assert "idempotency-replayed" not in response.headers
    assert replayed.headers["idempotency-replayed"] == "true"
    keyed = json.loads(response.body)
    if legacy["history_status"] == "saved":
        assert legacy["history_id"] != keyed["history_id"]
        legacy.pop("history_id")
        keyed.pop("history_id")
        assert "independent_measurement" in keyed["result"]["investigation_gaps"]
        assert keyed["result"]["investigation_evidence"]
        assert not projections
    else:
        assert keyed["result"]["incident_id"] == legacy["result"]["incident_id"] + 1
        legacy["result"].pop("incident_id")
        keyed["result"].pop("incident_id")
        assert len(projections) == 1
    assert keyed == legacy


@pytest.mark.parametrize(
    "values",
    [
        [b""],
        [b"too-short"],
        [b"x" * 129],
        [b" " + KEY],
        [KEY + b"," + KEY],
        [b"\xff" + KEY],
        [b"\x00" + KEY],
        [KEY, KEY],
    ],
)
def test_header_validation(keyed_pair, values):
    with pytest.raises(HTTPException) as failure:
        _direct(
            headers=[
                (HEADER if index == 0 else HEADER.upper(), value)
                for index, value in enumerate(values)
            ]
        )
    assert failure.value.status_code == 400
    with keyed_pair["incident"].connect() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM investigation_operations_v1"
            ).fetchone()[0]
            == 0
        )


@pytest.mark.parametrize("size", [16, 128])
def test_header_bounds_are_inclusive(size):
    assert len(codec.parse_idempotency_key([(HEADER, b"a" * size)])) == 32


def test_feature_off_and_unkeyed_behavior(keyed_pair, monkeypatch):
    monkeypatch.delenv("CITYMIND_API_IDEMPOTENCY_ENABLED")
    with pytest.raises(HTTPException) as failure:
        _direct()
    assert failure.value.status_code == 503
    assert failure.value.detail["code"] == "idempotency_unavailable"
    assert _direct(headers=())["history_status"] == "saved"
    with keyed_pair["incident"].connect() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM investigation_operations_v1"
            ).fetchone()[0]
            == 0
        )


def test_fingerprint_utc_and_binary64():
    _, canonical = codec.fingerprint_measurement(
        PM25Measurement.model_validate(
            {"value": -0.0, "measured_at": "2026-01-01T11:00:00+01:00"}
        )
    )
    baseline, _ = codec.fingerprint_measurement(
        PM25Measurement.model_validate(
            {"value": 0.0, "measured_at": "2026-01-01T10:00:00Z"}
        )
    )
    assert codec.fingerprint_measurement(canonical)[0] == baseline
    assert canonical.measured_at.isoformat() == "2026-01-01T10:00:00+00:00"
    assert canonical.value.hex() == "0x0.0p+0"


@pytest.mark.parametrize("change", ["offset", "value", "instant"])
def test_semantic_equivalence_and_conflict(keyed_pair, monkeypatch, change):
    from citymind.memory import indexer

    monkeypatch.setattr(indexer, "index_sqlite_incident", lambda *_: None)
    payload = {"value": 8, "measured_at": "2025-01-15T11:45:00Z"}
    original = _direct(payload)
    monkeypatch.setattr(
        investigations, "_prepare_keyed", lambda *_: pytest.fail("unexpected graph")
    )
    if change == "offset":
        payload.update(value=8.0, measured_at="2025-01-15T12:45:00+01:00")
        assert _direct(payload).body == original.body
    else:
        payload.update(
            {"value": 9}
            if change == "value"
            else {"measured_at": "2025-01-15T11:45:01Z"}
        )
        with pytest.raises(HTTPException) as failure:
            _direct(payload)
        assert failure.value.status_code == 409
        assert failure.value.detail["code"] == "idempotency_conflict"


def test_authentication_and_rotation_over_asgi(
    keyed_pair, api_http_client, monkeypatch
):
    first = api_http_client.post(INVESTIGATIONS, headers=HEADERS, json=VALID_PM)
    assert first.status_code == 200

    lookup = ledger._lookup
    monkeypatch.setattr(
        ledger, "_lookup", lambda *_: pytest.fail("unauthorized lookup")
    )
    viewer = api_http_client.post(
        INVESTIGATIONS,
        headers={**HEADERS, "X-API-Key": VIEWER_KEY},
        json=VALID_PM,
    )
    assert viewer.status_code == 403
    unauthenticated = api_http_client.post(
        INVESTIGATIONS,
        headers={"Idempotency-Key": KEY.decode()},
        json=VALID_PM,
    )
    assert unauthenticated.status_code == 401
    rotated = "TestOnlyRotatedOperator".ljust(32, "R")
    monkeypatch.setenv("CITYMIND_API_OPERATOR_KEY", rotated)
    assert (
        api_http_client.post(INVESTIGATIONS, headers=HEADERS, json=VALID_PM).status_code
        == 401
    )
    monkeypatch.setattr(ledger, "_lookup", lookup)
    replay = api_http_client.post(
        INVESTIGATIONS,
        headers={**HEADERS, "X-API-Key": rotated},
        json=VALID_PM,
    )
    assert replay.status_code == 200
    assert replay.content == first.content
    assert replay.headers["idempotency-replayed"] == "true"
    first_request = first.headers["x-request-id"]
    replay_request = replay.headers["x-request-id"]
    assert first_request != replay_request
    assert first_request.encode() not in first.content
    assert replay_request.encode() not in replay.content


def test_projection_failure_and_authority_guards(keyed_pair, monkeypatch):
    from citymind.actions import repository as actions
    from citymind.agents import graph
    from citymind.memory import indexer

    for module, name in [
        (actions, "save_action_proposal"),
        (graph, "persist_memory_node"),
    ]:
        monkeypatch.setattr(
            module, name, lambda *_: pytest.fail("unauthorized side effect")
        )
    projections = []

    def fail_projection(*args):
        projections.append(args)
        raise OSError("private test detail")

    monkeypatch.setattr(indexer, "index_sqlite_incident", fail_projection)
    body = _direct({**VALID_PM, "value": 8.0}).body
    assert _direct({**VALID_PM, "value": 8.0}).body == body
    assert len(projections) == 1
    with keyed_pair["incident"].connect() as connection:
        assert connection.execute("SELECT count(*) FROM incidents").fetchone()[0] == 1
        assert (
            connection.execute(
                "SELECT count(*) FROM investigation_incident_proofs_v1"
            ).fetchone()[0]
            == 1
        )
        assert (
            connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name='action_proposals'"
            ).fetchone()
            is None
        )


def test_no_row_replays_only_genuine_coordinator_rejection(keyed_pair, monkeypatch):
    from citymind.agents import graph

    monkeypatch.setattr(
        graph,
        "coordinator_node",
        lambda _: {
            "coordination_status": "rejected",
            "assigned_task": "reject_invalid_measurement",
        },
    )
    first = _direct()
    assert json.loads(first.body)["result"] == {"coordination_status": "rejected"}
    assert _direct().body == first.body
    with keyed_pair["incident"].connect() as connection:
        assert connection.execute(
            "SELECT state,destination FROM investigation_operations_v1"
        ).fetchone()[:] == (
            "complete",
            "none",
        )
        assert connection.execute("SELECT count(*) FROM incidents").fetchone()[0] == 0


@pytest.mark.parametrize(
    "fault", ["nonfinite", "internal", "duplicates", "oversize", "bad_authority"]
)
def test_reply_codec_refuses_malformed_bodies(keyed_pair, fault):
    response = _direct()
    payload = json.loads(response.body)
    if fault == "nonfinite":
        payload["result"]["analysis"]["value"] = float("nan")
        body = json.dumps(payload).encode()
    elif fault == "internal":
        payload["result"]["api_key"] = "unexpected"
        body = codec.json_bytes(payload)
    elif fault == "duplicates":
        body = b'{"history_status":"saved",' + response.body[1:]
    elif fault == "oversize":
        body = b"x" * (codec.MAX_RESPONSE_BYTES + 1)
    else:
        payload["live_alert_created"] = True
        body = codec.json_bytes(payload)
    with pytest.raises(ValueError):
        codec.decode_reply(body)


def test_maximum_evidence_fixture_fits_both_storage_ceilings(
    keyed_pair,
    investigation_context,
    record_property,
):
    # The HTTP planner admits one weather record and up to three historical
    # measurements. Supply excess valid cache entries to exercise that cap.
    path = next(Path("data/raw").glob("openaq_pm25_*.json"))
    cache = json.loads(path.read_bytes())
    original = cache["data"]["results"][0]
    cache["data"]["results"] = [
        {
            "value": original["value"],
            "period": {
                "datetimeTo": {
                    "utc": (MEASURED_AT - timedelta(hours=hour)).isoformat(),
                }
            },
        }
        for hour in range(1, 10)
    ]
    path.write_text(json.dumps(cache), encoding="utf-8")
    plan = investigations._prepare_keyed(PM25Measurement.model_validate(VALID_PM))
    assert len(plan.history.evidence) == 4
    plan_size = len(codec.encode_plan(plan))
    reply_size = len(plan.reply_bytes())
    record_property("maximum_evidence_plan_bytes", plan_size)
    record_property("maximum_evidence_reply_bytes", reply_size)
    assert 0 < plan_size < codec.MAX_PLAN_BYTES
    assert 0 < reply_size < codec.MAX_RESPONSE_BYTES


def test_keyed_deadline_expiry_preserves_durable_completed_reply(
    keyed_pair, monkeypatch
):
    from citymind.runtime import budget

    clock = budget.time.monotonic
    offset = 0.0
    monkeypatch.setattr(budget.time, "monotonic", lambda: clock() + offset)
    complete = ledger._complete

    def expire_after_commit(*args):
        nonlocal offset
        result = complete(*args)
        offset = 600
        return result

    with monkeypatch.context() as scoped:
        scoped.setattr(ledger, "_complete", expire_after_commit)
        with pytest.raises(HTTPException) as failure:
            _direct()
    assert failure.value.status_code == 503
    assert failure.value.detail == "Investigation runtime limit reached"
    with keyed_pair["incident"].connect() as connection:
        assert (
            connection.execute(
                "SELECT state FROM investigation_operations_v1"
            ).fetchone()[0]
            == "complete"
        )
    monkeypatch.setattr(
        investigations, "_prepare_keyed", lambda *_: pytest.fail("unexpected graph")
    )
    replay = _direct()
    assert (
        replay.status_code == 200 and replay.headers["idempotency-replayed"] == "true"
    )


def test_investigation_openapi_legacy_contract(api_http_app):
    schema = api_http_app.openapi()
    post = schema["paths"][INVESTIGATIONS]["post"]
    assert post["operationId"] == "run_investigation_api_v1_investigations_post"
    assert post["summary"] == "Run Investigation"
    (header,) = [
        item for item in post["parameters"] if item["name"] == "Idempotency-Key"
    ]
    assert header["in"] == "header" and header["required"] is False
    assert header["schema"]["minLength"] == 16 and header["schema"]["maxLength"] == 128
    assert {"200", "400", "409", "422", "503"} <= post["responses"].keys()
    assert post["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/PM25Measurement",
    }
    assert post["responses"]["200"]["content"]["application/json"]["schema"] == {}
