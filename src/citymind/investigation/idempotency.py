"""Request-driven operation recovery over two explicitly provisioned stores."""

import sqlite3
import time
from hashlib import sha256
from uuid import uuid4

from citymind.api.idempotency import (
    KeyedFailure,
    MAX_PLAN_BYTES,
    MAX_RESPONSE_BYTES,
    decode_plan,
    decode_reply,
    encode_plan,
    json_bytes,
)
from citymind.investigation.idempotency_migrate import StoreUnavailable
from citymind.investigation.records import snapshot_evidence
from citymind.investigation.repository import (
    decode_record,
    encode_record,
    insert_investigation,
)
from citymind.memory.database import insert_incident
from citymind.runtime.context import ensure_active, get_active_budget
from citymind.runtime.sqlite import SQLiteCommitUncertain, write_transaction

SCOPE = ("operator-shared", "POST /api/v1/investigations", "user_supplied")



def _now():
    return time.time_ns() // 1_000_000


def _read(connection, key):
    return connection.execute(
        """SELECT operation_id, fingerprint_version, fingerprint, state, generation, claim_token,
                  lease_until_ms, destination, destination_store_id, plan_version, plan_digest,
                  result_ref, response_version, response_digest, updated_at_ms
           FROM investigation_operations_v1 WHERE namespace=? AND operation=? AND origin=? AND key_digest=?""",
        (*SCOPE, key),
    ).fetchone()


def _lookup(store, key):
    with store.connect() as connection:
        row = _read(connection, key)
        ensure_active()
        return row


def _matching(row, fingerprint):
    if row is not None:
        if row["fingerprint_version"] != 1:
            raise StoreUnavailable("Unsupported fingerprint")
        if row["fingerprint"] != fingerprint:
            raise KeyedFailure("idempotency_conflict")


def _pending():
    return KeyedFailure("idempotency_pending")


def _load_after_uncertainty(read):
    try:
        return read()
    except (sqlite3.Error, OSError, StoreUnavailable):
        raise _pending() from None


def claim_operation(store, key, fingerprint):
    """Return a verified receipt and whether this attempt won the compute lease."""
    token = str(uuid4())
    identity = None
    try:
        with store.connect(write=True) as connection, write_transaction(
            connection, immediate=True
        ):
            current = _read(connection, key)
            _matching(current, fingerprint)
            now = _now()
            budget = get_active_budget()
            remaining = budget.remaining_seconds() if budget else 60
            lease = now + int(remaining * 1000 + 5001)
            if current is None:
                operation = str(uuid4())
                identity = (operation, 1, token)
                connection.execute(
                    """INSERT INTO investigation_operations_v1
                    (namespace, operation, origin, key_digest, operation_id, fingerprint_version,
                     fingerprint, state, generation, claim_token, lease_until_ms, created_at_ms, updated_at_ms)
                    VALUES (?, ?, ?, ?, ?, 1, ?, 'claimed', 1, ?, ?, ?, ?)""",
                    (*SCOPE, key, operation, fingerprint, token, lease, now, now),
                )
            elif current["state"] == "claimed" and current["lease_until_ms"] <= now:
                identity = (current["operation_id"], current["generation"] + 1, token)
                result = connection.execute(
                    """UPDATE investigation_operations_v1
                       SET generation=generation+1, claim_token=?, lease_until_ms=?,
                           updated_at_ms=max(updated_at_ms, ?)
                       WHERE operation_id=? AND state='claimed' AND generation=?
                         AND claim_token=? AND lease_until_ms<=?""",
                    (
                        token,
                        lease,
                        now,
                        current["operation_id"],
                        current["generation"],
                        current["claim_token"],
                        now,
                    ),
                )
                if result.rowcount != 1:
                    raise _pending()
            else:
                return current, False
    except SQLiteCommitUncertain:
        check = _load_after_uncertainty(lambda: _lookup(store, key))
        _matching(check, fingerprint)
        if (
            check is None
            or check["state"] != "claimed"
            or (check["operation_id"], check["generation"], check["claim_token"])
            != identity
        ):
            raise _pending()
        return check, True
    row = _lookup(store, key)
    if row is None:
        raise StoreUnavailable("Claim missing after commit")
    return (
        row,
        row["state"] == "claimed"
        and (row["operation_id"], row["generation"], row["claim_token"]) == identity,
    )


def _plan_digest(operation, generation, destination, store_id, payload):
    context = json_bytes([operation, generation, destination, store_id, 1])
    return sha256(
        b"citymind:investigation-plan:v1\0" + context + b"\0" + payload
    ).digest()


def bind_plan(stores, key, claim, plan):
    canonical = stores["incident"]
    target = plan.destination
    try:
        payload = encode_plan(plan)
        if target == "none":
            body = plan.reply_bytes()
        else:
            store_id = stores[target].store_id
            digest = _plan_digest(
                claim["operation_id"], claim["generation"], target, store_id, payload
            )
    except ValueError:
        # The candidate was produced locally and failed internal validation.
        raise RuntimeError("Invalid investigation plan") from None

    try:
        with canonical.connect(write=True) as connection, write_transaction(
            connection, immediate=True
        ):
            claim_args = (_now(), claim["operation_id"], claim["generation"], claim["claim_token"])
            if target == "none":
                result = connection.execute(
                    """UPDATE investigation_operations_v1
                    SET state='complete', destination='none', response_version=1,
                        response_digest=?, inline_response=?,
                        claim_token=NULL, lease_until_ms=NULL, updated_at_ms=max(updated_at_ms, ?)
                    WHERE operation_id=? AND state='claimed' AND generation=? AND claim_token=?""",
                    (sha256(body).digest(), body, *claim_args),
                )
            else:
                result = connection.execute(
                    """UPDATE investigation_operations_v1
                    SET state='bound', destination=?, destination_store_id=?,
                        plan_version=1, plan_digest=?, plan=?,
                        claim_token=NULL, lease_until_ms=NULL, updated_at_ms=max(updated_at_ms, ?)
                    WHERE operation_id=? AND state='claimed' AND generation=? AND claim_token=?""",
                    (target, store_id, digest, payload, *claim_args),
                )
            won = result.rowcount == 1
    except SQLiteCommitUncertain:
        current = _load_after_uncertainty(lambda: _lookup(canonical, key))
        if (
            current is None
            or current["state"] == "claimed"
            or current["operation_id"] != claim["operation_id"]
            or current["generation"] != claim["generation"]
            or current["destination"] != target
            or (
                current["response_digest"] != sha256(body).digest()
                if target == "none"
                else current["destination_store_id"] != store_id
                or current["plan_digest"] != digest
            )
        ):
            raise _pending()
        # The persisted envelope is always read again before destination work.
        return current, False
    current = _lookup(canonical, key)
    if current is None:
        raise StoreUnavailable("Bound operation missing")
    return current, won


def _bound_plan(store, key, operation):
    with store.connect() as connection:
        row = connection.execute(
            """SELECT operation_id, fingerprint_version, fingerprint, state, generation, claim_token,
                  lease_until_ms, destination, destination_store_id, plan_version, plan_digest,
                  result_ref, response_version, response_digest, updated_at_ms,
                  CASE WHEN length(plan) BETWEEN 1 AND ? THEN plan END AS plan
               FROM investigation_operations_v1 WHERE namespace=? AND operation=? AND origin=? AND key_digest=? AND state='bound'""",
            (MAX_PLAN_BYTES, *SCOPE, key),
        ).fetchone()
        ensure_active()
    if row is None:
        return None
    if row["plan_version"] != 1 or any(
        row[field] != operation[field]
        for field in (
            "operation_id",
            "generation",
            "destination",
            "destination_store_id",
            "plan_digest",
        )
    ):
        raise StoreUnavailable("Invalid bound operation")
    payload = row["plan"]
    if payload is None or row["plan_digest"] != _plan_digest(
        row["operation_id"],
        row["generation"],
        row["destination"],
        row["destination_store_id"],
        payload,
    ):
        raise StoreUnavailable("Invalid bound digest")
    plan = decode_plan(payload)
    if plan.destination != row["destination"]:
        raise StoreUnavailable("Invalid plan destination")
    return plan


def _destination(stores, operation):
    store = stores[operation["destination"]]
    if store.store_id != operation["destination_store_id"]:
        raise StoreUnavailable("Wrong destination store")
    return store


def _proof(connection, operation):
    args = (MAX_RESPONSE_BYTES, operation["operation_id"])
    if operation["destination"] == "incident":
        row = connection.execute(
            """SELECT p.generation, p.plan_digest, p.incident_id AS result_ref,
                      p.response_version, p.response_digest,
                      CASE WHEN length(p.response) BETWEEN 1 AND ? THEN p.response END AS response,
                      n.id AS native_ref
               FROM investigation_incident_proofs_v1 AS p
               LEFT JOIN incidents AS n ON n.id=p.incident_id WHERE p.operation_id=?""",
            args,
        ).fetchone()
    elif operation["destination"] == "history":
        row = connection.execute(
            """SELECT p.generation, p.plan_digest, p.investigation_id AS result_ref,
                      p.response_version, p.response_digest,
                      CASE WHEN length(p.response) BETWEEN 1 AND ? THEN p.response END AS response,
                      n.investigation_id AS native_ref
               FROM investigation_history_proofs_v1 AS p
               LEFT JOIN investigations AS n ON n.investigation_id=p.investigation_id
               WHERE p.operation_id=?""",
            args,
        ).fetchone()
    else:
        raise StoreUnavailable("Unsupported proof destination")
    if row is None:
        return None
    ref = row["result_ref"]
    body = row["response"]
    if (
        body is None
        or row["native_ref"] != ref
        or row["generation"] != operation["generation"]
        or row["plan_digest"] != operation["plan_digest"]
        or row["response_version"] != 1
        or sha256(body).digest() != row["response_digest"]
    ):
        raise StoreUnavailable("Invalid durable proof")
    reply = decode_reply(body)
    result = reply.result
    if operation["destination"] == "incident":
        native = connection.execute(
            "SELECT * FROM incidents WHERE id=?", (ref,)
        ).fetchone()
        analysis = result.analysis
        if (
            result.incident_id != ref
            or analysis is None
            or (
                native["measurement_value"],
                native["severity"],
                native["data_status"],
                native["decision"],
            )
            != (
                analysis.value,
                analysis.severity,
                analysis.data_status,
                result.decision,
            )
            or native["measured_at"] != result.quality_result.measured_at.isoformat()
        ):
            raise StoreUnavailable("Incident proof does not match")
    else:
        native = connection.execute(
            "SELECT record_json, recorded_at FROM investigations WHERE investigation_id=?",
            (ref,),
        ).fetchone()
        record = decode_record(native["record_json"])
        expected = tuple(
            snapshot_evidence(item.model_dump(mode="json"))
            for item in result.investigation_evidence or []
        )
        if (
            reply.history_id != ref
            or str(record.investigation_id) != ref
            or record.evidence != expected
            or record.decision != result.decision
            or record.measurement_origin != "user_supplied"
            or record.incident_id is not None
            or record.status != "insufficient"
            or result.analysis is None
            or (
                record.measurement_value,
                record.severity,
                record.data_status,
                record.measured_at,
            )
            != (
                result.analysis.value,
                result.analysis.severity,
                result.analysis.data_status,
                result.quality_result.measured_at,
            )
            or record.rounds != result.investigation_round
            or record.stop_reason != result.investigation_stop_reason
            or record.remaining_gaps != tuple(result.investigation_gaps)
            or record.attempted_sources != tuple(result.investigation_attempted_sources)
            or native["recorded_at"] != record.recorded_at.isoformat()
        ):
            raise StoreUnavailable("History proof does not match")
    return ref, body, row["response_digest"]


def _read_proof(store, operation):
    with store.connect() as connection:
        proof = _proof(connection, operation)
        ensure_active()
        return proof


def _write_destination(store, operation, plan):
    """T3: the native INSERT and proof share the same transaction."""
    if store.role != operation["destination"] or store.role != plan.destination:
        raise StoreUnavailable("Wrong destination role")
    with store.connect(write=True) as connection, write_transaction(
        connection, immediate=True
    ):
        existing = _proof(connection, operation)
        if existing is not None:
            if plan.reply_bytes(existing[0]) != existing[1]:
                raise StoreUnavailable("Proof differs from bound plan")
            return existing, False
        if plan.incident is not None:
            incident = plan.incident
            ref = insert_incident(
                connection,
                incident.value,
                incident.measured_at.isoformat(),
                incident.data_status,
                incident.severity,
                incident.decision,
            )
        else:
            history = plan.history
            ref = str(history.investigation_id)
            insert_investigation(connection, history, encode_record(history))
        body = plan.reply_bytes(ref)
        digest = sha256(body).digest()
        args = (
            operation["operation_id"], operation["generation"], operation["plan_digest"],
            ref, digest, body, _now(),
        )
        if store.role == "incident":
            connection.execute(
                """INSERT INTO investigation_incident_proofs_v1
                   (operation_id, generation, plan_digest, incident_id, response_version,
                    response_digest, response, committed_at_ms)
                   VALUES (?, ?, ?, ?, 1, ?, ?, ?)""",
                args,
            )
        else:
            connection.execute(
                """INSERT INTO investigation_history_proofs_v1
                   (operation_id, generation, plan_digest, investigation_id, response_version,
                    response_digest, response, committed_at_ms)
                   VALUES (?, ?, ?, ?, 1, ?, ?, ?)""",
                args,
            )
    return (ref, body, digest), True


def _verify_completion(current, operation, proof):
    ref, _, digest = proof
    if (
        current is None
        or current["state"] != "complete"
        or any(
            current[field] != operation[field]
            for field in (
                "operation_id",
                "generation",
                "destination",
                "destination_store_id",
                "plan_digest",
            )
        )
        or current["response_version"] != 1
        or current["result_ref"] != str(ref)
        or current["response_digest"] != digest
    ):
        raise StoreUnavailable("Divergent completion")


def _complete(store, key, operation, proof):
    ref, _, digest = proof
    try:
        with store.connect(write=True) as connection, write_transaction(
            connection, immediate=True
        ):
            result = connection.execute(
                """UPDATE investigation_operations_v1
                   SET state='complete', result_ref=?, response_version=1, response_digest=?,
                       plan=NULL, last_error=NULL, updated_at_ms=max(updated_at_ms, ?)
                   WHERE operation_id=? AND state='bound' AND generation=? AND plan_digest=?
                     AND destination=? AND destination_store_id=?""",
                (
                    str(ref),
                    digest,
                    _now(),
                    operation["operation_id"],
                    operation["generation"],
                    operation["plan_digest"],
                    operation["destination"],
                    operation["destination_store_id"],
                ),
            )
            if result.rowcount != 1:
                _verify_completion(_read(connection, key), operation, proof)
        return True
    except SQLiteCommitUncertain:
        current = _load_after_uncertainty(lambda: _lookup(store, key))
        if current is None or current["state"] != "complete":
            raise _pending()
        _verify_completion(current, operation, proof)
        return False


def replay_completed(stores, key, operation):
    if operation["state"] != "complete" or operation["response_version"] != 1:
        raise StoreUnavailable("Incomplete replay")
    if operation["destination"] == "none":
        with stores["incident"].connect() as connection:
            row = connection.execute(
                """SELECT CASE WHEN length(inline_response) BETWEEN 1 AND ?
                    THEN inline_response END AS inline_response
                   FROM investigation_operations_v1 WHERE namespace=? AND operation=? AND origin=? AND key_digest=?""",
                (MAX_RESPONSE_BYTES, *SCOPE, key),
            ).fetchone()
        if (
            row is None
            or row["inline_response"] is None
            or sha256(row["inline_response"]).digest() != operation["response_digest"]
        ):
            raise StoreUnavailable("Invalid inline result")
        body = row["inline_response"]
        if decode_reply(body).result.coordination_status != "rejected":
            raise StoreUnavailable("Invalid inline authority")
    else:
        proof = _read_proof(_destination(stores, operation), operation)
        if proof is None:
            raise StoreUnavailable("Proof missing")
        _verify_completion(operation, operation, proof)
        body = proof[1]
    ensure_active()
    return body


def reconcile_bound(stores, key, operation, project=None):
    canonical = stores["incident"]
    plan = _bound_plan(canonical, key, operation)
    if plan is None:
        current = _lookup(canonical, key)
        if current is None:
            raise StoreUnavailable("Operation missing")
        return replay_completed(stores, key, current), True
    store = _destination(stores, operation)
    try:
        proof, inserted = _write_destination(store, operation, plan)
    except SQLiteCommitUncertain:
        proof = _load_after_uncertainty(lambda: _read_proof(store, operation))
        if proof is None:
            raise _pending()
        if plan.reply_bytes(proof[0]) != proof[1]:
            raise StoreUnavailable("Proof differs from bound plan")
        inserted = False
    completed = _complete(canonical, key, operation, proof)
    ensure_active()
    if inserted and completed and store.role == "incident" and project is not None:
        project(proof[0], store.path)
    ensure_active()
    return proof[1], False


def execute_keyed(stores, key, fingerprint, prepare, project=None):
    """Execute or recover one admitted request without extending its deadline."""
    try:
        canonical = stores["incident"]
        operation = _lookup(canonical, key)
        _matching(operation, fingerprint)
        original = False
        if operation is None or operation["state"] == "claimed":
            if operation is not None and operation["lease_until_ms"] > _now():
                raise KeyedFailure("idempotency_in_progress")
            operation, owned = claim_operation(canonical, key, fingerprint)
            if owned:
                try:
                    plan = prepare()
                except ValueError:
                    raise RuntimeError("Invalid investigation plan") from None
                operation, original = bind_plan(stores, key, operation, plan)
        if operation["state"] == "claimed":
            raise KeyedFailure("idempotency_in_progress")
        if operation["state"] == "complete":
            return replay_completed(stores, key, operation), not original
        return reconcile_bound(stores, key, operation, project if original else None)
    except (sqlite3.Error, OSError, ValueError):
        ensure_active()
        raise KeyedFailure("idempotency_unavailable") from None
