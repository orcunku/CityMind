"""Protocol evidence using native SQLite stores and controlled local processes."""

import multiprocessing
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from citymind.api import idempotency as codec
from citymind.api.routers.investigations import _prepare_keyed
from citymind.api.schemas import PM25Measurement
from citymind.investigation import idempotency as ledger
from citymind.investigation import idempotency_migrate as migration
from citymind.runtime.context import operation_scope
from citymind.runtime.sqlite import SQLiteCommitUncertain

KEY = b"k" * 32
FINGERPRINT = b"f" * 32
NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


@pytest.fixture
def pair(tmp_path):
    return migration.provision_store_pair(
        tmp_path / "incidents.db",
        tmp_path / "history.db",
        *(str(uuid4()) for _ in range(3)),
    )


@pytest.fixture
def fixed_clock(monkeypatch):
    from citymind.ingestion import data_quality

    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)

    monkeypatch.setattr(data_quality, "datetime", FixedClock)


def _plan(kind):
    value = 42.0 if kind == "history" else 8.0
    return _prepare_keyed(PM25Measurement(value=value, measured_at=NOW))


def _snapshot(stores):
    with stores["incident"].connect() as incident:
        operations = incident.execute(
            "SELECT state,destination,generation FROM investigation_operations_v1"
        ).fetchall()
        counts = tuple(
            incident.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in ("incidents", "investigation_incident_proofs_v1")
        )
    with stores["history"].connect() as history:
        counts += tuple(
            history.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in ("investigations", "investigation_history_proofs_v1")
        )
    return [tuple(op) for op in operations], counts


def _crash_child(stores, channel, window, kind):
    """Stop at a named point, letting the parent deliver the actual termination."""

    def marker():
        channel.send("fault")
        channel.recv()
        raise AssertionError("Unexpected release of crash barrier")

    def prepare():
        if window == "C04":
            marker()
        channel.send("graph")
        return _plan(kind)

    @contextmanager
    def transaction(connection, **kwargs):
        nonlocal phase
        phase += 1
        with original_transaction(connection, **kwargs):
            yield
            if (window, phase) in {("C02", 1), ("C07", 3), ("C09", 4), ("C12", 1)}:
                marker()

    def before(function):
        def wrapped(*args, **kwargs):
            marker()
            return function(*args, **kwargs)

        return wrapped

    phase = 0
    original_transaction = ledger.write_transaction
    ledger.write_transaction = transaction
    if window == "C01":
        ledger.claim_operation = before(ledger.claim_operation)
    if window == "C03":
        claim = ledger.claim_operation

        def claimed(*args):
            result = claim(*args)
            marker()
            return result

        ledger.claim_operation = claimed
    if window == "C05":
        ledger.bind_plan = before(ledger.bind_plan)
    if window == "C06":
        ledger.reconcile_bound = before(ledger.reconcile_bound)
    if window == "C08":
        ledger._complete = before(ledger._complete)
    if window == "C10":
        complete = ledger._complete

        def completed(*args):
            result = complete(*args)
            marker()
            return result

        ledger._complete = completed
    with operation_scope():
        body, replayed = ledger.execute_keyed(
            stores,
            KEY,
            FINGERPRINT,
            prepare,
            lambda *_: marker() if window == "C13" else None,
        )
        if window == "C11" and not replayed:
            from starlette.responses import Response

            response = Response(body, media_type="application/json")
            assert response.body == body
            marker()
    raise AssertionError("Crash boundary was not reached")


def _kill_at_barrier(stores, window, kind):
    context = multiprocessing.get_context("fork")
    parent, child = context.Pipe()
    process = context.Process(target=_crash_child, args=(stores, child, window, kind))
    process.start()
    child.close()
    try:
        graph_calls = 0
        while True:
            assert parent.poll(12), f"child did not reach {window}"
            if parent.recv() == "fault":
                break
            graph_calls += 1
        process.kill()
        process.join(12)
        assert process.exitcode == -9
        return graph_calls
    finally:
        if process.is_alive():
            process.kill()
            process.join(12)
        parent.close()
        process.close()


@pytest.mark.parametrize(
    ("window", "state", "native", "child_graphs"),
    [
        ("C01", None, 0, 0),
        ("C02", None, 0, 0),
        ("C03", "claimed", 0, 0),
        ("C04", "claimed", 0, 0),
        ("C05", "claimed", 0, 1),
        ("C06", "bound", 0, 1),
        ("C07", "bound", 0, 1),
        ("C08", "bound", 1, 1),
        ("C09", "bound", 1, 1),
        ("C10", "complete", 1, 1),
        ("C11", "complete", 1, 1),
        ("C12", "bound", 0, 0),
        ("C13", "complete", 1, 1),
    ],
)
def test_real_process_crash_and_recovery(
    pair, fixed_clock, monkeypatch, window, state, native, child_graphs
):
    kind = (
        "incident"
        if window in {"C01", "C03", "C05", "C07", "C09", "C11", "C13"}
        else "history"
    )
    if window == "C12":
        assert _kill_at_barrier(pair, "C06", kind) == 1
    assert _kill_at_barrier(pair, window, kind) == child_graphs
    expected_counts = (
        (native, native, 0, 0) if kind == "incident" else (0, 0, native, native)
    )
    assert _snapshot(pair) == (
        [] if state is None else [(state, None if state == "claimed" else kind, 1)],
        expected_counts,
    )
    now = ledger._now()
    monkeypatch.setattr(ledger, "_now", lambda: now + 600_000)
    calls = []

    def prepare():
        calls.append("graph")
        return _plan(kind)

    with operation_scope():
        body, _ = ledger.execute_keyed(pair, KEY, FINGERPRINT, prepare)
        replay, replayed = ledger.execute_keyed(
            pair,
            KEY,
            FINGERPRINT,
            lambda: pytest.fail("unexpected graph"),
            lambda *_: pytest.fail("unexpected projection"),
        )
    assert body == replay and replayed
    assert calls == (["graph"] if state in {None, "claimed"} else [])
    assert _snapshot(pair) == (
        [("complete", kind, 2 if state == "claimed" else 1)],
        (1, 1, 0, 0) if kind == "incident" else (0, 0, 1, 1),
    )


@pytest.mark.parametrize("phase", [1, 2, 3, 4])
@pytest.mark.parametrize("durable", [False, True])
def test_uncertain_commit_is_reconciled_without_blind_repeat(
    pair, fixed_clock, monkeypatch, phase, durable
):
    transaction = ledger.write_transaction
    calls = 0
    graphs = []

    def prepare():
        graphs.append("graph")
        return _plan("history")

    @contextmanager
    def uncertain(connection, **kwargs):
        nonlocal calls
        calls += 1
        current = calls
        with transaction(connection, **kwargs):
            yield
            if current == phase and not durable:
                raise SQLiteCommitUncertain("synthetic commit acknowledgement")
        if current == phase and durable:
            raise SQLiteCommitUncertain("synthetic commit acknowledgement")

    with operation_scope(), monkeypatch.context() as scoped:
        scoped.setattr(ledger, "write_transaction", uncertain)
        if durable:
            body, _ = ledger.execute_keyed(pair, KEY, FINGERPRINT, prepare)
            assert codec.decode_reply(body).history_status == "saved"
        else:
            with pytest.raises(codec.KeyedFailure, match="idempotency_pending"):
                ledger.execute_keyed(pair, KEY, FINGERPRINT, prepare)
            assert calls == phase
            expected = (
                ([], (0, 0, 0, 0))
                if phase == 1
                else (
                    [
                        (
                            "claimed" if phase == 2 else "bound",
                            None if phase == 2 else "history",
                            1,
                        )
                    ],
                    (0, 0, 0, 0) if phase < 4 else (0, 0, 1, 1),
                )
            )
            assert _snapshot(pair) == expected
    now = ledger._now()
    monkeypatch.setattr(ledger, "_now", lambda: now + 600_000)
    with operation_scope():
        result, _ = ledger.execute_keyed(pair, KEY, FINGERPRINT, prepare)
    assert codec.decode_reply(result).history_status == "saved"
    assert len(graphs) == (2 if phase == 2 and not durable else 1)
    assert _snapshot(pair)[1] == (0, 0, 1, 1)


def test_stale_worker_cannot_bind_after_takeover(pair, fixed_clock, monkeypatch):
    with operation_scope():
        first, owned = ledger.claim_operation(pair["incident"], KEY, FINGERPRINT)
        assert owned
        monkeypatch.setattr(ledger, "_now", lambda: first["lease_until_ms"] + 1)
        second, owned = ledger.claim_operation(pair["incident"], KEY, FINGERPRINT)
        assert owned
        assert second["generation"] == 2
        _, owned = ledger.bind_plan(pair, KEY, first, _plan("history"))
        assert not owned
    with operation_scope():
        _, owned = ledger.bind_plan(pair, KEY, second, _plan("incident"))
        assert owned
        body, _ = ledger.execute_keyed(
            pair, KEY, FINGERPRINT, lambda: pytest.fail("unexpected graph")
        )
    assert codec.decode_reply(body).result.incident_id is not None
    assert _snapshot(pair) == ([("complete", "incident", 2)], (1, 1, 0, 0))


def test_synthetic_storage_error_before_proof_rolls_back_native_row(
    pair, fixed_clock, monkeypatch
):
    insert = ledger.insert_incident

    def disk_full(connection, *args):
        insert(connection, *args)
        # Simulate a failure after the native insert, before the proof.
        raise sqlite3.OperationalError("database or disk is full")

    with operation_scope(), monkeypatch.context() as scoped:
        scoped.setattr(ledger, "insert_incident", disk_full)
        with pytest.raises(codec.KeyedFailure, match="idempotency_unavailable"):
            ledger.execute_keyed(pair, KEY, FINGERPRINT, lambda: _plan("incident"))
    assert _snapshot(pair) == ([("bound", "incident", 1)], (0, 0, 0, 0))
    with operation_scope():
        ledger.execute_keyed(pair, KEY, FINGERPRINT, lambda: pytest.fail("rerun graph"))
    assert _snapshot(pair) == ([("complete", "incident", 1)], (1, 1, 0, 0))


def test_schema_checks_and_immutable_sql(pair, fixed_clock):
    with pytest.raises(migration.StoreUnavailable, match="Unsupported idempotency store role"):
        migration._schema("invalid-role")
    with operation_scope():
        ledger.execute_keyed(pair, KEY, FINGERPRINT, lambda: _plan("incident"))
    with closing(sqlite3.connect(pair["incident"].path)) as connection:
        for statement in (
            "UPDATE investigation_operations_v1 SET fingerprint=zeroblob(32)",
            "UPDATE investigation_operations_v1 SET state='claimed'",
            "UPDATE investigation_operations_v1 SET destination='history'",
            "UPDATE investigation_operations_v1 SET plan_digest=zeroblob(32)",
            "DELETE FROM investigation_operations_v1",
            "UPDATE investigation_incident_proofs_v1 SET response=x'31'",
            "DELETE FROM investigation_incident_proofs_v1",
            "DELETE FROM incidents",
            "INSERT OR REPLACE INTO incidents SELECT * FROM incidents",
        ):
            with pytest.raises(sqlite3.IntegrityError):
                connection.execute(statement)
        connection.row_factory = sqlite3.Row
        assert ledger._proof(connection, {
            "destination": "incident", "operation_id": "' OR 1=1 --",
        }) is None
        with pytest.raises(migration.StoreUnavailable, match="Unsupported proof destination"):
            ledger._proof(connection, {"destination": "invalid-role", "operation_id": ""})
    assert _snapshot(pair) == ([("complete", "incident", 1)], (1, 1, 0, 0))


@pytest.mark.parametrize("state", ["claimed", "bound", "complete"])
def test_state_check_rejects_null_required_fields(state):
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.execute(migration.OPERATIONS)
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            connection.execute(
                """INSERT INTO investigation_operations_v1
                (namespace,operation,origin,key_digest,operation_id,fingerprint_version,
                 fingerprint,state,generation,created_at_ms,updated_at_ms)
                VALUES (?,?,?,zeroblob(32),?,1,zeroblob(32),?,1,1,1)""",
                (*ledger.SCOPE, str(uuid4()), state),
            )


@pytest.mark.parametrize(
    "problem", ["missing", "same", "hardlink", "wrong_pair", "schema", "durability"]
)
def test_pair_validation_fails_closed(pair, problem, monkeypatch):
    incident, history = pair["incident"], pair["history"]
    path, pair_id = history.path, incident.pair_id
    if problem == "missing":
        path = path.with_name("missing.db")
    if problem == "same":
        path = incident.path
    if problem == "hardlink":
        path = path.with_name("alias.db")
        path.hardlink_to(incident.path)
    if problem == "wrong_pair":
        pair_id = str(uuid4())
    if problem == "schema":
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("DROP TRIGGER investigation_history_proofs_v1_update")
    if problem == "durability":
        connect = sqlite3.connect

        def unsafe(*args, **kwargs):
            connection = connect(*args, **kwargs)
            connection.execute("PRAGMA synchronous=OFF")
            return connection

        monkeypatch.setattr(sqlite3, "connect", unsafe)
    with pytest.raises((migration.StoreUnavailable, sqlite3.Error)):
        migration.open_store_pair(incident.path, path, pair_id)
    if problem == "missing":
        assert not path.exists()


def test_interrupted_provisioning_preserves_legacy_rows(tmp_path, monkeypatch):
    from citymind.memory.database import save_incident

    incident, history = tmp_path / "i.db", tmp_path / "h.db"
    ids = tuple(str(uuid4()) for _ in range(3))
    native_id = save_incident(
        8.0, NOW.isoformat(), "fresh", "normal", "no_action_required", incident
    )
    provision = migration._provision

    def fail_second(store):
        if store.role == "history":
            raise OSError("interrupted provisioning")
        provision(store)

    with monkeypatch.context() as scoped:
        scoped.setattr(migration, "_provision", fail_second)
        with pytest.raises(OSError):
            migration.provision_store_pair(incident, history, *ids)
    assert not history.exists()
    with pytest.raises(sqlite3.Error):
        migration.open_store_pair(incident, history, ids[0])
    pair = migration.provision_store_pair(incident, history, *ids)
    assert migration.provision_store_pair(incident, history, *ids) == pair
    with pytest.raises(migration.StoreUnavailable):
        migration.provision_store_pair(incident, history, ids[0], str(uuid4()), ids[2])
    with pair["incident"].connect() as connection:
        assert connection.execute("SELECT id FROM incidents").fetchone()[0] == native_id
    assert _snapshot(pair) == ([], (1, 0, 0, 0))


def _active_claim_child(pair, pipe):
    def prepare():
        pipe.send("claimed")
        assert pipe.recv() == "continue"
        return _plan("history")

    with operation_scope():
        body, replayed = ledger.execute_keyed(pair, KEY, FINGERPRINT, prepare)
    assert not replayed
    pipe.send(body)
    pipe.close()


def test_independent_worker_conflict_and_in_progress(pair, fixed_clock):
    context = multiprocessing.get_context("fork")
    parent, child = context.Pipe()
    worker = context.Process(target=_active_claim_child, args=(pair, child))
    worker.start()
    child.close()
    try:
        assert parent.poll(12) and parent.recv() == "claimed"
        with operation_scope():
            for fingerprint, error in (
                (FINGERPRINT, "idempotency_in_progress"),
                (b"x" * 32, "idempotency_conflict"),
            ):
                with pytest.raises(codec.KeyedFailure, match=error):
                    ledger.execute_keyed(
                        pair, KEY, fingerprint, lambda: pytest.fail("unexpected graph")
                    )
        assert _snapshot(pair) == ([("claimed", None, 1)], (0, 0, 0, 0))
        parent.send("continue")
        assert parent.poll(12)
        response = parent.recv()
        worker.join(12)
        assert worker.exitcode == 0
        with operation_scope():
            assert ledger.execute_keyed(
                pair, KEY, FINGERPRINT, lambda: pytest.fail("unexpected graph")
            ) == (
                response,
                True,
            )
        assert _snapshot(pair) == ([("complete", "history", 1)], (0, 0, 1, 1))
    finally:
        if worker.is_alive():
            worker.kill()
            worker.join(12)
        worker.close()
        parent.close()


def _provision_child(paths, ids, barrier):
    barrier.wait(12)
    migration.provision_store_pair(*paths, *ids)


def test_concurrent_provisioners_use_same_manifest(tmp_path):
    context = multiprocessing.get_context("fork")
    paths = (tmp_path / "i.db", tmp_path / "h.db")
    ids = tuple(str(uuid4()) for _ in range(3))
    barrier = context.Barrier(2)
    workers = [
        context.Process(target=_provision_child, args=(paths, ids, barrier))
        for _ in range(2)
    ]
    try:
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(15)
            assert worker.exitcode == 0
        assert _snapshot(migration.open_store_pair(*paths, ids[0])) == (
            [],
            (0, 0, 0, 0),
        )
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.kill()
                worker.join(12)
            worker.close()


@pytest.mark.parametrize(
    "fault", ["wrong_digest", "wrong_version", "missing_native", "wrong_reference"]
)
def test_corrupt_completed_proof_never_triggers_new_execution(pair, fixed_clock, fault):
    with operation_scope():
        ledger.execute_keyed(pair, KEY, FINGERPRINT, lambda: _plan("incident"))
    with closing(sqlite3.connect(pair["incident"].path)) as connection, connection:
        trigger = (
            "investigation_incident_proofs_v1_native_delete"
            if fault == "missing_native"
            else "investigation_incident_proofs_v1_update"
        )
        ddl = connection.execute(
            "SELECT sql FROM sqlite_master WHERE name=?", (trigger,)
        ).fetchone()[0]
        connection.execute("BEGIN")
        connection.execute(f"DROP TRIGGER {trigger}")
        if fault == "wrong_digest":
            connection.execute(
                "UPDATE investigation_incident_proofs_v1 SET response_digest=zeroblob(32)"
            )
        elif fault == "wrong_version":
            connection.execute("PRAGMA ignore_check_constraints=ON")
            connection.execute(
                "UPDATE investigation_incident_proofs_v1 SET response_version=2"
            )
        elif fault == "missing_native":
            connection.execute("DELETE FROM incidents")
        else:
            connection.execute(
                "UPDATE investigation_incident_proofs_v1 SET incident_id=100"
            )
        connection.execute(ddl)
    with operation_scope(), pytest.raises(
        codec.KeyedFailure, match="idempotency_unavailable"
    ):
        ledger.execute_keyed(
            pair, KEY, FINGERPRINT, lambda: pytest.fail("unexpected graph")
        )
    assert _snapshot(pair) == (
        [("complete", "incident", 1)],
        (0 if fault == "missing_native" else 1, 1, 0, 0),
    )


def test_operation_deadline_after_destination_commit(pair, fixed_clock, monkeypatch):
    from citymind.runtime import budget
    from citymind.runtime.errors import RuntimeDeadlineExceeded

    before = budget.time.monotonic
    offset = 0.0
    monkeypatch.setattr(budget.time, "monotonic", lambda: before() + offset)
    write = ledger._write_destination

    def commit_then_expire(*args):
        nonlocal offset
        outcome = write(*args)
        offset = 600
        return outcome

    with operation_scope(), monkeypatch.context() as scoped:
        scoped.setattr(ledger, "_write_destination", commit_then_expire)
        with pytest.raises(RuntimeDeadlineExceeded):
            ledger.execute_keyed(pair, KEY, FINGERPRINT, lambda: _plan("history"))
    assert _snapshot(pair) == ([("bound", "history", 1)], (0, 0, 1, 1))
    with operation_scope():
        body, _ = ledger.execute_keyed(
            pair, KEY, FINGERPRINT, lambda: pytest.fail("unexpected graph")
        )
    assert codec.decode_reply(body).history_status == "saved"
    assert _snapshot(pair) == ([("complete", "history", 1)], (0, 0, 1, 1))


def _bound_helper(pair, barrier, output):
    original = ledger._write_destination

    def write(*args):
        barrier.wait(12)
        return original(*args)

    ledger._write_destination = write
    with operation_scope():
        body, _ = ledger.execute_keyed(
            pair,
            KEY,
            FINGERPRINT,
            lambda: pytest.fail("unexpected graph"),
            lambda *_: pytest.fail("unexpected projection"),
        )
    output.send(body)
    output.close()


@pytest.mark.parametrize("journal_mode", ["DELETE", "TRUNCATE", "PERSIST", "WAL"])
def test_simultaneous_destination_recovery_only_commits_one_row(
    pair, fixed_clock, monkeypatch, journal_mode
):
    for store in pair.values():
        with closing(sqlite3.connect(store.path)) as conn:
            assert (
                conn.execute(f"PRAGMA journal_mode={journal_mode}").fetchone()[0]
                == journal_mode.lower()
            )
    original_connect = migration._connect

    @contextmanager
    def connection_with_mode(path, mode="rw", *, query_only=False):
        with original_connect(path, mode, query_only=query_only) as conn:
            # TRUNCATE and PERSIST apply per writer connection.
            if not query_only:
                assert (
                    conn.execute(f"PRAGMA journal_mode={journal_mode}").fetchone()[0]
                    == journal_mode.lower()
                )
            yield conn

    monkeypatch.setattr(migration, "_connect", connection_with_mode)
    assert _kill_at_barrier(pair, "C06", "history") == 1
    context = multiprocessing.get_context("fork")
    barrier = context.Barrier(2)
    channels = [context.Pipe(duplex=False) for _ in range(2)]
    workers = [
        context.Process(target=_bound_helper, args=(pair, barrier, writer))
        for _, writer in channels
    ]
    try:
        for worker in workers:
            worker.start()
        outputs = []
        for reader, writer in channels:
            writer.close()
            assert reader.poll(15)
            outputs.append(reader.recv())
        for worker in workers:
            worker.join(12)
            assert worker.exitcode == 0
        assert outputs[0] == outputs[1]
        assert _snapshot(pair) == ([("complete", "history", 1)], (0, 0, 1, 1))
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.kill()
                worker.join(12)
            worker.close()
        for reader, writer in channels:
            reader.close()
            writer.close()


def test_wrong_claim_token_cannot_bind_same_generation(pair, fixed_clock):
    with operation_scope():
        claim, _ = ledger.claim_operation(pair["incident"], KEY, FINGERPRINT)
        _, won = ledger.bind_plan(
            pair,
            KEY,
            {**dict(claim), "claim_token": str(uuid4())},
            _plan("history"),
        )
    assert not won
    assert _snapshot(pair) == ([("claimed", None, 1)], (0, 0, 0, 0))


@pytest.mark.parametrize("kind", ["incident", "history"])
def test_bound_result_does_not_recompute_if_freshness_changes(
    pair, fixed_clock, monkeypatch, kind
):
    from citymind.ingestion import data_quality

    assert _kill_at_barrier(pair, "C06", kind) == 1

    class NextDay(datetime):
        @classmethod
        def now(cls, tz=None):
            from datetime import timedelta

            return (NOW + timedelta(days=2)).astimezone(tz)

    monkeypatch.setattr(data_quality, "datetime", NextDay)
    with operation_scope():
        result, _ = ledger.execute_keyed(
            pair,
            KEY,
            FINGERPRINT,
            lambda: pytest.fail("unexpected graph"),
        )
    assert codec.decode_reply(result).result.quality_result.data_status == "fresh"
    assert _snapshot(pair) == (
        [("complete", kind, 1)],
        (1, 1, 0, 0) if kind == "incident" else (0, 0, 1, 1),
    )


@pytest.fixture(scope="module")
def commit_crash_hook(tmp_path_factory):
    import shutil
    import subprocess
    import sys
    from pathlib import Path

    if sys.platform != "linux" or not shutil.which("cc"):
        pytest.skip(
            "physical commit fault hook requires Linux and an existing C compiler"
        )
    library = tmp_path_factory.mktemp("sqlite-commit-hook") / "hook.so"
    subprocess.run(
        [
            "cc",
            "-shared",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(Path(__file__).with_name("sqlite_commit_crash.c")),
            "-o",
            str(library),
            "-ldl",
        ],
        check=True,
        timeout=30,
    )
    return library


def _route(value, key="physical-crash-key"):
    from fastapi import Request
    from citymind.api.routers.investigations import run_investigation

    return run_investigation(
        PM25Measurement(value=value, measured_at=NOW),
        request=Request(
            {"type": "http", "headers": [(b"idempotency-key", key.encode())]}
        ),
    )


def _physical_child(phase, journal, value):
    import os
    from citymind.api.routers import investigations

    investigations._project_keyed = lambda *_: None
    original = ledger.write_transaction
    count = 0

    @contextmanager
    def transaction(connection, **kwargs):
        nonlocal count
        count += 1
        with original(connection, **kwargs):
            yield
            if count == phase:
                os.environ["CITYMIND_TEST_COMMIT_JOURNAL"] = journal
        os.environ.pop("CITYMIND_TEST_COMMIT_JOURNAL", None)

    ledger.write_transaction = transaction
    _route(value)


@pytest.mark.parametrize(
    ("window", "phase", "kind", "role"),
    [
        ("PC01", 1, "incident", "incident"),
        ("PC02", 2, "history", "incident"),
        ("PC03", 3, "incident", "incident"),
        ("PC04", 3, "history", "history"),
        ("PC05", 4, "history", "incident"),
        ("PC06-incident", 1, "incident", "incident"),
        ("PC06-history", 1, "history", "history"),
    ],
)
def test_physical_commit_crash(
    pair, monkeypatch, commit_crash_hook, window, phase, kind, role
):
    import os
    import signal
    import subprocess
    import sys
    from pathlib import Path
    from fastapi import HTTPException
    from citymind.api.routers import investigations

    monkeypatch.setenv("CITYMIND_API_INVESTIGATIONS_ENABLED", "true")
    monkeypatch.setenv("CITYMIND_API_IDEMPOTENCY_ENABLED", "true")
    monkeypatch.setenv("CITYMIND_IDEMPOTENCY_PAIR_ID", pair["incident"].pair_id)
    monkeypatch.setenv("CITYMIND_DB_PATH", str(pair["incident"].path))
    monkeypatch.setenv("CITYMIND_INVESTIGATION_DB_PATH", str(pair["history"].path))
    monkeypatch.setattr(investigations, "_project_keyed", lambda *_: None)
    # Choose the real graph measurement relative to the test process time.
    now = datetime.now(timezone.utc)
    monkeypatch.setitem(globals(), "NOW", now)
    value = 42.0 if kind == "history" else 8.0
    if window.startswith("PC06"):
        key = codec.parse_idempotency_key([(b"idempotency-key", b"physical-crash-key")])
        fingerprint, measurement = codec.fingerprint_measurement(
            PM25Measurement(value=value, measured_at=now)
        )
        with operation_scope():
            claim, owned = ledger.claim_operation(pair["incident"], key, fingerprint)
            assert owned
            ledger.bind_plan(
                pair, key, claim, investigations._prepare_keyed(measurement)
            )
    journal = Path(str(pair[role].path) + "-journal")
    assert not journal.exists()
    code = (
        "import runpy, sys; from datetime import datetime; "
        "ns = runpy.run_path(sys.argv[1]); fn = ns['_physical_child']; "
        "fn.__globals__['NOW'] = datetime.fromisoformat(sys.argv[2]); "
        "fn(int(sys.argv[3]), sys.argv[4], float(sys.argv[5]))"
    )
    child = subprocess.run(
        [
            sys.executable,
            "-B",
            "-W",
            "error",
            "-c",
            code,
            __file__,
            now.isoformat(),
            str(phase),
            str(journal),
            str(value),
        ],
        env={**os.environ, "LD_PRELOAD": str(commit_crash_hook)},
        capture_output=True,
        timeout=25,
    )
    assert child.returncode == -signal.SIGKILL, child.stderr.decode()
    with journal.open("rb") as stream:
        assert stream.read(8) == bytes.fromhex("d9d505f920a163d7")
    # Prove this is a hot journal without allowing SQLite to repair it yet.
    with closing(
        sqlite3.connect(pair[role].path.as_uri() + "?mode=ro", uri=True)
    ) as connection:
        with pytest.raises(sqlite3.OperationalError) as failure:
            connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
        assert failure.value.sqlite_errorcode == sqlite3.SQLITE_READONLY_ROLLBACK
    assert journal.exists()
    clock_ms = ledger._now()
    monkeypatch.setattr(ledger, "_now", lambda: clock_ms + 600_000)
    # Reproduce the former mode=ro behavior without restoring repository files.
    current = migration._connect

    @contextmanager
    def former(path, mode="rw", *, query_only=False):
        with current(path, "ro" if query_only else mode) as connection:
            yield connection

    with monkeypatch.context() as scoped:
        scoped.setattr(migration, "_connect", former)
        with pytest.raises(HTTPException) as unavailable:
            _route(value)
        assert unavailable.value.status_code == 503
        assert journal.exists()
    with monkeypatch.context() as scoped:
        if window not in {"PC01", "PC02"}:
            scoped.setattr(
                investigations,
                "_prepare_keyed",
                lambda _: pytest.fail("bound graph rerun"),
            )
        body = _route(value).body
        replay = _route(value)
    assert replay.body == body and replay.headers["Idempotency-Replayed"] == "true"
    assert not journal.exists()
    other = "history" if kind == "incident" else "incident"
    other_value = 42.0 if other == "history" else 8.0
    fresh = _route(other_value, "unrelated-new-key")
    assert (
        fresh.status_code == 200
        and _route(other_value, "unrelated-new-key").body == fresh.body
    )
    outcomes, counts = _snapshot(pair)
    assert sorted((state, dest) for state, dest, _ in outcomes) == [
        ("complete", "history"),
        ("complete", "incident"),
    ]
    assert counts == (1, 1, 1, 1)


def test_logical_read_only_sql_rejects_writes(pair, tmp_path):
    with pair["incident"].connect() as connection:
        assert connection.execute("PRAGMA query_only").fetchone()[0] == 1
        for sql in (
            "INSERT INTO incidents DEFAULT VALUES",
            "UPDATE incidents SET severity='high'",
            "DELETE FROM incidents",
            "CREATE TABLE unexpected(id INT)",
        ):
            with pytest.raises(sqlite3.OperationalError) as failure:
                connection.execute(sql)
            assert failure.value.sqlite_errorcode == sqlite3.SQLITE_READONLY
    missing = tmp_path / "missing.db"
    with pytest.raises(sqlite3.OperationalError):
        migration.open_store_pair(
            missing, pair["history"].path, pair["incident"].pair_id
        )
    assert not missing.exists()


@pytest.mark.parametrize("role", ["incident", "history"])
@pytest.mark.parametrize("foreign_keys", [0, 1])
def test_native_update_replace_protects_new_identity(
    pair, fixed_clock, role, foreign_keys
):
    with operation_scope():
        body, _ = ledger.execute_keyed(pair, KEY, FINGERPRINT, lambda: _plan(role))
    native, pk = (
        ("incidents", "id")
        if role == "incident"
        else ("investigations", "investigation_id")
    )
    with closing(sqlite3.connect(pair[role].path)) as conn, conn:
        conn.execute(f"PRAGMA foreign_keys={foreign_keys}")
        linked = conn.execute(f"SELECT {pk} FROM {native}").fetchone()[0]
        other = linked + 1 if role == "incident" else str(uuid4())
        target = other + 1 if role == "incident" else str(uuid4())
        columns = [
            row[1]
            for row in conn.execute(f"PRAGMA table_info({native})")
            if row[1] not in {pk, "sequence"}
        ]
        names = ",".join(columns)
        conn.execute(
            f"INSERT INTO {native} ({pk},{names}) SELECT ?,{names} FROM {native}",
            (other,),
        )
        conn.execute(f"UPDATE {native} SET {pk}=? WHERE {pk}=?", (target, other))
        with pytest.raises(sqlite3.IntegrityError, match="Immutable keyed result"):
            conn.execute(
                f"UPDATE OR REPLACE {native} SET {pk}=? WHERE {pk}=?", (linked, target)
            )
        with pytest.raises(sqlite3.IntegrityError, match="Immutable keyed result"):
            conn.execute(
                f"INSERT OR REPLACE INTO {native} ({pk},{names}) "
                f"SELECT ?,{names} FROM {native} WHERE {pk}=?",
                (linked, target),
            )
        assert {row[0] for row in conn.execute(f"SELECT {pk} FROM {native}")} == {
            linked,
            target,
        }
    with operation_scope():
        assert ledger.execute_keyed(
            pair, KEY, FINGERPRINT, lambda: pytest.fail("unexpected graph")
        ) == (body, True)


@pytest.mark.parametrize("foreign_keys", [0, 1])
@pytest.mark.parametrize("identity", ["sequence", "rowid", "_rowid_", "oid"])
@pytest.mark.parametrize("action", ["insert", "update"])
def test_history_replace_protects_linked_sequence(
    pair, fixed_clock, foreign_keys, identity, action
):
    with operation_scope():
        body, replayed = ledger.execute_keyed(
            pair, KEY, FINGERPRINT, lambda: _plan("history")
        )
    assert not replayed
    with closing(sqlite3.connect(pair["history"].path)) as conn, conn:
        conn.execute(f"PRAGMA foreign_keys={foreign_keys}")
        assert conn.execute("PRAGMA foreign_keys").fetchone() == (foreign_keys,)
        linked, = conn.execute("SELECT * FROM investigations").fetchall()
        proof, = conn.execute("SELECT * FROM investigation_history_proofs_v1").fetchall()
        columns = ",".join(
            row[1]
            for row in conn.execute("PRAGMA table_info(investigations)")
            if row[1] not in {"sequence", "investigation_id"}
        )
        other = str(uuid4())
        conn.execute(
            f"INSERT INTO investigations (investigation_id,{columns}) "
            f"SELECT ?,{columns} FROM investigations WHERE sequence=?",
            (other, linked[0]),
        )
        conn.execute(
            f"UPDATE investigations SET {identity}=? WHERE investigation_id=?",
            (linked[0] + 10, other),
        )
        rows = conn.execute("SELECT * FROM investigations ORDER BY sequence").fetchall()
        assert [row[0] for row in rows] == [linked[0], linked[0] + 10]
        with pytest.raises(sqlite3.IntegrityError, match="Immutable keyed result") as exc:
            if action == "insert":
                conn.execute(
                    f"INSERT OR REPLACE INTO investigations ({identity},investigation_id,{columns}) "
                    f"SELECT ?,?,{columns} FROM investigations WHERE investigation_id=?",
                    (linked[0], str(uuid4()), other),
                )
            else:
                conn.execute(
                    f"UPDATE OR REPLACE investigations SET {identity}=? WHERE investigation_id=?",
                    (linked[0], other),
                )
        assert exc.value.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_TRIGGER
        assert conn.execute("SELECT * FROM investigations ORDER BY sequence").fetchall() == rows
        assert conn.execute("SELECT * FROM investigation_history_proofs_v1").fetchall() == [proof]
    with operation_scope():
        assert ledger.execute_keyed(
            pair, KEY, FINGERPRINT, lambda: pytest.fail("unexpected graph")
        ) == (body, True)


def test_r1_history_trigger_shape_fails_closed_without_rewriting_pair(pair, fixed_clock):
    incident, history = pair["incident"], pair["history"]
    with operation_scope():
        ledger.execute_keyed(pair, KEY, FINGERPRINT, lambda: _plan("history"))
    assert migration.open_store_pair(incident.path, history.path, incident.pair_id) == pair
    with closing(sqlite3.connect(history.path)) as conn, conn:
        for action in ("insert", "update"):
            name = f"investigation_history_proofs_v1_native_{action}"
            original, = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name=?", (name,)
            ).fetchone()
            old = original.replace(
                " OR investigation_id=(SELECT investigation_id FROM investigations "
                "WHERE sequence=NEW.sequence)",
                "",
            )
            assert old != original
            conn.execute(f"DROP TRIGGER {name}")
            conn.execute(old)
    before = [store.path.read_bytes() for store in (incident, history)]
    with pytest.raises(migration.StoreUnavailable, match="Unsupported idempotency schema"):
        migration.open_store_pair(incident.path, history.path, incident.pair_id)
    with pytest.raises(migration.StoreUnavailable, match="Unsupported idempotency schema"):
        with history.connect():
            pytest.fail("old schema opened")
    with pytest.raises(migration.StoreUnavailable, match="Unsupported idempotency schema"):
        migration.provision_store_pair(
            incident.path, history.path, incident.pair_id, incident.store_id, history.store_id
        )
    assert [store.path.read_bytes() for store in (incident, history)] == before


@pytest.mark.parametrize("role", ["incident", "history"])
def test_real_sqlite_full_recovers_bound_operation(
    pair, fixed_clock, monkeypatch, role
):
    from fastapi import HTTPException
    from citymind.api.routers import investigations

    monkeypatch.setenv("CITYMIND_API_INVESTIGATIONS_ENABLED", "true")
    monkeypatch.setenv("CITYMIND_API_IDEMPOTENCY_ENABLED", "true")
    monkeypatch.setenv("CITYMIND_IDEMPOTENCY_PAIR_ID", pair["incident"].pair_id)
    monkeypatch.setenv("CITYMIND_DB_PATH", str(pair["incident"].path))
    monkeypatch.setenv("CITYMIND_INVESTIGATION_DB_PATH", str(pair["history"].path))
    monkeypatch.setattr(investigations, "_project_keyed", lambda *_: None)
    value = 8.0 if role == "incident" else 42.0
    real_insert = (
        ledger.insert_incident if role == "incident" else ledger.insert_investigation
    )
    real_write = ledger._write_destination
    events = []

    def limit_after_native(connection, *args):
        result = real_insert(connection, *args)
        events.append("native")
        pages = connection.execute("PRAGMA page_count").fetchone()[0]
        connection.execute(f"PRAGMA max_page_count={pages}")
        return result

    def observe_failure(*args):
        try:
            return real_write(*args)
        except sqlite3.Error as error:
            events.append(error.sqlite_errorcode)
            raise

    completed = 0
    with monkeypatch.context() as scoped:
        scoped.setattr(ledger, real_insert.__name__, limit_after_native)
        scoped.setattr(ledger, "_write_destination", observe_failure)
        for index in range(32):
            key = f"sqlite-full-{index:04d}"
            try:
                assert _route(value, key).status_code == 200
            except HTTPException as error:
                assert error.status_code == 503
                assert error.detail["code"] == "idempotency_unavailable"
                assert events[-2:] == ["native", sqlite3.SQLITE_FULL]
                break
            completed += 1
        else:
            pytest.fail("SQLite did not exhaust its page limit")
    states, counts = _snapshot(pair)
    assert states.count(("complete", role, 1)) == completed
    assert states.count(("bound", role, 1)) == 1
    assert counts == (
        (completed, completed, 0, 0)
        if role == "incident"
        else (0, 0, completed, completed)
    )

    def forbidden(*args, **kwargs):
        pytest.fail("bound graph rerun")

    monkeypatch.setattr(investigations, "_prepare_keyed", forbidden)
    body = _route(value, key).body
    replay = _route(value, key)
    assert replay.body == body and replay.headers["Idempotency-Replayed"] == "true"
    states, counts = _snapshot(pair)
    assert states.count(("complete", role, 1)) == completed + 1
    assert counts == (
        (completed + 1, completed + 1, 0, 0)
        if role == "incident"
        else (0, 0, completed + 1, completed + 1)
    )


@pytest.mark.parametrize("role", ["incident", "history"])
def test_pre_remediation_trigger_fails_closed_without_rewriting_rows(
    pair, fixed_clock, role
):
    with operation_scope():
        ledger.execute_keyed(pair, KEY, FINGERPRINT, lambda: _plan(role))
    name = f"investigation_{role}_proofs_v1_native_update"
    native = "incidents" if role == "incident" else "investigations"
    proof = f"investigation_{role}_proofs_v1"
    with closing(sqlite3.connect(pair[role].path)) as conn, conn:
        original = conn.execute(
            "SELECT sql FROM sqlite_master WHERE name=?", (name,)
        ).fetchone()[0]
        old = original.replace(
            (
                " OR incident_id=NEW.id"
                if role == "incident"
                else " OR investigation_id=NEW.investigation_id"
            ),
            "",
        )
        assert old != original
        conn.execute(f"DROP TRIGGER {name}")
        conn.execute(old)
    with pytest.raises(
        migration.StoreUnavailable, match="Unsupported idempotency schema"
    ):
        migration.open_store_pair(
            pair["incident"].path, pair["history"].path, pair["incident"].pair_id
        )
    with closing(sqlite3.connect(pair[role].path)) as conn:
        assert conn.execute(f"SELECT count(*) FROM {native}").fetchone()[0] == 1
        assert conn.execute(f"SELECT count(*) FROM {proof}").fetchone()[0] == 1
        assert (
            conn.execute(
                "SELECT sql FROM sqlite_master WHERE name=?", (name,)
            ).fetchone()[0]
            == old
        )
