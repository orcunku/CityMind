"""Explicit SQLite provisioning and keyed store integrity checks."""

import argparse
import re
import sqlite3
from contextlib import contextmanager, closing
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from citymind.investigation.repository import HISTORY_SCHEMA
from citymind.memory.database import INCIDENT_SCHEMA
from citymind.runtime.context import ensure_active
from citymind.runtime.sqlite import fence_sqlite_write, write_transaction


class StoreUnavailable(ValueError):
    """The configured stores cannot safely serve keyed operations."""


MANIFEST = """CREATE TABLE idempotency_store_v1 (
  singleton INTEGER PRIMARY KEY CHECK (singleton=1),
  schema_version INTEGER NOT NULL CHECK (schema_version=1),
  role TEXT NOT NULL CHECK (role IN ('incident','history')),
  pair_id TEXT NOT NULL CHECK (length(pair_id)=36),
  store_id TEXT NOT NULL UNIQUE CHECK (length(store_id)=36),
  peer_store_id TEXT NOT NULL CHECK (length(peer_store_id)=36 AND peer_store_id<>store_id),
  provisioned_at_ms INTEGER NOT NULL CHECK (provisioned_at_ms>=0)
) STRICT;
"""

OPERATIONS = """CREATE TABLE investigation_operations_v1 (
  namespace TEXT NOT NULL CHECK (namespace='operator-shared'),
  operation TEXT NOT NULL CHECK (operation='POST /api/v1/investigations'),
  origin TEXT NOT NULL CHECK (origin='user_supplied'),
  key_digest BLOB NOT NULL CHECK (length(key_digest)=32),
  operation_id TEXT NOT NULL UNIQUE CHECK (length(operation_id)=36),
  fingerprint_version INTEGER NOT NULL CHECK (fingerprint_version=1),
  fingerprint BLOB NOT NULL CHECK (length(fingerprint)=32),
  state TEXT NOT NULL CHECK (state IN ('claimed','bound','complete')),
  generation INTEGER NOT NULL CHECK (generation>=1),
  claim_token TEXT CHECK (length(claim_token)=36),
  lease_until_ms INTEGER CHECK (lease_until_ms IS NULL OR lease_until_ms>=0),
  destination TEXT CHECK (destination IN ('incident','history','none')),
  destination_store_id TEXT CHECK (length(destination_store_id)=36),
  plan_version INTEGER CHECK (plan_version=1),
  plan_digest BLOB CHECK (length(plan_digest)=32),
  plan BLOB CHECK (length(plan) BETWEEN 1 AND 524288),
  result_ref TEXT CHECK (length(result_ref) BETWEEN 1 AND 36),
  response_version INTEGER CHECK (response_version=1),
  response_digest BLOB CHECK (length(response_digest)=32),
  inline_response BLOB CHECK (length(inline_response) BETWEEN 1 AND 262144),
  last_error TEXT CHECK (last_error IN (
    'rolled_back','commit_uncertain','storage_unavailable','integrity_mismatch')),
  created_at_ms INTEGER NOT NULL CHECK (created_at_ms>=0),
  updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms>=created_at_ms),
  PRIMARY KEY (namespace, operation, origin, key_digest),
  CHECK (
    (state='claimed' AND claim_token IS NOT NULL AND lease_until_ms IS NOT NULL AND destination IS NULL
      AND destination_store_id IS NULL AND plan_version IS NULL AND plan_digest IS NULL
      AND plan IS NULL AND result_ref IS NULL AND response_version IS NULL
      AND response_digest IS NULL AND inline_response IS NULL)
    OR
    (state='bound' AND claim_token IS NULL AND lease_until_ms IS NULL AND destination IS NOT NULL
      AND destination IN ('incident','history') AND destination_store_id IS NOT NULL
      AND plan_version IS NOT NULL AND plan_digest IS NOT NULL AND plan IS NOT NULL
      AND result_ref IS NULL AND response_version IS NULL AND response_digest IS NULL
      AND inline_response IS NULL)
    OR
    (state='complete' AND claim_token IS NULL AND lease_until_ms IS NULL AND plan IS NULL
      AND destination IS NOT NULL AND response_version IS NOT NULL
      AND response_digest IS NOT NULL AND last_error IS NULL AND (
        (destination IN ('incident','history') AND destination_store_id IS NOT NULL
          AND plan_version IS NOT NULL AND plan_digest IS NOT NULL
          AND result_ref IS NOT NULL AND inline_response IS NULL)
        OR (destination='none' AND destination_store_id IS NULL
          AND plan_version IS NULL AND plan_digest IS NULL AND result_ref IS NULL
          AND inline_response IS NOT NULL)))
  )
) STRICT;
"""

INCIDENT_PROOF = """CREATE TABLE investigation_incident_proofs_v1 (
  operation_id TEXT PRIMARY KEY NOT NULL CHECK (length(operation_id)=36),
  generation INTEGER NOT NULL CHECK (generation>=1),
  plan_digest BLOB NOT NULL CHECK (length(plan_digest)=32),
  incident_id INTEGER NOT NULL UNIQUE REFERENCES incidents(id) ON DELETE RESTRICT,
  response_version INTEGER NOT NULL CHECK (response_version=1),
  response_digest BLOB NOT NULL CHECK (length(response_digest)=32),
  response BLOB NOT NULL CHECK (length(response) BETWEEN 1 AND 262144),
  committed_at_ms INTEGER NOT NULL CHECK (committed_at_ms>=0)
) STRICT;
"""

HISTORY_PROOF = """CREATE TABLE investigation_history_proofs_v1 (
  operation_id TEXT PRIMARY KEY NOT NULL CHECK (length(operation_id)=36),
  generation INTEGER NOT NULL CHECK (generation>=1),
  plan_digest BLOB NOT NULL CHECK (length(plan_digest)=32),
  investigation_id TEXT NOT NULL UNIQUE
    REFERENCES investigations(investigation_id) ON DELETE RESTRICT,
  response_version INTEGER NOT NULL CHECK (response_version=1),
  response_digest BLOB NOT NULL CHECK (length(response_digest)=32),
  response BLOB NOT NULL CHECK (length(response) BETWEEN 1 AND 262144),
  committed_at_ms INTEGER NOT NULL CHECK (committed_at_ms>=0)
) STRICT;
"""

OPERATION_GUARD = """
CREATE TRIGGER investigation_operations_v1_update
BEFORE UPDATE ON investigation_operations_v1
WHEN NOT (
    OLD.namespace IS NEW.namespace AND OLD.operation IS NEW.operation
    AND OLD.origin IS NEW.origin AND OLD.key_digest IS NEW.key_digest
    AND OLD.operation_id IS NEW.operation_id AND OLD.fingerprint IS NEW.fingerprint
    AND OLD.fingerprint_version IS NEW.fingerprint_version
    AND OLD.created_at_ms IS NEW.created_at_ms AND NEW.updated_at_ms >= OLD.updated_at_ms
    AND (
        (OLD.state='claimed' AND NEW.state='claimed'
          AND NEW.generation=OLD.generation+1 AND NEW.claim_token<>OLD.claim_token)
        OR (OLD.state='claimed' AND NEW.generation=OLD.generation
          AND (NEW.state='bound' OR (NEW.state='complete' AND NEW.destination='none')))
        OR (OLD.state='bound' AND NEW.state='complete'
          AND NEW.generation=OLD.generation AND NEW.destination IS OLD.destination
          AND NEW.destination_store_id IS OLD.destination_store_id
          AND NEW.plan_digest IS OLD.plan_digest AND NEW.plan_version IS OLD.plan_version)
    )
)
BEGIN SELECT RAISE(ABORT, 'Invalid operation transition'); END
"""


SHARED_MANIFEST_GUARDS = (
    """CREATE TRIGGER idempotency_store_v1_update
    BEFORE UPDATE ON idempotency_store_v1
    BEGIN SELECT RAISE(ABORT, 'Immutable idempotency record'); END""",
    """CREATE TRIGGER idempotency_store_v1_delete
    BEFORE DELETE ON idempotency_store_v1
    BEGIN SELECT RAISE(ABORT, 'Immutable idempotency record'); END""",
    """CREATE TRIGGER idempotency_store_v1_insert
    BEFORE INSERT ON idempotency_store_v1
    WHEN (0) OR EXISTS (SELECT 1 FROM idempotency_store_v1
        WHERE singleton=NEW.singleton)
    BEGIN SELECT RAISE(ABORT, 'Invalid idempotency insert'); END""",
)

INCIDENT_STORE_SCHEMA = (
    INCIDENT_SCHEMA,
    MANIFEST,
    OPERATIONS,
    OPERATION_GUARD,
    """CREATE TRIGGER investigation_operations_v1_delete
    BEFORE DELETE ON investigation_operations_v1
    BEGIN SELECT RAISE(ABORT, 'Immutable idempotency record'); END""",
    """CREATE TRIGGER investigation_operations_v1_insert
    BEFORE INSERT ON investigation_operations_v1
    WHEN (NEW.state <> 'claimed' OR NEW.generation <> 1) OR EXISTS (SELECT 1 FROM investigation_operations_v1
        WHERE operation_id=NEW.operation_id
            OR (namespace=NEW.namespace AND operation=NEW.operation AND origin=NEW.origin AND key_digest=NEW.key_digest))
    BEGIN SELECT RAISE(ABORT, 'Invalid idempotency insert'); END""",
    INCIDENT_PROOF,
    *SHARED_MANIFEST_GUARDS,
    """CREATE TRIGGER investigation_incident_proofs_v1_update
    BEFORE UPDATE ON investigation_incident_proofs_v1
    BEGIN SELECT RAISE(ABORT, 'Immutable idempotency record'); END""",
    """CREATE TRIGGER investigation_incident_proofs_v1_delete
    BEFORE DELETE ON investigation_incident_proofs_v1
    BEGIN SELECT RAISE(ABORT, 'Immutable idempotency record'); END""",
    """CREATE TRIGGER investigation_incident_proofs_v1_insert
    BEFORE INSERT ON investigation_incident_proofs_v1
    WHEN (0) OR EXISTS (SELECT 1 FROM investigation_incident_proofs_v1
        WHERE operation_id=NEW.operation_id OR incident_id=NEW.incident_id)
    BEGIN SELECT RAISE(ABORT, 'Invalid idempotency insert'); END""",
    """CREATE TRIGGER investigation_incident_proofs_v1_native_update
    BEFORE UPDATE ON incidents
    WHEN EXISTS (SELECT 1 FROM investigation_incident_proofs_v1
        WHERE incident_id=OLD.id OR incident_id=NEW.id)
    BEGIN SELECT RAISE(ABORT, 'Immutable keyed result'); END""",
    """CREATE TRIGGER investigation_incident_proofs_v1_native_delete
    BEFORE DELETE ON incidents
    WHEN EXISTS (SELECT 1 FROM investigation_incident_proofs_v1
        WHERE incident_id=OLD.id)
    BEGIN SELECT RAISE(ABORT, 'Immutable keyed result'); END""",
    """CREATE TRIGGER investigation_incident_proofs_v1_native_insert
    BEFORE INSERT ON incidents
    WHEN EXISTS (SELECT 1 FROM investigation_incident_proofs_v1
        WHERE incident_id=NEW.id)
    BEGIN SELECT RAISE(ABORT, 'Immutable keyed result'); END""",
)

HISTORY_STORE_SCHEMA = (
    HISTORY_SCHEMA,
    MANIFEST,
    HISTORY_PROOF,
    *SHARED_MANIFEST_GUARDS,
    """CREATE TRIGGER investigation_history_proofs_v1_update
    BEFORE UPDATE ON investigation_history_proofs_v1
    BEGIN SELECT RAISE(ABORT, 'Immutable idempotency record'); END""",
    """CREATE TRIGGER investigation_history_proofs_v1_delete
    BEFORE DELETE ON investigation_history_proofs_v1
    BEGIN SELECT RAISE(ABORT, 'Immutable idempotency record'); END""",
    """CREATE TRIGGER investigation_history_proofs_v1_insert
    BEFORE INSERT ON investigation_history_proofs_v1
    WHEN (0) OR EXISTS (SELECT 1 FROM investigation_history_proofs_v1
        WHERE operation_id=NEW.operation_id OR investigation_id=NEW.investigation_id)
    BEGIN SELECT RAISE(ABORT, 'Invalid idempotency insert'); END""",
    """CREATE TRIGGER investigation_history_proofs_v1_native_update
    BEFORE UPDATE ON investigations
    WHEN EXISTS (SELECT 1 FROM investigation_history_proofs_v1
        WHERE investigation_id=OLD.investigation_id OR investigation_id=NEW.investigation_id
            OR investigation_id=(SELECT investigation_id FROM investigations WHERE sequence=NEW.sequence))
    BEGIN SELECT RAISE(ABORT, 'Immutable keyed result'); END""",
    """CREATE TRIGGER investigation_history_proofs_v1_native_delete
    BEFORE DELETE ON investigations
    WHEN EXISTS (SELECT 1 FROM investigation_history_proofs_v1
        WHERE investigation_id=OLD.investigation_id)
    BEGIN SELECT RAISE(ABORT, 'Immutable keyed result'); END""",
    """CREATE TRIGGER investigation_history_proofs_v1_native_insert
    BEFORE INSERT ON investigations
    WHEN EXISTS (SELECT 1 FROM investigation_history_proofs_v1
        WHERE investigation_id=NEW.investigation_id
            OR investigation_id=(SELECT investigation_id FROM investigations WHERE sequence=NEW.sequence))
    BEGIN SELECT RAISE(ABORT, 'Immutable keyed result'); END""",
)


def _schema(role):
    if role == "incident":
        return INCIDENT_STORE_SCHEMA
    if role == "history":
        return HISTORY_STORE_SCHEMA
    raise StoreUnavailable("Unsupported idempotency store role")


def _tokens(sql):
    # Ignore formatting outside SQL literals and SQLite's removal of IF NOT EXISTS.
    return re.findall(r"'(?:''|[^'])*'|\w+|[^\s]", sql.replace("IF NOT EXISTS ", ""))


def _validate_schema(connection, role):
    fence_sqlite_write(connection)
    expected = {
        _tokens(sql)[2]: _tokens(sql.lstrip().rstrip().removesuffix(";"))
        for sql in _schema(role)
    }
    # Reject unexpected triggers on these tables, including on the native writer.
    if role == "incident":
        rows = connection.execute(
            """SELECT name, sql FROM sqlite_master WHERE tbl_name IN
            ('incidents', 'idempotency_store_v1', 'investigation_operations_v1',
             'investigation_incident_proofs_v1') AND sql IS NOT NULL"""
        )
    else:
        rows = connection.execute(
            """SELECT name, sql FROM sqlite_master WHERE tbl_name IN
            ('investigations', 'idempotency_store_v1', 'investigation_history_proofs_v1')
            AND sql IS NOT NULL"""
        )
    actual = {name: _tokens(sql.strip().removesuffix(";")) for name, sql in rows}
    if actual != expected:
        raise StoreUnavailable("Unsupported idempotency schema")


def _uuid(value):
    try:
        if str(UUID(value)) == value:
            return value
    except (ValueError, TypeError, AttributeError):
        pass
    raise StoreUnavailable("Invalid store identity")


def _distinct(incident, history):
    incident, history = Path(incident).resolve(), Path(history).resolve()
    if incident == history or (
        incident.exists() and history.exists() and incident.samefile(history)
    ):
        raise StoreUnavailable("Stores must be distinct")
    return incident, history


@contextmanager
def _connect(path, mode="rw", *, query_only=False):
    ensure_active()
    with closing(
        sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True)
    ) as connection:
        connection.row_factory = sqlite3.Row
        fence_sqlite_write(connection)
        # SQLite may internally roll back a hot journal on an existing-file
        # connection. query_only prevents application writes during replay.
        if query_only:
            connection.execute("PRAGMA query_only=ON")
            if connection.execute("PRAGMA query_only").fetchone()[0] != 1:
                raise StoreUnavailable("Could not enforce query-only access")
        connection.execute("PRAGMA foreign_keys=ON")
        if (
            connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1
            or connection.execute("PRAGMA journal_mode").fetchone()[0]
            not in {"delete", "truncate", "persist", "wal"}
            or connection.execute("PRAGMA synchronous").fetchone()[0] < 2
        ):
            raise StoreUnavailable("Unsupported durability configuration")
        ensure_active()
        yield connection


@dataclass(frozen=True)
class Store:
    path: Path
    role: str
    pair_id: str
    store_id: str
    peer_id: str

    @contextmanager
    def connect(self, *, write=False):
        with _connect(self.path, query_only=not write) as connection:
            _validate_schema(connection, self.role)
            if _manifest(connection, self.path) != self:
                raise StoreUnavailable("Store identity mismatch")
            fence_sqlite_write(connection)
            yield connection


def _manifest(connection, path):
    fence_sqlite_write(connection)
    rows = connection.execute(
        "SELECT role, pair_id, store_id, peer_store_id FROM idempotency_store_v1"
    ).fetchall()
    if len(rows) != 1:
        raise StoreUnavailable("Missing store identity")
    role, pair_id, store_id, peer_id = rows[0]
    return Store(path, role, _uuid(pair_id), _uuid(store_id), _uuid(peer_id))


def open_store_pair(incident, history, pair_id):
    incident, history = _distinct(incident, history)
    stores = {}
    for role, path in (("incident", incident), ("history", history)):
        with _connect(path, query_only=True) as connection:
            _validate_schema(connection, role)
            store = _manifest(connection, path)
            if store.role != role or store.pair_id != pair_id:
                raise StoreUnavailable("Store identity mismatch")
            stores[role] = store
    left, right = stores["incident"], stores["history"]
    if (
        left.peer_id != right.store_id
        or right.peer_id != left.store_id
        or left.store_id == right.store_id
    ):
        raise StoreUnavailable("Store identities are not reciprocal")
    return stores


def provision_store_pair(incident, history, pair_id, incident_id, history_id):
    """Provision each file under an immediate lock with caller-approved identities."""
    incident, history = _distinct(incident, history)
    pair_id, incident_id, history_id = map(_uuid, (pair_id, incident_id, history_id))
    if incident_id == history_id:
        raise StoreUnavailable("Store IDs must be distinct")
    for store in (
        Store(incident, "incident", pair_id, incident_id, history_id),
        Store(history, "history", pair_id, history_id, incident_id),
    ):
        _provision(store)
    return open_store_pair(incident, history, pair_id)


def _provision(store):
    store.path.parent.mkdir(parents=True, exist_ok=True)
    with _connect(store.path, "rwc") as connection, write_transaction(
        connection, immediate=True
    ):
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE name='idempotency_store_v1'"
        ).fetchone()
        if exists:
            _validate_schema(connection, store.role)
            if _manifest(connection, store.path) != store:
                raise StoreUnavailable("Conflicting provisioning")
            return
        statements = _schema(store.role)
        connection.execute(statements[0])
        for statement in statements[1:]:
            connection.execute(statement)
        connection.execute(
            """INSERT INTO idempotency_store_v1
               VALUES (1, 1, ?, ?, ?, ?, unixepoch()*1000)""",
            (store.role, store.pair_id, store.store_id, store.peer_id),
        )
        _validate_schema(connection, store.role)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("incident", "history", "pair-id", "incident-id", "history-id"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        provision_store_pair(
            args.incident, args.history, args.pair_id, args.incident_id, args.history_id
        )
    except (StoreUnavailable, sqlite3.Error, OSError):
        parser.exit(1, "Idempotency provisioning unavailable\n")


if __name__ == "__main__":
    main()
