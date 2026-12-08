"""Persistent investigation snapshot repository."""

import os
import sqlite3

from contextlib import closing
from pathlib import Path
from uuid import UUID

from citymind.investigation.records import InvestigationRecord
from citymind.runtime.context import ensure_active
from citymind.runtime.sqlite import write_transaction


DEFAULT_DB_PATH = Path(
    "data/citymind_investigations.db"
)

MAX_RECORD_BYTES = 256 * 1024

HISTORY_SCHEMA = """
                CREATE TABLE IF NOT EXISTS investigations (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    investigation_id TEXT NOT NULL UNIQUE,
                    recorded_at TEXT NOT NULL,
                    record_json TEXT NOT NULL
                )
            """


def resolve_database_path(db_path=None):

    if db_path is not None:
        return Path(db_path)

    return Path(
        os.getenv(
            "CITYMIND_INVESTIGATION_DB_PATH",
            str(DEFAULT_DB_PATH),
        )
    )


def initialize_database(db_path=None):

    path = resolve_database_path(db_path)

    ensure_active()
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    ensure_active()
    with closing(sqlite3.connect(path)) as connection:

        with write_transaction(connection):

            connection.execute(HISTORY_SCHEMA)


def save_investigation(
    record: InvestigationRecord,
    db_path=None,
):

    payload = encode_record(record)

    path = resolve_database_path(db_path)

    initialize_database(path)

    ensure_active()
    with closing(sqlite3.connect(path)) as connection:

        with write_transaction(connection):

            insert_investigation(connection, record, payload)

    return str(record.investigation_id)


def encode_record(record):
    if not isinstance(record, InvestigationRecord):
        raise TypeError("Invalid investigation record")

    payload = record.model_dump_json()

    if len(payload.encode("utf-8")) > MAX_RECORD_BYTES:
        raise ValueError("Investigation record too large")
    return payload


def insert_investigation(connection, record, payload):
    """Insert a validated snapshot using the caller's transaction."""
    connection.execute(
        """
        INSERT INTO investigations (
            investigation_id,
            recorded_at,
            record_json
        )
        VALUES (?, ?, ?)
        """,
        (
            str(record.investigation_id),
            record.recorded_at.isoformat(),
            payload,
        ),
    )


def decode_record(payload):

    if len(payload.encode("utf-8")) > MAX_RECORD_BYTES:
        raise ValueError("Investigation record too large")

    return InvestigationRecord.model_validate_json(
        payload
    )


def list_investigations(
    limit=20,
    db_path=None,
):

    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Invalid investigation limit")

    path = resolve_database_path(db_path)

    if not path.is_file():
        return []

    uri = path.resolve().as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True)
    ) as connection:

        rows = connection.execute(
            """
            SELECT record_json
            FROM investigations
            ORDER BY sequence DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [
        decode_record(row[0])
        for row in rows
    ]


def get_investigation(
    investigation_id,
    db_path=None,
):

    identifier = str(UUID(str(investigation_id)))

    path = resolve_database_path(db_path)

    if not path.is_file():
        return None

    uri = path.resolve().as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True)
    ) as connection:

        row = connection.execute(
            """
            SELECT record_json
            FROM investigations
            WHERE investigation_id = ?
            """,
            (identifier,),
        ).fetchone()

    return decode_record(row[0]) if row else None
