"""Cooperative operation fences for owned SQLite write transactions."""

import sqlite3
from contextlib import contextmanager

from citymind.runtime.context import get_active_budget


class SQLiteCommitUncertain(RuntimeError):
    """Commit raised an error and the operation must not retry blindly."""


def fence_sqlite_write(connection: sqlite3.Connection) -> None:
    budget = get_active_budget()
    if budget is not None:
        budget.ensure_active()
        current_ms = connection.execute("PRAGMA busy_timeout").fetchone()[0]
        timeout_ms = min(current_ms, int(budget.effective_timeout(5.0) * 1000))
        connection.execute(f"PRAGMA busy_timeout = {timeout_ms}")
        budget.ensure_active()


@contextmanager
def write_transaction(connection: sqlite3.Connection, *, immediate: bool = False):
    """Fence acquisition and commit while retaining SQLite rollback ownership."""
    budget = get_active_budget()
    with connection:
        if budget is None:
            if immediate:
                connection.execute("BEGIN IMMEDIATE")
            yield
            return

        fence_sqlite_write(connection)
        connection.execute("BEGIN IMMEDIATE")
        fence_sqlite_write(connection)
        yield
        fence_sqlite_write(connection)
        try:
            connection.commit()
        except sqlite3.Error as error:
            raise SQLiteCommitUncertain("SQLite commit outcome unavailable") from error
