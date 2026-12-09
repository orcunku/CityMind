"""Execution-local HTTP identity, independent of the operation budget."""

from contextvars import ContextVar


active_request_id: ContextVar[str | None] = ContextVar(
    "citymind_active_request_id", default=None
)
