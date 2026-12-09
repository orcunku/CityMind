"""Central structured audit logger."""

import json
import logging

from pathlib import Path
from threading import RLock

from citymind.audit.context import (
    resolve_correlation_id,
)

from citymind.audit.metadata import (
    sanitize_audit_metadata,
)

from citymind.audit.schemas import (
    AuditComponent,
    AuditEvent,
    AuditEventType,
    AuditOutcome,
    AuditSeverity,
)

from citymind.audit.storage import (
    DEFAULT_AUDIT_DIRECTORY,
    AuditStorageError,
    create_audit_handler,
)
from citymind.observability.request import active_request_id


_LOGGER = logging.getLogger("citymind.audit.events")

_LOGGER.setLevel(logging.INFO)
_LOGGER.propagate = False

_LOCK = RLock()

_HANDLER: logging.Handler | None = None


def configure_audit_logger(
    directory: Path = DEFAULT_AUDIT_DIRECTORY,
) -> None:
    """Configure persistent audit logging."""

    global _HANDLER

    with _LOCK:
        handler = create_audit_handler(directory)

        if _HANDLER is not None:
            _LOGGER.removeHandler(_HANDLER)
            _HANDLER.close()

        _LOGGER.addHandler(handler)
        _HANDLER = handler


def close_audit_logger() -> None:
    """Flush and close the current audit handler."""

    global _HANDLER

    with _LOCK:
        if _HANDLER is None:
            return

        handler = _HANDLER
        _HANDLER = None

        _LOGGER.removeHandler(handler)

        try:
            handler.flush()
        finally:
            handler.close()


def emit_audit_event(
    event_type: AuditEventType,
    component: AuditComponent,
    outcome: AuditOutcome,
    *,
    severity: AuditSeverity = AuditSeverity.INFO,
    correlation_id: str | None = None,
    metadata: dict | None = None,
) -> AuditEvent:
    """Create, sanitize and persist a structured event."""

    if correlation_id is None:
        correlation_id = resolve_correlation_id()

    event = AuditEvent(
        event_type=event_type,
        component=component,
        outcome=outcome,
        severity=severity,
        correlation_id=correlation_id,
    )

    record = event.to_dict()
    request_id = active_request_id.get()
    if request_id is not None:
        record["request_id"] = request_id

    record["metadata"] = sanitize_audit_metadata(
        metadata
    )

    serialized = json.dumps(
        record,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    )

    with _LOCK:
        if _HANDLER is None:
            configure_audit_logger()

        if _HANDLER not in _LOGGER.handlers:
            raise AuditStorageError(
                "Audit handler unavailable"
            )

        if not _LOGGER.isEnabledFor(logging.INFO):
            raise AuditStorageError(
                "Audit logging unavailable"
            )

        _LOGGER.info(serialized)

    return event
