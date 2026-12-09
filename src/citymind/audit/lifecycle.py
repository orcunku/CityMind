"""Shared audit lifecycle instrumentation."""

import inspect
from asyncio import CancelledError

from contextlib import contextmanager
from functools import wraps

from citymind.audit.context import (
    resolve_correlation_id,
    resolve_operation_correlation_id,
    active_audit_correlation,
)
from citymind.audit.integration import (
    start_timer,
    elapsed_ms,
    record_audit_event,
)
from citymind.audit.schemas import (
    AuditComponent,
    AuditEventType,
    AuditOutcome,
    AuditSeverity,
)
from citymind.observability.integration import (
    observe_operation,
)

from citymind.runtime.errors import (
    RuntimeLimitExceeded,
)


@contextmanager
def _audit_scope(
    component: AuditComponent,
    *,
    correlation_id: str | None = None,
    metadata: dict | None = None,
):
    """Record an operation lifecycle."""

    correlation_id = (
        correlation_id or resolve_correlation_id()
    )

    started_at = start_timer()
    details = dict(metadata or {})

    start_suffix = (
        "request"
        if component in (
            AuditComponent.NETWORK,
            AuditComponent.LLM,
        )
        else "started"
    )

    started_event = AuditEventType(
        f"{component.value}.{start_suffix}"
    )

    completed_event = AuditEventType(
        f"{component.value}.completed"
    )

    failed_event = AuditEventType(
        f"{component.value}.failed"
    )

    record_audit_event(
        started_event,
        component,
        AuditOutcome.STARTED,
        correlation_id=correlation_id,
        metadata=details,
    )

    try:
        yield

    except BaseException as exc:
        details["duration_ms"] = elapsed_ms(
            started_at
        )

        if isinstance(exc, RuntimeLimitExceeded):
            details["error_code"] = exc.code

            if component == AuditComponent.WORKFLOW:
                record_audit_event(
                    AuditEventType.RUNTIME_LIMIT_EXCEEDED,
                    AuditComponent.RUNTIME,
                    AuditOutcome.BLOCKED,
                    severity=AuditSeverity.WARNING,
                    correlation_id=correlation_id,
                    metadata=details,
                )

            if component == AuditComponent.TOOL:
                record_audit_event(
                    AuditEventType.TOOL_BLOCKED,
                    component,
                    AuditOutcome.BLOCKED,
                    severity=AuditSeverity.WARNING,
                    correlation_id=correlation_id,
                    metadata=details,
                )
            else:
                record_audit_event(
                    failed_event,
                    component,
                    AuditOutcome.FAILURE,
                    severity=AuditSeverity.ERROR,
                    correlation_id=correlation_id,
                    metadata=details,
                )

        else:
            if isinstance(exc, CancelledError):
                details["error_code"] = "cancelled"
            elif isinstance(exc, TimeoutError):
                details["error_code"] = "timeout"
            else:
                details["error_code"] = "operation_failed"

            record_audit_event(
                failed_event,
                component,
                AuditOutcome.FAILURE,
                severity=AuditSeverity.ERROR,
                correlation_id=correlation_id,
                metadata=details,
            )

        raise

    else:
        details["duration_ms"] = elapsed_ms(
            started_at
        )

        record_audit_event(
            completed_event,
            component,
            AuditOutcome.SUCCESS,
            correlation_id=correlation_id,
            metadata=details,
        )


@contextmanager
def audit_scope(
    component: AuditComponent,
    *,
    correlation_id: str | None = None,
    metadata: dict | None = None,
):
    """Combine local audit logging and optional tracing."""

    correlation_id = (
        correlation_id or resolve_operation_correlation_id()
    )

    with _audit_scope(
        component,
        correlation_id=correlation_id,
        metadata=metadata,
    ):
        with observe_operation(
            component,
            correlation_id,
            metadata=metadata,
        ) as observation:

            if component == AuditComponent.WORKFLOW:
                yield observation
            else:
                token = active_audit_correlation.set(
                    correlation_id
                )

                try:
                    yield observation
                finally:
                    active_audit_correlation.reset(token)


def audited_operation(component: AuditComponent):
    """Instrument synchronous and async operations."""

    def decorate(function):

        if inspect.iscoroutinefunction(function):

            @wraps(function)
            async def async_wrapper(*args, **kwargs):
                with audit_scope(component):
                    return await function(
                        *args,
                        **kwargs,
                    )

            return async_wrapper

        @wraps(function)
        def sync_wrapper(*args, **kwargs):
            with audit_scope(component):
                return function(*args, **kwargs)

        return sync_wrapper

    return decorate
