"""Payload-free observability for CITYMIND operations."""

import logging
from asyncio import CancelledError
from contextlib import contextmanager
from time import monotonic
from uuid import UUID

from citymind.observability.client import (
    get_observability_client,
)


from citymind.observability.context import (
    bind_observation,
    get_active_trace_context,
)
from citymind.observability.request import active_request_id


_LOGGER = logging.getLogger(
    "citymind.observability.health"
)

_OPERATION_TYPES = {
    "workflow": "chain",
    "agent": "agent",
    "tool": "tool",
    "llm": "generation",
    "network": "span",
}


@contextmanager
def trace_operation(
    component: str,
    correlation_id: str,
    *,
    metadata: dict | None = None,
):
    """Trace an operation without capturing its payload."""

    if component not in _OPERATION_TYPES:
        yield None
        return

    try:
        canonical_id = str(UUID(correlation_id))
        client = get_observability_client()

        if client is None:
            observation = None
        else:
            trace_id = client.create_trace_id(
                seed=canonical_id,
            )

            parent = get_active_trace_context(
                canonical_id,
            )

            trace_context = {
                "trace_id": trace_id,
            }

            if parent is not None:
                trace_context["trace_id"] = parent.trace_id
                trace_context["parent_span_id"] = (
                    parent.span_id
                )

            observation = client.start_observation(
                name=f"citymind.{component}",
                as_type=_OPERATION_TYPES[component],
                trace_context=trace_context,
            )

    except Exception:
        _LOGGER.warning(
            "CITYMIND observation initialization failed"
        )
        observation = None

    if observation is None:
        yield None
        return

    started_at = monotonic()
    failed = False
    error_code = None
    outcome = "success"

    try:
        if component == "workflow":
            # Workflow streaming context will be bound
            # at individual execution boundaries.
            yield observation
        else:
            with bind_observation(
                observation,
                canonical_id,
            ):
                yield observation

    except BaseException as exc:
        from citymind.runtime.errors import RuntimeLimitExceeded
        from citymind.llm.errors import (
            LLMTimeoutError,
            LLMRateLimitError,
        )

        failed = True
        outcome = "failure"

        if isinstance(exc, RuntimeLimitExceeded):
            error_code = exc.code

            if component == "tool":
                outcome = "blocked"

        elif isinstance(exc, CancelledError):
            error_code = "cancelled"

        elif isinstance(
            exc, (TimeoutError, LLMTimeoutError)
        ):
            error_code = "timeout"

        elif isinstance(exc, LLMRateLimitError):
            error_code = "rate_limit_exceeded"

        else:
            error_code = "operation_failed"

        raise

    finally:
        try:
            duration_ms = max(
                0,
                int((monotonic() - started_at) * 1000),
            )

            from citymind.audit.metadata import (
                sanitize_audit_metadata,
            )

            details = dict(metadata or {})
            details["duration_ms"] = duration_ms

            if error_code is not None:
                details["error_code"] = error_code

            safe_metadata = sanitize_audit_metadata(
                details
            )

            if (
                not failed
                and component == "tool"
                and safe_metadata.get("status") == "not_required"
            ):
                outcome = "skipped"

            safe_metadata["component"] = component
            safe_metadata["outcome"] = outcome
            request_id = active_request_id.get()
            if request_id is not None:
                safe_metadata["request_id"] = request_id

            generation_fields = {}

            if component == "llm":
                model = safe_metadata.get("model")

                if model is not None:
                    generation_fields["model"] = model

                token_fields = {
                    "input": "input_tokens",
                    "output": "output_tokens",
                    "total": "total_tokens",
                }

                usage_details = {
                    target: safe_metadata[key]
                    for target, key in token_fields.items()
                    if type(safe_metadata.get(key)) is int
                }

                if len(usage_details) == 3:
                    generation_fields["usage_details"] = (
                        usage_details
                    )

                cost = safe_metadata.get(
                    "estimated_cost_usd"
                )

                if type(cost) in (int, float):
                    generation_fields["cost_details"] = {
                        "total": cost,
                    }

            observation.update(
                level=(
                    "WARNING" if outcome == "blocked"
                    else "ERROR" if failed
                    else "DEFAULT"
                ),
                metadata=safe_metadata,
                **generation_fields,
            )

        except Exception:
            _LOGGER.warning(
                "CITYMIND observation update failed"
            )

        finally:
            try:
                observation.end()

            except Exception:
                _LOGGER.warning(
                    "CITYMIND observation shutdown failed"
                )
