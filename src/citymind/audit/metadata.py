"""Strict allowlist for security audit metadata."""

import math

from types import MappingProxyType

from citymind.audit.redaction import redact_metadata


ALLOWED_VALUES = MappingProxyType({
    "provider": frozenset({
        "groq",
        "mock",
        "gemini",
        "openaq",
        "open_meteo",
        "izmir_municipality",
        "vienna_municipality",
        "catalonia_xvpca",
    }),

    "model": frozenset({
        "openai/gpt-oss-120b",
    }),

    "method": frozenset({
        "GET",
        "POST",
    }),

    "tool_name": frozenset({
        "analyze_pm25",
        "check_measurement_quality",
        "get_city_information",
        "get_city_information",
    }),

    "status": frozenset({
        "success",
        "failure",
        "failed",
        "blocked",
        "unavailable",
        "completed",
        "started",
        "retry",
        "insufficient_evidence",
        "degraded",
        "degraded",
        "not_required",
        "error",
    }),

    "error_code": frozenset({
        "agent_step_limit_exceeded",
        "tool_call_limit_exceeded",
        "llm_call_limit_exceeded",
        "runtime_deadline_exceeded",
        "token_budget_exceeded",
        "retry_limit_exceeded",
        "consecutive_failure_limit_exceeded",
        "url_policy_violation",
        "retry_exhausted",
        "retry_delay_exceeded",
        "network_request_failed",
        "response_limit_exceeded",
        "rate_limit_exceeded",
        "timeout",
        "cancelled",
        "invalid_input",
        "invalid_output",
        "operation_failed",
        "approval_required",
        "security_violation",
    }),
})


NUMERIC_LIMITS = MappingProxyType({
    "estimated_cost_usd": 100.0,
    "duration_ms": 86_400_000,
    "elapsed_ms": 86_400_000,
    "agent_steps": 100,
    "tool_calls": 1000,
    "llm_calls": 1000,
    "retries": 100,
    "total_tokens": 10_000_000,
    "input_tokens": 10_000_000,
    "output_tokens": 10_000_000,
    "attempt": 100,
    "record_count": 100_000,
})


def sanitize_audit_metadata(
    metadata: dict | None,
) -> dict:
    """Keep only approved fields and controlled values."""

    if metadata is None:
        return {}

    if type(metadata) is not dict:
        return {}

    result = {}

    for key, allowed in ALLOWED_VALUES.items():
        value = metadata.get(key)

        if type(value) is str and value in allowed:
            result[key] = value

    for key, maximum in NUMERIC_LIMITS.items():
        value = metadata.get(key)

        if (
            type(value) in (int, float)
            and 0 <= value <= maximum
            and math.isfinite(value)
        ):
            result[key] = value

    status_code = metadata.get("status_code")

    if (
        type(status_code) is int
        and 100 <= status_code <= 599
    ):
        result["status_code"] = status_code

    for key in (
        "is_anomaly",
        "approved",
        "simulated",
        "terminated",
    ):
        value = metadata.get(key)

        if type(value) is bool:
            result[key] = value

    from uuid import UUID

    proposal_id = metadata.get("proposal_id")

    if type(proposal_id) is str:
        try:
            parsed = UUID(proposal_id)

            if str(parsed) == proposal_id:
                result["proposal_id"] = proposal_id

        except ValueError:
            pass

    sanitized = redact_metadata(result)

    # These fields have already passed strict numeric
    # validation and contain usage counts, not secrets.
    for key in (
        "total_tokens",
        "input_tokens",
        "output_tokens",
    ):
        if key in result:
            sanitized[key] = result[key]

    return sanitized
