"""Bounded exponential backoff and retry handling."""

import math
from secrets import SystemRandom
import time

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from citymind.network.config import (
    DEFAULT_RETRY_POLICY,
    RETRYABLE_STATUS_CODES,
    RetryPolicy,
)
from citymind.network.errors import (
    RetryExhausted,
    RetryDelayExceeded,
)
from citymind.runtime.context import get_active_budget


def is_retryable_status(status_code: int) -> bool:
    return (
        type(status_code) is int
        and status_code in RETRYABLE_STATUS_CODES
    )


def parse_retry_after(value: str | None) -> float | None:
    """Parse Retry-After seconds or HTTP date."""

    if not isinstance(value, str):
        return None

    value = value.strip()

    if not value or len(value) > 128:
        return None

    if value.isascii() and value.isdigit():
        seconds = float(value)

        if math.isfinite(seconds):
            return seconds

        return None

    try:
        retry_at = parsedate_to_datetime(value)

        if retry_at.tzinfo is None:
            return None

        seconds = (
            retry_at.astimezone(timezone.utc)
            - datetime.now(timezone.utc)
        ).total_seconds()

        return max(0.0, seconds)

    except (ValueError, TypeError, OverflowError):
        return None


def calculate_retry_delay(
    retry_number: int,
    *,
    retry_after: str | None = None,
    policy: RetryPolicy = DEFAULT_RETRY_POLICY,
) -> float:
    """Calculate bounded backoff with positive jitter."""

    if (
        type(retry_number) is not int
        or not 1 <= retry_number <= policy.max_retries
    ):
        raise RetryExhausted()

    delay = min(
        policy.max_delay_seconds,
        policy.base_delay_seconds
        * (2 ** (retry_number - 1)),
    )

    jitter = SystemRandom().uniform(
        0,
        delay * policy.jitter_ratio,
    )

    delay = min(
        policy.max_delay_seconds,
        delay + jitter,
    )

    server_delay = parse_retry_after(retry_after)

    if server_delay is not None:
        if server_delay > policy.max_delay_seconds:
            raise RetryDelayExceeded()

        delay = max(delay, server_delay)

    return delay


def wait_before_retry(
    retry_number: int,
    *,
    retry_after: str | None = None,
    policy: RetryPolicy = DEFAULT_RETRY_POLICY,
    deadline_at: float | None = None,
) -> float:
    """Wait within local and workflow runtime limits."""

    budget = get_active_budget()

    if budget is not None:
        budget.ensure_active()

    delay = calculate_retry_delay(
        retry_number,
        retry_after=retry_after,
        policy=policy,
    )
    deadline = time.monotonic() + delay
    if deadline_at is not None and deadline >= deadline_at:
        raise RetryDelayExceeded()

    if budget is not None:
        if delay >= budget.remaining_seconds():
            raise RetryDelayExceeded()

        budget.consume_retry()

    while True:
        if budget is not None:
            budget.ensure_active()

        remaining = deadline - time.monotonic()

        if remaining <= 0:
            break

        if budget is not None:
            remaining = min(
                remaining,
                budget.remaining_seconds(),
            )

        if remaining > 0:
            time.sleep(min(remaining, 0.25))

    if budget is not None:
        budget.ensure_active()

    return delay
