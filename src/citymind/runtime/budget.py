"""
CITYMIND Runtime Budget Manager.

Tracks resource consumption for a single workflow.
Runtime budgets must remain outside untrusted
workflow state and LLM-generated content.
"""

import time

from threading import RLock
from uuid import uuid4

from citymind.runtime.config import (
    RuntimeLimits,
    validate_runtime_limits,
)

from citymind.runtime.errors import (
    RuntimeLimitExceeded,
    RuntimeDeadlineExceeded,
    RuntimeOperationCancelled,
    TokenBudgetExceeded,
    AgentStepLimitExceeded,
    ToolCallLimitExceeded,
    LLMCallLimitExceeded,
    RetryLimitExceeded,
    ConsecutiveFailureLimitExceeded,
)


class RuntimeBudget:
    """Thread-safe resource budget for one workflow."""

    def __init__(
        self,
        limits: RuntimeLimits,
        *,
        parent: "RuntimeBudget | None" = None,
    ) -> None:
        validate_runtime_limits(limits)

        self._limits = limits
        self._lock = RLock()

        self._started_at = time.monotonic()

        self._deadline = (
            self._started_at
            + limits.max_runtime_seconds
        )

        self._parent = parent
        if parent is not None:
            self._deadline = min(self._deadline, parent._deadline)

        self._agent_steps = 0
        self._tool_calls = 0
        self._llm_calls = 0
        self._retries = 0
        self._total_tokens = 0
        self._reserved_tokens = 0
        self._token_reservations: dict[str, int] = {}
        self._consecutive_failures = 0

        self._termination_error: type[RuntimeLimitExceeded] | None = None

    @property
    def limits(self) -> RuntimeLimits:
        """Return immutable runtime limits."""
        return self._limits

    @property
    def terminated(self) -> bool:
        """Return whether the budget has been terminated."""
        with self._lock:
            return self._termination_error is not None

    def _terminate(
        self,
        error_type: type[RuntimeLimitExceeded],
    ) -> None:
        """Record the first terminal violation and raise it."""
        with self._lock:
            if self._termination_error is None:
                self._termination_error = error_type

            raise self._termination_error()

    def ensure_active(self) -> None:
        """Reject terminated or expired workflow budgets."""
        with self._lock:
            if self._termination_error is not None:
                raise self._termination_error()

            if self._parent is not None:
                self._parent.ensure_active()

            if time.monotonic() >= self._deadline:
                self._terminate(RuntimeDeadlineExceeded)

    def cancel(self) -> None:
        """Fence work still running after its async owner is cancelled."""
        with self._lock:
            if self._termination_error is None:
                self._termination_error = (
                    RuntimeDeadlineExceeded
                    if self.deadline_expired
                    else RuntimeOperationCancelled
                )

    def _consume(
        self,
        counter_name: str,
        maximum: int,
        error_type: type[RuntimeLimitExceeded],
    ) -> None:
        """Atomically consume one unit of a resource."""
        with self._lock:
            self.ensure_active()

            current = getattr(self, counter_name)

            if current >= maximum:
                self._terminate(error_type)

            setattr(
                self,
                counter_name,
                current + 1,
            )

    def consume_agent_step(self) -> None:
        """Reserve one agent execution step."""
        self._consume(
            "_agent_steps",
            self._limits.max_agent_steps,
            AgentStepLimitExceeded,
        )

    def consume_tool_call(self) -> None:
        """Reserve one tool call before execution."""
        self._consume(
            "_tool_calls",
            self._limits.max_tool_calls,
            ToolCallLimitExceeded,
        )

    def consume_llm_call(self) -> None:
        """Reserve one LLM call before execution."""
        self._consume(
            "_llm_calls",
            self._limits.max_llm_calls,
            LLMCallLimitExceeded,
        )

    def consume_retry(self) -> None:
        """Reserve one retry before execution."""
        self._consume(
            "_retries",
            self._limits.max_retries,
            RetryLimitExceeded,
        )

    def record_failure(self) -> None:
        """Record a consecutive execution failure."""
        with self._lock:
            self.ensure_active()

            self._consecutive_failures += 1

            if (
                self._consecutive_failures
                >= self._limits.max_consecutive_failures
            ):
                self._terminate(
                    ConsecutiveFailureLimitExceeded
                )

    def record_success(self) -> None:
        """Reset consecutive failures on success."""
        with self._lock:
            self.ensure_active()

            self._consecutive_failures = 0

    def elapsed_seconds(self) -> float:
        """Return elapsed workflow time."""
        with self._lock:
            return max(
                0.0,
                time.monotonic() - self._started_at,
            )

    def remaining_seconds(self) -> float:
        """Return remaining time before the deadline."""
        with self._lock:
            return max(
                0.0,
                self._deadline - time.monotonic(),
            )

    def effective_timeout(
        self,
        requested_timeout: float,
    ) -> float:
        """Bound an operation timeout by the workflow deadline."""
        with self._lock:
            self.ensure_active()

            if (
                type(requested_timeout) not in (int, float)
                or not 0 < requested_timeout <= 300.0
            ):
                raise ValueError(
                    "Invalid requested operation timeout"
                )

            remaining = self.remaining_seconds()

            if remaining <= 0.0:
                self._terminate(RuntimeDeadlineExceeded)

            return min(
                float(requested_timeout),
                remaining,
            )

    def tool_timeout(self) -> float:
        """Return the effective timeout for a tool call."""
        return self.effective_timeout(
            self._limits.tool_timeout_seconds
        )

    def remaining_tokens(self) -> int:
        """Return uncommitted token capacity."""
        with self._lock:
            return max(
                0,
                self._limits.max_total_tokens
                - self._total_tokens
                - self._reserved_tokens,
            )

    def reserve_tokens(self, amount: int) -> str:
        """Atomically reserve tokens before an LLM call."""
        with self._lock:
            self.ensure_active()

            if type(amount) is not int or amount <= 0:
                raise ValueError(
                    "Invalid token reservation amount"
                )

            if amount > self.remaining_tokens():
                self._terminate(TokenBudgetExceeded)

            reservation_id = uuid4().hex

            while reservation_id in self._token_reservations:
                reservation_id = uuid4().hex

            self._token_reservations[reservation_id] = amount
            self._reserved_tokens += amount

            return reservation_id

    def _get_token_reservation(
        self,
        reservation_id: str,
    ) -> int:
        """Validate and retrieve an outstanding reservation."""
        with self._lock:
            if (
                type(reservation_id) is not str
                or reservation_id not in self._token_reservations
            ):
                raise ValueError(
                    "Invalid token reservation"
                )

            return self._token_reservations[reservation_id]

    def settle_tokens(
        self,
        reservation_id: str,
        actual_tokens: int,
    ) -> None:
        """Settle a reservation using trusted provider usage."""
        with self._lock:
            reserved = self._get_token_reservation(
                reservation_id
            )

            if (
                type(actual_tokens) is not int
                or actual_tokens < 0
            ):
                raise ValueError(
                    "Invalid actual token usage"
                )

            del self._token_reservations[reservation_id]

            self._reserved_tokens -= reserved
            self._total_tokens += actual_tokens

            if (
                actual_tokens > reserved
                or self._total_tokens + self._reserved_tokens
                > self._limits.max_total_tokens
            ):
                self._terminate(TokenBudgetExceeded)

            self.ensure_active()

    def forfeit_tokens(
        self,
        reservation_id: str,
    ) -> None:
        """Charge the full reservation when usage is unknown."""
        with self._lock:
            reserved = self._get_token_reservation(
                reservation_id
            )

            self.settle_tokens(
                reservation_id,
                reserved,
            )

    @property
    def termination_reason(self) -> dict[str, str] | None:
        """Return a safe copy of the first termination reason."""
        with self._lock:
            if self._termination_error is None:
                return None

            return self._termination_error().to_dict()

    @property
    def deadline_expired(self) -> bool:
        """Report deadline expiration without changing budget state."""
        with self._lock:
            return time.monotonic() >= self._deadline

    def snapshot(self) -> dict[str, object]:
        """Return a consistent, JSON-compatible runtime snapshot.

        Snapshot generation does not consume resources,
        modify counters, or trigger termination.
        """
        with self._lock:
            now = time.monotonic()

            elapsed = max(
                0.0,
                now - self._started_at,
            )

            remaining = max(
                0.0,
                self._deadline - now,
            )

            return {
                "terminated": self.terminated,
                "termination_reason": self.termination_reason,
                "deadline_expired": now >= self._deadline,
                "elapsed_seconds": elapsed,
                "remaining_seconds": remaining,
                "agent_steps": self._agent_steps,
                "tool_calls": self._tool_calls,
                "llm_calls": self._llm_calls,
                "retries": self._retries,
                "consecutive_failures": self._consecutive_failures,
                "total_tokens": self._total_tokens,
                "reserved_tokens": self._reserved_tokens,
                "remaining_tokens": self.remaining_tokens(),
                "active_token_reservations": len(
                    self._token_reservations
                ),
                "limits": {
                    "max_agent_steps": self._limits.max_agent_steps,
                    "max_tool_calls": self._limits.max_tool_calls,
                    "max_llm_calls": self._limits.max_llm_calls,
                    "max_runtime_seconds": self._limits.max_runtime_seconds,
                    "tool_timeout_seconds": self._limits.tool_timeout_seconds,
                    "max_retries": self._limits.max_retries,
                    "max_total_tokens": self._limits.max_total_tokens,
                    "max_consecutive_failures": (
                        self._limits.max_consecutive_failures
                    ),
                },
            }
