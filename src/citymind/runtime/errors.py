"""
CITYMIND Runtime Security Exceptions.

Runtime limit violations must be distinguished
from ordinary agent, tool, and provider failures.
"""


class RuntimeLimitExceeded(RuntimeError):
    """Base exception for runtime limit violations."""

    code = "runtime_limit_exceeded"
    message = "Runtime resource limit exceeded."

    def __init__(self) -> None:
        super().__init__(self.message)

    def to_dict(self) -> dict[str, str]:
        """Return a safe structured error representation."""
        return {
            "code": self.code,
            "message": self.message,
        }


class AgentStepLimitExceeded(RuntimeLimitExceeded):
    """Raised when the agent step budget is exhausted."""

    code = "agent_step_limit_exceeded"
    message = "Agent step limit exceeded."


class ToolCallLimitExceeded(RuntimeLimitExceeded):
    """Raised when the tool call budget is exhausted."""

    code = "tool_call_limit_exceeded"
    message = "Tool call limit exceeded."


class LLMCallLimitExceeded(RuntimeLimitExceeded):
    """Raised when the LLM call budget is exhausted."""

    code = "llm_call_limit_exceeded"
    message = "LLM call limit exceeded."


class RuntimeDeadlineExceeded(RuntimeLimitExceeded):
    """Raised when the workflow deadline is reached."""

    code = "runtime_deadline_exceeded"
    message = "Workflow runtime deadline exceeded."


class TokenBudgetExceeded(RuntimeLimitExceeded):
    """Raised when the token budget is exhausted."""

    code = "token_budget_exceeded"
    message = "Token budget exceeded."


class RetryLimitExceeded(RuntimeLimitExceeded):
    """Raised when the retry budget is exhausted."""

    code = "retry_limit_exceeded"
    message = "Retry limit exceeded."


class ConsecutiveFailureLimitExceeded(
    RuntimeLimitExceeded
):
    """Raised after too many consecutive failures."""

    code = "consecutive_failure_limit_exceeded"
    message = "Consecutive failure limit exceeded."


class RuntimeOperationCancelled(RuntimeLimitExceeded):
    """Raised by a fence after the operation has been cancelled."""

    code = "runtime_operation_cancelled"
    message = "Workflow operation was cancelled."
