"""Trusted workflow runtime context."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from uuid import uuid4

from citymind.runtime.budget import RuntimeBudget
from citymind.runtime.config import (
    RuntimeLimits,
    load_runtime_limits,
)


@dataclass(frozen=True, slots=True)
class WorkflowRuntimeContext:
    budget: RuntimeBudget

    correlation_id: str = field(
        default_factory=lambda: str(uuid4())
    )


active_runtime: ContextVar[
    WorkflowRuntimeContext | None
] = ContextVar(
    "citymind_active_runtime",
    default=None,
)


def create_runtime_context(
    limits: RuntimeLimits | None = None,
) -> WorkflowRuntimeContext:

    if limits is None:
        limits = load_runtime_limits()

    return WorkflowRuntimeContext(
        budget=RuntimeBudget(limits, parent=get_active_budget()),
    )


def get_active_budget() -> RuntimeBudget | None:
    context = active_runtime.get()

    if context is None:
        return None

    return context.budget


@contextmanager
def operation_scope():
    """Bind the trusted operation before graph construction and through publication."""
    context = active_runtime.get() or create_runtime_context()
    token = active_runtime.set(context)
    try:
        context.budget.ensure_active()
        yield context.budget
    finally:
        active_runtime.reset(token)


def ensure_active() -> None:
    budget = get_active_budget()
    if budget is not None:
        budget.ensure_active()
