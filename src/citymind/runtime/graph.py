"""Runtime enforcement at graph invocation boundaries."""

import asyncio
from contextlib import contextmanager

from citymind.audit.lifecycle import audit_scope
from citymind.audit.schemas import AuditComponent

from citymind.runtime.context import (
    active_runtime,
    create_runtime_context,
)
from citymind.runtime.config import RuntimeLimits

from citymind.observability.context import (
    bind_observation,
)


@contextmanager
def _stream_execution_scope(context, observation):
    """Bind runtime and tracing context during execution."""

    token = active_runtime.set(context)

    try:
        with bind_observation(
            observation,
            context.correlation_id,
        ):
            yield

    finally:
        active_runtime.reset(token)


class RuntimeGraph:
    """Enforce graph limits within an existing trusted operation, or start a runtime."""

    def __init__(
        self,
        graph,
        *,
        limits: RuntimeLimits | None = None,
    ):
        self._graph = graph
        self._limits = limits

    def _runtime_context(self):
        if self._limits is None and (context := active_runtime.get()) is not None:
            return context
        return create_runtime_context(self._limits)

    def invoke(self, input, config=None, **kwargs):
        if "context" in kwargs:
            raise ValueError(
                "External runtime context is not allowed"
            )

        context = self._runtime_context()
        budget = context.budget
        token = active_runtime.set(context)

        try:
            with audit_scope(
                AuditComponent.WORKFLOW,
                correlation_id=context.correlation_id,
            ) as observation:
                with bind_observation(
                    observation,
                    context.correlation_id,
                ):
                    budget.ensure_active()

                    result = self._graph.invoke(
                        input,
                        config=config,
                        **kwargs,
                    )

                    budget.ensure_active()
                    return result

        finally:
            active_runtime.reset(token)

    async def ainvoke(self, input, config=None, **kwargs):
        if "context" in kwargs:
            raise ValueError(
                "External runtime context is not allowed"
            )

        context = self._runtime_context()
        budget = context.budget
        token = active_runtime.set(context)

        try:
            with audit_scope(
                AuditComponent.WORKFLOW,
                correlation_id=context.correlation_id,
            ) as observation:
                with bind_observation(
                    observation,
                    context.correlation_id,
                ):
                    budget.ensure_active()

                    timeout = budget.effective_timeout(
                        budget.limits.max_runtime_seconds
                    )

                    try:
                        result = await asyncio.wait_for(
                            self._graph.ainvoke(
                                input,
                                config=config,
                                **kwargs,
                            ),
                            timeout=timeout,
                        )

                    except TimeoutError:
                        budget.ensure_active()
                        raise

                    budget.ensure_active()
                    return result

        finally:
            active_runtime.reset(token)

    def stream(self, input, config=None, **kwargs):
        """Stream events with isolated runtime and tracing."""

        if "context" in kwargs:
            raise ValueError(
                "External runtime context is not allowed"
            )

        context = self._runtime_context()
        budget = context.budget

        with audit_scope(
            AuditComponent.WORKFLOW,
            correlation_id=context.correlation_id,
        ) as observation:

            with _stream_execution_scope(
                context, observation
            ):
                budget.ensure_active()

                iterator = self._graph.stream(
                    input,
                    config=config,
                    **kwargs,
                )

            try:
                while True:
                    with _stream_execution_scope(
                        context, observation
                    ):
                        budget.ensure_active()

                        try:
                            event = next(iterator)
                        except StopIteration:
                            return

                        budget.ensure_active()

                    yield event

            finally:
                with _stream_execution_scope(
                    context, observation
                ):
                    iterator.close()

    async def astream(self, input, config=None, **kwargs):
        """Stream async events with isolated tracing."""

        if "context" in kwargs:
            raise ValueError(
                "External runtime context is not allowed"
            )

        context = self._runtime_context()
        budget = context.budget

        with audit_scope(
            AuditComponent.WORKFLOW,
            correlation_id=context.correlation_id,
        ) as observation:

            with _stream_execution_scope(
                context, observation
            ):
                budget.ensure_active()

                iterator = self._graph.astream(
                    input,
                    config=config,
                    **kwargs,
                )

            try:
                while True:
                    with _stream_execution_scope(
                        context, observation
                    ):
                        timeout = budget.effective_timeout(
                            budget.limits.max_runtime_seconds
                        )

                        try:
                            event = await asyncio.wait_for(
                                anext(iterator),
                                timeout=timeout,
                            )

                        except StopAsyncIteration:
                            return

                        except TimeoutError:
                            budget.ensure_active()
                            raise

                        budget.ensure_active()

                    yield event

            finally:
                with _stream_execution_scope(
                    context, observation
                ):
                    await iterator.aclose()

    def get_graph(self, *args, **kwargs):
        """Preserve graph visualization support."""
        return self._graph.get_graph(*args, **kwargs)
