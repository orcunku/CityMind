"""Optional advisory tool investigation."""

import asyncio
from threading import BoundedSemaphore, Lock

from citymind.llm.errors import ToolSelectionRejected
from citymind.llm.provider import LLMProvider
from citymind.llm.tool_selection import select_tool
from citymind.runtime import RuntimeBudget, RuntimeLimitExceeded
from citymind.runtime.context import get_active_budget
from citymind.runtime.ownership import await_owned
from citymind.tools.executor import ToolDispatch, ToolReason, ToolTransport, dispatch_advisory_tool


_selector_slot = BoundedSemaphore(1)


async def run_advisory_tool(
    state: dict,
    provider: LLMProvider,
    *,
    budget: RuntimeBudget | None = None,
    city_id: str | None = None,
    transport: ToolTransport | None = None,
) -> ToolDispatch:
    """Select and dispatch at most one read-only advisory tool."""
    budget = budget if budget is not None else get_active_budget()
    try:
        if budget is not None:
            budget.ensure_active()
        if not _selector_slot.acquire(blocking=False):
            return {
                "tool_status": "unavailable",
                "tool_name": None,
                "tool_result": None,
                "tool_reason": "selection_failed",
            }

        ownership = Lock()
        pending = True

        def release_queued(_task):
            nonlocal pending
            with ownership:
                if pending:
                    pending = False
                    _selector_slot.release()

        def select():
            nonlocal pending
            with ownership:
                if not pending:
                    return None
                pending = False
            try:
                if budget is not None:
                    budget.ensure_active()
                return select_tool(state, provider, city_id=city_id)
            finally:
                _selector_slot.release()

        worker = asyncio.to_thread(select)
        try:
            task = asyncio.create_task(worker)
        except BaseException:
            worker.close()
            release_queued(None)
            raise
        # A cancelled queued task may race with executor startup. Only the
        # winner of the ownership lock may release the slot.
        task.add_done_callback(release_queued)
        selection = await await_owned(task, on_cancel=lambda: None)
    except RuntimeLimitExceeded:
        raise
    except ToolSelectionRejected:
        reason: ToolReason = "not_permitted"
    except Exception:
        reason = "selection_failed"
    else:
        return await dispatch_advisory_tool(
            selection, state, budget=budget, city_id=city_id, transport=transport,
        )

    if budget is not None:
        budget.ensure_active()
    return {
        "tool_status": "unavailable",
        "tool_name": None,
        "tool_result": None,
        "tool_reason": reason,
    }


async def run_tool_investigation(
    state: dict,
    provider: LLMProvider,
    *,
    budget: RuntimeBudget | None = None,
) -> dict:
    """Project the original advisory graph's result fields."""
    outcome = await run_advisory_tool(state, provider, budget=budget)
    return {key: outcome[key] for key in ("tool_status", "tool_result")}
