"""Keep optional async work supervised through cancellation."""

import asyncio


async def await_owned(task: asyncio.Task, *, on_cancel):
    """Request shutdown once and wait for actual completion before propagating."""
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        on_cancel()
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
            except Exception:
                break
        if not task.cancelled():
            task.exception()
        raise
