"""A held event loop names the call holding it (TheHub #63280).

The backend went silent for 30 s to 3 min at a time and nothing in its log
could say why: every line that might have explained it waits for the same
loop. These pin the watchdog that writes every thread's stack when the loop
is held, and that it stays quiet otherwise. Real sleeps, each under a second:
the thing under test is the wall clock.
"""

from __future__ import annotations

import asyncio
import time
from contextlib import suppress
from pathlib import Path

from mykronos import loop_watchdog


def _hold_the_loop(seconds: float) -> None:
    """A synchronous call made on the event loop, as the stalls were."""
    time.sleep(seconds)


async def _stop(task: asyncio.Task[None]) -> None:
    task.cancel()
    with suppress(asyncio.CancelledError):
        await task


async def test_a_held_loop_dumps_the_stack_holding_it(tmp_path: Path) -> None:
    with (tmp_path / "stderr.txt").open("w+") as out:
        task = asyncio.create_task(
            loop_watchdog.watch(0.3, heartbeat_seconds=0.05, file=out)
        )
        await asyncio.sleep(0.1)
        _hold_the_loop(0.7)
        await _stop(task)
        out.seek(0)
        dump = out.read()

    assert "Timeout" in dump, dump
    assert "_hold_the_loop" in dump, "the dump must name the blocking call"


async def test_a_running_loop_and_a_stopped_watchdog_write_nothing(tmp_path: Path) -> None:
    with (tmp_path / "stderr.txt").open("w+") as out:
        task = asyncio.create_task(
            loop_watchdog.watch(0.4, heartbeat_seconds=0.05, file=out)
        )
        # Twice the threshold: one arming alone would have fired by now.
        await asyncio.sleep(0.9)
        await _stop(task)
        # Stopped means disarmed: holding the loop now is nobody's business.
        _hold_the_loop(0.6)
        out.seek(0)
        dump = out.read()

    assert dump == ""
