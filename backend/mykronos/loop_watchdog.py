"""Name the call that holds the event loop, while it holds it (TheHub #63280).

When the loop stops, nothing on it can say why: a job's log line, a request's
access line and the healthcheck all wait for the same loop. The backend went
silent for 30 s to 3 min at a time, and the scheduler's start and end lines
can name a job that was running but not a call that is not a job, such as a
dashboard handler (TheHub #63285).

`faulthandler`'s watchdog thread can. A heartbeat on the loop re-arms
`faulthandler.dump_traceback_later` every second. If the loop does not get
back to it within `STALL_SECONDS`, the timer fires from its own thread and
writes every thread's Python stack to stderr, and the event loop thread's
stack names the call holding it. Once per stall: the timer is re-armed only
when the loop runs again.

Standard library only, so no new dependency. A dump holds file names, line
numbers and function names, never a variable or an argument, so nothing from
a request or a credential reaches the log.
"""

from __future__ import annotations

import asyncio
import faulthandler
import logging
import sys
from typing import TextIO

logger = logging.getLogger(__name__)

#: How long the loop must be held before every stack is dumped. Docker's
#: healthcheck gives up after 3 s; the stalls behind #63280 lasted 30 s to
#: 3 min, so a dump lands well inside each one.
STALL_SECONDS = 10.0

#: How often the heartbeat re-arms the timer.
HEARTBEAT_SECONDS = 1.0


async def watch(
    stall_seconds: float = STALL_SECONDS,
    *,
    heartbeat_seconds: float = HEARTBEAT_SECONDS,
    file: TextIO | None = None,
) -> None:
    """Re-arm the stall timer until cancelled; cancelling disarms it.

    One timer per process, so run one of these at a time.
    """
    out = file if file is not None else sys.stderr
    try:
        faulthandler.dump_traceback_later(stall_seconds, file=out)
    except Exception as exc:  # noqa: BLE001 - a diagnostic, never worth a startup
        logger.warning("Event-loop stall watchdog is off: %s", exc)
        return
    try:
        while True:
            await asyncio.sleep(heartbeat_seconds)
            # Replaces the previous timer, so a dump is written only when the
            # loop has not come back here for `stall_seconds`.
            faulthandler.dump_traceback_later(stall_seconds, file=out)
    finally:
        faulthandler.cancel_dump_traceback_later()
