"""A bound on one deploy-gate evaluation, and one evaluation at a time (TheHub #63535).

`deploy_gate.evaluate` reads the lake some dozens of times and used to run for
as long as that took. A caller that gave up left it running, and its next
question started another beside it, each slowing the other. Two parts:

* `Deadline` with `BoundedCatalog`: past the deadline no further lake read
  starts, and the one that is running is interrupted. Python between two reads
  (parsing an archived report, a database call) is not interrupted, so an
  evaluation can overrun by one such step; the route answers without it.
* `SingleFlight`: at most one evaluation in this process, held until its
  thread has really ended, not until its caller has left.

The interrupt stops a DuckDB connection, which is safe only because
`Catalog.connect_readonly` opens one per read. If readers ever share a
connection, `BoundedCatalog` must keep one of its own
(`test_a_reader_beside_a_stopped_evaluation_finishes`).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import duckdb

from mykronos.lake.catalog import Catalog
from mykronos.schemas import utcnow

_clock = time.monotonic

#: How often the interrupt is repeated after the deadline, until the evaluation
#: ends. DuckDB drops an interrupt that lands between two queries, so one is
#: not enough.
_REPEAT_SECONDS = 0.2


class EvaluationStoppedError(Exception):
    """The evaluation ran out of time. It judged nothing: never a pass."""


class Deadline:
    """When one evaluation must have ended."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._ends = _clock() + seconds
        self._over = threading.Event()
        self._stopped = threading.Event()
        self._lock = threading.Lock()
        self._reading: list[duckdb.DuckDBPyConnection] = []

    def remaining(self) -> float:
        return max(0.0, self._ends - _clock())

    def check(self) -> None:
        # `_stopped` as well as the clock: once a read may have been interrupted
        # nothing passes, even if the wait ended a moment before the clock did.
        if self._stopped.is_set() or self.remaining() <= 0:
            raise EvaluationStoppedError(f"the evaluation passed its {self.seconds:g} s")

    @contextmanager
    def enforced(self) -> Iterator[None]:
        """While open, a lake read still running at the deadline is interrupted."""
        threading.Thread(
            target=self._stop_when_due, name="deploy-gate-deadline", daemon=True
        ).start()
        try:
            yield
        finally:
            self._over.set()

    def _stop_when_due(self) -> None:
        self._over.wait(self.remaining())
        while not self._over.is_set():
            self._stopped.set()  # before the first interrupt
            with self._lock:
                for con in self._reading:
                    # One that cannot be interrupted must not end the stop for
                    # the others: DuckDB raises on a connection that is closed.
                    with suppress(duckdb.Error):
                        con.interrupt()
            self._over.wait(_REPEAT_SECONDS)

    def opened(self, con: duckdb.DuckDBPyConnection) -> None:
        with self._lock:
            self._reading.append(con)

    def closing(self, con: duckdb.DuckDBPyConnection) -> None:
        """Before `con` closes, under the lock: a closed one is never interrupted."""
        with self._lock:
            self._reading = [c for c in self._reading if c is not con]


class BoundedCatalog(Catalog):
    """The same lake, read only until `deadline`."""

    def __init__(self, root: Path, deadline: Deadline) -> None:
        super().__init__(root)
        self._deadline = deadline

    @contextmanager
    def connect_readonly(self) -> Iterator[duckdb.DuckDBPyConnection]:
        self._deadline.check()
        try:
            with super().connect_readonly() as con:
                try:
                    yield con
                finally:
                    self._deadline.closing(con)
        except duckdb.InterruptException as exc:
            raise EvaluationStoppedError("a lake read was stopped at the deadline") from exc

    def refresh_views(self, con: duckdb.DuckDBPyConnection) -> None:
        # Every connection starts here, so building the views is bounded too.
        self._deadline.opened(con)
        try:
            super().refresh_views(con)
        except BaseException:
            self._deadline.closing(con)
            raise


@dataclass(frozen=True)
class Running:
    commit: str
    since: datetime = field(default_factory=utcnow)


class SingleFlight:
    """At most one evaluation in this process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.running: Running | None = None

    def begin(self, commit: str) -> bool:
        with self._lock:
            if self.running is not None:
                return False
            self.running = Running(commit)
            return True

    def end(self) -> None:
        """Called by the evaluation's own thread, as the last thing it does."""
        self.running = None
