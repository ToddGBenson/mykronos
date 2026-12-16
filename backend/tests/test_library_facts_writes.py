"""library-facts beside the other writers, and after a failed run (TheHub #63373).

WHAT PRODUCTION SHOWED. On 498a1586, 2 minutes after a start, the loop
watchdog dumped every thread (2026-12-15 18:22:26Z). The governance sweep was
on the loop thread, waiting on SQLite's write lock; library-facts was in a
worker, waiting on the same lock in a one-row commit (`UPDATE library_facts
SET fetched_at=? WHERE library_facts.id = ?`). Both gave up after the 30 s
`busy_timeout` with "database is locked", and `/healthz` missed a probe.
library-facts then slept its whole interval, so the facts behind the EOL,
abandoned and license-change flags stayed a day old.

So library-facts was a waiter there, not the holder. These tests pin what it
owes the other writers and itself:

1. A writer beside a refresh is never kept waiting by it: every write the
   refresh makes is one row, in a transaction of its own, opened after the
   registry answered. Nothing holds the lock across a fetch.
2. Two refreshes of the same new library (the refresh route and the
   scheduled job) both finish: whichever inserts second writes over the row
   the first made, instead of failing on `uq_library_facts`.
3. A failed run is retried in minutes, a bounded number of times, rather
   than after the job's 24-hour interval. Other jobs keep their interval.

The busy timeout is lowered to 250 ms here, so a refresh that did hold the
lock fails this file in a quarter of a second rather than in 30.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from mykronos import libraries, main
from mykronos.config import Settings
from mykronos.db import Database
from mykronos.db.models import AuditLogEntry, LibraryFacts

#: Low enough that a held lock fails the test at once.
BUSY_TIMEOUT_MS = 250

#: How many libraries one refresh reads: a run, not a single write.
LIBRARIES = 40


@pytest.fixture
def db(settings: Settings) -> Iterator[Database]:
    database = Database(settings.database_url)

    # Registered after the app's own pragmas, so it overrides their 30 s.
    @event.listens_for(database.engine, "connect")
    def _short_wait(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        cursor.close()

    database.create_all()
    yield database
    database.close()


class Inventory:
    """`sbom_components` as `libraries.in_use` reads it: one npm library per name."""

    def __init__(self, names: list[str]) -> None:
        self.rows = [("npm", name, "a/one", "1.0.0", None) for name in names]

    def all_files(self, table: str) -> list[str]:
        return [f"{table}/dt=2026-12-15/part-0.parquet"]

    def query(self, sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
        return list(self.rows)


def _registry(on_package: Any = None) -> Any:
    """deps.dev for every package: one dated release, MIT. `on_package` is
    called at each package read, while the refresh awaits the registry."""

    async def fetch(method: str, url: str, body: dict[str, Any] | None) -> tuple[int, Any]:
        if "/versions/" in url:
            return 200, {"licenses": ["MIT"]}
        if on_package is not None:
            on_package(url)
        return 200, {
            "versions": [
                {
                    "versionKey": {"version": "1.0.0"},
                    "publishedAt": "2026-01-01T00:00:00Z",
                    "isDefault": True,
                }
            ]
        }

    return fetch


class OtherWriter:
    """A second writer on its own thread and connection, as the governance
    sweep is on the loop thread: asked to write, it writes one audit row and
    says how it went."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.outcomes: list[tuple[str, float]] = []

    def write_now(self, url: str) -> None:
        """Called from inside the refresh's fetch: the refresh is mid-run and
        waiting on the registry until this write has finished."""
        done = threading.Event()

        def write() -> None:
            started = time.monotonic()
            try:
                with self.db.session() as session:
                    session.add(
                        AuditLogEntry(
                            actor="job:governance",
                            action="governance.remembered",
                            entity_type="repo",
                            entity_id=url[-40:],
                            detail={},
                        )
                    )
                self.outcomes.append(("ok", time.monotonic() - started))
            except OperationalError as exc:
                self.outcomes.append((str(exc.orig), time.monotonic() - started))
            finally:
                done.set()

        threading.Thread(target=write, daemon=True).start()
        assert done.wait(timeout=5), "the other writer never finished"


# ---------------------------------------------------------------------------
# 1. A writer beside a refresh is never kept waiting by it
# ---------------------------------------------------------------------------


async def test_a_writer_beside_the_refresh_never_waits_on_its_lock(db: Database) -> None:
    """Half the libraries have a facts row already (an UPDATE, as in the
    production failure), half have none (an INSERT). At every registry read
    of the run, another thread writes; none of those writes may meet a lock
    the refresh is holding."""
    names = [f"lib-{i:02d}" for i in range(LIBRARIES)]
    with db.session() as session:
        for name in names[::2]:
            session.add(LibraryFacts(ecosystem="npm", package_name=name, error="old"))
    other = OtherWriter(db)

    # As the scheduler runs it: in a worker, on that thread's own loop.
    result = await main._in_a_worker(
        lambda: libraries.refresh_facts(
            db, Inventory(names), fetch=_registry(on_package=other.write_now)
        )
    )

    assert result == {"read": LIBRARIES, "failed": 0, "libraries": LIBRARIES}
    assert len(other.outcomes) == LIBRARIES
    locked = [o for o in other.outcomes if o[0] != "ok"]
    assert not locked, (
        f"{len(locked)} of {LIBRARIES} writes beside the refresh failed on its lock: "
        f"{locked[:3]}"
    )
    assert max(seconds for _, seconds in other.outcomes) < BUSY_TIMEOUT_MS / 1000


# ---------------------------------------------------------------------------
# 2. Two refreshes of the same new library both finish
# ---------------------------------------------------------------------------


async def test_a_refresh_that_loses_the_insert_race_updates_the_winners_row(
    db: Database,
) -> None:
    """The route (`POST /api/libraries/facts/refresh`) and the scheduled job
    can read the same library at once. Each finds no row, and each inserts;
    the second insert meets `uq_library_facts`. Here the other refresh's
    insert lands between this one's read and its insert, every time."""
    raced: list[str] = []

    def other_refresh_inserts_first(session: Session, *_: Any) -> None:
        pending = [o for o in session.new if isinstance(o, LibraryFacts)]
        if raced or not pending:
            return
        raced.append(pending[0].package_name)
        with db.session() as other:
            other.add(
                LibraryFacts(
                    ecosystem=pending[0].ecosystem,
                    package_name=pending[0].package_name,
                    error="written by the other refresh",
                )
            )

    event.listen(Session, "before_flush", other_refresh_inserts_first)
    try:
        result = await libraries.refresh_facts(db, Inventory(["leftpad"]), fetch=_registry())
    finally:
        event.remove(Session, "before_flush", other_refresh_inserts_first)

    assert raced == ["leftpad"], "the other refresh never inserted, so this proves nothing"
    assert result == {"read": 1, "failed": 0, "libraries": 1}
    with db.session() as session:
        rows = list(session.execute(select(LibraryFacts)).scalars())
    assert [(r.package_name, r.latest_version, r.error) for r in rows] == [
        ("leftpad", "1.0.0", "")
    ], "one row, carrying what this refresh read"


# ---------------------------------------------------------------------------
# 3. A failed run is retried in minutes, a bounded number of times
# ---------------------------------------------------------------------------

LOCKED = OperationalError("UPDATE library_facts", {}, Exception("database is locked"))


async def _sleeps_after_each_run(
    monkeypatch: pytest.MonkeyPatch, name: str, interval: int, outcomes: list[Any]
) -> list[float]:
    """Run `_every` once per outcome (None succeeds, an exception is raised)
    and return how long it slept after each run."""
    monkeypatch.setattr(main, "_STARTUP_SPREAD_SECONDS", 0.0)
    slept: list[float] = []
    runs = iter(outcomes)

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        if len(slept) > len(outcomes):  # the first sleep is the startup spread
            raise asyncio.CancelledError

    async def run() -> None:
        outcome = next(runs)
        if outcome is not None:
            raise outcome.with_traceback(None)  # one instance, raised afresh

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await main._every(name, interval, run)
    return slept[1:]


async def test_a_failed_library_facts_run_is_retried_in_minutes(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The production case: one "database is locked", then the next run
    reads the facts. It must not wait the 86 400 s interval to try."""
    with caplog.at_level(logging.ERROR, logger="mykronos.main"):
        sleeps = await _sleeps_after_each_run(
            monkeypatch, "library-facts", 86_400, [LOCKED, None]
        )

    assert sleeps == [120, 86_400], "retried in two minutes, then back on its day"
    assert "Scheduled job 'library-facts' failed; will retry in 120s" in caplog.text


async def test_the_quick_retries_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run that keeps failing is not hammered: three quick retries, then
    its own interval, until a run succeeds."""
    sleeps = await _sleeps_after_each_run(
        monkeypatch, "library-facts", 86_400, [LOCKED] * 5
    )

    assert sleeps == [120, 300, 900, 86_400, 86_400]


async def test_a_success_starts_the_retries_again(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps = await _sleeps_after_each_run(
        monkeypatch, "library-facts", 86_400, [LOCKED, LOCKED, None, LOCKED]
    )

    assert sleeps == [120, 300, 86_400, 120]


async def test_a_job_without_a_retry_schedule_keeps_its_interval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unchanged for every other job: quick retries are opted into by name."""
    sleeps = await _sleeps_after_each_run(
        monkeypatch, "governance", 21_600, [LOCKED, None]
    )

    assert sleeps == [21_600, 21_600]
