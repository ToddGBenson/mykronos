"""The deploy gate answers in bounded time, one evaluation at a time (TheHub #63535).

THE DEFECT THIS PINS. `GET /api/oracle/deploy-gate` ran its evaluation on a
worker thread with no bound. When the host was starved the evaluation outlived
the watcher's 60 s client timeout, the watcher hung up, and the thread ran on;
ten minutes later the next tick started another beside it. For two days no tick
got an answer, and each abandoned evaluation slowed the next.

What must hold now, whatever the evaluation does:
* the server answers before its callers give up;
* an evaluation that runs out of time is stopped, not left running;
* a second question never starts a second evaluation;
* none of it is ever a pass: a 503 that carries no `allow` at all.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from mykronos.lake.catalog import Catalog
from mykronos.oracle import deploy_gate
from tests.conftest import REPO
from tests.test_deploy_ratchet import C1, C, D, _decide, _gate, _push_scan
from tests.test_deploy_ratchet import oracle_auth as oracle_auth  # the fixture
from tests.test_deploy_ratchet_no_worse import _state, _unlatch

ROUTE = "/api/oracle/deploy-gate"
DEPLOY = Path(__file__).resolve().parents[2] / "deploy" / "mykronos"

#: Runs for several seconds when nothing stops it, and then ends by itself, so
#: these tests fail on an unbounded gate rather than hang on it.
SLOW_SQL = "SELECT count(*) FROM range(700000000) t(i) WHERE i % 7 = 3"


@pytest.fixture(autouse=True)
def _judged_here(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(deploy_gate, "_TEST_ENFORCEABLE", frozenset({REPO}), raising=False)


@pytest.fixture
def scanned(client: Any, run_compaction: Any, oracle_auth: dict[str, str]) -> Any:
    """D runs; C1 and C were scanned and judged after it, and nothing refuses
    either."""
    _push_scan(client, run_compaction, "run-d", D, "2026-11-13T04:00:00", [])
    _push_scan(client, run_compaction, "run-c1", C1, "2026-11-14T03:00:00", [])
    _push_scan(client, run_compaction, "run-c", C, "2026-11-14T04:00:00", [])
    for sha in (C1, C):
        _decide(client, oracle_auth, sha)
    _unlatch(client)
    return client


def _bound(monkeypatch: pytest.MonkeyPatch, seconds: float, grace: float = 5.0) -> None:
    monkeypatch.setattr(deploy_gate, "DEADLINE_SECONDS", seconds, raising=False)
    monkeypatch.setattr(deploy_gate, "ANSWER_GRACE_SECONDS", grace, raising=False)


def _ask(
    client: Any, auth: dict[str, str], commit: str = C, method: str = "GET"
) -> tuple[Any, float]:
    began = time.monotonic()
    response = client.request(
        method, ROUTE, params={"repo": REPO, "commit": commit, "deployed": D}, headers=auth
    )
    return response, time.monotonic() - began


def _until(true: Callable[[], bool], seconds: float = 20.0) -> bool:
    ends = time.monotonic() + seconds
    while time.monotonic() < ends:
        if true():
            return True
        time.sleep(0.05)
    return False


def _unanswered(response: Any) -> str:
    """The code of a 503 that judged nothing, and that no caller can read as a pass."""
    assert response.status_code == 503, response.text
    body = response.json()
    assert "allow" not in body and "verdict" not in body
    assert "allow" not in body["detail"] and "verdict" not in body["detail"]
    return str(body["detail"]["code"])


class TestTheEvaluationIsBounded:
    @pytest.mark.parametrize("method", ["GET", "POST"])
    def test_a_lake_query_still_running_at_the_deadline_is_stopped(
        self, scanned, admin_auth, monkeypatch, method
    ) -> None:
        ran: list[float] = []

        def slow(self: Any, *args: Any, **kwargs: Any) -> Any:
            began = time.monotonic()
            try:
                self.catalog.query(SLOW_SQL)
            finally:
                ran.append(time.monotonic() - began)
            raise AssertionError("the slow query was left to finish")

        before = _state(scanned)
        _bound(monkeypatch, 1.0)
        with monkeypatch.context() as patched:
            patched.setattr(deploy_gate.OracleEngine, "evaluate", slow)
            response, _ = _ask(scanned, admin_auth, method=method)

        assert _unanswered(response) == "evaluation_timed_out"
        # Stopped on the server, not merely given up on: the query itself ended.
        assert ran and ran[0] < 2.5, ran
        # Stopped while it was still being scored, so there was nothing to write.
        assert _state(scanned) == before

        # And nothing is left holding the gate: the next question is judged.
        _bound(monkeypatch, 45.0)
        assert _gate(scanned, admin_auth, C)["allow"] is True

    def test_an_allow_reached_after_the_deadline_is_not_given(
        self, scanned, admin_auth, monkeypatch
    ) -> None:
        """A read the deadline stops can be swallowed below the gate (missing
        evidence reads as "introduced" there), so an evaluation that ran over
        is refused whatever it concluded, and records no pending rise. This one
        ran over after the settle and before the latch, so a POST may have
        written those: true measurements of what runs, not of the candidate."""
        from mykronos.oracle import gate_deadline

        real = deploy_gate._compare
        compared: list[float | None] = []

        def late(engine: Any, queries: Any, gate: Any, *args: Any) -> Any:
            problem = real(engine, queries, gate, *args)
            compared.append(gate.candidate_score)
            # The clock passes the deadline between the last read and the verdict.
            monkeypatch.setattr(gate_deadline, "_clock", lambda: time.monotonic() + 3600)
            return problem

        monkeypatch.setattr(deploy_gate, "_compare", late)
        response, _ = _ask(scanned, admin_auth, method="POST")

        assert compared and compared[0] is not None  # it did conclude
        assert _unanswered(response) == "evaluation_timed_out"
        latches, creep, _ = _state(scanned)
        assert creep == [] or creep[0][3] == "{}", creep  # no pending rise

    def test_a_recorded_question_scored_too_late_does_not_settle_the_ledger(
        self, scanned, admin_auth, monkeypatch
    ) -> None:
        """The score came back after the deadline: a POST writes neither the
        creep ledger nor the latch from it. A deadline that passes later, while
        the ledger is being settled, can still leave the row."""
        from mykronos.oracle import gate_deadline

        real = deploy_gate.OracleEngine.evaluate

        def late(self: Any, *args: Any, **kwargs: Any) -> Any:
            scored = real(self, *args, **kwargs)
            monkeypatch.setattr(gate_deadline, "_clock", lambda: time.monotonic() + 3600)
            return scored

        before = _state(scanned)
        monkeypatch.setattr(deploy_gate.OracleEngine, "evaluate", late)
        response, _ = _ask(scanned, admin_auth, method="POST")

        assert _unanswered(response) == "evaluation_timed_out"
        assert _state(scanned) == before

    def test_the_server_answers_before_its_callers_give_up(self) -> None:
        bound = deploy_gate.DEADLINE_SECONDS + deploy_gate.ANSWER_GRACE_SECONDS
        watcher = (DEPLOY / "AutoDeploy.ps1").read_text(encoding="utf-8")
        ask = watcher[watcher.index("function Get-RatchetAnswer"):]
        waits = [int(re.search(r"\$TimeoutSec = (\d+)", ask).group(1))]  # type: ignore[union-attr]
        deploy = (DEPLOY / "deploy.ps1").read_text(encoding="utf-8")
        ask = deploy[deploy.index("function Get-RatchetVerdict"):]
        waits.append(int(re.search(r"-TimeoutSec (\d+)", ask).group(1)))  # type: ignore[union-attr]
        assert all(bound + 5 <= wait for wait in waits), (bound, waits)


class TestOneEvaluationAtATime:
    def test_an_evaluation_that_will_not_stop_is_not_joined_by_another(
        self, scanned, viewer_auth, monkeypatch
    ) -> None:
        """Work no deadline can interrupt (a hung read, a thread that gets no
        CPU). The caller is answered anyway; the next question is told that it
        is still running and starts nothing; once it ends, the gate judges."""
        release = threading.Event()
        started: list[int] = []

        def stuck(self: Any, *args: Any, **kwargs: Any) -> Any:
            started.append(1)
            release.wait(6)
            raise RuntimeError("released")

        _bound(monkeypatch, 1.0, grace=0.3)
        try:
            with monkeypatch.context() as patched:
                patched.setattr(deploy_gate.OracleEngine, "evaluate", stuck)
                first, waited = _ask(scanned, viewer_auth)
                assert _unanswered(first) == "evaluation_timed_out"
                assert waited < 5, waited

                second, _ = _ask(scanned, viewer_auth, C1)
                assert _unanswered(second) == "evaluation_in_progress"
                detail = second.json()["detail"]
                assert C[:12] in detail["message"]  # whose evaluation it is
                assert detail["running_since"]
                assert started == [1]
        finally:
            release.set()

        _bound(monkeypatch, 45.0)
        assert _until(lambda: _ask(scanned, viewer_auth)[0].status_code == 200)
        assert _gate(scanned, viewer_auth, C)["allow"] is True

    def _counted(self, monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
        seen = {"now": 0, "most": 0, "calls": 0}
        lock = threading.Lock()
        real = deploy_gate.OracleEngine.evaluate

        def counted(self: Any, *args: Any, **kwargs: Any) -> Any:
            with lock:
                seen["calls"] += 1
                seen["now"] += 1
                seen["most"] = max(seen["most"], seen["now"])
            try:
                time.sleep(0.5)
                return real(self, *args, **kwargs)
            finally:
                with lock:
                    seen["now"] -= 1

        monkeypatch.setattr(deploy_gate.OracleEngine, "evaluate", counted)
        return seen

    def test_two_questions_at_once_are_judged_one_after_the_other(
        self, scanned, viewer_auth, monkeypatch
    ) -> None:
        """A hand deploy that asks during the watcher's tick waits its turn; it
        is not refused for it."""
        seen = self._counted(monkeypatch)
        with ThreadPoolExecutor(2) as pool:
            answers = list(pool.map(lambda sha: _gate(scanned, viewer_auth, sha), [C, C1]))
        assert [a["allow"] for a in answers] == [True, True]
        assert seen["most"] == 1 and seen["calls"] == 2, seen

    def test_the_same_question_at_once_is_judged_once(
        self, scanned, viewer_auth, monkeypatch
    ) -> None:
        from mykronos.oracle.gate_deadline import SingleFlight

        seen = self._counted(monkeypatch)
        kept: list[int] = []
        end = SingleFlight.end

        def ending(self: Any) -> None:
            kept.append(len(scanned.app.state.deploy_gate_cache))
            end(self)

        monkeypatch.setattr(SingleFlight, "end", ending)
        with ThreadPoolExecutor(2) as pool:
            answers = list(pool.map(lambda sha: _gate(scanned, viewer_auth, sha), [C, C]))
        assert answers[0] == answers[1]
        assert seen["calls"] == 1, seen
        # The answer is there before the turn passes on, not a moment after.
        assert kept == [1, 1], kept


class _Reading:
    """Stands in for a connection that is running a query."""

    def __init__(self) -> None:
        self.interrupts = 0

    def interrupt(self) -> None:
        self.interrupts += 1


class TestAStopStaysAStop:
    def test_an_evaluation_that_was_interrupted_never_passes_the_check(
        self, monkeypatch
    ) -> None:
        """The interrupt is timed by a wait and the check reads a clock. If the
        two disagree by a moment, a read stopped and then swallowed would pass
        the check, so the stop itself is what the check remembers."""
        from mykronos.oracle import gate_deadline

        monkeypatch.setattr(gate_deadline, "_clock", lambda: 100.0)  # never reaches 100.1
        deadline = gate_deadline.Deadline(0.1)
        reading = _Reading()
        deadline.opened(reading)  # type: ignore[arg-type]
        with deadline.enforced():
            deadline.check()
            assert _until(lambda: reading.interrupts > 0)
            with pytest.raises(gate_deadline.EvaluationStoppedError):
                deadline.check()

    # Without the fix the thread dies of this, which pytest reports beside the failure.
    @pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
    def test_a_connection_that_cannot_be_interrupted_does_not_end_the_stop(self) -> None:
        import duckdb

        from mykronos.oracle.gate_deadline import Deadline

        closed = duckdb.connect()
        closed.close()
        with pytest.raises(duckdb.Error):
            closed.interrupt()
        deadline = Deadline(0.05)
        reading = _Reading()
        deadline.opened(closed)
        deadline.opened(reading)  # type: ignore[arg-type]
        with deadline.enforced():
            # The one behind it is reached, and reached again.
            assert _until(lambda: reading.interrupts > 1, seconds=5.0), reading.interrupts


class TestTheStopReachesOnlyTheGatesOwnReads:
    def test_a_reader_beside_a_stopped_evaluation_finishes(self, client) -> None:
        """The stop interrupts a DuckDB connection. The day `Catalog.query`
        shares one between readers, stopping the gate would stop a dashboard
        page with it, and this says so first."""
        from mykronos.oracle.gate_deadline import (
            BoundedCatalog,
            Deadline,
            EvaluationStoppedError,
        )

        shared: Catalog = client.app.state.catalog
        deadline = Deadline(0.5)
        bounded = BoundedCatalog(shared.root, deadline)
        with ThreadPoolExecutor(1) as pool:
            beside = pool.submit(shared.query, SLOW_SQL)
            with deadline.enforced(), pytest.raises(EvaluationStoppedError):
                bounded.query(SLOW_SQL)
            # Past the deadline not even a cheap read starts.
            with pytest.raises(EvaluationStoppedError):
                bounded.query("SELECT 1")
            assert beside.result(timeout=120) == [(100000000,)]
