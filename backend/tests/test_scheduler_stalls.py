"""The backend stopped answering /healthz for 30 s to 3 min (TheHub #63280).

THE DEFECT THIS PINS. Docker marked mykronos-backend unhealthy at 4-5 and
34-35 minutes past the hour: the access log had no line at all for a minute,
so the event loop was blocked, not slow. Two things made it hard to name:

1. No scheduled job logged when it started or ended, so the log could not say
   which one was running. And a line at INFO would not have helped: the
   deployed root logger sits at WARNING with no handler of its own.
2. Three 30-minute jobs did their synchronous work on the event loop: lake
   queries (each opens a DuckDB and re-reads every view), a Concourse POST
   with a 3 s timeout, and the probe sweep's database writes. While one of
   those ran, nothing else on the loop could, /healthz included.

Each blocking fake here waits on an event with a 2 s bound, so a red run fails
in about a second rather than hanging, and a green one does not sleep at all.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import re
import threading
import time
from collections.abc import Awaitable, Iterator
from datetime import datetime
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest

from mykronos import deployments, main
from mykronos.ci import ConcourseClient
from mykronos.config import Settings
from mykronos.db import Database
from mykronos.db.models import Organization, RepoOnboarding
from mykronos.github.client import PullRequest
from mykronos.github.factory import FakeGitHubClientFactory
from mykronos.jobs import JobNotDue, JobSkipped, rescan_fix_branches, verify_merged_fixes
from tests.conftest import REPO

#: What the healthcheck needs: Docker's probe gives up after 3 s.
ANSWER_WITHIN = 1.0

JOB_LOG = "mykronos.scheduler"


# ---------------------------------------------------------------------------
# 1. Every job says when it starts and when it ends
# ---------------------------------------------------------------------------


async def _one_tick(monkeypatch: pytest.MonkeyPatch, name: str, run: Any) -> None:
    """`_every` for one run, then out at the interval sleep."""
    monkeypatch.setattr(main, "_STARTUP_SPREAD_SECONDS", 0.0)

    async def fake_sleep(seconds: float) -> None:
        if seconds >= 3_600:
            raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await main._every(name, 3_600, run)


def _job_lines(records: list[logging.LogRecord]) -> list[str]:
    return [r.getMessage() for r in records if r.name == JOB_LOG]


class TestEveryJobSaysWhenItRuns:
    async def test_the_start_is_logged_before_the_job_runs(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A stall sits between a job's start line and its end line, which is
        what names it. So the start has to be written before the job's work."""
        seen_while_running: list[str] = []

        async def run() -> None:
            seen_while_running.extend(_job_lines(caplog.records))

        with caplog.at_level(logging.INFO, logger=JOB_LOG):
            await _one_tick(monkeypatch, "fix-verification", run)

        assert seen_while_running == ["Scheduled job 'fix-verification' started"]
        lines = _job_lines(caplog.records)
        assert len(lines) == 2, lines
        assert re.fullmatch(
            r"Scheduled job 'fix-verification' finished \(ok\) after \d+\.\d{3}s", lines[1]
        ), lines[1]

    @pytest.mark.parametrize(
        ("raised", "outcome"),
        [
            (JobNotDue(), "not due"),
            (JobSkipped("no Slack"), "skipped"),
            (RuntimeError("bad day"), "failed"),
        ],
    )
    async def test_every_outcome_ends_with_a_line(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        raised: Exception,
        outcome: str,
    ) -> None:
        """A job that failed still ended, and how long it took is the point."""

        async def run() -> None:
            raise raised

        with caplog.at_level(logging.INFO, logger=JOB_LOG):
            await _one_tick(monkeypatch, "deployment-probe", run)

        lines = _job_lines(caplog.records)
        assert lines[0] == "Scheduled job 'deployment-probe' started"
        assert re.fullmatch(
            rf"Scheduled job 'deployment-probe' finished \({outcome}\) after \d+\.\d{{3}}s",
            lines[-1],
        ), lines[-1]


@pytest.fixture
def deployed_logging() -> Iterator[None]:
    """Logging as the container has it: root at WARNING, no handler on the
    scheduler's logger. Put back afterwards, so no other test inherits it."""
    root = logging.getLogger()
    job_log = logging.getLogger(JOB_LOG)
    saved = (root.level, job_log.level, list(job_log.handlers))
    root.setLevel(logging.WARNING)
    job_log.setLevel(logging.NOTSET)
    for handler in list(job_log.handlers):
        job_log.removeHandler(handler)
    try:
        yield
    finally:
        root.setLevel(saved[0])
        job_log.setLevel(saved[1])
        for handler in list(job_log.handlers):
            job_log.removeHandler(handler)
        for handler in saved[2]:
            job_log.addHandler(handler)


@pytest.mark.usefixtures("deployed_logging")
class TestTheLinesReachTheContainerLog:
    async def test_the_lines_are_written_to_stderr(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """At INFO under the deployed root logger these lines would be dropped,
        as every other INFO line of this package is (#409 measured the
        effective level: 30). The scheduler's lines carry their own handler."""

        async def run() -> None:
            return None

        main.show_job_lines()
        main.show_job_lines()  # once only, however often the app starts
        await _one_tick(monkeypatch, "rescan-fix-branches", run)

        err = capsys.readouterr().err
        assert err.count("Scheduled job 'rescan-fix-branches' started") == 1, err
        assert err.count("Scheduled job 'rescan-fix-branches' finished (ok)") == 1, err
        # Stamped in UTC, so a line reads against `docker logs -t` and the
        # healthcheck's times without a conversion.
        assert re.search(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z INFO ", err, re.M), err


# ---------------------------------------------------------------------------
# 2. The loop answers /healthz while a job's synchronous work is blocked
# ---------------------------------------------------------------------------


class Gate:
    """Where a fake blocks: the first call to reach it waits here, in whatever
    thread made it, until the probe from outside the loop is done."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.thread: int | None = None

    def hold(self) -> None:
        if self.entered.is_set():
            return
        self.thread = threading.get_ident()
        self.entered.set()
        self.release.wait(timeout=2.0)


class FakeCatalog:
    """The lake, answering each query from `answers` by a fragment of its SQL,
    and blocking at the gate on the first query containing `block_on`."""

    def __init__(self, answers: dict[str, list[tuple[Any, ...]]], gate: Gate, block_on: str):
        self.answers = answers
        self.gate = gate
        self.block_on = block_on

    def all_files(self, table: str) -> list[str]:
        return [f"{table}/dt=2026-12-12/part-0.parquet"]

    def query(self, sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
        if self.block_on and self.block_on in sql:
            self.gate.hold()
        return next((rows for fragment, rows in self.answers.items() if fragment in sql), [])


class FakeBuffer:
    def __init__(self) -> None:
        self.rows: list[tuple[str, Any]] = []

    def append(self, table: str, rows: Any) -> None:
        self.rows.append((table, rows))


async def _healthz(app: Any) -> int:
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://mykronos") as http:
        return (await http.get("/healthz")).status_code


def _ask_from_outside(
    loop: asyncio.AbstractEventLoop, app: Any, gate: Gate, seen: dict[str, Any]
) -> None:
    """Once the fake is blocked, ask the loop for /healthz and wait at most
    `ANSWER_WITHIN` for the answer; then let the fake go, either way."""
    try:
        if not gate.entered.wait(timeout=5.0):
            return
        started = time.monotonic()
        future = asyncio.run_coroutine_threadsafe(_healthz(app), loop)
        seen["future"] = future
        try:
            seen["status"] = future.result(timeout=ANSWER_WITHIN)
            seen["seconds"] = time.monotonic() - started
        except concurrent.futures.TimeoutError:
            seen["status"] = None
    finally:
        gate.release.set()


async def _loop_answers_while_blocked(app: Any, gate: Gate, job: Awaitable[Any]) -> None:
    assert await _healthz(app) == 200  # warm: the first request builds the stack
    loop = asyncio.get_running_loop()
    loop_thread = threading.get_ident()
    seen: dict[str, Any] = {}
    watcher = threading.Thread(
        target=_ask_from_outside, args=(loop, app, gate, seen), daemon=True
    )
    watcher.start()
    await asyncio.wait_for(job, timeout=10)
    await asyncio.to_thread(watcher.join, 5)
    if "future" in seen:
        await asyncio.wrap_future(seen["future"])  # the late answer, on a red run

    assert gate.entered.is_set(), "the fake never blocked, so this proves nothing"
    assert seen.get("status") == 200, (
        f"/healthz did not answer within {ANSWER_WITHIN}s while the job's synchronous "
        f"work was blocked; it ran on the event loop's thread: {gate.thread == loop_thread}"
    )
    assert gate.thread != loop_thread


@pytest.fixture
def db(settings: Settings) -> Iterator[Database]:
    database = Database(settings.database_url)
    database.create_all()
    with database.session() as session:
        org = Organization(github_org_login=REPO.split("/")[0])
        session.add(org)
        session.flush()
        session.add(
            RepoOnboarding(
                org_id=org.id,
                github_repo_full_name=REPO,
                github_installation_id=1,
                status="active",
                enabled_capabilities=["sast"],
                default_branch="main",
                scanned_by="concourse",
                deployment_probe_url="http://deployment.invalid/healthz",
            )
        )
        session.commit()
    yield database
    database.close()


@pytest.fixture
def app(settings: Settings) -> Any:
    return main.create_app(settings)


MERGED = datetime(2026, 12, 12, 5, 0, 0)


def _event(dispatched_at: datetime | None) -> tuple[Any, ...]:
    """One merged fix awaiting verification, as `_event_rows` selects it."""
    return (
        f"ev-{dispatched_at is not None}", REPO, "finding-1", 7, "bump", "pr_opened",
        "true_positive", "merged", "c0ffee", dispatched_at, MERGED,
    )


@pytest.mark.parametrize(
    "block_on",
    [
        "FROM remediation_events",  # dispatch: what is pending
        "SELECT capability FROM findings",  # dispatch: what to scan
        "trigger_job",  # dispatch: the Concourse POST
        "FROM scan_runs",  # resolution: has the verifying scan landed
    ],
)
async def test_verify_fixes_leaves_the_loop_free(
    block_on: str, app: Any, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = Gate()

    def trigger_job(self: ConcourseClient, pipeline: str, job: str, *, token: str) -> bool:
        if block_on == "trigger_job":
            gate.hold()
        return True

    monkeypatch.setattr(ConcourseClient, "trigger_job", trigger_job)
    catalog = FakeCatalog(
        {
            "FROM remediation_events": [_event(None), _event(MERGED)],
            "SELECT capability FROM findings": [("sast",)],
        },
        gate,
        "" if block_on == "trigger_job" else block_on,
    )
    settings = SimpleNamespace(
        concourse_url="http://concourse.invalid:8080",
        concourse_team="main",
        concourse_external_url="",
        concourse_ca_cert="",
        concourse_api_token="test-only",
    )
    job = verify_merged_fixes(
        db, catalog, FakeBuffer(), FakeGitHubClientFactory(), None, settings  # type: ignore[arg-type]
    )
    await _loop_answers_while_blocked(app, gate, job)


class OnePullRequest:
    """An installation client with one open draft fix and nothing else."""

    async def get_pull_request(self, repo: str, number: int) -> PullRequest:
        # No `created_at`: the verdict is `waiting` whatever the clock says.
        return PullRequest(number=number, url="", head_branch="fix", head_sha="c0ffee")


@pytest.mark.parametrize(
    "block_on",
    [
        "FROM remediation_events",  # which fix pull requests are open
        "FROM findings WHERE finding_id",  # the verdict's reads
    ],
)
async def test_rescan_fix_branches_leaves_the_loop_free(
    block_on: str, app: Any, db: Database
) -> None:
    gate = Gate()
    catalog = FakeCatalog(
        {
            "FROM remediation_events": [(REPO, 7, "finding-1")],
            "FROM findings WHERE finding_id": [
                ("finding-1", REPO, "sast", "rule-1", "app.py", None)
            ],
        },
        gate,
        block_on,
    )
    factory = SimpleNamespace(for_installation=lambda installation_id: OnePullRequest())
    job = rescan_fix_branches(db, catalog, factory)  # type: ignore[arg-type]
    await _loop_answers_while_blocked(app, gate, job)


@pytest.mark.parametrize(
    "block_on",
    [
        "FROM scan_runs",  # the newest scanned revision per repository
        "record",  # what the sweep saw, written to the database
    ],
)
async def test_the_probe_sweep_leaves_the_loop_free(
    block_on: str, app: Any, db: Database, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = Gate()

    async def probe(url: str, *, timeout: float, token: str = "") -> tuple[str, str, str]:
        return deployments.OK, "c0ffee", ""

    monkeypatch.setattr(deployments, "probe", probe)
    if block_on == "record":
        real_record = deployments.record

        def record(db: Any, states: Any) -> int:
            gate.hold()
            return real_record(db, states)

        monkeypatch.setattr(deployments, "record", record)
    catalog = FakeCatalog(
        {"FROM scan_runs": [(REPO, "c0ffee")]},
        gate,
        "" if block_on == "record" else block_on,
    )
    job = deployments.run_probe_sweep(db, catalog, timeout=1.0, tokens={}, settings=settings)
    await _loop_answers_while_blocked(app, gate, job)
