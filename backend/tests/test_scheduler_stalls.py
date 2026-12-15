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

from mykronos import deployments, jobs, libraries, main
from mykronos.adminauth import ActorKind, Principal, Role, current_principal
from mykronos.approvals import pull_requests as approval_pull_requests
from mykronos.ci import ConcourseClient
from mykronos.config import Settings
from mykronos.db import Database
from mykronos.db.models import Organization, RepoOnboarding
from mykronos.github.client import FakeGitHubClient, PullRequest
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

    def __init__(self, bound: float = 2.0) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.thread: int | None = None
        self.bound = bound

    def hold(self) -> None:
        if self.entered.is_set():
            return
        self.thread = threading.get_ident()
        self.entered.set()
        self.release.wait(timeout=self.bound)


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
    loop: asyncio.AbstractEventLoop,
    app: Any,
    gate: Gate,
    seen: dict[str, Any],
    enter_within: float = 5.0,
) -> None:
    """Once the fake is blocked, ask the loop for /healthz and wait at most
    `ANSWER_WITHIN` for the answer; then let the fake go, either way."""
    try:
        if not gate.entered.wait(timeout=enter_within):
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


async def _loop_answers_while_blocked(
    app: Any, gate: Gate, job: Awaitable[Any], *, finish_within: float = 10
) -> None:
    assert await _healthz(app) == 200  # warm: the first request builds the stack
    loop = asyncio.get_running_loop()
    loop_thread = threading.get_ident()
    seen: dict[str, Any] = {}
    watcher = threading.Thread(
        target=_ask_from_outside, args=(loop, app, gate, seen, max(5.0, finish_within - 5)),
        daemon=True,
    )
    watcher.start()
    await asyncio.wait_for(job, timeout=finish_within)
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


# ---------------------------------------------------------------------------
# 3. The jobs 63280 left on the loop (TheHub #63346)
# ---------------------------------------------------------------------------
#
# After 63280 shipped, the loop watchdog caught pull-request-stamps holding the
# loop 30 s in `approvals/pull_requests.py` `_base_voids`; /healthz waited
# behind it. The portfolio score (12 s), library-checks (19 s) and the
# Dependabot autopilot (13-20 s) block the same way. These run the job exactly
# as the scheduler does, from the closure the app hands `_every`, with a slow
# fake that blocks for up to 3 s inside the job's synchronous body.
#
# Then stale-drafts: 16.4 s after a restart, the watchdog dumping the loop
# thread in `stewardship.py` `close_superseded_drafts`, at its lake query. And
# fix-verification, which ran 62-298 s but never on the loop thread: every
# dump in that window has its lake reads in a worker, as 63280 left them. Its
# case pins that the scheduled closure keeps it so; it is not moved again.

#: How long each slow fake blocks if the probe never comes: Docker's timeout.
SLOW_FAKE_SECONDS = 3.0


class AnyInstallation:
    """A GitHub App factory that is not the demo's fake, so library-checks is
    scheduled; every installation answers from an empty in-memory client."""

    def for_installation(self, installation_id: int) -> FakeGitHubClient:
        return FakeGitHubClient()


class SlowOracle:
    """Scores synchronously under an async signature, as the engine does."""

    def __init__(self, gate: Gate, *args: Any, **kwargs: Any) -> None:
        self.gate = gate

    async def evaluate_and_publish(self, repo: str, *, decision_type: str) -> Any:
        self.gate.hold()
        decision = SimpleNamespace(overall_risk_score=10, recommendation="go")
        return SimpleNamespace(decision=decision)


def _slow(gate: Gate, real: Any) -> Any:
    def blocked(*args: Any, **kwargs: Any) -> Any:
        gate.hold()
        return real(*args, **kwargs)

    return blocked


def _block_in(job: str, gate: Gate, monkeypatch: pytest.MonkeyPatch) -> None:
    """Where each job's synchronous body is slow, as the watchdog saw it."""
    if job == "pull-request-stamps":
        monkeypatch.setattr(
            approval_pull_requests, "_base_voids", _slow(gate, approval_pull_requests._base_voids)
        )
    elif job == "portfolio":
        monkeypatch.setattr(main, "OracleService", lambda *a, **k: SlowOracle(gate, *a, **k))
    elif job == "library-checks":
        monkeypatch.setattr(libraries, "entries", _slow(gate, libraries.entries))
    elif job == "library-facts":
        # `refresh_facts` reads every fact row before its first await.
        monkeypatch.setattr(libraries, "all_facts", _slow(gate, libraries.all_facts))
    elif job == jobs.DEPENDABOT_AUTOPILOT_JOB:
        monkeypatch.setattr(
            jobs, "_requests_by_pull_request", _slow(gate, jobs._requests_by_pull_request)
        )


def _block_in_the_lake(
    job: str, catalog: Any, gate: Gate, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The jobs whose slow part is the app's own lake: its first read of the
    fix events, where the watchdog caught stale-drafts."""
    if job == "stale-drafts":
        real_query = catalog.query

        def query(sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
            if "FROM remediation_events e" in sql:  # `close_superseded_drafts`
                gate.hold()
            return real_query(sql, params)

        monkeypatch.setattr(catalog, "query", query)
    elif job == "fix-verification":
        real_all_files = catalog.all_files

        def all_files(table: str) -> list[Any]:
            if table == "remediation_events":  # `_event_rows`: what is pending
                gate.hold()
            return real_all_files(table)

        monkeypatch.setattr(catalog, "all_files", all_files)


@pytest.mark.parametrize(
    "job",
    [
        "pull-request-stamps",
        "portfolio",
        "library-checks",
        "library-facts",
        jobs.DEPENDABOT_AUTOPILOT_JOB,
        "stale-drafts",
        "fix-verification",
    ],
)
async def test_the_remaining_jobs_leave_the_loop_free(
    job: str, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    async def record(name: str, interval: int, run: Any, db: Any = None) -> None:
        captured[name] = run

    monkeypatch.setattr(main, "_every", record)
    monkeypatch.setattr(main, "_build_github_factory", lambda _settings: AnyInstallation())
    gate = Gate(bound=SLOW_FAKE_SECONDS)
    _block_in(job, gate, monkeypatch)
    app = main.create_app(
        settings.model_copy(
            update={"run_jobs_in_background": True, "dependabot_autopilot_mode": "dry-run"}
        )
    )
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0)  # the scheduler's tasks, each handing `record` its job
        if job in ("portfolio", "stale-drafts"):
            # One active repository, so the scorer and the draft sweep reach it.
            with app.state.db.session() as session:
                org = Organization(github_org_login=REPO.split("/")[0])
                session.add(org)
                session.flush()
                session.add(
                    RepoOnboarding(
                        org_id=org.id,
                        github_repo_full_name=REPO,
                        github_installation_id=1,
                        status="active",
                        enabled_capabilities=["oracle"],
                        default_branch="main",
                    )
                )
                session.commit()
        _block_in_the_lake(job, app.state.catalog, gate, monkeypatch)
        await _loop_answers_while_blocked(app, gate, captured[job]())


async def test_a_worker_job_keeps_its_principal_and_its_exceptions() -> None:
    """The job's audit principal is set by `_every` on the loop; the worker
    must see it, and a JobNotDue raised there must reach `_every` as itself."""
    principal = Principal(actor="job:x", role=Role.VIEWER, kind=ActorKind.AUTOMATION)
    current_principal.set(principal)
    seen: list[Any] = []

    async def job() -> int:
        seen.append((current_principal.get(), threading.get_ident()))
        return 7

    async def not_due() -> None:
        raise JobNotDue()

    assert await main._in_a_worker(job) == 7
    assert seen == [(principal, seen[0][1])] and seen[0][1] != threading.get_ident()
    with pytest.raises(JobNotDue):
        await main._in_a_worker(not_due)
