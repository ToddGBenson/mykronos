"""A portfolio page load stopped the backend answering /healthz (TheHub #63285).

THE DEFECT THIS PINS. On 2026-12-14 at 07:25-07:28Z mykronos-backend was
unhealthy: /healthz gave nothing for 30 s, five times, and the loop watchdog
dumped the main thread twelve times in four minutes, each time inside
`repo_open_findings` -> `Catalog.query` -> `refresh_views`. The caller was the
portfolio page, which asks for /portfolio and then, per repository, for the
critical and the overdue open findings: about 38 requests at once. Every one
of those routes was `async def` doing DuckDB and SQLAlchemy work in its body,
so the loop ran them one after another and nothing else, /healthz included,
could run in between.

The harness is test_scheduler_stalls.py's: a fake that blocks at a gate in
whatever thread reaches it, and a probe from outside the loop that asks for
/healthz and waits at most `ANSWER_WITHIN` for the answer.
"""

from __future__ import annotations

import ast
import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx2
import pytest

from mykronos import main, worklist
from mykronos.api import dashboard
from mykronos.config import Settings
from mykronos.db.models import Organization, RepoOnboarding
from tests.conftest import ADMIN_TOKEN
from tests.test_scheduler_stalls import Gate, _loop_answers_while_blocked

#: The page's shape: /portfolio, then two open-findings reads per repository.
REPOS = 19
ADMIN = {"Authorization": f"Bearer {ADMIN_TOKEN}"}


def _onboard(app: Any, count: int) -> list[str]:
    ids: list[str] = []
    with app.state.db.session() as session:
        org = Organization(github_org_login="acme")
        session.add(org)
        session.flush()
        for n in range(count):
            row = RepoOnboarding(
                org_id=org.id,
                github_repo_full_name=f"acme/repo-{n}",
                github_installation_id=1,
                status="active",
                enabled_capabilities=["sast"],
                default_branch="main",
                scanned_by="none",
            )
            session.add(row)
            session.flush()
            ids.append(str(row.id))
        session.commit()
    return ids


async def _page_load(app: Any, repo_ids: list[str]) -> list[int]:
    """What the portfolio page asks for, all at once, as its server does."""
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://mykronos", headers=ADMIN, timeout=30
    ) as http:
        paths = ["/api/dashboard/portfolio"]
        for repo_id in repo_ids:
            base = f"/api/dashboard/repos/{repo_id}/open-findings"
            paths += [f"{base}?severity=critical", f"{base}?due=overdue"]
        answers = await asyncio.gather(*(http.get(path) for path in paths))
    return [answer.status_code for answer in answers]


async def test_a_portfolio_page_load_leaves_healthz_answering(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = main.create_app(settings)
    async with app.router.lifespan_context(app):
        repo_ids = _onboard(app, REPOS)
        gate = Gate()

        def query(sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
            gate.hold()  # the first lake read of the burst, wherever it runs
            return []  # an empty lake, without a DuckDB per read

        monkeypatch.setattr(app.state.catalog, "query", query)
        answers: list[int] = []

        async def burst() -> None:  # started by the harness, once it is watching
            answers.extend(await _page_load(app, repo_ids))

        await _loop_answers_while_blocked(app, gate, burst())
        assert answers == [200] * (1 + 2 * REPOS)


async def test_a_page_load_holds_at_most_the_read_slots(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Off the loop is not unbounded: 38 DuckDB connections at once would take
    the default executor's every worker and the VM's memory. The burst waits
    for a slot on the loop, where waiting costs nothing, not in a thread."""
    slots = dashboard.DASHBOARD_READ_SLOTS
    # The test's own executor, wider than the slots. The default one has
    # min(32, cpus + 4) workers, so on a host with fewer than 4 CPUs the pool,
    # not the slots, would be the bound measured (Fable F6 on #1339).
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=slots + 4))
    app = main.create_app(settings)
    async with app.router.lifespan_context(app):
        repo_ids = _onboard(app, REPOS)
        release = threading.Event()
        # A safety net: a read held on the loop's own thread could not be let
        # go from it, so a red run would wait out every read in turn.
        safety = threading.Timer(3.0, release.set)
        safety.start()
        lock = threading.Lock()
        running = {"now": 0, "most": 0}

        def query(sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
            with lock:
                running["now"] += 1
                running["most"] = max(running["most"], running["now"])
            try:
                release.wait(timeout=2.0)
                return []
            finally:
                with lock:
                    running["now"] -= 1

        monkeypatch.setattr(app.state.catalog, "query", query)
        burst = asyncio.ensure_future(_page_load(app, repo_ids))
        deadline = time.monotonic() + 5.0
        while running["now"] < slots and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.2)  # room for a slot-less read to arrive, if one can
        most = running["most"]
        release.set()
        safety.cancel()
        assert await asyncio.wait_for(burst, timeout=30) == [200] * (1 + 2 * REPOS)
        assert most == slots


# ---------------------------------------------------------------------------
# The dashboard's writes run one at a time
# ---------------------------------------------------------------------------


async def test_two_dashboard_writes_never_overlap(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On the loop, the dashboard's writes ran one after another, and code
    under them relies on it: two `update_findings` at once give one of them
    a DuckDB catalog write-write conflict, and `claim_finding` reads the
    holder before it writes ("first write wins"). Off the loop they share one
    write slot (Fable F1 on #1339)."""
    app = main.create_app(settings)
    async with app.router.lifespan_context(app):
        lock = threading.Lock()
        running = {"now": 0, "most": 0, "calls": 0}

        def claim(session: Any, finding_id: str, repo: str, *, by: str) -> Any:
            with lock:
                running["now"] += 1
                running["calls"] += 1
                running["most"] = max(running["most"], running["now"])
            try:
                time.sleep(0.3)  # long enough for the other writes to arrive
            finally:
                with lock:
                    running["now"] -= 1
            raise worklist.WorklistError("held by a test")

        monkeypatch.setattr(dashboard, "_finding_repo", lambda request, finding_id: "acme/x")
        monkeypatch.setattr(dashboard.worklist, "claim", claim)
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(
            transport=transport, base_url="http://mykronos", headers=ADMIN, timeout=30
        ) as http:
            answers = await asyncio.gather(
                *(
                    http.post(f"/api/dashboard/triage/f-{n}/claim", json={"by": f"@p{n}"})
                    for n in range(3)
                )
            )
        assert [answer.status_code for answer in answers] == [409] * 3
        assert running["calls"] == 3
        assert running["most"] == 1, "two dashboard writes ran at the same time"


async def test_a_cancelled_write_keeps_the_slot_until_its_thread_ends() -> None:
    """A read frees its slot when its request is cancelled and lets its thread
    run on. A write must not: the next write would overlap the one still
    running, which is what the write slot is for."""
    first_started = threading.Event()
    first_may_end = threading.Event()
    order: list[str] = []

    def first() -> None:
        first_started.set()
        first_may_end.wait(timeout=5.0)
        order.append("first ended")

    def second() -> None:
        order.append("second started")

    cancelled = asyncio.ensure_future(dashboard._in_the_write_slot(first))
    await asyncio.to_thread(first_started.wait, 5.0)
    cancelled.cancel()  # the client went away; its thread has not
    with pytest.raises(asyncio.CancelledError):
        await cancelled
    following = asyncio.ensure_future(dashboard._in_the_write_slot(second))
    await asyncio.sleep(0.2)
    assert order == [], "a write started while a cancelled one was still writing"
    first_may_end.set()
    await asyncio.wait_for(following, timeout=5.0)
    assert order == ["first ended", "second started"]


async def test_an_abandoned_write_that_fails_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    """Its request has gone, so nobody else sees the failure (Fable D3 on #1339)."""
    started = threading.Event()
    may_fail = threading.Event()

    def failing() -> None:
        started.set()
        may_fail.wait(timeout=5.0)
        raise RuntimeError("Catalog write-write conflict")

    abandoned = asyncio.ensure_future(dashboard._in_the_write_slot(failing))
    await asyncio.to_thread(started.wait, 5.0)
    abandoned.cancel()
    with pytest.raises(asyncio.CancelledError):
        await abandoned
    with caplog.at_level("WARNING", logger=dashboard.logger.name):
        may_fail.set()
        await asyncio.wait_for(dashboard._in_the_write_slot(lambda: None), timeout=5.0)
    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 1
    assert "RuntimeError" in warnings[0].getMessage()


class _OneWriteAtATime:
    """A slow write that counts how many run at once. It is entered first by
    the threaded write, so the on-loop write arrives while that one is still
    writing: on the loop it would block the loop's thread, and then nothing
    else could start, which would hide the overlap."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.now = 0
        self.most = 0
        self.calls: list[str] = []
        self.threaded_entered = threading.Event()

    def write(self, who: str) -> None:
        with self.lock:
            self.now += 1
            self.most = max(self.most, self.now)
            self.calls.append(who)
        if who == "threaded":
            self.threaded_entered.set()
        try:
            time.sleep(0.4)  # long enough for the on-loop write to arrive
        finally:
            with self.lock:
                self.now -= 1


async def test_an_on_loop_status_change_and_a_threaded_reopen_never_overlap(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`apply_finding_status` writes on the loop's thread; `reopen_finding`
    writes from a worker. Two `update_findings` at once give one of them a
    DuckDB catalog write-write conflict, a 500 and no audit row, so the
    on-loop write holds the same write slot (Fable D1 on #1339)."""
    app = main.create_app(settings)
    async with app.router.lifespan_context(app):
        writes = _OneWriteAtATime()

        class Queries:
            def __init__(self, catalog: Any) -> None:
                pass

            def finding(self, finding_id: str) -> dict[str, Any]:
                status = "false_positive" if finding_id == "f-reopen" else "open"
                return {
                    "finding_id": finding_id,
                    "status": status,
                    "severity": "low",
                    "capability": "sast",
                    "repo_full_name": "acme/x",
                    "rule_id": "r",
                }

        def update_findings(catalog: Any, located: Any, sql: str, *a: Any, **k: Any) -> Any:
            writes.write("threaded" if "'open'" in sql else "on the loop")
            return type("Outcome", (), {"count": 0})()  # 409: measure overlap only

        monkeypatch.setattr(dashboard, "DashboardQueries", Queries)
        monkeypatch.setattr(dashboard, "locate_findings", lambda catalog, ids: [])
        monkeypatch.setattr(dashboard, "update_findings", update_findings)
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(
            transport=transport, base_url="http://mykronos", headers=ADMIN, timeout=30
        ) as http:
            reopen = asyncio.ensure_future(
                http.post("/api/dashboard/findings/f-reopen/reopen", json={"reason": "doubt"})
            )
            assert await asyncio.to_thread(writes.threaded_entered.wait, 5.0)
            change = await http.patch(
                "/api/dashboard/findings/f-status/status",
                json={"status": "false_positive", "reason": "test fixture"},
            )
            reopened = await reopen
        assert (reopened.status_code, change.status_code) == (409, 409)
        assert writes.calls == ["threaded", "on the loop"]
        assert writes.most == 1, "an on-loop write ran while a threaded one was writing"


async def test_an_on_loop_batch_claim_and_a_threaded_claim_never_overlap(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`triage_batch` claims on the loop's thread, `claim_finding` from a
    worker; both read the holder before they write ("first write wins")."""
    app = main.create_app(settings)
    async with app.router.lifespan_context(app):
        writes = _OneWriteAtATime()

        def claim(session: Any, finding_id: str, repo: str, *, by: str) -> Any:
            writes.write("threaded" if finding_id == "f-single" else "on the loop")
            raise worklist.WorklistError("held by a test")

        monkeypatch.setattr(dashboard, "_finding_repo", lambda request, finding_id: "acme/x")
        monkeypatch.setattr(dashboard.worklist, "claim", claim)
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(
            transport=transport, base_url="http://mykronos", headers=ADMIN, timeout=30
        ) as http:
            single = asyncio.ensure_future(
                http.post("/api/dashboard/triage/f-single/claim", json={"by": "@a"})
            )
            assert await asyncio.to_thread(writes.threaded_entered.wait, 5.0)
            batch = await http.post(
                "/api/dashboard/triage/batch",
                json={"action": "claim", "finding_ids": ["f-batch"], "by": "@b"},
            )
            claimed = await single
        assert (claimed.status_code, batch.status_code) == (409, 200)
        assert batch.json()["refused"] == {"f-batch": "held by a test"}
        assert writes.calls == ["threaded", "on the loop"]
        assert writes.most == 1, "an on-loop write ran while a threaded one was writing"


def _methods(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    return {
        d.func.attr
        for d in node.decorator_list
        if isinstance(d, ast.Call)
        and isinstance(d.func, ast.Attribute)
        and isinstance(d.func.value, ast.Name)
        and d.func.value.id == "router"
    }


def _is_off_the_loop(decorator: ast.expr) -> bool:
    if isinstance(decorator, ast.Call):
        decorator = decorator.func
    return isinstance(decorator, ast.Name) and decorator.id == "off_the_loop"


def _takes_the_write_slot(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(
        isinstance(d, ast.Call)
        and _is_off_the_loop(d)
        and any(
            k.arg == "write" and isinstance(k.value, ast.Constant) and k.value.value is True
            for k in d.keywords
        )
        for d in node.decorator_list
    )


#: The threaded routes that write: every one that is not a GET. A GET route
#: is taken to read only; one that writes belongs here and under the slot.
THREADED_WRITES = {
    "claim_finding",
    "release_finding",
    "snooze_finding",
    "wake_finding",
    "link_regression_test",
    "declare_surface",
    "remove_surface",
    "declare_control",
    "confirm_control",
    "withdraw_control",
    "reopen_finding",
    "set_finding_owner",
    "reindex_inventory",
}


def test_every_threaded_write_takes_the_write_slot() -> None:
    threaded = [node for node in _routes() if isinstance(node, ast.FunctionDef)]
    writes = {node.name for node in threaded if _methods(node) - {"get"}}
    assert writes == THREADED_WRITES, "a threaded write route was added or removed: list it"
    unserialised = {
        node.name for node in threaded if node.name in writes and not _takes_the_write_slot(node)
    }
    assert unserialised == set(), (
        "These dashboard routes write from a worker thread without the write "
        "slot; use @off_the_loop(write=True) (Fable F1 on #1339)"
    )
    serialised_reads = {
        node.name for node in threaded if node.name not in writes and _takes_the_write_slot(node)
    }
    assert serialised_reads == set(), "a GET under the write slot queues behind every write"


#: The writes the slot orders: a lake mutation, and the worklist's
#: read-then-write. Called as `update_findings(...)` or `worklist.<name>(...)`.
_LAKE_WRITES = {"update_findings"}
_WORKLIST_WRITES = {"claim", "release", "snooze", "wake"}

#: The modules whose routes write findings from the dashboard's loop.
_WRITING_MODULES = (
    Path(dashboard.__file__),
    Path(dashboard.__file__).with_name("triage_clusters.py"),
)

_Function = ast.FunctionDef | ast.AsyncFunctionDef


def _is_a_write(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id in _LAKE_WRITES
    return (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "worklist"
        and func.attr in _WORKLIST_WRITES
    )


def _called_name(call: ast.Call) -> str | None:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _slot_blocks(function: _Function) -> list[ast.AsyncWith]:
    """The `async with _the_write_slot():` blocks in a function."""
    return [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.AsyncWith)
        and any(
            isinstance(item.context_expr, ast.Call)
            and _called_name(item.context_expr) == "_the_write_slot"
            for item in node.items
        )
    ]


def _calls_outside_the_slot(function: _Function) -> list[ast.Call]:
    inside = {id(n) for block in _slot_blocks(function) for n in ast.walk(block)}
    return [n for n in ast.walk(function) if isinstance(n, ast.Call) and id(n) not in inside]


def _unordered_writes(sources: list[str]) -> set[str]:
    """The routes that write, on the loop's thread or through a helper,
    outside the write slot.

    A function writes unordered if it calls a write, or a function that writes
    unordered, outside an `async with _the_write_slot():` block, unless it is
    itself a threaded write route (`@off_the_loop(write=True)`), which holds
    the slot for its whole body. The routes reached that way are named; so is
    a helper that writes unordered and that nothing here calls. A helper
    called only inside the slot is ordered by its callers.
    """
    functions: dict[str, _Function] = {}
    routes: set[str] = set()
    for source in sources:
        for node in ast.parse(source).body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions[node.name] = node
                if _methods(node):
                    routes.add(node.name)
    ordered = {name for name, f in functions.items() if _takes_the_write_slot(f)}
    outside = {name: _calls_outside_the_slot(f) for name, f in functions.items()}
    writers = {
        name
        for name, calls in outside.items()
        if name not in ordered and any(_is_a_write(call) for call in calls)
    }
    while True:
        more = {
            name
            for name, calls in outside.items()
            if name not in ordered
            and name not in writers
            and any(_called_name(call) in writers for call in calls)
        }
        if not more:
            break
        writers |= more
    called = {
        _called_name(node)
        for f in functions.values()
        for node in ast.walk(f)
        if isinstance(node, ast.Call)
    }
    return {name for name in writers if name in routes or name not in called}


def _awaits_in_the_slot(sources: list[str]) -> set[str]:
    """Functions that await while holding the write slot on the loop. An await
    there could wait on another write, which waits on this slot: a deadlock.
    And without one the block cannot be cancelled part-way through a write."""
    return {
        node.name
        for source in sources
        for node in ast.parse(source).body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(
            isinstance(inner, ast.Await)
            for block in _slot_blocks(node)
            for statement in block.body
            for inner in ast.walk(statement)
        )
    }


def _writing_sources() -> list[str]:
    return [path.read_text(encoding="utf-8") for path in _WRITING_MODULES]


def test_every_write_on_the_loop_takes_the_write_slot() -> None:
    """The routes still `async def` write on the loop's thread, where a
    threaded write can run at the same moment: they hold the same slot around
    the write (Fable D1 on #1339)."""
    assert _unordered_writes(_writing_sources()) == set(), (
        "These dashboard routes write findings or the worklist outside the write "
        "slot; wrap the write in `async with _the_write_slot():` (Fable D1 on #1339)"
    )
    assert _awaits_in_the_slot(_writing_sources()) == set(), (
        "An `async with _the_write_slot():` block awaits; keep the write inside "
        "it synchronous"
    )


_AN_ASYNC_WRITE_WITHOUT_THE_SLOT = '''
@router.post("/findings/{finding_id}/thing")
async def thing(request, finding_id):
    return await _helper(request, finding_id)

async def _helper(request, finding_id):
    update_findings(request.app.state.catalog, [], "status = ?", ["x"])

@router.post("/triage/other")
async def other(request):
    with request.app.state.db.session() as session:
        worklist.claim(session, "f", "acme/x", by="@a")

@router.post("/triage/fine")
async def fine(request):
    async with _the_write_slot():
        worklist.wake(None, "f")
        _ordered_helper(request)

def _ordered_helper(request):
    update_findings(request.app.state.catalog, [], "owner = ?", ["x"])

def _nobody_calls_this(request):
    worklist.claim(None, "f", "acme/x", by="@a")

@router.post("/triage/threaded")
@off_the_loop(write=True)
def threaded(request):
    worklist.release(None, "f")
'''

_AN_AWAIT_IN_THE_SLOT = '''
@router.post("/triage/reentrant")
async def reentrant(request):
    async with _the_write_slot():
        await set_finding_status(request)
'''


def test_the_guard_names_an_async_write_route_without_the_slot() -> None:
    assert _unordered_writes([_AN_ASYNC_WRITE_WITHOUT_THE_SLOT]) == {
        "thing",
        "other",
        "_nobody_calls_this",
    }
    assert _awaits_in_the_slot([_AN_AWAIT_IN_THE_SLOT]) == {"reentrant"}


# ---------------------------------------------------------------------------
# No route is added back on the loop
# ---------------------------------------------------------------------------

#: The routes still `async def` that touch the database or the lake, and why.
#: Each awaits GitHub, Concourse or another coroutine between its reads, so its
#: synchronous work is threaded call by call or not yet: a follow-up story
#: names them. Adding a route here needs the same reason.
KEPT_ON_THE_LOOP = {
    "pull_requests": "awaits open_pull_requests, which reads GitHub between lake reads",
    "triage_batch": "awaits _batch_disposition per finding",
    "repo_ci": "awaits _ci_status and explain_failures (GitHub, Concourse)",
    "repo_coverage": "awaits the repository read from GitHub",
    "repo_governance": "awaits governance.read (GitHub)",
    "post_deployment_briefing": "awaits _languages (GitHub); the gather is threaded",
    "sync_threat_model": "awaits tmm.sync_repo (GitHub)",
    "draft_threat_model": "awaits tmd.gather (GitHub)",
    "propose_threat_model": "awaits threat_model_pr.propose_for_repo (GitHub)",
    "finding_detail": "awaits _fix_pull_requests (GitHub)",
    "review_classification": "awaits set_finding_status, whose apply_finding_status awaits GitHub",
    "request_finding_disposition": "its write is already threaded",
    "reown_findings": "awaits the ownership lookup (GitHub)",
    "whole_finding_record": "awaits _fix_pull_requests (GitHub)",
    "repo_ssdf": "awaits _ssdf_assess (GitHub)",
    "repo_consult": "awaits _ssdf_assess (GitHub)",
    "platform_health_page": "awaits Concourse and the job self-check; its reads are threaded",
}

#: What a route body names when it reads the database or the lake.
_TOUCHES = ("_queries(", "catalog", ".session(", "app.state.db", "_resolve_repo(")


def _routes() -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    tree = ast.parse(Path(dashboard.__file__).read_text(encoding="utf-8"))
    return [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(
            isinstance(d, ast.Call)
            and isinstance(d.func, ast.Attribute)
            and isinstance(d.func.value, ast.Name)
            and d.func.value.id == "router"
            for d in node.decorator_list
        )
    ]


def test_no_dashboard_route_reads_on_the_loop() -> None:
    on_the_loop = {
        node.name
        for node in _routes()
        if isinstance(node, ast.AsyncFunctionDef)
        and any(fragment in ast.unparse(node) for fragment in _TOUCHES)
    }
    assert on_the_loop - set(KEPT_ON_THE_LOOP) == set(), (
        "These dashboard routes read the database or the lake on the event loop; "
        "make the body a plain def under @off_the_loop (TheHub #63285)"
    )
    assert set(KEPT_ON_THE_LOOP) - on_the_loop == set(), "no longer on the loop: drop it here"


def test_every_threaded_route_is_bounded() -> None:
    """A plain `def` route runs in FastAPI's own pool, unbounded by the read
    slots; `@off_the_loop` is what holds a burst to them."""
    unbounded = {
        node.name
        for node in _routes()
        if isinstance(node, ast.FunctionDef)
        and not any(_is_off_the_loop(d) for d in node.decorator_list)
    }
    assert unbounded == set()
