"""A Risk page load stopped the backend answering /healthz (TheHub #63285).

THE DEFECT THIS PINS. #1339 took api/dashboard.py's routes off the event loop,
and the production check still failed: on 2026-12-16 three loads of /risk
were each followed by a /healthz gap of 137 to 207 s. The page
(frontend/lib/server-risk.ts, `getRiskInputs`) asks for the portfolio, the
deployments and the pending approval requests, then for each repository it
shows, together: the newest commit-gate decision and then that commit's
decision, the open critical and high findings, the overdue findings and the
risk acceptances. That is 28 requests for five repositories. The watchdog's
main-thread dumps were not in api/dashboard.py but in the routes beside it:

- `GET /api/oracle/decisions/{repo_id}`: `recent_decisions`, then
  `_repo_read_coverage` -> `_sast_tools` -> `Catalog.query` -> `refresh_views`;
- `GET /api/oracle/decisions/by-commit/{sha}`: `commit_decision` ->
  `introduced_by`, `disclosed_by`, `remediated_by` -> `_first_seen_at`;
- `GET /api/dashboard/repos/{repo_id}/risk-acceptances`: `_covered_rows`.

test_dashboard_stalls.py guards api/dashboard.py only, and only the text of a
route's own body, so a helper reading the lake from an `async def` route in
another module passed it. These guards follow the helpers, across the routers
the Risk page asks.
"""

from __future__ import annotations

import ast
import asyncio
import concurrent.futures
import dataclasses
import inspect
import re
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi.routing import APIRoute

from mykronos import main
from mykronos.api import dashboard
from mykronos.config import Settings
from mykronos.db.models import RiskAcceptance
from tests.test_dashboard_stalls import ADMIN, _onboard
from tests.test_scheduler_stalls import ANSWER_WITHIN, _healthz

# ---------------------------------------------------------------------------
# What the page asks for
# ---------------------------------------------------------------------------

#: Every route `getRiskInputs` asks for, as FastAPI names its path.
RISK_PAGE_ROUTES = (
    "/api/dashboard/portfolio",
    "/api/dashboard/deployments",
    "/api/approvals",
    "/api/oracle/decisions/{repo_id}",
    "/api/oracle/decisions/by-commit/{commit_sha}",
    "/api/dashboard/repos/{repo_id}/open-findings",
    "/api/dashboard/repos/{repo_id}/risk-acceptances",
)

SERVER_RISK = Path(__file__).resolve().parents[2] / "frontend" / "lib" / "server-risk.ts"


def test_the_route_list_is_the_pages() -> None:
    """The list above is what server-risk.ts asks for, so a route the page
    starts asking for is guarded too."""
    if not SERVER_RISK.is_file():
        pytest.skip("frontend/lib/server-risk.ts is not in this checkout")
    asked = set(re.findall(r"\"(/api/[^\"]+)\"", SERVER_RISK.read_text(encoding="utf-8")))
    assert asked == set(RISK_PAGE_ROUTES)


# ---------------------------------------------------------------------------
# (a) No route in those routers reads the lake or the database on the loop
# ---------------------------------------------------------------------------

_API = Path(dashboard.__file__).parent

#: The modules whose routes the page asks, and whose helpers they call.
_MODULES = ("dashboard", "oracle", "repo_risk_acceptances", "approvals")

#: A call whose arguments run on a worker thread rather than on the loop.
_THREADED = {"to_thread", "run_in_executor", "_in_a_read_slot", "_in_the_write_slot"}

#: A call to one of these methods reads the lake (`Catalog`).
_LAKE_METHODS = {"query", "all_files", "count", "connect_readonly", "partition_files"}

#: What builds an object whose synchronous methods read the lake, or the
#: annotation such an object arrives under.
_LAKE_FACADES = {"_service", "_queries", "DashboardQueries", "OracleService"}

_Function = ast.FunctionDef | ast.AsyncFunctionDef


@dataclasses.dataclass(frozen=True)
class Touch:
    kind: str  # "lake" or "database"
    chain: str  # "oracle.decisions_for_repo > dashboard._sast_tools: .query()"


def _called(call: ast.Call) -> str | None:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _router_methods(node: _Function) -> set[str]:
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


class Sources:
    """The modules' top-level functions, what each imports from the others,
    and what each one does on the loop's thread when it is called there."""

    def __init__(self, sources: dict[str, str]) -> None:
        self.trees = {module: ast.parse(source) for module, source in sources.items()}
        self.functions: dict[tuple[str, str], _Function] = {}
        self.imports: dict[str, dict[str, tuple[str, str]]] = {}
        for module, tree in self.trees.items():
            names: dict[str, tuple[str, str]] = {}
            for node in ast.walk(tree):  # call-time imports count: they run
                if isinstance(node, ast.ImportFrom) and node.module:
                    head, _, other = node.module.rpartition(".")
                    if head == "mykronos.api" and other in sources:
                        for alias in node.names:
                            names[alias.asname or alias.name] = (other, alias.name)
            self.imports[module] = names
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.functions[(module, node.name)] = node
        self._memo: dict[tuple[str, str], list[Touch]] = {}

    def resolve(self, module: str, name: str) -> tuple[str, str] | None:
        if (module, name) in self.functions:
            return module, name
        target = self.imports[module].get(name)
        return target if target in self.functions else None

    def touches(self, module: str, name: str) -> list[Touch]:
        """What calling this function does on the calling thread."""
        key = (module, name)
        if key not in self._memo:
            self._memo[key] = []  # a recursive call adds nothing new
            self._memo[key] = _Walk(self, module, self.functions[key]).follow()
        return self._memo[key]

    def routes(self, module: str) -> list[_Function]:
        return [
            node
            for node in self.trees[module].body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and _router_methods(node)
        ]

    def on_the_loop(self, module: str, kinds: set[str]) -> dict[str, str]:
        """The `async def` routes that do `kinds` of work on the loop, each
        with the first path that does it."""
        out: dict[str, str] = {}
        for route in self.routes(module):
            if not isinstance(route, ast.AsyncFunctionDef):
                continue
            chains = [t.chain for t in self.touches(module, route.name) if t.kind in kinds]
            if chains:
                out[route.name] = chains[0]
        return out


class _Walk:
    """One function's body, as it runs on the thread that called it.

    Followed: calls to the modules' own functions (sync or awaited), and to
    functions nested in this one. Not followed: the arguments of a threaded
    call (`asyncio.to_thread`, the dashboard's slots), and nested functions
    nobody here calls. A call into code outside these modules is judged by
    what it is: a `Catalog` method, a session, a lake-reading service's
    method, or a call handed the app's lake or database. An awaited call into
    code outside them is taken to do its own threading.
    """

    def __init__(self, sources: Sources, module: str, function: _Function, label: str = ""):
        self.sources = sources
        self.module = module
        self.function = function
        self.label = label or f"{module}.{function.name}"
        self.nested = {
            node.name: node
            for node in ast.walk(function)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not function
        }
        self.facades = self._facade_names(function)
        self.found: list[Touch] = []

    @staticmethod
    def _facade_names(function: _Function) -> set[str]:
        names = {
            a.arg
            for a in [*function.args.args, *function.args.kwonlyargs]
            if a.annotation is not None and ast.unparse(a.annotation) in _LAKE_FACADES
        }
        for node in ast.walk(function):
            if (
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Call)
                and _called(node.value) in _LAKE_FACADES
            ):
                names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        return names

    def follow(self) -> list[Touch]:
        for statement in self.function.body:
            self._visit(statement, awaited=False)
        return self.found

    def _add(self, kind: str, what: str) -> None:
        self.found.append(Touch(kind, f"{self.label}: {what}"))

    def _visit(self, node: ast.AST, *, awaited: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # runs when it is called, and is followed from the call
        if isinstance(node, ast.Await):
            self._visit(node.value, awaited=True)
            return
        if isinstance(node, ast.Call):
            if _called(node) in _THREADED:
                return  # its arguments run on a worker thread
            self._call(node, awaited=awaited)
        for child in ast.iter_child_nodes(node):
            self._visit(child, awaited=False)

    def _call(self, node: ast.Call, *, awaited: bool) -> None:
        func = node.func
        name = func.id if isinstance(func, ast.Name) else None
        if name is not None and name in self.nested:
            inner = _Walk(self.sources, self.module, self.nested[name], f"{self.label}.{name}")
            self.found += inner.follow()
            return
        target = self.sources.resolve(self.module, name) if name is not None else None
        if target is not None:
            self.found += [
                Touch(t.kind, f"{self.label} > {t.chain}") for t in self.sources.touches(*target)
            ]
            return
        if isinstance(func, ast.Attribute):
            if func.attr in _LAKE_METHODS:
                self._add("lake", f".{func.attr}()")
                return
            if func.attr == "session":
                self._add("database", ".session()")
                return
            base = func.value
            facade = (isinstance(base, ast.Call) and _called(base) in _LAKE_FACADES) or (
                isinstance(base, ast.Name) and base.id in self.facades
            )
            if facade and not awaited:
                self._add("lake", f"{ast.unparse(base)}.{func.attr}()")
                return
        if awaited or _called(node) in _LAKE_FACADES:
            return
        handed = " ".join(ast.unparse(a) for a in [*node.args, *(k.value for k in node.keywords)])
        if "app.state.catalog" in handed:
            self._add("lake", f"{ast.unparse(func)}(<the lake>)")
        elif "app.state.db" in handed:
            self._add("database", f"{ast.unparse(func)}(<the database>)")


def _sources() -> Sources:
    return Sources(
        {module: (_API / f"{module}.py").read_text(encoding="utf-8") for module in _MODULES}
    )


#: The `async def` routes in these routers still reading on the loop, and why.
#: Adding one needs the same kind of reason.
KEPT_ON_THE_LOOP = {
    "override_decision": (
        "a person's POST: one lake read, then the buffer, the audit log and the "
        "knowledge store, whose JSONL file is rewritten without a lock and is "
        "written on the loop's thread everywhere else; follow-up story"
    ),
}


def test_no_oracle_or_risk_acceptance_route_reads_on_the_loop() -> None:
    """The lake or the database, in an `async def` route of these routers,
    directly or through a helper (TheHub #63285)."""
    sources = _sources()
    on_the_loop = {
        name: chain
        for module in ("oracle", "repo_risk_acceptances")
        for name, chain in sources.on_the_loop(module, {"lake", "database"}).items()
    }
    assert set(on_the_loop) - set(KEPT_ON_THE_LOOP) == set(), (
        "These routes read the lake or the database on the event loop; make the "
        "body a plain def under @off_the_loop, or thread the read through "
        "_in_a_read_slot (TheHub #63285):\n"
        + "\n".join(
            f"  {chain}" for n, chain in sorted(on_the_loop.items()) if n not in KEPT_ON_THE_LOOP
        )
    )
    assert set(KEPT_ON_THE_LOOP) - set(on_the_loop) == set(), "no longer on the loop: drop it here"


def test_no_approvals_route_reads_the_lake_on_the_loop() -> None:
    """The approvals router reads only the operational database, and that is
    where it stays: its writes are the approvals engine's, out of this
    story's scope. Its one Risk page route is held off the loop by the route
    table below."""
    assert _sources().on_the_loop("approvals", {"lake"}) == {}


def test_every_threaded_route_in_these_routers_is_bounded() -> None:
    """A plain `def` route runs in FastAPI's own pool, unbounded by the read
    slots; `@off_the_loop` is what holds a burst to them."""
    sources = _sources()
    unbounded = {
        f"{module}.{node.name}"
        for module in ("oracle", "repo_risk_acceptances", "approvals")
        for node in sources.routes(module)
        if isinstance(node, ast.FunctionDef)
        and not any(_is_off_the_loop(d) for d in node.decorator_list)
    }
    assert unbounded == set()


def _get_routes(app: Any) -> dict[str, Any]:
    """Every GET path the app serves, mapped to its endpoint.

    Recent FastAPI keeps an included router as one entry in `app.routes` and
    flattens it through `iter_route_contexts`; older versions list every route
    directly (as test_route_authz_matrix.py walks it).
    """
    import fastapi.routing

    walk = getattr(fastapi.routing, "iter_route_contexts", None)
    routes = list(walk(app.routes)) if walk is not None else list(app.routes)
    served: dict[str, Any] = {}
    for route in routes:
        original = getattr(route, "original_route", route)
        if isinstance(original, APIRoute) and "GET" in (getattr(route, "methods", None) or ()):
            served[str(route.path)] = original.endpoint
    return served


def _is_the_slot_wrapper(endpoint: Any) -> bool:
    """Whether FastAPI's endpoint is `@off_the_loop`'s wrapper."""
    probe = dashboard._served_off_the_loop(lambda: None, write=False)
    return getattr(endpoint, "__code__", None) is probe.__code__


def test_every_route_the_risk_page_asks_for_reads_off_the_loop(settings: Settings) -> None:
    """The route table: each of the page's routes is served by a worker under
    the read slots, or is an `async def` whose lake and database work is all
    threaded."""
    app = main.create_app(settings)
    sources = _sources()
    served = _get_routes(app)
    on_the_loop: dict[str, str] = {}
    for path in RISK_PAGE_ROUTES:
        endpoint = served[path]
        if _is_the_slot_wrapper(endpoint):
            continue
        module = endpoint.__module__.rpartition(".")[2]
        assert module in _MODULES, f"{path} is served from {endpoint.__module__}: guard it"
        assert inspect.iscoroutinefunction(endpoint), f"{path} is a plain def outside the slots"
        touches = sources.touches(module, endpoint.__name__)
        if touches:
            on_the_loop[path] = touches[0].chain
    assert on_the_loop == {}, "\n".join(
        ["These Risk page routes read the lake or the database on the event loop:"]
        + [f"  {path}: {chain}" for path, chain in on_the_loop.items()]
    )


_HELPERS = '''
from mykronos.oracle.service import OracleService

def _reads(request):
    return request.app.state.catalog.query("SELECT 1")

def _opens(request):
    with request.app.state.db.session() as session:
        return session

def _decided(service: OracleService, sha):
    return service.decision_for_commit(sha)

async def _awaits_then_reads(request):
    await asyncio.sleep(0)
    return _reads(request)
'''

_ROUTES = '''
from mykronos.api.helpers import _awaits_then_reads, _decided, _opens, _reads

@router.get("/a")
async def follows_a_helper(request):
    return _reads(request)

@router.get("/b")
async def follows_an_awaited_helper(request):
    return await _awaits_then_reads(request)

@router.get("/c")
async def threads_it(request):
    return await asyncio.to_thread(_reads, request)

@router.get("/d")
async def in_a_slot(request):
    return await _in_a_read_slot(_opens, request)

@router.get("/e")
async def a_service_method(request):
    return _service(request).recent_decisions("acme/x")

@router.get("/f")
async def an_annotated_service(request):
    return _decided(_service(request), "a91f2c7")

@router.get("/g")
async def a_nested_function(request):
    def work():
        return _opens(request)
    return await asyncio.to_thread(work)

@router.get("/h")
async def a_nested_function_called_here(request):
    def work():
        return _opens(request)
    return work()

@router.get("/i")
async def hands_the_lake_over(request):
    return premise_monitor.check(request.app.state.catalog)

@router.get("/j")
async def awaits_outside_code(request):
    return await _service(request).evaluate_and_publish("acme/x")

@router.get("/k")
@off_the_loop
def threaded(request):
    return _reads(request)

def _service(request):
    return OracleService(request.app.state.catalog)
'''


def test_the_guard_follows_helpers_and_threads() -> None:
    sources = Sources({"routes": _ROUTES, "helpers": _HELPERS})
    assert sources.on_the_loop("routes", {"lake", "database"}) == {
        "follows_a_helper": "routes.follows_a_helper > helpers._reads: .query()",
        "follows_an_awaited_helper": (
            "routes.follows_an_awaited_helper > helpers._awaits_then_reads > helpers._reads: "
            ".query()"
        ),
        "a_service_method": "routes.a_service_method: _service(request).recent_decisions()",
        "an_annotated_service": (
            "routes.an_annotated_service > helpers._decided: service.decision_for_commit()"
        ),
        "a_nested_function_called_here": (
            "routes.a_nested_function_called_here.work > helpers._opens: .session()"
        ),
        "hands_the_lake_over": "routes.hands_the_lake_over: premise_monitor.check(<the lake>)",
    }


# ---------------------------------------------------------------------------
# (b) A Risk page load leaves /healthz answering
# ---------------------------------------------------------------------------

#: The repositories the page shows: 3 + 5 x 5 = 28 requests.
REPOS = 5

#: How long each lake query takes, in whatever thread asks. One commit's
#: decision is four queries, so on the loop it held /healthz for 1.2 s.
DELAY = 0.3

SHA = "a91f2c7e" * 5
_EVALUATED = datetime(2026, 12, 15, 18, 0, tzinfo=UTC)
#: `recent_decisions`' columns: the repository's newest commit-gate decision.
_HISTORY = ("d-1", "commit_gate", None, None, SHA, 12, "go", "fixture", "1.0", _EVALUATED,
            None, None, None, None)
#: `decision_for_commit`'s columns: that commit's decision.
_DECISION = ("d-1", "acme/repo-0", "commit_gate", SHA, 12, "go", "fixture", "1.0", _EVALUATED,
             None)


class SlowLake:
    """Every query takes `DELAY` and notes whether it ran on the loop's
    thread. It answers enough for the page to take its whole path: a
    commit-gate decision, so the page asks for that commit's; and files in
    the two tables whose absence would skip a read (`_sast_tools`,
    `_covered_rows`). Everything else is empty."""

    def __init__(self, loop_thread: int) -> None:
        self.loop_thread = loop_thread
        self.lock = threading.Lock()
        self.queries = 0
        self.on_the_loop: list[str] = []

    def all_files(self, table: str) -> list[Path]:
        if table in ("findings", "scan_runs"):
            return [Path(table, "dt=2026-12-15", "part-0.parquet")]
        return []

    def query(self, sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
        with self.lock:
            self.queries += 1
            if threading.get_ident() == self.loop_thread:
                self.on_the_loop.append(" ".join(sql.split())[:70])
        time.sleep(DELAY)
        if "FROM risk_decisions" in sql and "inputs_snapshot" in sql:
            return [_HISTORY]
        if "starts_with(commit_sha" in sql:
            return [_DECISION]
        return []


def _accept(app: Any, repo_ids: list[str]) -> None:
    """One live acceptance per repository, covering a finding, so the page's
    acceptance read asks the lake about it."""
    today = datetime.now(UTC).date()
    with app.state.db.session() as session:
        for n in range(len(repo_ids)):
            session.add(
                RiskAcceptance(
                    repo_full_name=f"acme/repo-{n}",
                    scope={"capability": "sast"},
                    covered_finding_ids=[f"f-{n}"],
                    deviation_type="risk_adjustment",
                    justification="Bound to loopback.",
                    residual_likelihood="low",
                    residual_impact="low",
                    residual_severity="low",
                    premises=[],
                    risk_owner="tgb",
                    requested_by="agent:test",
                    approved_by="admin",
                    status="active",
                    expires_at=today + timedelta(days=80),
                    review_by=today + timedelta(days=66),
                )
            )
        session.commit()


async def _risk_page_load(app: Any, repo_ids: list[str]) -> list[tuple[str, int]]:
    """What `getRiskInputs` asks for, in its order and with its parallelism."""
    answers: list[tuple[str, int]] = []
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://mykronos", headers=ADMIN, timeout=120
    ) as http:

        async def get(path: str, **params: Any) -> Any:
            response = await http.get(path, params=params)
            answers.append((path, response.status_code))
            return response

        async def gate(repo_id: str) -> None:
            history = await get(
                f"/api/oracle/decisions/{repo_id}", decision_type="commit_gate", limit=1
            )
            decisions = history.json().get("decisions", []) if history.status_code == 200 else []
            sha = next((d["commit_sha"] for d in decisions if d.get("commit_sha")), None)
            if sha:
                await get(f"/api/oracle/decisions/by-commit/{sha}")

        async def repo(repo_id: str) -> None:
            base = f"/api/dashboard/repos/{repo_id}"
            await asyncio.gather(
                gate(repo_id),
                get(f"{base}/open-findings", finding_status=["open"],
                    severity=["critical", "high"], limit=2000),
                get(f"{base}/open-findings", finding_status=["open"], due=["overdue"],
                    limit=2000),
                get(f"{base}/risk-acceptances"),
            )

        await get("/api/dashboard/portfolio", include_removed="false")
        await asyncio.gather(
            get("/api/dashboard/deployments"),
            get("/api/approvals", state="pending"),
            *(repo(repo_id) for repo_id in repo_ids),
        )
    return answers


def _probe(
    loop: asyncio.AbstractEventLoop, app: Any, done: threading.Event, waits: list[float]
) -> None:
    """Ask the loop for /healthz from outside it every 50 ms until the page
    has loaded, each probe timed on its own: how long each one waited for its
    answer. A probe never waits for the one before it, so a loop held for
    seconds shows as every probe sent meanwhile, not as one."""
    sent: list[concurrent.futures.Future[int]] = []
    lock = threading.Lock()

    def answered(started: float) -> Any:
        def record(_: Any) -> None:
            with lock:
                waits.append(time.monotonic() - started)

        return record

    while not done.is_set():
        future = asyncio.run_coroutine_threadsafe(_healthz(app), loop)
        future.add_done_callback(answered(time.monotonic()))
        sent.append(future)
        done.wait(0.05)
    concurrent.futures.wait(sent, timeout=120)  # the late answers, on a red run


async def test_a_risk_page_load_leaves_healthz_answering(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = main.create_app(settings)
    async with app.router.lifespan_context(app):
        repo_ids = _onboard(app, REPOS)
        _accept(app, repo_ids)
        loop = asyncio.get_running_loop()
        lake = SlowLake(threading.get_ident())
        monkeypatch.setattr(app.state.catalog, "query", lake.query)
        monkeypatch.setattr(app.state.catalog, "all_files", lake.all_files)
        assert await _healthz(app) == 200  # warm: the first request builds the stack

        done = threading.Event()
        waits: list[float] = []
        prober = threading.Thread(target=_probe, args=(loop, app, done, waits), daemon=True)
        started = time.monotonic()
        prober.start()
        try:
            answers = await asyncio.wait_for(_risk_page_load(app, repo_ids), timeout=120)
        finally:
            done.set()
            await asyncio.to_thread(prober.join, 130)
        took = time.monotonic() - started

    assert len(answers) == 3 + 5 * REPOS, answers
    assert [path for path, code in answers if code != 200] == []
    late = [w for w in waits if w > ANSWER_WITHIN]
    assert late == [] and len(waits) >= 3, (
        f"/healthz waited more than {ANSWER_WITHIN}s {len(late)} times in {len(waits)} probes, "
        f"the slowest {max(waits):.1f}s, during a {took:.1f}s Risk page load "
        f"({lake.queries} lake queries, {len(lake.on_the_loop)} on the loop's thread: "
        f"{sorted(set(lake.on_the_loop))})"
    )
    assert lake.on_the_loop == [], "a Risk page route read the lake on the loop's thread"
