"""Two request routes held the event loop with lake queries (TheHub #63360).

THE DEFECT THIS PINS. After #63346 took the scheduled jobs off the loop, the
loop watchdog's dumps named two request paths:

- `POST /api/ingest/findings`, in `_inherit_moved_decisions` at
  `_ids_already_stored`'s lake query (06:17:23Z). Every scanner and TheHub's CI
  post here, so a slow ingest stalls the whole backend, /healthz included.
- `POST /api/oracle/evaluate`, in the engine's `_blast_radius` lake query
  (06:54:09Z). The risk-decision gate calls it; its ~120 s timeouts were
  probably this.

Each case drives the route through the app, with a slow fake at the place the
watchdog saw it (and at the route's other synchronous lake and database
reads), and asks /healthz from outside the loop while the fake blocks. The
harness is `test_scheduler_stalls`'s: a red run fails in about a second, a
green one does not sleep.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx2
import pytest

from mykronos import main
from mykronos.api import oracle as oracle_api
from mykronos.auth import TokenRegistry
from mykronos.config import Settings
from mykronos.dashboard import DashboardQueries
from mykronos.lake import compact
from mykronos.oracle.engine import OracleEngine
from tests.conftest import REPO, finding_payload, scan_run_payload
from tests.test_scheduler_stalls import Gate, _loop_answers_while_blocked

RUN = "63360000-0000-0000-0000-000000000001"


@pytest.fixture
async def app(settings: Settings) -> AsyncIterator[Any]:
    application = main.create_app(settings)
    async with application.router.lifespan_context(application):
        yield application


def _token(app: Any, *capabilities: str) -> dict[str, str]:
    with app.state.db.session() as session:
        registry = TokenRegistry(session)
        plaintext = registry.issue(REPO)
        for capability in capabilities:
            registry.grant(REPO, capability)
    return {"Authorization": f"Bearer {plaintext}"}


async def _post(app: Any, path: str, body: dict[str, Any], auth: dict[str, str]) -> Any:
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://mykronos") as http:
        return await http.post(path, json=body, headers=auth)


def _hold_on(catalog: Any, gate: Gate, fragment: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The lake blocks at the gate on the first query containing `fragment`."""
    real_query = catalog.query

    def query(sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
        if fragment in sql:
            gate.hold()
        return real_query(sql, params)

    monkeypatch.setattr(catalog, "query", query)


def _slow(gate: Gate, real: Any) -> Any:
    def blocked(*args: Any, **kwargs: Any) -> Any:
        gate.hold()
        return real(*args, **kwargs)

    return blocked


async def _seed(app: Any, auth: dict[str, str]) -> None:
    """One registered run with one finding in the lake, so the next batch of
    that run has a lane, a stored id and a lake to ask about both."""
    response = await _post(
        app, "/api/ingest/scan-run", scan_run_payload(scan_run_id=RUN), auth
    )
    assert response.status_code == 200, response.text
    response = await _post(
        app,
        "/api/ingest/findings",
        {"scan_run_id": RUN, "capability": "sast", "findings": [finding_payload()]},
        auth,
    )
    assert response.status_code == 200, response.text
    compact(app.state.catalog, app.state.buffer)


# ---------------------------------------------------------------------------
# POST /api/ingest/findings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "block_on",
    [
        "last_seen_scan_run_id",  # `_ids_already_stored`: the watchdog's dump
        "SELECT repo_full_name FROM scan_runs",  # `_scan_run_owner`: whose run
        "lower(severity) IN",  # `_first_sightings`: what is new to the channel
    ],
)
async def test_ingest_findings_leaves_the_loop_free(
    block_on: str, app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth = _token(app, "sast")
    await _seed(app, auth)
    gate = Gate()
    _hold_on(app.state.catalog, gate, block_on, monkeypatch)
    batch = {
        "scan_run_id": RUN,
        "capability": "sast",
        "findings": [finding_payload(), finding_payload(rule_id="CWE-78", symbol="b")],
    }
    seen: dict[str, Any] = {}

    async def ingest() -> None:
        seen["response"] = await _post(app, "/api/ingest/findings", batch, auth)

    await _loop_answers_while_blocked(app, gate, ingest())
    assert seen["response"].status_code == 200, seen["response"].text
    answer = seen["response"].json()
    assert (answer["accepted"], answer["scan_run_id"]) == (2, RUN)


# ---------------------------------------------------------------------------
# POST /api/oracle/evaluate
# ---------------------------------------------------------------------------


def _block_in_evaluate(block_on: str, gate: Gate, monkeypatch: pytest.MonkeyPatch) -> None:
    if block_on == "_blast_radius":  # the watchdog's dump
        monkeypatch.setattr(
            OracleEngine, "_blast_radius", _slow(gate, OracleEngine._blast_radius)
        )
    elif block_on == "introduced_by":  # the route's own reads, after the score
        monkeypatch.setattr(
            DashboardQueries, "introduced_by", _slow(gate, DashboardQueries.introduced_by)
        )
    elif block_on == "_repo_blocking":  # the onboarding read, before it
        monkeypatch.setattr(
            oracle_api, "_repo_blocking", _slow(gate, oracle_api._repo_blocking)
        )


@pytest.mark.parametrize("block_on", ["_blast_radius", "introduced_by", "_repo_blocking"])
async def test_oracle_evaluate_leaves_the_loop_free(
    block_on: str, app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth = _token(app, "sast", "oracle")
    await _seed(app, auth)
    gate = Gate()
    _block_in_evaluate(block_on, gate, monkeypatch)
    body = {"decision_type": "pr_gate", "commit_sha": "a91f2c7", "pr_number": 2841}
    seen: dict[str, Any] = {}

    async def evaluate() -> None:
        seen["response"] = await _post(app, "/api/oracle/evaluate", body, auth)

    # A whole evaluation reads the lake dozens of times; on a slow runner it
    # takes longer than a job's 10 s. The probe's 1 s is unchanged.
    await _loop_answers_while_blocked(app, gate, evaluate(), finish_within=60)
    assert seen["response"].status_code == 200, seen["response"].text
    assert seen["response"].json()["recommendation"]


async def test_concurrent_evaluations_all_answer(app: Any) -> None:
    """Off the loop, two gates can score at once; each still gets its own
    decision, as each did when they took turns on the loop."""
    auth = _token(app, "sast", "oracle")
    await _seed(app, auth)
    bodies = [
        {"decision_type": "pr_gate", "commit_sha": sha, "pr_number": n}
        for n, sha in ((1, "a91f2c7"), (2, "b82e3d8"))
    ]
    responses = await asyncio.gather(
        *(_post(app, "/api/oracle/evaluate", body, auth) for body in bodies)
    )
    assert [r.status_code for r in responses] == [200, 200]
    assert len({r.json()["decision_id"] for r in responses}) == 2
