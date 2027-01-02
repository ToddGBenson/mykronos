"""The latch is "no worse", and the deploy-gate GET is read-only (TheHub #62760).

Operator decision 2026-12-03, amending D-183 (see D-185). It replaces the
2026-11-15 latch rule, under which a latched repository's No-Go candidate
shipped only when it LOWERED the score by more than the tolerance, so a deploy
that changed nothing was refused while the backlog (estate images re-scored by
the scanner) sat above No-Go. Now, while latched, a candidate is allowed when
it introduces no critical or high and its score does not exceed the running
score plus what is left of the creep tolerance; it is refused otherwise.

The second half: `GET /api/oracle/deploy-gate` used to set the latch and write
the creep ledger, so any reader (a dry-run watch, a "is it ready" check) moved
the ledger. The GET now writes nothing, and the same question asked with
`POST` (a person's admin token, as deploy.ps1 holds) does the writes.

Codes are spelled out as strings, not imported, so this file runs (and fails
on its assertions) against the code before the change.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from mykronos.db.models import OracleRatchetCreep, OracleRatchetLatch
from mykronos.lake.compaction import compact
from mykronos.oracle import deploy_gate
from mykronos.oracle.deploy_gate import TOLERANCE, judge
from tests.conftest import REPO, issue_token
from tests.test_deploy_ratchet import C1, NO_GO, C, D, _push_scan, _sast

ROUTE = "/api/oracle/deploy-gate"


@pytest.fixture(autouse=True)
def _judged_here(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(deploy_gate, "_TEST_ENFORCEABLE", frozenset({REPO}), raising=False)


def _judge(**overrides: Any) -> deploy_gate.Judgement:
    args: dict[str, Any] = {
        "candidate_found": True,
        "candidate_recommendation": "no_go",
        "baseline_problem": None,
        "evaluation_error": None,
        "candidate_score": 211.62,
        "baseline_score": 211.62,
        "blocking_ids": [],
        "latched": True,
        "no_go": NO_GO,
    }
    args.update(overrides)
    return judge(**args)


def _codes(outcome: deploy_gate.Judgement) -> list[str]:
    return [r.code for r in outcome.reasons]


class TestNoWorseWhileLatched:
    """The rule, as a pure function. The production numbers of 2026-12-03:
    running 211.62, No-Go 70, 0.17 of the 0.5 tolerance already spent."""

    def test_a_deploy_that_changes_nothing_is_allowed(self) -> None:
        outcome = _judge()
        assert outcome.allow, outcome
        assert _codes(outcome) == ["no_worse_while_latched"]
        assert "operator decision 2026-12-03" in outcome.reasons[0].message

    def test_a_rise_within_what_is_left_of_the_tolerance_is_allowed(self) -> None:
        outcome = _judge(candidate_score=211.62 + 0.3, creep=0.17)
        assert outcome.allow, outcome
        assert _codes(outcome) == ["no_worse_while_latched"]

    def test_a_lowering_is_allowed(self) -> None:
        outcome = _judge(candidate_score=200.0)
        assert outcome.allow, outcome
        assert _codes(outcome) == ["no_worse_while_latched"]

    def test_a_rise_past_the_tolerance_is_refused(self) -> None:
        outcome = _judge(candidate_score=211.62 + 0.4, creep=0.17)
        assert not outcome.allow
        assert _codes(outcome) == ["score_raised"]

    def test_a_rise_past_the_tolerance_on_its_own_is_refused(self) -> None:
        outcome = _judge(candidate_score=211.62 + TOLERANCE + 0.01)
        assert not outcome.allow
        assert _codes(outcome) == ["score_raised"]

    @pytest.mark.parametrize("candidate", [211.62, 150.0], ids=["unchanged", "lowered"])
    def test_an_introduced_critical_or_high_is_refused_whatever_the_score(
        self, candidate: float
    ) -> None:
        outcome = _judge(candidate_score=candidate, blocking_ids=["f-1"])
        assert not outcome.allow
        assert _codes(outcome) == ["introduced_blocking"]

    def test_every_applicable_refusal_is_listed_and_nothing_else(self) -> None:
        outcome = _judge(candidate_score=215.0, blocking_ids=["f-1"])
        assert _codes(outcome) == ["introduced_blocking", "score_raised"]

    def test_latched_below_no_go_reads_as_any_other_deploy(self) -> None:
        outcome = _judge(candidate_score=40.0, baseline_score=40.0)
        assert outcome.allow
        assert _codes(outcome) == ["not_raised"]


class TestNotLatchedIsUnchanged:
    @pytest.mark.parametrize(
        ("candidate", "baseline", "creep", "blocking", "allow", "codes"),
        [
            (165.2, 165.2, 0.0, [], True, ["unchanged_while_no_go"]),
            (150.0, 165.2, 0.0, [], True, ["lowered_while_no_go"]),
            (170.0, 165.2, 0.0, [], False, ["score_raised"]),
            (165.2, 165.2, 0.0, ["f"], False, ["introduced_blocking"]),
            (40.3, 40.0, 0.0, [], True, ["not_raised"]),
            (40.3, 40.0, 0.3, [], False, ["score_raised"]),
            (30.0, 40.0, 0.0, [], True, ["lowered"]),
        ],
    )
    def test_the_rule_is_what_it_was(
        self, candidate: float, baseline: float, creep: float, blocking: list[str],
        allow: bool, codes: list[str],
    ) -> None:
        outcome = _judge(
            latched=False, candidate_score=candidate, baseline_score=baseline,
            creep=creep, blocking_ids=blocking,
        )
        assert outcome.allow is allow
        assert _codes(outcome) == codes


class TestItStillFailsClosed:
    @pytest.mark.parametrize(
        "overrides",
        [
            {"candidate_score": None},
            {"baseline_score": None},
            {"candidate_score": None, "baseline_score": None, "evaluation_error": "boom"},
        ],
        ids=["no-candidate-score", "no-baseline-score", "evaluation-error"],
    )
    def test_a_missing_score_is_refused_while_latched(self, overrides: dict[str, Any]) -> None:
        outcome = _judge(**overrides)
        assert not outcome.allow
        assert _codes(outcome) == ["evaluation_failed"]

    def test_an_unreadable_latch_is_refused(
        self, client: TestClient, run_compaction: Any, viewer_auth: dict[str, str],
        oracle_auth: dict[str, str], monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _push_scan(client, run_compaction, "run-d", D, "2026-11-13T04:00:00", [])
        _push_scan(client, run_compaction, "run-c", C, "2026-11-14T04:00:00", [])
        _decide(client, oracle_auth, C)

        def unreadable(*_: Any, **__: Any) -> Any:
            raise RuntimeError("the latch store is down")

        monkeypatch.setattr(deploy_gate, "read_latch", unreadable)
        body = _ask(client, "get", viewer_auth, C, D)

        assert body["allow"] is False
        assert "evaluation_failed" in [r["code"] for r in body["reasons"]]


# -- the GET reads, the POST writes ---------------------------------------------


@pytest.fixture
def oracle_auth(client: TestClient) -> dict[str, str]:
    return {"Authorization": f"Bearer {issue_token(client, REPO, 'sast', 'oracle')}"}


def _decide(client: TestClient, oracle_auth: dict[str, str], commit: str) -> None:
    response = client.post(
        "/api/oracle/evaluate",
        json={"decision_type": "commit_gate", "commit_sha": commit},
        headers=oracle_auth,
    )
    assert response.status_code == 200, response.text
    compact(client.app.state.catalog, client.app.state.buffer)


def _ask(
    client: TestClient, method: str, auth: dict[str, str], commit: str, deployed: str
) -> dict[str, Any]:
    # A fresh question each time: the GET's few-second cache must not be what
    # makes a second call look like it wrote nothing.
    client.app.state.deploy_gate_cache = {}
    params = {"repo": REPO, "commit": commit, "deployed": deployed}
    response = client.request(method.upper(), ROUTE, params=params, headers=auth)
    assert response.status_code == 200, response.text
    return response.json()


def _state(client: TestClient) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]], int]:
    """Every row the ratchet could write: the latch, the creep ledger, and
    the recorded decisions."""
    catalog = client.app.state.catalog
    compact(catalog, client.app.state.buffer)
    with client.app.state.db.session() as session:
        latches = [
            (r.repo_full_name, r.commit_sha, r.raw_score, r.source)
            for r in session.scalars(select(OracleRatchetLatch))
        ]
        creep = [
            (r.repo_full_name, r.accepted_creep, r.confirmed_sha, r.pending_json)
            for r in session.scalars(select(OracleRatchetCreep))
        ]
    decisions = int(catalog.query("SELECT count(*) FROM risk_decisions")[0][0])
    return latches, creep, decisions


def _unlatch(client: TestClient) -> None:
    """`/evaluate` latches a repository scored below No-Go; take it off so a
    write by the deploy gate would show."""
    with client.app.state.db.session() as session:
        session.execute(delete(OracleRatchetLatch))


def _lows(client: TestClient, run_compaction: Any, oracle_auth: dict[str, str]) -> None:
    """D carries three lows, C1 four and C five: each step a rise inside the
    tolerance, two steps past it."""
    lows = [_sast(f"L{i}", "low") for i in range(5)]
    _push_scan(client, run_compaction, "run-d", D, "2026-11-13T04:00:00", lows[:3])
    _push_scan(client, run_compaction, "run-c1", C1, "2026-11-14T03:00:00", lows[:4])
    _push_scan(client, run_compaction, "run-c", C, "2026-11-14T04:00:00", lows)
    for sha in (D, C1, C):
        _decide(client, oracle_auth, sha)
    _unlatch(client)


class TestTheGetWritesNothing:
    def test_two_gets_leave_every_row_as_it_was(
        self, client, run_compaction, oracle_auth, viewer_auth
    ) -> None:
        _lows(client, run_compaction, oracle_auth)
        before = _state(client)

        first = _ask(client, "get", viewer_auth, C1, D)
        second = _ask(client, "get", viewer_auth, C1, D)

        assert first["allow"] is True, first
        assert 0 < first["score_delta"] <= TOLERANCE
        assert second["allow"] is True, second
        assert _state(client) == before
        assert before[0] == [] and before[1] == []  # no latch and no ledger, still

    def test_an_existing_ledger_row_is_read_and_left_alone(
        self, client, run_compaction, oracle_auth, viewer_auth
    ) -> None:
        _lows(client, run_compaction, oracle_auth)
        with client.app.state.db.session() as session:
            session.add(OracleRatchetCreep(
                repo_full_name=REPO, accepted_creep=0.17, confirmed_sha=D, pending_json="{}",
            ))
        before = _state(client)

        first = _ask(client, "get", viewer_auth, C1, D)
        second = _ask(client, "get", viewer_auth, C1, D)

        assert first["accepted_creep"] == pytest.approx(0.17)
        assert second["accepted_creep"] == pytest.approx(0.17)
        assert _state(client) == before

    def test_a_get_answers_what_the_post_would_settle(
        self, client, run_compaction, oracle_auth, viewer_auth, admin_auth
    ) -> None:
        """C1 shipped (the POST recorded its rise); the next question names it
        running. The GET counts the rise without confirming it; the POST
        confirms it."""
        _lows(client, run_compaction, oracle_auth)
        shipped = _ask(client, "post", admin_auth, C1, D)
        before = _state(client)

        read = _ask(client, "get", viewer_auth, C, C1)

        assert shipped["allow"] is True, shipped
        assert read["accepted_creep"] == pytest.approx(shipped["score_delta"], abs=0.01)
        assert read["allow"] is False and [r["code"] for r in read["reasons"]] == ["score_raised"]
        assert _state(client) == before

        settled = _ask(client, "post", admin_auth, C, C1)

        assert settled["allow"] is False
        assert settled["accepted_creep"] == read["accepted_creep"]
        with client.app.state.db.session() as session:
            assert session.get(OracleRatchetCreep, REPO).confirmed_sha == C1


class TestThePostWrites:
    def test_an_allowed_post_latches_and_records_the_rise(
        self, client, run_compaction, oracle_auth, admin_auth
    ) -> None:
        _lows(client, run_compaction, oracle_auth)

        body = _ask(client, "post", admin_auth, C1, D)

        assert body["allow"] is True, body
        latches, creep, _ = _state(client)
        assert [(repo, sha, source) for repo, sha, _, source in latches] == [
            (REPO, C1, "deploy_gate")
        ]
        assert len(creep) == 1
        _, accepted, confirmed, pending = creep[0]
        assert accepted == 0.0 and confirmed == D
        assert C1 in pending

    def test_the_post_and_the_get_give_the_same_verdict(
        self, client, run_compaction, oracle_auth, viewer_auth, admin_auth
    ) -> None:
        _lows(client, run_compaction, oracle_auth)

        read = _ask(client, "get", viewer_auth, C, D)
        written = _ask(client, "post", admin_auth, C, D)

        for key in ("allow", "verdict", "reasons", "candidate_score", "baseline_score",
                    "score_delta", "accepted_creep", "introduced_blocking_ids"):
            assert read[key] == written[key], key

    def test_a_viewer_may_not_write(
        self, client, run_compaction, oracle_auth, viewer_auth
    ) -> None:
        _lows(client, run_compaction, oracle_auth)
        before = _state(client)

        response = client.post(
            ROUTE, params={"repo": REPO, "commit": C1, "deployed": D}, headers=viewer_auth
        )

        assert response.status_code == 403, response.text
        assert _state(client) == before


class TestTheConfirmedCommitIsReadable:
    """[TheHub #63619] A person settles the ledger on the running commit, and
    has to see that it moved: the commit rises are measured from is in the
    answer, and it is there when the question is refused too."""

    def test_a_get_shows_it_and_a_settle_moves_it(
        self, client, run_compaction, oracle_auth, viewer_auth, admin_auth
    ) -> None:
        _lows(client, run_compaction, oracle_auth)
        assert _ask(client, "get", viewer_auth, D, D)["confirmed_sha"] is None
        _ask(client, "post", admin_auth, C1, D)

        # C1 now runs. A GET about it leaves the ledger where it was ...
        assert _ask(client, "get", viewer_auth, C1, C1)["confirmed_sha"] == D
        # ... and SETTLE (commit = deployed = running) moves it.
        settled = _ask(client, "post", admin_auth, C1, C1)

        assert settled["confirmed_sha"] == C1
        assert _ask(client, "get", viewer_auth, C1, C1)["confirmed_sha"] == C1

    def test_a_refusal_shows_it_too(
        self, client, run_compaction, oracle_auth, viewer_auth, admin_auth
    ) -> None:
        _lows(client, run_compaction, oracle_auth)
        _ask(client, "post", admin_auth, C1, D)

        body = _ask(client, "get", viewer_auth, "0" * 40, C1)

        assert "no_decision" in [r["code"] for r in body["reasons"]]
        assert body["confirmed_sha"] == D

    def test_a_settle_that_cannot_be_measured_records_nothing_and_says_so(
        self, client, run_compaction, oracle_auth, admin_auth
    ) -> None:
        """SETTLE says "recorded" by `accepted_creep`: null when nothing was."""
        _lows(client, run_compaction, oracle_auth)
        gone = "f" * 40  # confirmed once, and no scan names it any more
        with client.app.state.db.session() as session:
            session.add(OracleRatchetCreep(
                repo_full_name=REPO, accepted_creep=0.17, confirmed_sha=gone, pending_json="{}",
            ))
        before = _state(client)

        body = _ask(client, "post", admin_auth, C1, C1)

        assert [r["code"] for r in body["reasons"]] == ["evaluation_failed"]
        assert body["accepted_creep"] is None and body["confirmed_sha"] == gone
        assert _state(client) == before
