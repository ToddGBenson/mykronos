"""An agent read credential may GET the agent scorecard (TheHub #63161).

`GET /api/agent/scorecard` says it is readable by any principal: it is the
record a delegation rests on (spec 34 §5, spec 36 §6), and it carries counts,
never rationales or notes. But the read-only purposes (`verifier`,
`security-champion`, `delivery`) pass the perimeter on their own only for the
GETs in `gate.AGENT_READ`, which did not list it, so the Verifier's production
check for TheHub #63129 got a 403.

The fix lists exactly that one path. Pinned here: the three purposes read it
alone and get the body an admin gets; nothing else under it opens (no other
method, no sub-path, no neighbour, no trailing newline); a query string is
judged by the route, never by the gate; and the body's keys are pinned, with
the free text the records hold (an approver's rationale, a requester's
statement, a sample reviewer's note, a disposition's reason) never in it.
"""

from __future__ import annotations

import json
import random
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from mykronos.adminauth import Principal, Role
from mykronos.agents import TOKEN_PREFIX, resolve_agent_credential
from mykronos.approvals import engine, sampling
from mykronos.approvals.engine import Subject
from mykronos.approvals.policy import cached_policy
from mykronos.auth import hash_token
from mykronos.db.models import AgentCredential, AuditLogEntry, Delegation
from mykronos.gate import TOKEN_HEADER, TOKEN_QUERY, is_agent_readable
from mykronos.main import create_app
from mykronos.schemas import utcnow
from tests.conftest import (
    ADMIN_TOKEN,
    REPO,
    finding_payload,
    issue_token,
    post_findings,
    post_scan,
)

GATE = "hub-token-value"
ROUTE = "/api/agent/scorecard"
READERS = ("verifier", "security-champion", "delivery")
OPUS = "claude-opus-5.5"
SONNET = "claude-sonnet-5"
PERSON = Principal(actor="operator", role=Role.ADMIN)

#: Free text the records hold. Each is unique, so finding one anywhere in a
#: response proves the scorecard carried it.
RATIONALE = "RATIONALE-63161: the approver's reasoning, written to approval_decisions."
STATEMENT = "STATEMENT-63161: the requester's statement, written to approval_requests."
NOTE = "NOTE-63161: the person's sample review note, written to the audit log."
REASON = "REASON-63161: the agent's disposition reason, written to the audit log."
MARKERS = (RATIONALE, STATEMENT, NOTE, REASON)

#: The response's keys at each level, pinned (spec 36 §6). A metric's `note`
#: is the platform's own explanation (why `unavailable` or `no_data`, or a
#: limit a reader must know), written in `agent_scorecard.py`; no record's
#: free text reaches it, which `test_no_record_free_text_reaches_it` checks.
TOP_KEYS = {
    "generated_at",
    "agreement_window",
    "suspend_below_agreement",
    "policy_version",
    "families",
    "instances",
    "unattributed_dispositions",
    "unknown",
}
GROUP_KEYS = {
    "family",
    "instance",
    "actor",
    "instances",
    "metrics",
    "requests_by_duty",
    "delegations",
}
METRIC_KEYS = {
    "name",
    "status",
    "source",
    "value",
    "denominator",
    "denominator_label",
    "rate",
    "breakdown",
    "note",
}
DUTY_KEYS = {"duty", "requests", "by_state", "rejected", "needs_info"}
DELEGATION_KEYS = {
    "delegation_id",
    "duty",
    "agreed",
    "reviewed",
    "window",
    "threshold",
    "below_threshold",
    "suspended_at",
    "suspended_reason",
}
UNKNOWN_KEYS = {"source", "detail"}
#: Never a key, at any depth.
FORBIDDEN_KEYS = {
    "rationale",
    "statement",
    "requester_statement",
    "reason",
    "token",
    "token_sha256",
    "evidence",
    "raw_finding_json",
}


def _operator() -> dict[str, str]:
    return {TOKEN_HEADER: GATE, "Authorization": f"Bearer {ADMIN_TOKEN}"}


def _alone(token: str) -> dict[str, str]:
    """The credential and nothing else: no perimeter token."""
    return {"Authorization": f"Bearer {token}"}


def _mint(client: TestClient, purpose: str, family: str = OPUS) -> dict[str, Any]:
    response = client.post(
        "/api/agents/credentials",
        json={"family": family, "purpose": purpose},
        headers=_operator(),
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


def _without_clock(body: dict[str, Any]) -> dict[str, Any]:
    """The body less `generated_at`, which is the time of each request."""
    return {k: v for k, v in body.items() if k != "generated_at"}


@pytest.fixture
def gated(settings: Any) -> Any:
    with TestClient(create_app(settings.model_copy(update={"gate_token": GATE}))) as client:
        yield client


@pytest.fixture
def stand_in_adapters(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tiers from the context, as test_agent_scorecard.py does: these tests are
    about who may read the record, not how a tier is computed."""

    def adapter(subject_ref: str, context: dict[str, Any]) -> Subject:
        return Subject(tier=context["tier"], evidence={"subject": subject_ref, **context})

    monkeypatch.setitem(engine._ADAPTERS, "risk_acceptance", adapter)
    monkeypatch.setitem(engine._ON_APPROVED, "risk_acceptance", lambda session, request: None)


@pytest.fixture
def estate(gated: TestClient, stand_in_adapters: None, run_compaction: Any) -> dict[str, Any]:
    """A record in every part of the scorecard, each carrying a marker.

    An author agent asks (with a statement); a platform-started reviewer
    approves under a delegation (with a rationale) and is sampled; a person
    disagrees with the sample (with a note), which suspends the delegation;
    the author dispositions a finding (with a reason).
    """
    db = gated.app.state.db
    policy = cached_policy(gated.app.state.settings.approval_policy_path)

    minted = _mint(gated, "author")
    author = resolve_agent_credential(db, minted["token"])
    assert author is not None

    reviewer_token = TOKEN_PREFIX + "platform-reviewer-63161"
    reviewer_instance = "rev-6316-1000-0000-000000000001"
    with db.session() as session:
        session.add(
            AgentCredential(
                token_sha256=hash_token(reviewer_token),
                actor=f"agent:{SONNET}:reviewer",
                family=SONNET,
                instance=reviewer_instance,
                lineage=[],
                on_behalf_of="operator",
                purpose="independent-reviewer",
                minted_by="platform",
                expires_at=utcnow() + timedelta(hours=1),
                platform_started=True,
            )
        )
        delegation = Delegation(
            granted_by="operator",
            grant_request_id="test",
            duty="risk_acceptance",
            tiers=["medium"],
            approver_families=[SONNET],
            sampling=1.0,
            expires_at=utcnow() + timedelta(days=1),
        )
        session.add(delegation)
    reviewer = resolve_agent_credential(db, reviewer_token)
    assert reviewer is not None

    asked = engine.create_request(
        db,
        policy,
        duty="risk_acceptance",
        subject_ref="acc-63161",
        requested_by=author,
        statement=STATEMENT,
        context={"tier": "medium"},
    )
    decided = engine.decide(
        db,
        policy,
        request_id=asked.id,
        approver=reviewer,
        verdict="approve",
        rationale=RATIONALE,
        evidence_digest=asked.evidence_digest,
        rng=random.Random(0),
    )
    assert decided.sampled
    outcome = sampling.record_sample_verdict(
        db, policy, decision_id=decided.decision_id, reviewer=PERSON, verdict="disagree", note=NOTE
    )
    assert outcome["delegation_suspended"]

    ingest = _alone(issue_token(gated, REPO, "sast"))
    assert post_scan(gated, ingest).status_code == 200
    found = post_findings(gated, ingest, [finding_payload(rule_id="R63161", severity="info")])
    assert found.status_code == 200, found.text
    run_compaction()
    [(finding_id,)] = gated.app.state.catalog.query(
        "SELECT finding_id FROM findings WHERE rule_id = ?", ["R63161"]
    )
    disposed = gated.patch(
        f"/api/dashboard/findings/{finding_id}/status",
        json={"status": "false_positive", "reason": REASON},
        headers={TOKEN_HEADER: GATE, **_alone(minted["token"])},
    )
    assert disposed.status_code == 200, disposed.text
    run_compaction()

    return {"author": minted, "reviewer_instance": reviewer_instance}


def _admin_card(client: TestClient, params: dict[str, str] | None = None) -> dict[str, Any]:
    response = client.get(ROUTE, params=params, headers=_operator())
    assert response.status_code == 200, response.text
    return dict(response.json())


# -- AC1: the read purposes read it alone, and get what an admin gets ----------------


class TestAReadCredentialReadsTheScorecard:
    @pytest.mark.parametrize("purpose", READERS)
    def test_alone_it_gets_the_admins_body(
        self, gated: TestClient, estate: dict[str, Any], purpose: str
    ) -> None:
        token = _mint(gated, purpose)["token"]

        response = gated.get(ROUTE, headers=_alone(token))

        assert response.status_code == 200, response.text
        body = response.json()
        admin = _admin_card(gated)
        assert _without_clock(body) == _without_clock(admin)
        # Not an empty record that would compare equal to anything.
        instances = {g["instance"] for g in body["instances"]}
        assert instances == {estate["author"]["instance"], estate["reviewer_instance"]}
        assert {g["family"] for g in body["families"]} == {OPUS, SONNET}
        assert body["unknown"] == []

    @pytest.mark.parametrize("purpose", READERS)
    def test_its_filters_answer_as_they_do_for_an_admin(
        self, gated: TestClient, estate: dict[str, Any], purpose: str
    ) -> None:
        token = _mint(gated, purpose)["token"]

        for params in ({"family": SONNET}, {"instance": estate["author"]["instance"]}):
            response = gated.get(ROUTE, params=params, headers=_alone(token))

            assert response.status_code == 200, response.text
            assert _without_clock(response.json()) == _without_clock(_admin_card(gated, params))

    @pytest.mark.parametrize("purpose", READERS)
    def test_the_read_is_audited_under_the_credential(
        self, gated: TestClient, purpose: str
    ) -> None:
        minted = _mint(gated, purpose)

        assert gated.get(ROUTE, headers=_alone(minted["token"])).status_code == 200

        with gated.app.state.db.session() as session:
            entries = list(
                session.execute(
                    select(AuditLogEntry).where(AuditLogEntry.action == "perimeter.agent_read")
                ).scalars()
            )
            session.expunge_all()
        [entry] = [e for e in entries if e.actor == minted["actor"]]
        assert entry.detail["purpose"] == purpose
        assert (entry.detail["method"], entry.detail["path"]) == ("GET", ROUTE)

    @pytest.mark.parametrize("purpose", READERS)
    def test_served_as_a_viewer(self, gated: TestClient, purpose: str) -> None:
        """The same read as for every AGENT_READ path: a viewer's, whatever
        the purpose could do beside the perimeter token."""
        token = _mint(gated, purpose)["token"]

        me = gated.get("/api/agents/whoami", headers=_alone(token)).json()

        assert (me["kind"], me["role"]) == ("agent", "viewer")


# -- AC2: exactly that one path, GET only -------------------------------------------


#: Under, beside and around the route. None is in `AGENT_READ`.
NEIGHBOURS = [
    "/api/agent/scorecard/",
    "/api/agent/scorecard/x",
    "/api/agent/scorecard/x/y",
    "/api/agent/scorecards",
    "/api/agent/scorecardx",
    "/api/agent/scorecard.json",
    "/api/agent/scorecard%0a",
    "/api/agent/scorecard%0A",
    "/api/agent/scorecard%2f..%2fwork",
    "/api/agent/scorecard/../work",
    "/api/agent//scorecard",
    "/api/agent/scorecard;x=1",
    "/api/agent/work",
    "/api/agent/playbooks",
    "/api/agent/playbooks/lane_stalled",
    "/api/agent",
    "/api/agent/",
    "/api/agents/scorecard",
    "/API/agent/scorecard",
    "/api/Agent/scorecard",
]


class TestNothingElseOpens:
    def test_the_pattern(self) -> None:
        assert is_agent_readable("GET", ROUTE)
        for method in ("HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "get", "Get"):
            assert not is_agent_readable(method, ROUTE), method
        for path in (
            "/api/agent/scorecard/",
            "/api/agent/scorecard/x",
            "/api/agent/scorecards",
            "/api/agent/scorecard\n",
            "//api/agent/scorecard",
            "/api/agent//scorecard",
            "/api/agent/scorecard;x=1",
            "/api/agent/scorecard/../work",
            "/api/agent/work",
            "/api/agent/playbooks",
            "/api/agent/playbooks/x",
            "/api/agent",
            "/api/agents/scorecard",
        ):
            assert not is_agent_readable("GET", path), path

    @pytest.mark.parametrize("purpose", READERS)
    @pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "HEAD"])
    def test_any_other_method_is_a_403(
        self, gated: TestClient, purpose: str, method: str
    ) -> None:
        token = _mint(gated, purpose)["token"]

        response = gated.request(method, ROUTE, headers=_alone(token), json={})

        assert response.status_code == 403, response.text

    @pytest.mark.parametrize("purpose", READERS)
    def test_options_reaches_no_handler(self, gated: TestClient, purpose: str) -> None:
        """OPTIONS is let through the perimeter for every caller, with or
        without a credential (gate.py, unchanged here), and no route serves
        it: the router's 405. A verifier is refused it before routing."""
        token = _mint(gated, purpose)["token"]

        response = gated.options(ROUTE, headers=_alone(token))

        assert response.status_code == (403 if purpose == "verifier" else 405), response.text

    @pytest.mark.parametrize("purpose", READERS)
    @pytest.mark.parametrize("path", NEIGHBOURS)
    def test_a_neighbour_is_a_403(self, gated: TestClient, purpose: str, path: str) -> None:
        token = _mint(gated, purpose)["token"]

        response = gated.get(path, headers=_alone(token))

        assert response.status_code == 403, f"{path} -> {response.status_code}: {response.text}"


class TestAQueryIsTheRoutes:
    """The gate judges the path the router matches; a query string is not part
    of it, and this route reads only `family` and `instance` from one."""

    @pytest.mark.parametrize(
        "query",
        [
            "family=claude-opus-5.5",
            "instance=x",
            "family=a&instance=b",
            "unknown=1",
            "family=../work",
            "family=%0a",
        ],
    )
    def test_a_query_still_reads_the_scorecard(self, gated: TestClient, query: str) -> None:
        token = _mint(gated, "verifier")["token"]

        response = gated.get(f"{ROUTE}?{query}", headers=_alone(token))

        assert response.status_code == 200, response.text
        assert set(response.json()) == TOP_KEYS

    @pytest.mark.parametrize("purpose", READERS)
    def test_a_perimeter_token_in_the_query_ends_the_agent_read(
        self, gated: TestClient, purpose: str
    ) -> None:
        """A request that presents any perimeter token, in any carrier, is
        judged on that token alone: a wrong one is a 401."""
        token = _mint(gated, purpose)["token"]

        response = gated.get(f"{ROUTE}?{TOKEN_QUERY}=not-it", headers=_alone(token))

        assert response.status_code == 401, response.text


# -- AC2: the body's keys, and no record's free text ----------------------------------


def _keys(value: Any) -> set[str]:
    """Every key at any depth."""
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in _keys(v)}
    if isinstance(value, list):
        return {k for v in value for k in _keys(v)}
    return set()


class TestTheBodyIsCountsNotText:
    def test_its_keys_are_pinned(self, gated: TestClient, estate: dict[str, Any]) -> None:
        token = _mint(gated, "verifier")["token"]

        response = gated.get(ROUTE, headers=_alone(token))

        assert response.status_code == 200, response.text
        body = response.json()
        assert set(body) == TOP_KEYS
        groups = [*body["families"], *body["instances"]]
        assert groups
        for group in groups:
            assert set(group) == GROUP_KEYS
            assert group["metrics"]
            for metric in group["metrics"]:
                assert set(metric) == METRIC_KEYS
            for duty in group["requests_by_duty"]:
                assert set(duty) == DUTY_KEYS
                assert set(duty["rejected"]) == set(duty["needs_info"]) == METRIC_KEYS
            for delegation in group["delegations"]:
                assert set(delegation) == DELEGATION_KEYS
        # Each optional part was exercised, so its pin is not vacuous.
        assert any(g["requests_by_duty"] for g in groups)
        assert any(g["delegations"] for g in groups)
        for unknown in body["unknown"]:
            assert set(unknown) == UNKNOWN_KEYS
        assert not _keys(body) & FORBIDDEN_KEYS

    def test_the_unknown_entry_shape_is_pinned(self) -> None:
        """`unknown` is empty on a healthy estate, so its shape is pinned on
        the model the route answers with."""
        from mykronos.api.agent import WorkUnknownOut

        assert set(WorkUnknownOut.model_fields) == UNKNOWN_KEYS

    @pytest.mark.parametrize("purpose", READERS)
    def test_a_failed_source_is_named_by_its_kind_not_its_text(
        self, gated: TestClient, purpose: str
    ) -> None:
        """A source the scorecard could not read is listed in `unknown`, and
        its `detail` names the failure's kind and nothing else: the text of a
        database error carries SQL, a table name, a connection target or a
        file path (`daily_briefing._error`'s rule). One source is made to
        fail the way a missing table does, and the credential reads alone."""
        token = _mint(gated, purpose)["token"]
        with gated.app.state.db.engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE triage_state RENAME TO renamed_63161")

        response = gated.get(ROUTE, headers=_alone(token))

        assert response.status_code == 200, response.text
        [failed] = [u for u in response.json()["unknown"] if u["source"] == "triage_state"]
        assert "OperationalError" in failed["detail"]
        # Nothing of the exception's text: no query, table, driver or path.
        for fragment in (
            "SELECT",
            "SQL",
            "no such table",
            "renamed_63161",
            "triage_state",
            "sqlite",
            ".db",
            "Traceback",
            "\\",
            "/",
        ):
            assert fragment not in failed["detail"], fragment
        for fragment in ("SELECT", "[SQL", "no such table", "renamed_63161", "Traceback"):
            assert fragment not in response.text, fragment

    @pytest.mark.parametrize("purpose", READERS)
    def test_no_record_free_text_reaches_it(
        self, gated: TestClient, estate: dict[str, Any], purpose: str
    ) -> None:
        token = _mint(gated, purpose)["token"]

        response = gated.get(ROUTE, headers=_alone(token))

        assert response.status_code == 200, response.text
        text = response.text
        for marker in MARKERS:
            assert marker.split(":")[0] not in text, marker
        assert TOKEN_PREFIX not in text
        # The suspension the person's disagreement caused is the platform's
        # own sentence, not the person's note.
        body = json.loads(text)
        [suspended] = [
            d["suspended_reason"]
            for g in body["instances"]
            for d in g["delegations"]
            if d["suspended_at"] is not None
        ]
        assert suspended.startswith("sampled agreement ")
