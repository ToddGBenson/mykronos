"""A rejected independent-review head is never asked about again by the platform (TheHub #63158).

`request_missing` counted a head as asked only while a request there was live
(pending or approved). A rejected request is neither, so ten minutes after a
reviewer's BLOCK the pass opened a fresh request at the very same commit,
saying "nobody asked", and the check went from failure back to in progress:
a BLOCK became a retry, and an approval of the retry turned it green with
nothing pushed (the Fable delta review of #1319, item 4).

Now a rejection of a head stands for as long as the head does. The pass never
opens a request there, and neither does any other platform path. Only a named
requester asks again, through `POST /api/approvals/pull-requests`, citing the
rejection by its record id; the platform checks the citation against its own
records and freezes who rejected and when into the new request's evidence.
A new head of the pull request is asked about as before.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from mykronos.adminauth import Principal
from mykronos.approvals import pull_requests
from mykronos.approvals.engine import ApprovalError
from mykronos.approvals.policy import cached_policy
from mykronos.db.models import ApprovalRequest
from mykronos.github.client import Comparison
from mykronos.jobs import AUTOPILOT_REQUESTER
from mykronos.schemas import utcnow
from tests.conftest import REPO
from tests.test_onboarding import onboard
from tests.test_pull_request_base_binding import (
    DOCS,
    DOCS_AND_POLICY,
    MAIN,
    MAIN_BASE,
    SHA,
    SIDE,
    SIDE_BASE,
    _approved,
    _diff,
    _open,
)
from tests.test_pull_request_review import _agent, _checks, _decide, _poll
from tests.test_pull_request_review_binding import NEW, _files, _merged_base, _pr

GRACE = pull_requests.REQUEST_GRACE
OLDER = "c" * 40  # a head #7 was at before SHA
EIGHT = "d" * 40  # #8's head


@pytest.fixture(autouse=True)
def required(client, admin_auth, github) -> None:
    onboard(client, admin_auth)
    github.repos[REPO].branch_protection[MAIN] = {
        "required_status_checks": {"checks": [{"context": pull_requests.CHECK_NAME}]}
    }
    pull_requests._first_seen.clear()
    pull_requests._last_read.clear()


def _ask(client, auth, *, number: int = 7, cites: str | None = None):
    body: dict[str, Any] = {"repo": REPO, "number": number, "statement": "Asking again."}
    if cites is not None:
        body["cites_rejection"] = cites
    return client.post("/api/approvals/pull-requests", json=body, headers=auth)


def _rejected(
    client, admin_auth, github, *, head: str = SHA, number: int = 7
) -> dict[str, Any]:
    """#`number` at `head`, merging into main: an agent asks, the operator rejects."""
    _pr(github, head, MAIN, number=number)
    github.repos[REPO].comparisons.setdefault(
        (MAIN, head), Comparison(files=_files(DOCS), merge_base_sha=MAIN_BASE)
    )
    body = _ask(client, _agent(client, admin_auth), number=number).json()
    decided = _decide(client, admin_auth, body, "reject").json()
    assert decided["state"] == "rejected", decided
    assert _checks(github, head)[-1]["conclusion"] == "failure"
    return dict(decided)


def _at(client, head: str, number: int = 7) -> list[tuple[str, str, str]]:
    """(id, state, requested_by) of every request at `REPO#number@head`, oldest first."""
    with client.app.state.db.session() as session:
        return [
            (r.id, r.state, r.requested_by)
            for r in session.execute(
                select(ApprovalRequest)
                .where(ApprovalRequest.subject_ref == f"{REPO}#{number}@{head}")
                .order_by(ApprovalRequest.created_at)
            ).scalars()
        ]


def _propose(client, requester: Principal, cites: str | None = None) -> Any:
    """`propose` as a platform job calls it, with no route in between."""
    state = client.app.state
    github = pull_requests.client_for(state.db, state.github_factory, REPO)
    assert github is not None
    # Only a citation is passed as one, so an uncited call is the one every
    # platform path makes today.
    kw: dict[str, Any] = {} if cites is None else {"cites_rejection": cites}
    return asyncio.run(
        pull_requests.propose(
            state.db,
            cached_policy(state.settings.approval_policy_path),
            github,
            requested_by=requester,
            repo=REPO,
            number=7,
            **kw,
        )
    )


def _when(value: str) -> datetime:
    return datetime.fromisoformat(value)


# -- AC1: no number of passes asks again at a rejected head ------------------------


class TestThePassNeverAsksAgain:
    @pytest.mark.parametrize("listed", [False, True], ids=["required-check", "listed-repo"])
    def test_no_pass_opens_a_request_at_the_rejected_head(
        self, client, admin_auth, github, listed: bool
    ) -> None:
        """The reported sequence: #7 at X is rejected, nothing is pushed, and
        the pass runs again and again past the grace period."""
        kw: dict[str, Any] = {}
        if listed:  # TheHub's develop: no required check, asked about by name
            github.repos[REPO].branch_protection.clear()
            kw["request_repos"] = {REPO}
        rejection = _rejected(client, admin_auth, github)
        posted = len(_checks(github, SHA))
        start = utcnow()

        for offset in (timedelta(0), GRACE, 2 * GRACE, timedelta(hours=1), timedelta(days=2)):
            assert _poll(client, start + offset, **kw) == [], offset

        assert [s for _, s, _ in _at(client, SHA)] == ["rejected"]
        assert len(_checks(github, SHA)) == posted, "nothing is posted over the rejection"
        newest = _checks(github, SHA)[-1]
        assert newest["conclusion"] == "failure"
        assert pull_requests.read_binding(newest["summary"])["request_id"] == rejection["id"]

    def test_the_review_probe_a_rejection_at_a_carried_head(
        self, client, admin_auth, github
    ) -> None:
        """P1 of the #1319 delta review: X approved, main merged in (NEW), NEW
        rejected before a pass saw it; then the passes run past the grace."""
        _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        _merged_base(github, base_touches=["backend/other.py"])
        _rejected(client, admin_auth, github, head=NEW)
        start = utcnow()

        assert _poll(client, start) == []
        assert _poll(client, start + GRACE) == []
        assert _poll(client, start + 3 * GRACE) == []

        assert [s for _, s, _ in _at(client, NEW)] == ["rejected"]
        assert [c["conclusion"] for c in _checks(github, NEW)][-1] == "failure"
        assert "success" not in [c["conclusion"] for c in _checks(github, NEW)]

    def test_the_check_says_the_head_stays_rejected_and_how_to_ask_again(
        self, client, admin_auth, github
    ) -> None:
        """What the check shows at the rejected head after the passes: the
        rejection, with its record and the way to ask again; never "nobody
        asked"."""
        rejection = _rejected(client, admin_auth, github)
        start = utcnow()
        _poll(client, start)
        _poll(client, start + GRACE)

        newest = _checks(github, SHA)[-1]
        assert newest["conclusion"] == "failure"
        assert newest["title"] == "Rejected"
        assert rejection["id"] in newest["summary"]
        assert f'"cites_rejection": "{rejection["id"]}"' in newest["summary"]
        assert "does not ask about it again" in newest["summary"]
        assert "nobody asked" not in newest["summary"]

    def test_a_void_at_a_rejected_head_is_not_replaced_by_the_platform(
        self, client, admin_auth, github
    ) -> None:
        """The other platform path that opens a request: a live request at the
        head voided for its base is replaced at once (`rebind`). At a head a
        reviewer rejected, the replacement is the named requester's to make."""
        rejection = _rejected(client, admin_auth, github)
        again = _ask(client, _agent(client, admin_auth), cites=rejection["id"]).json()
        assert _decide(client, admin_auth, again).json()["state"] == "approved"
        assert _checks(github, SHA)[-1]["conclusion"] == "success"
        _open(github, SIDE)  # retargeted: the approval covers another diff
        _diff(github, SIDE, DOCS_AND_POLICY, SIDE_BASE)
        start = utcnow()

        assert _poll(client, start) == []
        for offset in (GRACE, pull_requests.MERGE_BASE_RETRY, timedelta(days=1)):
            assert _poll(client, start + offset) == [], offset

        assert [s for _, s, _ in _at(client, SHA)] == ["rejected", "superseded"]
        newest = _checks(github, SHA)[-1]
        assert newest["conclusion"] == "failure"
        assert newest["title"] == pull_requests.BASE_CHANGED_TITLE


# -- AC2: only a named requester, citing the rejection, asks again -----------------


class TestOnlyANamedRequesterCitingTheRejection:
    def test_without_the_citation_it_is_refused(self, client, admin_auth, github) -> None:
        rejection = _rejected(client, admin_auth, github)

        response = _ask(client, _agent(client, admin_auth))

        assert response.status_code == 409, response.text
        detail = response.json()["detail"]
        assert rejection["id"] in detail and "cites_rejection" in detail
        assert rejection["decisions"][-1]["approver"] in detail
        assert [s for _, s, _ in _at(client, SHA)] == ["rejected"]

    def test_the_operator_needs_it_too(self, client, admin_auth, github) -> None:
        _rejected(client, admin_auth, github)

        assert _ask(client, admin_auth).status_code == 409

    def test_citing_it_opens_a_request_whose_evidence_names_the_rejection(
        self, client, admin_auth, github
    ) -> None:
        rejection = _rejected(client, admin_auth, github)
        agent = _agent(client, admin_auth)

        response = _ask(client, agent, cites=rejection["id"])

        assert response.status_code == 201, response.text
        again = response.json()
        assert (again["state"], again["subject_ref"]) == ("pending", f"{REPO}#7@{SHA}")
        assert again["requester_kind"] == "agent"
        evidence = client.get(f"/api/approvals/{again['id']}/evidence", headers=admin_auth)
        cited = evidence.json()["evidence"]["cites_rejection"]
        assert cited["request_id"] == rejection["id"]
        assert cited["rejected_by"] == rejection["decisions"][-1]["approver"]
        assert _when(cited["decided_at"]) == _when(rejection["decided_at"])
        # The citation is frozen into the evidence an approver decides against.
        assert evidence.json()["evidence_digest"] == again["evidence_digest"]
        newest = _checks(github, SHA)[-1]
        assert newest["conclusion"] is None
        assert rejection["id"] in newest["summary"]
        # It is decided as any other request is, and the check follows it.
        assert _decide(client, admin_auth, again).json()["state"] == "approved"
        assert _checks(github, SHA)[-1]["conclusion"] == "success"

    def test_a_rejection_of_the_cited_request_needs_that_one_cited(
        self, client, admin_auth, github
    ) -> None:
        """Asked again and rejected again: the newest rejection is the one that
        stands, and citing the first no longer asks."""
        first = _rejected(client, admin_auth, github)
        agent = _agent(client, admin_auth)
        second = _ask(client, agent, cites=first["id"]).json()
        assert _decide(client, admin_auth, second, "reject").json()["state"] == "rejected"

        refused = _ask(client, agent, cites=first["id"])

        assert refused.status_code == 409, refused.text
        assert second["id"] in refused.json()["detail"]
        assert _ask(client, agent, cites=second["id"]).status_code == 201

    def test_a_citation_of_another_pull_requests_rejection_is_refused(
        self, client, admin_auth, github
    ) -> None:
        eight = _rejected(client, admin_auth, github, head=EIGHT, number=8)
        mine = _rejected(client, admin_auth, github)

        response = _ask(client, _agent(client, admin_auth), cites=eight["id"])

        assert response.status_code == 409, response.text
        assert mine["id"] in response.json()["detail"]
        assert [s for _, s, _ in _at(client, SHA)] == ["rejected"]

    def test_a_citation_of_an_earlier_heads_rejection_is_refused(
        self, client, admin_auth, github
    ) -> None:
        older = _rejected(client, admin_auth, github, head=OLDER)
        _rejected(client, admin_auth, github)

        response = _ask(client, _agent(client, admin_auth), cites=older["id"])

        assert response.status_code == 409, response.text
        assert [s for _, s, _ in _at(client, SHA)] == ["rejected"]

    def test_a_citation_of_a_record_that_is_no_rejection_is_refused(
        self, client, admin_auth, github
    ) -> None:
        _pr(github, EIGHT, MAIN, number=8)
        github.repos[REPO].comparisons[(MAIN, EIGHT)] = Comparison(
            files=_files(DOCS), merge_base_sha=MAIN_BASE
        )
        approved = _ask(client, _agent(client, admin_auth), number=8).json()
        assert _decide(client, admin_auth, approved).json()["state"] == "approved"
        _rejected(client, admin_auth, github)
        agent = _agent(client, admin_auth)

        assert _ask(client, agent, cites=approved["id"]).status_code == 409
        assert _ask(client, agent, cites="no-such-record").status_code == 409
        assert [s for _, s, _ in _at(client, SHA)] == ["rejected"]

    def test_a_citation_at_a_head_nobody_rejected_is_refused(
        self, client, admin_auth, github
    ) -> None:
        """A citation is a claim about this head; one that is not true of it
        is refused rather than carried into the evidence."""
        eight = _rejected(client, admin_auth, github, head=EIGHT, number=8)
        _open(github, MAIN)
        _diff(github, MAIN, DOCS, MAIN_BASE)
        agent = _agent(client, admin_auth)

        refused = _ask(client, agent, cites=eight["id"])

        assert refused.status_code == 409, refused.text
        assert _ask(client, agent).status_code == 201  # guard: no citation, no rejection

    @pytest.mark.parametrize(
        "requester",
        [pull_requests.AUTO_REQUESTER, AUTOPILOT_REQUESTER],
        ids=["pull-request-requests", "dependabot-autopilot"],
    )
    @pytest.mark.parametrize("cited", [False, True], ids=["uncited", "cited"])
    def test_the_platform_never_opens_one_citation_or_not(
        self, client, admin_auth, github, requester: Principal, cited: bool
    ) -> None:
        rejection = _rejected(client, admin_auth, github)

        with pytest.raises(ApprovalError, match="does not ask again"):
            _propose(client, requester, rejection["id"] if cited else None)

        assert [s for _, s, _ in _at(client, SHA)] == ["rejected"]


# -- AC3: a new head of the same pull request is asked about as today ---------------


class TestANewHeadIsAskedAboutAsBefore:
    def _pushed(self, github) -> None:
        _pr(github, NEW, MAIN)
        github.repos[REPO].comparisons[(MAIN, NEW)] = Comparison(
            files=_files(DOCS), merge_base_sha=MAIN_BASE
        )

    def test_the_pass_asks_about_the_new_head_after_the_grace(
        self, client, admin_auth, github
    ) -> None:
        _rejected(client, admin_auth, github)
        self._pushed(github)
        start = utcnow()

        assert _poll(client, start) == []
        [opened] = _poll(client, start + GRACE)

        [(request_id, state, by)] = _at(client, NEW)
        assert (request_id, state, by) == (opened, "pending", "job:pull-request-requests")
        assert _checks(github, NEW)[-1]["conclusion"] is None
        assert [s for _, s, _ in _at(client, SHA)] == ["rejected"]

    def test_a_named_requester_asks_about_the_new_head_without_a_citation(
        self, client, admin_auth, github
    ) -> None:
        _rejected(client, admin_auth, github)
        self._pushed(github)

        response = _ask(client, _agent(client, admin_auth))

        assert response.status_code == 201, response.text
        assert response.json()["subject_ref"] == f"{REPO}#7@{NEW}"
