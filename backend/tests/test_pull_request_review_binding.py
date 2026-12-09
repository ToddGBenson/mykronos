"""The review approval is bound to one pull request, base and merge base (TheHub #62418).

GitHub keeps the `independent-review` check on a commit, so whatever reads
it - branch protection, the Dependabot autopilot, the PO's merge list, the
operator's merge script, the merge lane D-186 designs - sees only "success"
on a sha. The check now carries the pull request number, base ref and FULL
merge base the approval covers, as a JSON block in its summary, and every
consumer in this repository compares all three with the live pull request
and refuses on any mismatch.

An approval may also be carried to a new head (operator decision
2026-11-14: a review stands across a merge of the base when the change is
unchanged), but only into a request of that head's own, bound to the live
base, and only when nothing the base changed touches the pull request's
files (the 12-01 review's B3). A carry that is refused leaves the head on
the ordinary path, where it can be asked about and decided (B4).
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from sqlalchemy import select

from mykronos.approvals import pull_requests
from mykronos.approvals.policy import cached_policy
from mykronos.db.models import ApprovalRequest
from mykronos.github.client import Comparison, PullRequest, PullRequestFile
from mykronos.schemas import utcnow
from tests import test_dependabot_autopilot as autopilot
from tests.conftest import REPO
from tests.test_dependabot_autopilot import repo  # noqa: F401 - the autopilot's fixture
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
    _events,
    _open,
    _state,
)
from tests.test_pull_request_review import _agent, _checks, _decide, _poll, _request

NEW = "b" * 40  # the head after a merge of the base, or a push
M1, M2 = MAIN_BASE, "7" * 40  # the merge base before and after the base moved


@pytest.fixture(autouse=True)
def required(client, admin_auth, github) -> None:
    onboard(client, admin_auth)
    github.repos[REPO].branch_protection[MAIN] = {
        "required_status_checks": {"checks": [{"context": pull_requests.CHECK_NAME}]}
    }
    pull_requests._first_seen.clear()


def _policy(client) -> Any:
    return cached_policy(client.app.state.settings.approval_policy_path)


def _pr(github, head: str, base: str, number: int = 7) -> None:
    fake = github.repos[REPO]
    fake.pull_requests = [p for p in fake.pull_requests if p.number != number]
    fake.pull_requests.append(
        PullRequest(
            number=number, url=f"https://github.test/{REPO}/pull/{number}",
            head_branch=f"feat/{number}", title="A change", head_sha=head, base_branch=base,
        )
    )


def _files(paths: list[str], patch: str = "@@ +x") -> list[PullRequestFile]:
    return [
        PullRequestFile(filename=p, status="modified", additions=1, deletions=1, patch=patch)
        for p in paths
    ]


def _cmp(github, base: str, head: str, files: list[PullRequestFile], **kw: Any) -> None:
    github.repos[REPO].comparisons[(base, head)] = Comparison(files=files, **kw)


def _on(client, hook: str, number: int = 7) -> dict[str, Any]:
    state = client.app.state
    return asyncio.run(
        getattr(pull_requests, hook)(state.db, _policy(client), state.github_factory, REPO, number)
    )


def _binding(github, sha: str = SHA) -> dict[str, Any] | None:
    return pull_requests.read_binding(_checks(github, sha)[-1]["summary"])


def _at(client, sha: str) -> list[tuple[str, str]]:
    with client.app.state.db.session() as session:
        return [
            (r.id, r.state)
            for r in session.execute(
                select(ApprovalRequest)
                .where(ApprovalRequest.subject_ref == f"{REPO}#7@{sha}")
                .order_by(ApprovalRequest.created_at)
            ).scalars()
        ]


# -- R1: the check carries the binding, and a consumer compares it ---------------


class TestTheCheckCarriesTheBinding:
    def test_the_approval_names_pull_request_base_and_full_merge_base(
        self, client, admin_auth, github
    ) -> None:
        body = _approved(client, admin_auth, github, MAIN, M1)

        assert _binding(github) == {
            "schema": pull_requests.BINDING_SCHEMA,
            "request_id": body["id"],
            "state": "approved",
            "repo": REPO,
            "pull_request": 7,
            "head_sha": SHA,
            "base_ref": MAIN,
            "merge_base_sha": M1,
        }

    def test_each_mismatch_refuses_and_only_the_exact_binding_passes(
        self, client, admin_auth, github
    ) -> None:
        _approved(client, admin_auth, github, MAIN, M1)
        bound = _binding(github)
        live = {"repo": REPO, "number": 7, "base_ref": MAIN, "merge_base_sha": M1, "head_sha": SHA}

        assert pull_requests.binding_mismatch(bound, **live) is None
        for field, value, word in [
            ("number", 8, "pull request"),
            ("base_ref", SIDE, "base"),
            ("merge_base_sha", M2, "merge base"),
            ("merge_base_sha", M1[:12], "merge base"),
            ("head_sha", NEW, "head"),
            ("repo", "someone/else", "repository"),
        ]:
            reason = pull_requests.binding_mismatch(bound, **{**live, field: value})
            assert reason is not None and word in reason, (field, reason)
        assert pull_requests.binding_mismatch(None, **live) is not None
        assert pull_requests.binding_mismatch({**bound, "state": "superseded"}, **live)

    def test_two_pull_requests_sharing_a_head_cannot_both_pass(
        self, client, admin_auth, github
    ) -> None:
        """62711: #8 opened at #7's approved head reads #7's check."""
        _approved(client, admin_auth, github, MAIN, M1)
        _pr(github, SHA, MAIN, number=8)

        _on(client, "on_head", 8)

        latest = _checks(github)[-1]
        assert latest["conclusion"] != "success"
        assert pull_requests.binding_mismatch(
            pull_requests.read_binding(latest["summary"]),
            repo=REPO, number=8, base_ref=MAIN, merge_base_sha=M1, head_sha=SHA,
        )


class TestTheF1Sequence:
    def test_approve_on_a_side_branch_push_retarget_and_force_push_back_is_not_green(
        self, client, admin_auth, github
    ) -> None:
        """Approve X against a side branch, push Y, retarget to main while the
        delivery finds nothing live at Y, force-push X back: each step is a
        webhook delivery, and no pass runs in between."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _pr(github, NEW, SIDE)
        _on(client, "on_head")
        _pr(github, NEW, MAIN)
        _on(client, "on_retarget")
        _open(github, MAIN)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)

        _on(client, "on_head")

        assert _state(client, old["id"]) == "superseded"
        assert _checks(github)[-1]["conclusion"] != "success"


class TestTheConsumersRefuse:
    def test_the_autopilot_does_not_merge_when_the_merge_base_moved(
        self, client, repo  # noqa: F811 - the autopilot's fixture
    ) -> None:
        autopilot._pr(repo)
        autopilot._checks(repo)
        request_id = autopilot._only(autopilot._run(client, "live")).request_id
        autopilot._approve(client, request_id)
        autopilot._checks(repo, names=("independent-review",))
        files = repo.pull_request_files[11]
        repo.comparisons[("main", autopilot.SHA)] = Comparison(files=files, merge_base_sha=M2)
        merger = autopilot.FakeMerger()

        item = autopilot._only(autopilot._run(client, "live", merger))

        assert merger.calls == []
        assert "merge base" in item.reason

    def test_the_po_merge_list_is_not_ready_when_the_base_moved(
        self, client, admin_auth, github
    ) -> None:
        _approved(client, admin_auth, github, MAIN, M1)
        _diff(github, MAIN, DOCS, M2)

        rows = client.get(
            "/api/dashboard/product-owner/review-queue", headers=admin_auth
        ).json()["ready_to_merge"]

        [row] = rows
        assert row["ready"] is False
        assert row["github_state"] == "base_changed"


# -- R4 guards: an older head, a self-review and a BLOCK never set the status ---


class TestOnlyAnIndependentApprovalAtTheHeadIsGreen:
    def test_an_approval_at_an_older_head_is_not_green_at_the_new_one(
        self, client, admin_auth, github
    ) -> None:
        _open(github, MAIN)
        _diff(github, MAIN, DOCS, M1)
        body = _request(client, _agent(client, admin_auth)).json()
        _pr(github, NEW, MAIN)

        assert _decide(client, admin_auth, body).json()["state"] == "approved"

        assert [c["conclusion"] for c in _checks(github, NEW)] == []

    def test_a_self_review_never_sets_the_status(self, client, admin_auth, github) -> None:
        _open(github, MAIN)
        _diff(github, MAIN, DOCS, M1)
        agent = _agent(client, admin_auth)
        body = _request(client, agent).json()

        assert _decide(client, agent, body).status_code >= 400
        assert "success" not in [c["conclusion"] for c in _checks(github)]

    def test_a_block_never_sets_the_status(self, client, admin_auth, github) -> None:
        _open(github, MAIN)
        _diff(github, MAIN, DOCS, M1)
        body = _request(client, _agent(client, admin_auth)).json()

        assert _decide(client, admin_auth, body, "reject").json()["state"] == "rejected"
        assert [c["conclusion"] for c in _checks(github)][-1] == "failure"
        assert "success" not in [c["conclusion"] for c in _checks(github)]


# -- R2/R3: carrying an approval to a new head -----------------------------------


def _merged_base(github, *, base_touches: list[str], patch: str = "@@ +x") -> None:
    """#7 merged main into itself: X -> NEW, main's merge base M1 -> M2."""
    _pr(github, NEW, MAIN)
    _cmp(github, MAIN, NEW, _files(DOCS, patch), merge_base_sha=M2)
    _cmp(github, SHA, NEW, _files(base_touches), status="ahead")
    _cmp(github, M1, M2, _files(base_touches), status="ahead")
    _cmp(github, M1, SHA, _files(DOCS), merge_base_sha=M1, status="ahead")


class TestCarryingToANewHead:
    def test_a_clean_merge_of_the_base_carries_into_a_request_of_its_own(
        self, client, admin_auth, github
    ) -> None:
        old = _approved(client, admin_auth, github, MAIN, M1)
        _merged_base(github, base_touches=["backend/other.py"])

        _poll(client, utcnow())

        [(carried, state)] = _at(client, NEW)
        assert state == "approved"
        assert _state(client, old["id"]) == "superseded"
        assert _checks(github, NEW)[-1]["conclusion"] == "success"
        assert _binding(github, NEW) == {
            "schema": pull_requests.BINDING_SCHEMA, "request_id": carried, "state": "approved",
            "repo": REPO, "pull_request": 7, "head_sha": NEW, "base_ref": MAIN,
            "merge_base_sha": M2,
        }
        [(event, payload)] = [e for e in _events(client, carried) if e[0] == "carried_from"]
        assert payload["request_id"] == old["id"] and payload["head_sha"] == SHA
        assert (payload["base_ref"], payload["merge_base_sha"]) == (MAIN, M2)

    def test_a_retarget_after_a_carry_voids_it(self, client, admin_auth, github) -> None:
        _approved(client, admin_auth, github, MAIN, M1)
        _merged_base(github, base_touches=["backend/other.py"])
        _poll(client, utcnow())
        [(carried, _)] = _at(client, NEW)
        _pr(github, NEW, SIDE)
        _cmp(github, SIDE, NEW, _files(DOCS_AND_POLICY), merge_base_sha=SIDE_BASE)

        _on(client, "on_retarget")

        assert _state(client, carried) == "superseded"
        assert _checks(github, NEW)[-1]["conclusion"] != "success"

    def test_the_live_base_is_used_not_the_approved_one(self, client, admin_auth, github) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _merged_base(github, base_touches=["backend/other.py"])

        _poll(client, utcnow())

        assert [s for _, s in _at(client, NEW)] == []
        assert [c["conclusion"] for c in _checks(github, NEW)] == []

    def test_b3_a_base_change_to_a_file_of_the_pull_request_is_not_carried(
        self, client, admin_auth, github
    ) -> None:
        """The merge kept the pull request's copy of docs/a.md, which main also
        changed: its diff against the new merge base looks the same."""
        _approved(client, admin_auth, github, MAIN, M1)
        _merged_base(github, base_touches=["docs/a.md"])

        _poll(client, utcnow())

        assert [s for _, s in _at(client, NEW)] == []
        assert [c["conclusion"] for c in _checks(github, NEW)] == []

    def test_a_fixup_that_changes_the_diff_is_not_carried(
        self, client, admin_auth, github
    ) -> None:
        _approved(client, admin_auth, github, MAIN, M1)
        _merged_base(github, base_touches=["backend/other.py"], patch="@@ +y")

        _poll(client, utcnow())

        assert [s for _, s in _at(client, NEW)] == []

    def test_b4_a_refused_carry_is_no_dead_end(self, client, admin_auth, github) -> None:
        _approved(client, admin_auth, github, MAIN, M1)
        _merged_base(github, base_touches=["docs/a.md"])
        start = utcnow()
        _poll(client, start)

        [opened] = _poll(client, start + pull_requests.REQUEST_GRACE)
        body = client.get(f"/api/approvals/{opened}", headers=admin_auth).json()

        assert _decide(client, admin_auth, body).json()["state"] == "approved"
        assert _checks(github, NEW)[-1]["conclusion"] == "success"
        assert _binding(github, NEW)["request_id"] == opened


# -- B1 of the #1319 review: a BLOCK is never carried over ----------------------

Y = "c" * 40  # a head the pull request was at between the approved one and NEW


def _rejected_at(client, admin_auth, github, head: str) -> str:
    """#7 at `head`: an agent asks, a reviewer rejects (a BLOCK)."""
    _pr(github, head, MAIN)
    github.repos[REPO].comparisons.setdefault(
        (MAIN, head), Comparison(files=_files(DOCS), merge_base_sha=M1)
    )
    body = _request(client, _agent(client, admin_auth)).json()
    assert _decide(client, admin_auth, body, "reject").json()["state"] == "rejected"
    assert _checks(github, head)[-1]["conclusion"] == "failure"
    return str(body["id"])


class TestABlockStopsTheCarry:
    def test_a_rejected_request_at_the_new_head_stays_failed(
        self, client, admin_auth, github
    ) -> None:
        """The review's sequence: approve #7 at X; the head moves to NEW, a
        clean merge of main; a request at NEW is rejected; one pass runs."""
        _approved(client, admin_auth, github, MAIN, M1)
        _merged_base(github, base_touches=["backend/other.py"])
        _rejected_at(client, admin_auth, github, NEW)

        _poll(client, utcnow())

        assert [s for _, s in _at(client, NEW)] == ["rejected"]
        assert _checks(github, NEW)[-1]["conclusion"] == "failure"
        assert "success" not in [c["conclusion"] for c in _checks(github, NEW)]

    def test_a_rejection_at_an_older_head_after_the_approval_stops_it(
        self, client, admin_auth, github
    ) -> None:
        """X approved, then Y pushed and rejected, then NEW (X with main
        merged in) pushed before a pass saw Y."""
        _approved(client, admin_auth, github, MAIN, M1)
        _rejected_at(client, admin_auth, github, Y)
        _merged_base(github, base_touches=["backend/other.py"])

        _poll(client, utcnow())

        assert _at(client, NEW) == []
        assert [c["conclusion"] for c in _checks(github, NEW)] == []

    def test_a_head_once_rejected_is_never_carried_to(self, client, admin_auth, github) -> None:
        """NEW pushed and rejected, X force-pushed and approved, NEW pushed
        back: the rejection is older than the approval, and still stands."""
        _merged_base(github, base_touches=["backend/other.py"])
        _rejected_at(client, admin_auth, github, NEW)
        _approved(client, admin_auth, github, MAIN, M1)
        _pr(github, NEW, MAIN)

        _poll(client, utcnow())

        assert [s for _, s in _at(client, NEW)] == ["rejected"]
        assert "success" not in [c["conclusion"] for c in _checks(github, NEW)]

    def test_a_block_before_the_approval_does_not_stop_it(
        self, client, admin_auth, github
    ) -> None:
        """The ordinary path (a guard): BLOCK at Y, fixed at X and approved,
        main merged in. The approval is newer than the BLOCK, so it carries."""
        _rejected_at(client, admin_auth, github, Y)
        _approved(client, admin_auth, github, MAIN, M1)
        _merged_base(github, base_touches=["backend/other.py"])

        _poll(client, utcnow())

        assert [s for _, s in _at(client, NEW)] == ["approved"]
        assert _checks(github, NEW)[-1]["conclusion"] == "success"


# -- Nits of the #1319 review: the block survives the cut; the statement is true --


def _post(client, github, summary: str, request_id: str) -> str:
    asyncio.run(
        pull_requests._post(
            client.app.state.db, client.app.state.github_factory, request_id, REPO, SHA,
            "approved", "success", "Approved", summary,
        )
    )
    return str(_checks(github)[-1]["summary"])


class TestTheBlockIsAlwaysReadable:
    def test_a_summary_past_githubs_cut_keeps_its_binding(
        self, client, admin_auth, github
    ) -> None:
        """The client keeps the first 60,000 characters of a summary: the
        body is clipped so the block, written last, is inside them."""
        body = _approved(client, admin_auth, github, MAIN, M1)

        posted = _post(client, github, "x" * 70_000, body["id"])

        assert len(posted) <= pull_requests.SUMMARY_LIMIT == 60_000
        assert pull_requests.read_binding(posted[:60_000])["request_id"] == body["id"]

    def test_a_backtick_in_the_base_name_does_not_hide_the_block(
        self, client, admin_auth, github
    ) -> None:
        binding = pull_requests.binding_of(
            "r1", {"repo": REPO, "number": 7, "head_sha": SHA, "base_branch": "rel`1",
                   "merge_base_sha": M1}, "approved",
        )

        found = pull_requests.read_binding("body" + pull_requests.binding_block(binding))

        assert found == binding


class TestTheCarryStatement:
    def test_a_head_whose_merge_base_did_not_move_is_not_said_to_merge_the_base(
        self, client, admin_auth, github
    ) -> None:
        _approved(client, admin_auth, github, MAIN, M1)
        _pr(github, NEW, MAIN)
        _cmp(github, MAIN, NEW, _files(DOCS), merge_base_sha=M1)
        _cmp(github, SHA, NEW, [], status="ahead")
        _cmp(github, M1, SHA, _files(DOCS), merge_base_sha=M1, status="ahead")

        _poll(client, utcnow())

        [(carried, state)] = _at(client, NEW)
        assert state == "approved"
        with client.app.state.db.session() as session:
            statement = session.get(ApprovalRequest, carried).requester_statement
        assert "merges" not in statement and "did not move" in statement
        assert "still pending" in statement
