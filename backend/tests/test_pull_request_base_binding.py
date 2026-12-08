"""A pull request approval is bound to its base as well as its head (TheHub #62675).

The `independent-review` check is posted on the head commit, and GitHub reads
it against whatever base the pull request names now. An approval of the diff
against one base must not pass a different diff. A retarget, or a base that
moves so that the merge base changes, voids the approval, and the platform
asks again with the tier recomputed on the new diff. A base that only moves
forward leaves the merge base, and so the diff, as it was: the approval
carries, and the carry is recorded on its chain.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime, timedelta
from itertools import pairwise
from typing import Any

import pytest
from sqlalchemy import select

from mykronos.approvals import pull_requests
from mykronos.approvals.engine import canonical_digest
from mykronos.approvals.policy import cached_policy
from mykronos.db.models import ApprovalEvent, ApprovalRequest, ApprovalStamp, AuditLogEntry
from mykronos.github.client import (
    Comparison,
    GitHubError,
    OpenPullRequests,
    PullRequest,
    PullRequestFile,
    RestGitHubClient,
)
from mykronos.schemas import utcnow
from tests.conftest import REPO
from tests.test_onboarding import onboard
from tests.test_pull_request_review import _agent, _checks, _decide, _poll, _request

SHA = "a" * 40
SIDE, MAIN = "feat/stack", "main"
SIDE_BASE, MAIN_BASE, MOVED_BASE = "1" * 40, "2" * 40, "3" * 40
TIP, NEXT_TIP, LATER_TIP = "4" * 40, "5" * 40, "6" * 40
DOCS = ["docs/a.md"]
#: What the head changes against main when the side branch carried a policy edit.
DOCS_AND_POLICY = ["docs/a.md", "approval-policy-v1.yaml"]


@pytest.fixture(autouse=True)
def required(client, admin_auth, github) -> None:
    onboard(client, admin_auth)
    github.repos[REPO].branch_protection[MAIN] = {
        "required_status_checks": {"checks": [{"context": pull_requests.CHECK_NAME}]}
    }
    pull_requests._first_seen.clear()
    pull_requests._last_read.clear()


def _open(github, base: str, *, draft: bool = False) -> None:
    """The pull request at `SHA`, merging into `base` (a retarget keeps the head)."""
    repo = github.repos[REPO]
    repo.pull_requests = [p for p in repo.pull_requests if p.number != 7]
    repo.pull_requests.append(
        PullRequest(
            number=7,
            url=f"https://github.test/{REPO}/pull/7",
            head_branch="feat/x",
            title="A change",
            head_sha=SHA,
            base_branch=base,
            draft=draft,
        )
    )


def _diff(github, base: str, paths: list[str], merge_base: str) -> None:
    """What GitHub's `base...SHA` answers: the files since `merge_base`."""
    github.repos[REPO].comparisons[(base, SHA)] = Comparison(
        files=[
            PullRequestFile(filename=p, status="modified", additions=1, deletions=1, patch="@@ +x")
            for p in paths
        ],
        merge_base_sha=merge_base,
    )


def _approved(client, admin_auth, github, base: str, merge_base: str) -> dict[str, Any]:
    _open(github, base)
    _diff(github, base, DOCS, merge_base)
    body = _request(client, _agent(client, admin_auth)).json()
    assert body["tier"] == "routine", body
    assert _decide(client, admin_auth, body).json()["state"] == "approved"
    assert _checks(github)[-1]["conclusion"] == "success"
    return body


def _state(client, request_id: str) -> str:
    with client.app.state.db.session() as session:
        return session.get(ApprovalRequest, request_id).state


def _events(client, request_id: str) -> list[tuple[str, dict[str, Any]]]:
    with client.app.state.db.session() as session:
        return [
            (e, p)
            for e, p in session.execute(
                select(ApprovalEvent.event, ApprovalEvent.payload)
                .where(ApprovalEvent.request_id == request_id)
                .order_by(ApprovalEvent.seq)
            ).all()
        ]


def _pending(client, admin_auth) -> list[dict[str, Any]]:
    listed = client.get("/api/approvals?state=pending", headers=admin_auth).json()
    return [r for r in listed if r["duty"] == pull_requests.DUTY]


def _publish_due(client) -> int:
    """One run of the `pull-request-stamps` job's publish step."""
    policy = cached_policy(client.app.state.settings.approval_policy_path)
    return asyncio.run(
        pull_requests.publish_due(client.app.state.db, policy, client.app.state.github_factory)
    )


def _audit(client, request_id: str) -> list[tuple[str, dict[str, Any]]]:
    with client.app.state.db.session() as session:
        return [
            (a, d)
            for a, d in session.execute(
                select(AuditLogEntry.action, AuditLogEntry.detail)
                .where(AuditLogEntry.entity_id == request_id)
                .order_by(AuditLogEntry.created_at)
            ).all()
        ]


def _requests_at_head(client) -> list[str]:
    with client.app.state.db.session() as session:
        return list(
            session.execute(
                select(ApprovalRequest.id).where(
                    ApprovalRequest.subject_ref == f"{REPO}#7@{SHA}"
                )
            ).scalars()
        )


def _fails_once(monkeypatch, owner: Any, name: str, exc: Exception) -> list[int]:
    """`owner.name` raises `exc` on its first call, then behaves as before."""
    real = getattr(owner, name)
    calls: list[int] = []

    async def once(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) == 1:
            raise exc
        return await real(*args, **kwargs)

    monkeypatch.setattr(owner, name, once)
    return calls


class TestARetargetVoidsTheApproval:
    def test_the_check_leaves_success_and_a_request_opens_at_the_new_tier(
        self, client, admin_auth, github
    ) -> None:
        """AC1 and AC3: docs-only against a side branch that carries a policy
        edit, then retargeted onto main, where the diff now holds that edit."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)

        _open(github, MAIN)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        opened = _poll(client, utcnow())

        assert len(opened) == 1, "a new approval request opens in the same pass"
        assert _state(client, old["id"]) == "superseded"
        [pending] = _pending(client, admin_auth)
        assert pending["id"] == opened[0]
        assert pending["subject_ref"] == f"{REPO}#7@{SHA}"
        assert pending["tier"] == "governance", "the tier is recomputed on the new diff"
        latest = _checks(github)[-1]
        assert latest["conclusion"] is None, "independent-review is back in progress"
        assert "(governance)" in latest["title"]
        moved, superseded = _events(client, old["id"])[-2:]
        assert moved == (
            "base_moved",
            {
                "carried": False,
                "reason": "retargeted",
                "base_branch": MAIN,
                "previous_base_branch": SIDE,
                "previous_merge_base_sha": SIDE_BASE,
            },
        )
        assert superseded == ("superseded", {"head_sha": SHA, "reason": "base_changed"})
        evidence = client.get(f"/api/approvals/{opened[0]}/evidence", headers=admin_auth).json()
        assert evidence["evidence"]["base_branch"] == MAIN
        assert evidence["evidence"]["merge_base_sha"] == MAIN_BASE

    def test_a_pending_request_is_voided_too(self, client, admin_auth, github) -> None:
        """Approving it after the retarget would approve the old diff."""
        _open(github, SIDE)
        _diff(github, SIDE, DOCS, SIDE_BASE)
        old = _request(client, _agent(client, admin_auth)).json()

        _open(github, MAIN)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        opened = _poll(client, utcnow())

        assert len(opened) == 1
        assert _state(client, old["id"]) == "superseded"
        assert [(r["id"], r["tier"]) for r in _pending(client, admin_auth)] == [
            (opened[0], "governance")
        ]

    def test_a_draft_is_not_asked_about_but_its_check_fails(
        self, client, admin_auth, github
    ) -> None:
        """No new request for a draft, as for any draft; the check still may
        not stay green on an approval that no longer covers the diff."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)

        _open(github, MAIN, draft=True)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        opened = _poll(client, utcnow())

        assert opened == []
        assert _state(client, old["id"]) == "superseded"
        assert _pending(client, admin_auth) == []
        latest = _checks(github)[-1]
        assert latest["conclusion"] == "failure"
        assert "base changed" in latest["title"]
        assert f"`{SIDE}`" in latest["summary"] and f"`{MAIN}`" in latest["summary"]

    def test_asking_again_by_hand_is_not_refused(self, client, admin_auth, github) -> None:
        """`POST /api/approvals/pull-requests` holds the same rule as the job:
        it voids the stale approval rather than answering "already approved"."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)

        _open(github, MAIN)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        again = _request(client, _agent(client, admin_auth))

        assert again.status_code == 201, again.text
        assert again.json()["tier"] == "governance"
        assert _state(client, old["id"]) == "superseded"
        assert _checks(github)[-1]["conclusion"] is None


class TestABaseThatMoves:
    def test_the_approval_carries_when_the_merge_base_is_unchanged(
        self, client, admin_auth, github
    ) -> None:
        """AC2: main moves on, the pull request does not; the diff against
        the merge base is the same diff, so the approval stands, recorded."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        assert _poll(client, utcnow()) == []
        assert _events(client, old["id"])[-1][0] == "approved", "nothing moved yet"
        posted = len(_checks(github))

        github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
        assert _poll(client, utcnow()) == []

        assert _state(client, old["id"]) == "approved"
        assert _events(client, old["id"])[-1] == (
            "base_moved",
            {
                "carried": True,
                "reason": "merge_base_unchanged",
                "base_branch": MAIN,
                "base_sha": NEXT_TIP,
                "previous_base_sha": TIP,
                "merge_base_sha": MAIN_BASE,
            },
        )
        assert len(_checks(github)) == posted, "a carried approval posts nothing"
        assert _checks(github)[-1]["conclusion"] == "success"
        # Recorded once per move, not once per pass.
        assert _poll(client, utcnow()) == []
        assert len([e for e, _ in _events(client, old["id"]) if e == "base_moved"]) == 1

    def test_the_approval_does_not_carry_when_the_merge_base_moves(
        self, client, admin_auth, github
    ) -> None:
        """AC2: the base took in commits the head has, so the diff the pull
        request would merge is no longer the one approved."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)

        github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
        _diff(github, MAIN, DOCS_AND_POLICY, MOVED_BASE)
        opened = _poll(client, utcnow())

        assert len(opened) == 1
        assert _state(client, old["id"]) == "superseded"
        assert _events(client, old["id"])[-2] == (
            "base_moved",
            {
                "carried": False,
                "reason": "merge_base_moved",
                "base_branch": MAIN,
                "base_sha": NEXT_TIP,
                "previous_base_sha": TIP,
                "merge_base_sha": MOVED_BASE,
                "previous_merge_base_sha": MAIN_BASE,
            },
        )
        assert [r["tier"] for r in _pending(client, admin_auth)] == ["governance"]
        assert _checks(github)[-1]["conclusion"] is None

    def test_github_not_answering_voids_nothing(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """A question nobody answered is not a change: retried next pass."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}

        async def down(*args: Any, **kwargs: Any) -> Comparison:
            raise GitHubError("compare -> 502", status=502)

        monkeypatch.setattr(github, "compare", down)

        assert _poll(client, utcnow()) == []
        assert _state(client, old["id"]) == "approved"
        assert _events(client, old["id"])[-1][0] == "approved"


class TestApprovalsGrantedBeforeTheDeploy:
    """Evidence frozen before this change has no `base_sha`; evidence frozen
    before D-152 has no merge base either."""

    def _strip(self, client, request_id: str, *keys: str) -> None:
        with client.app.state.db.session() as session:
            row = session.get(ApprovalRequest, request_id)
            evidence = {k: v for k, v in row.evidence.items() if k not in keys}
            row.evidence = evidence
            row.evidence_digest = canonical_digest(evidence)

    def test_one_with_a_merge_base_carries_once_and_is_not_voided(
        self, client, admin_auth, github
    ) -> None:
        github.repos[REPO].branch_heads = {MAIN: TIP}
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        self._strip(client, old["id"], "base_sha")

        assert _poll(client, utcnow()) == []
        assert _poll(client, utcnow()) == []

        assert _state(client, old["id"]) == "approved"
        moved = [p for e, p in _events(client, old["id"]) if e == "base_moved"]
        assert moved == [
            {
                "carried": True,
                "reason": "merge_base_unchanged",
                "base_branch": MAIN,
                "base_sha": TIP,
                "previous_base_sha": "",
                "merge_base_sha": MAIN_BASE,
            }
        ]
        assert _checks(github)[-1]["conclusion"] == "success"

    def test_one_with_no_merge_base_is_asked_again(self, client, admin_auth, github) -> None:
        """Nothing says which diff it approved, so it fails closed."""
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        self._strip(client, old["id"], "base_sha", "merge_base_sha")

        opened = _poll(client, utcnow())

        assert len(opened) == 1
        assert _state(client, old["id"]) == "superseded"
        assert _events(client, old["id"])[-2][1]["reason"] == "unbound"
        assert _checks(github)[-1]["conclusion"] is None


class TestAVoidThatSettles:
    """TheHub #62713: a base void reaches GitHub even when its first post
    fails, a voided head is asked about without the grace period, and a
    comparison with no merge base settles instead of re-voiding every pass."""

    def test_an_unheard_base_void_is_retried(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """AC1 and AC5: the failure post errors once; the job re-posts it, so
        the check does not stay at the old success."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN, draft=True)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        _fails_once(
            monkeypatch, github, "create_check_run", GitHubError("check-runs -> 502", status=502)
        )

        assert _poll(client, utcnow()) == []
        assert _state(client, old["id"]) == "superseded"
        assert _checks(github)[-1]["conclusion"] == "success", "GitHub did not hear the void"

        _publish_due(client)

        latest = _checks(github)[-1]
        assert latest["conclusion"] == "failure"
        assert "base changed" in latest["title"]
        posted = len(_checks(github))
        _publish_due(client)
        assert len(_checks(github)) == posted, "re-posted until it lands, then not again"
        stamps = [a for a, _ in _audit(client, old["id"]) if a.startswith("approval.stamp")]
        assert stamps[-2:] == ["approval.stamp_failed", "approval.stamped"]

    def test_a_base_voided_head_skips_the_grace(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """AC2: no request could be opened in place of the voided one; the
        next pass opens it at once rather than waiting out REQUEST_GRACE."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        _fails_once(
            monkeypatch, pull_requests, "propose", GitHubError("pulls -> 502", status=502)
        )
        now = utcnow()

        assert _poll(client, now) == []
        assert _state(client, old["id"]) == "superseded"
        assert _checks(github)[-1]["conclusion"] == "failure"

        opened = _poll(client, now + timedelta(minutes=1))

        assert len(opened) == 1, "asked again on the next pass, inside the grace period"
        assert [(r["id"], r["tier"]) for r in _pending(client, admin_auth)] == [
            (opened[0], "governance")
        ]
        assert _checks(github)[-1]["conclusion"] is None

    def test_no_merge_base_settles(self, client, admin_auth, github) -> None:
        """AC3: GitHub names no merge base for three passes. One void, one
        failure check saying so, and no request per pass; asked again an
        hour on, at most."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
        _diff(github, MAIN, DOCS, "")
        posted = len(_checks(github))
        now = utcnow()

        for minutes in (0, 2, 4):
            assert _poll(client, now + timedelta(minutes=minutes)) == []

        assert _requests_at_head(client) == [old["id"]], "no request per pass"
        assert _state(client, old["id"]) == "superseded"
        voids = [p for e, p in _events(client, old["id"]) if e == "base_moved"]
        assert [p["reason"] for p in voids] == ["merge_base_unknown"]
        new = _checks(github)[posted:]
        assert [c["conclusion"] for c in new] == ["failure"], "one failure check"
        assert "merge base unknown" in new[0]["title"].lower()

        again = _poll(client, now + timedelta(minutes=61))
        assert len(again) == 1, "asked again once the hour is up"
        assert _poll(client, now + timedelta(minutes=63)) == []
        assert _state(client, again[0]) == "superseded"
        assert len(_requests_at_head(client)) == 2
        assert _checks(github)[-1]["conclusion"] == "failure"

    def test_base_void_is_audited(self, client, admin_auth, github) -> None:
        """A guard: the void is in the audit log with its reason."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)

        _poll(client, utcnow())

        assert ("approval.base_changed", {"reason": "retargeted"}) in _audit(client, old["id"])

    def test_a_failing_tip_read_voids_nothing(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """A guard: a base tip GitHub did not give is not a moved base. The
        request is left exactly as it was, and the next pass asks again."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
        _fails_once(
            monkeypatch, github, "get_branch_sha", GitHubError("git/ref -> 502", status=502)
        )
        before = _events(client, old["id"])
        posted = len(_checks(github))

        assert _poll(client, utcnow()) == []

        assert _state(client, old["id"]) == "approved"
        assert _events(client, old["id"]) == before, "no change recorded"
        assert len(_checks(github)) == posted

        assert _poll(client, utcnow()) == []
        assert _events(client, old["id"])[-1][1]["base_sha"] == NEXT_TIP, "asked again"

    def test_the_carry_records_the_tip_it_compared(self, client, admin_auth, github) -> None:
        """The tip moves between the read and the comparison. What is recorded
        as seen is the tip the gate compared, so the next pass compares like
        with like (and, at worst, asks GitHub once more)."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
        github.repos[REPO].comparisons[(MAIN, SHA)] = Comparison(
            files=[
                PullRequestFile(
                    filename="docs/a.md", status="modified", additions=1, deletions=1, patch="@@ +x"
                )
            ],
            merge_base_sha=MAIN_BASE,
            base_sha=LATER_TIP,
        )

        assert _poll(client, utcnow()) == []

        assert _state(client, old["id"]) == "approved"
        event, carry = _events(client, old["id"])[-1]
        assert event == "base_moved" and carry["carried"] is True
        assert (carry["previous_base_sha"], carry["base_sha"]) == (TIP, NEXT_TIP)


def _window(client) -> timedelta:
    """How far back `publish_due` looks: the request TTL and a day."""
    policy = cached_policy(client.app.state.settings.approval_policy_path)
    return timedelta(hours=policy.request_ttl_hours + 24)


def _failing(monkeypatch, owner: Any, name: str, exc: Exception) -> list[int]:
    """`owner.name` raises `exc` on every call; the calls are counted."""
    calls: list[int] = []

    async def down(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        raise exc

    monkeypatch.setattr(owner, name, down)
    return calls


class TestTheRetryKeepsItsBounds:
    """TheHub #62714 (AC7): guards for #1289's retry of an unheard void and
    its wait on an unknown merge base. Each holds a bound no test above
    pins, so a mutant of it would have passed them all."""

    def _void_at(self, client, request_id: str) -> datetime:
        with client.app.state.db.session() as session:
            at: datetime = session.execute(
                select(ApprovalEvent.created_at).where(
                    ApprovalEvent.request_id == request_id, ApprovalEvent.event == "base_moved"
                )
            ).scalar_one()
        return at

    def _unheard_draft_void(self, client, admin_auth, github, monkeypatch) -> dict[str, Any]:
        """An approval voided by a retarget to a draft; the failure post errors."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN, draft=True)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        _fails_once(
            monkeypatch, github, "create_check_run", GitHubError("check-runs -> 502", status=502)
        )
        assert _poll(client, utcnow()) == []
        assert _state(client, old["id"]) == "superseded"
        assert _checks(github)[-1]["conclusion"] == "success", "GitHub did not hear the void"
        return old

    def test_asked_again_the_moment_the_wait_is_up(self, client, admin_auth, github) -> None:
        """`MERGE_BASE_RETRY` after the void the head is asked about again,
        not a moment later."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
        _diff(github, MAIN, DOCS, "")
        assert _poll(client, utcnow()) == []
        due = self._void_at(client, old["id"]) + pull_requests.MERGE_BASE_RETRY

        assert _poll(client, due - timedelta(microseconds=1)) == []
        assert len(_poll(client, due)) == 1

    def test_an_unheard_void_past_the_window_is_left(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """The retry reads errored stamps from the request window only, so a
        pass never reads every errored stamp ever recorded."""
        self._unheard_draft_void(client, admin_auth, github, monkeypatch)
        later = utcnow() + _window(client) + timedelta(minutes=1)
        monkeypatch.setattr(pull_requests, "utcnow", lambda: later)
        posted = len(_checks(github))

        _publish_due(client)

        assert len(_checks(github)) == posted

    def test_the_window_includes_its_first_moment(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """A void that errored exactly one window ago is still retried."""
        old = self._unheard_draft_void(client, admin_auth, github, monkeypatch)
        with client.app.state.db.session() as session:
            failed_at: datetime = session.execute(
                select(ApprovalStamp.created_at)
                .where(ApprovalStamp.request_id == old["id"], ApprovalStamp.error.is_not(None))
            ).scalar_one()
        edge = failed_at + _window(client)
        monkeypatch.setattr(pull_requests, "utcnow", lambda: edge)

        _publish_due(client)

        assert _checks(github)[-1]["conclusion"] == "failure"

    def test_an_old_approval_voided_today_is_retried(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """Requested before the window, voided today: found through its
        errored stamp, as a request inside the window is."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        with client.app.state.db.session() as session:
            row = session.get(ApprovalRequest, old["id"])
            row.created_at = row.created_at - _window(client) - timedelta(days=1)
        _open(github, MAIN, draft=True)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        _fails_once(
            monkeypatch, github, "create_check_run", GitHubError("check-runs -> 502", status=502)
        )
        assert _poll(client, utcnow()) == []
        assert _checks(github)[-1]["conclusion"] == "success"

        _publish_due(client)

        assert _checks(github)[-1]["conclusion"] == "failure"

    def test_one_attempt_per_run(self, client, admin_auth, github, monkeypatch) -> None:
        """A request found both inside the window and by its errored stamp is
        posted once a run, not once for each way it was found."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN, draft=True)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        calls = _failing(
            monkeypatch, github, "create_check_run", GitHubError("check-runs -> 502", status=502)
        )
        assert _poll(client, utcnow()) == []
        assert len(calls) == 1

        _publish_due(client)

        assert len(calls) == 2


#: Where pull request #7 is pushed to after `SHA` (TheHub #62714).
PUSHED = "e" * 40


def _push(github, number: int = 7, sha: str = PUSHED) -> None:
    """Pull request `number` moves to a new head, same base."""
    for pr in github.repos[REPO].pull_requests:
        if pr.number == number:
            pr.head_sha = sha


def _at_head(github, number: int, base: str = MAIN) -> None:
    """Pull request `number`, open at `SHA` into `base`."""
    repo = github.repos[REPO]
    repo.pull_requests = [p for p in repo.pull_requests if p.number != number]
    repo.pull_requests.append(
        PullRequest(
            number=number,
            url=f"https://github.test/{REPO}/pull/{number}",
            head_branch=f"feat/{number}",
            title="Another pull request at the same commit",
            head_sha=SHA,
            base_branch=base,
        )
    )


class TestAHeadMoveRetiresAnApproval:
    """TheHub #62714, AC5 (the operator ruled yes): on a head move every
    live request for an earlier head of the pull request is superseded,
    approved ones too, with reason `head_moved`. An approval taken off a
    commit takes its green with it, unless another approval covers that
    commit, so no pull request opened there later reads it (#62711)."""

    def test_a_head_move_supersedes_an_approved_old_head_request(
        self, client, admin_auth, github
    ) -> None:
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        _push(github)
        current = _request(client, _agent(client, admin_auth)).json()
        assert current["subject_ref"] == f"{REPO}#7@{PUSHED}"

        assert _poll(client, utcnow()) == []

        assert _state(client, old["id"]) == "superseded"
        assert _events(client, old["id"])[-1] == (
            "superseded",
            {"head_sha": PUSHED, "reason": "head_moved", "clears_check": True},
        )
        assert ("approval.retired", {"reason": "head_moved"}) in _audit(client, old["id"])
        assert _state(client, current["id"]) == "pending", "the current head is not touched"
        left = _checks(github, SHA)[-1]
        assert left["conclusion"] is None, "the commit #7 left is no longer green"
        assert "#7" in left["title"]

    def test_a_pull_request_opened_at_a_left_head_does_not_read_its_approval(
        self, client, admin_auth, github
    ) -> None:
        """#7 moves on from an approved commit; #8 is opened at that commit
        later. #7's approval must not be the green #8 merges on."""
        _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        _push(github)
        _poll(client, utcnow())

        _at_head(github, 8)
        _poll(client, utcnow())

        assert _checks(github, SHA)[-1]["conclusion"] is None

    def test_an_old_head_another_approval_covers_stays_green(
        self, client, admin_auth, github
    ) -> None:
        """#7 and #8 were both approved at one commit. #7 moving on leaves
        #8's approval, and the commit's green, as they were."""
        _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        _at_head(github, 8)
        eight = _request(client, _agent(client, admin_auth), number=8).json()
        assert _decide(client, admin_auth, eight).json()["state"] == "approved"
        assert _checks(github, SHA)[-1]["conclusion"] == "success"
        posted = len(_checks(github, SHA))

        _push(github)
        _poll(client, utcnow())

        assert _state(client, eight["id"]) == "approved"
        assert len(_checks(github, SHA)) == posted, "nothing posted over #8's approval"
        assert _checks(github, SHA)[-1]["conclusion"] == "success"


#: The most failed posts the job makes for one void (TheHub #62714, AC8).
VOID_POSTS = 10


def _void_stamps(client, request_id: str) -> list[tuple[datetime, str | None]]:
    """(when, error) of each post made for a request's void."""
    with client.app.state.db.session() as session:
        return [
            (at, error)
            for at, error in session.execute(
                select(ApprovalStamp.created_at, ApprovalStamp.error)
                .where(
                    ApprovalStamp.request_id == request_id,
                    ApprovalStamp.state == "superseded",
                )
                .order_by(ApprovalStamp.created_at)
            ).all()
        ]


class TestAVoidGitHubDoesNotHear:
    """TheHub #62714, F2 and F3: the retry of a void's check backs off and
    stops, a void whose post never ran is still posted, and the check is
    never green while the job waits out an unknown merge base."""

    def test_a_stuck_void_stamp_retries_at_most_N(  # noqa: N802 - the story's name
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """AC8: GitHub refuses the void's failure for good. A day of passes
        every two minutes: each retry waits longer than the one before, they
        stop at `VOID_POSTS` failed posts, and that is audited once."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN, draft=True)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        calls = _failing(
            monkeypatch, github, "create_check_run", GitHubError("check-runs -> 422", status=422)
        )
        start = utcnow()
        clock = [start]
        monkeypatch.setattr(pull_requests, "utcnow", lambda: clock[0])
        assert _poll(client, start) == []

        for minutes in range(0, 24 * 60, 2):
            clock[0] = start + timedelta(minutes=minutes)
            _publish_due(client)

        stamps = _void_stamps(client, old["id"])
        assert len(calls) == len(stamps) == VOID_POSTS, f"{len(calls)} posts"
        assert all(error for _, error in stamps)
        gaps = [later - earlier for (earlier, _), (later, _) in pairwise(stamps)]
        assert gaps == sorted(gaps) and gaps[-1] > 4 * gaps[1], gaps
        abandoned = [d for a, d in _audit(client, old["id"]) if a == "approval.stamp_abandoned"]
        assert len(abandoned) == 1, abandoned
        assert _events(client, old["id"])[-1][0] == "stamp_abandoned"

    def test_a_void_with_no_stamp_is_retried(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """AC9(a): the void is committed and the process dies before its
        failure is posted, so there is no stamp, errored or not. The job's
        publish step finds it (superseded, base_changed, no void heard)."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN, draft=True)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        _fails_once(monkeypatch, pull_requests, "_post", RuntimeError("process died"))
        assert _poll(client, utcnow()) == []
        assert _state(client, old["id"]) == "superseded"
        assert _void_stamps(client, old["id"]) == []

        _publish_due(client)

        assert _checks(github)[-1]["conclusion"] == "failure"
        assert "base changed" in _checks(github)[-1]["title"]
        assert [error for _, error in _void_stamps(client, old["id"])] == [None]
        _publish_due(client)
        assert len(_void_stamps(client, old["id"])) == 1, "heard, so not posted again"

    def test_a_cleared_check_with_no_stamp_is_retried(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """AC9(a) for a retired approval: its cleared check never ran."""
        old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        _push(github)
        _fails_once(monkeypatch, pull_requests, "_post", RuntimeError("process died"))
        with contextlib.suppress(RuntimeError):
            _poll(client, utcnow())
        assert _state(client, old["id"]) == "superseded"
        assert _checks(github, SHA)[-1]["conclusion"] == "success"

        _publish_due(client)

        assert _checks(github, SHA)[-1]["conclusion"] is None
        assert "No longer approved here" in _checks(github, SHA)[-1]["title"]

    def test_no_green_check_during_merge_base_retry(
        self, client, admin_auth, github
    ) -> None:
        """AC9(b): GitHub names no merge base. The void's failure is posted
        at once; a request filed by hand during the wait, with no merge base
        either, and approved, is not posted green; nor is anything until the
        wait is over."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
        _diff(github, MAIN, DOCS, "")
        now = utcnow()
        assert _poll(client, now) == []
        assert _checks(github)[-1]["conclusion"] == "failure"

        body = _request(client, _agent(client, admin_auth)).json()
        evidence = client.get(f"/api/approvals/{body['id']}/evidence", headers=admin_auth)
        assert evidence.json()["evidence"]["merge_base_sha"] == ""
        assert _decide(client, admin_auth, body).json()["state"] == "approved"
        assert _checks(github)[-1]["conclusion"] != "success", "no merge base, no green"

        for minutes in (2, 4, 30, 58):
            _poll(client, now + timedelta(minutes=minutes))
            _publish_due(client)
            assert _checks(github)[-1]["conclusion"] != "success", minutes


class TestTheClientReadsTheBase:
    def test_compare_reads_the_base_tip(self, monkeypatch) -> None:
        body = {
            "merge_base_commit": {"sha": MAIN_BASE},
            "base_commit": {"sha": TIP, "commit": {"committer": {"date": None}}},
            "commits": [],
            "files": [],
        }

        async def fake_json(self: Any, method: str, path: str, **kw: Any) -> Any:
            return body

        monkeypatch.setattr(RestGitHubClient, "_json", fake_json)
        client = RestGitHubClient.__new__(RestGitHubClient)

        comparison = asyncio.run(client.compare(REPO, MAIN, SHA))

        assert (comparison.base_sha, comparison.merge_base_sha) == (TIP, MAIN_BASE)

    def test_a_branch_tip_is_one_ref_read(self, monkeypatch) -> None:
        seen: list[tuple[str, str]] = []

        async def fake_json(self: Any, method: str, path: str, **kw: Any) -> Any:
            seen.append((method, path))
            return {"ref": "refs/heads/feat/stack", "object": {"sha": TIP, "type": "commit"}}

        monkeypatch.setattr(RestGitHubClient, "_json", fake_json)
        client = RestGitHubClient.__new__(RestGitHubClient)

        assert asyncio.run(client.get_branch_sha(REPO, SIDE)) == TIP
        assert seen == [("GET", f"/repos/{REPO}/git/ref/heads/feat/stack")]


#: Another pull request's head, approved beside #7's (TheHub #62714).
OTHER = "9" * 40


def _approve_pr(client, admin_auth, github, number: int, sha: str) -> dict[str, Any]:
    """Pull request `number` open at `sha` into main, approved, its check green."""
    body = _ask(client, admin_auth, github, number, sha)
    assert _decide(client, admin_auth, body).json()["state"] == "approved"
    assert _checks(github, sha)[-1]["conclusion"] == "success"
    return body


def _ask(client, admin_auth, github, number: int, sha: str) -> dict[str, Any]:
    """Pull request `number` open at `sha` into main, with a pending request."""
    repo = github.repos[REPO]
    repo.pull_requests = [p for p in repo.pull_requests if p.number != number]
    repo.pull_requests.append(
        PullRequest(
            number=number,
            url=f"https://github.test/{REPO}/pull/{number}",
            head_branch=f"feat/{number}",
            title="Another change",
            head_sha=sha,
            base_branch=MAIN,
        )
    )
    repo.comparisons[(MAIN, sha)] = Comparison(
        files=[
            PullRequestFile(
                filename="docs/b.md", status="modified", additions=1, deletions=1, patch="@@ +y"
            )
        ],
        merge_base_sha=MAIN_BASE,
    )
    body: dict[str, Any] = _request(client, _agent(client, admin_auth), number=number).json()
    assert body["tier"] == "routine", body
    return body


def _listing_fails(monkeypatch, github) -> None:
    """GitHub does not answer the listing of open pull requests."""

    async def down(*args: Any, **kwargs: Any) -> Any:
        raise GitHubError("pulls -> 502", status=502)

    monkeypatch.setattr(github, "list_all_open_pull_requests", down)


def _listing_capped(monkeypatch, github, shown: list[int]) -> None:
    """The listing stops at its cap with only `shown` on it: every page full."""

    async def capped(repo: str, **kwargs: Any) -> OpenPullRequests:
        pulls = [p for p in github.repos[repo].pull_requests if p.number in shown]
        return OpenPullRequests(pulls, complete=False)

    monkeypatch.setattr(github, "list_all_open_pull_requests", capped)


def _reads(github) -> list[str]:
    """The pull requests read one by one, in order."""
    return [arg for name, arg in github.calls if name == "get_pull_request"]


def _fails_times(monkeypatch, owner: Any, name: str, exc: Exception, times: int) -> list[int]:
    real = getattr(owner, name)
    calls: list[int] = []

    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) <= times:
            raise exc
        return await real(*args, **kwargs)

    monkeypatch.setattr(owner, name, wrapped)
    return calls


class TestEveryLiveRequestIsChecked:
    """TheHub #62714: every pending or approved request is held to its base
    each pass, whether or not the listing shows its pull request. One the
    listing does not show is read on its own; one whose pull request closed
    or merged is retired; and no approval stays green on a pass that could
    not check it."""

    def test_an_approved_pr_past_the_listing_cap_is_rebound(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """G2 (AC1): #7 is past the pages the pass lists. Retargeted, its
        approval is voided and the platform asks again, as for a listed one."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        _listing_capped(monkeypatch, github, [])
        github.calls.clear()

        opened = _poll(client, utcnow())

        assert f"{REPO}#7" in _reads(github)
        assert _state(client, old["id"]) == "superseded"
        assert len(opened) == 1
        assert [r["tier"] for r in _pending(client, admin_auth)] == ["governance"]
        assert _checks(github)[-1]["conclusion"] is None

    def test_a_failed_listing_still_rebinds_live_requests(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """G1 (AC1): GitHub does not list the open pull requests. A
        retargeted approval is still voided: its pull request is read alone."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN)
        _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
        _listing_fails(monkeypatch, github)

        opened = _poll(client, utcnow())

        assert _state(client, old["id"]) == "superseded"
        assert len(opened) == 1
        assert _checks(github)[-1]["conclusion"] is None

    def test_a_failed_listing_holds_every_green_approval(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """AC2: with no listing, whether another pull request shares a head
        is not known, so no approval of the repository is left green. Each
        is held with the reason, the publish step does not undo it, and the
        next pass that lists puts it back."""
        seven = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        nine = _approve_pr(client, admin_auth, github, 9, OTHER)

        with monkeypatch.context() as down:
            _listing_fails(down, github)
            _poll(client, utcnow())
            for sha in (SHA, OTHER):
                latest = _checks(github, sha)[-1]
                assert latest["conclusion"] is None, sha
                assert "did not list" in latest["summary"], latest["summary"]
            _publish_due(client)
            assert [_checks(github, sha)[-1]["conclusion"] for sha in (SHA, OTHER)] == [
                None,
                None,
            ]

        _poll(client, utcnow())

        assert [_checks(github, sha)[-1]["conclusion"] for sha in (SHA, OTHER)] == [
            "success",
            "success",
        ]
        assert _state(client, seven["id"]) == _state(client, nine["id"]) == "approved"

    def test_a_failed_read_holds_the_approval(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """AC2: past the cap, and GitHub does not answer the read of #7."""
        _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        _listing_capped(monkeypatch, github, [])
        _fails_once(
            monkeypatch, github, "get_pull_request", GitHubError("pulls/7 -> 502", status=502)
        )

        _poll(client, utcnow())

        latest = _checks(github)[-1]
        assert latest["conclusion"] is None
        assert "did not answer" in latest["summary"], latest["summary"]

    @pytest.mark.parametrize(
        ("merged", "reason"), [(True, "pull_request_merged"), (False, "pull_request_closed")]
    )
    def test_a_live_request_for_a_merged_or_closed_pr_is_retired(
        self, client, admin_auth, github, merged: bool, reason: str
    ) -> None:
        """AC3: #7 approved, #9 pending, and both leave the open list. Each
        is retired on its chain and audited, with no base check, and the
        commit #7's approval leaves is no longer green."""
        seven = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
        nine = _ask(client, admin_auth, github, 9, OTHER)
        for pr in github.repos[REPO].pull_requests:
            pr.state, pr.merged = "closed", merged
        github.calls.clear()

        _poll(client, utcnow())

        for body, payload in (
            (seven, {"reason": reason, "clears_check": True}),
            (nine, {"reason": reason}),
        ):
            assert _state(client, body["id"]) == "superseded"
            assert _events(client, body["id"])[-1] == ("superseded", payload)
            assert ("approval.retired", {"reason": reason}) in _audit(client, body["id"])
        assert sorted(_reads(github)) == [f"{REPO}#7", f"{REPO}#9"]
        assert not [c for c in github.calls if c[0] in ("compare", "get_branch_sha")], "no rebind"
        assert _checks(github, SHA)[-1]["conclusion"] is None
        assert "#7" in _checks(github, SHA)[-1]["title"]

        _poll(client, utcnow())
        assert len(_reads(github)) == 2, "retired, so not read again"

    def test_unlisted_reads_are_bounded(self, client, admin_auth, github, monkeypatch) -> None:
        """AC6 and AC4: past the cap, a pass reads at most `UNLISTED_READS`
        pull requests one by one. One past that is held until it is read,
        and each is read within two passes."""
        monkeypatch.setattr(pull_requests, "UNLISTED_READS", 2, raising=False)
        heads = {7: SHA, 8: "8" * 40, 9: OTHER}
        for number, sha in heads.items():
            _approve_pr(client, admin_auth, github, number, sha)
        _listing_capped(monkeypatch, github, [])
        github.calls.clear()

        _poll(client, utcnow())

        first = _reads(github)
        assert len(first) == 2, first
        [left] = set(heads) - {int(r.rpartition("#")[2]) for r in first}
        latest = _checks(github, heads[left])[-1]
        assert latest["conclusion"] is None
        assert "read on a later pass" in latest["summary"], latest["summary"]

        github.calls.clear()
        _poll(client, utcnow())

        assert len(_reads(github)) == 2
        assert f"{REPO}#{left}" in _reads(github), "read on the next pass"

    def test_p3_persistent_propose_error_starves_the_retry(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """The #1289 reviewer's probe p3, as written: propose keeps raising
        GitHubError; the check post failed in pass 1. Pass 2: does
        request_missing raise (so the job never reaches publish_due)?"""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _open(github, MAIN)
        _diff(github, MAIN, DOCS, MAIN_BASE)
        _fails_times(
            monkeypatch, pull_requests, "propose", GitHubError("compare -> 500", status=500), 99
        )
        _fails_times(
            monkeypatch, github, "create_check_run", GitHubError("cr -> 502", status=502), 2
        )
        now = utcnow()
        assert _poll(client, now) == []
        _publish_due(client)  # pass 1's publish step: fails a second time
        assert _checks(github)[-1]["conclusion"] == "success"
        raised = None
        try:
            _poll(client, now + timedelta(minutes=2))
        except GitHubError as exc:
            raised = exc
        print("P3 request_missing raised:", repr(raised))
        assert raised is None, (
            "request_missing propagates propose's GitHubError; publish_due is skipped"
        )
