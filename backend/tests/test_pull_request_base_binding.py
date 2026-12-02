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
from typing import Any

import pytest
from sqlalchemy import select

from mykronos.approvals import pull_requests
from mykronos.approvals.engine import canonical_digest
from mykronos.db.models import ApprovalEvent, ApprovalRequest
from mykronos.github.client import (
    Comparison,
    GitHubError,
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
TIP, NEXT_TIP = "4" * 40, "5" * 40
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
