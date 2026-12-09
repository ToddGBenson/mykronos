"""What a pull request approval says after the platform retires it (TheHub #63129).

The platform retires a live pull request approval, `superseded`, when its
pull request moves to another head or its base changes (TheHub #62714,
#62675), and with mykronos #1312 when the pull request merges or closes.
Retiring an approval is no verdict on the request. Three readers asked
"was it approved?" of the state alone, and each merge changed their answer:

- the agent scorecard's `requester.rejected` counted a retired approval as
  a request never decided (production: 6 of 378 became 6 of 9);
- the agent work queue dropped it, so the rejection it had answered came
  back as work;
- the shadow reviewer's report read it as undecided.

Each retirement here is made as the platform makes it. A head move and a
base change go through the pass (`request_missing`), as on main. A merge or
a close calls `_retire` with `pull_request_merged` or `pull_request_closed`,
the call #1312's pass makes for a pull request GitHub reads as merged or
closed. Either way the request is `superseded`, with a `superseded` event
on its chain after the `approved` one.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from sqlalchemy import select

from mykronos.approvals import pull_requests
from mykronos.db.models import ApprovalRequest
from mykronos.github.client import CommitInfo, Comparison, PullRequest, PullRequestFile
from mykronos.schemas import utcnow
from tests.conftest import REPO
from tests.test_pull_request_base_binding import (  # noqa: F401 - `required` is autouse
    MAIN,
    MAIN_BASE,
    MOVED_BASE,
    NEXT_TIP,
    TIP,
    _events,
    _state,
    required,
)
from tests.test_pull_request_review import _bearer, _decide, _poll, _request
from tests.test_reviewer import APPROVE, FakeAnthropic

#: The chain event `engine.decide` appends on approval. Spelled out, not
#: imported, so this file runs against the code before the fix.
APPROVED = "approved"

#: The heads pull request #7 is asked about, in order.
FIRST, SECOND, THIRD = "a" * 40, "e" * 40, "f" * 40
ITEM = f"pull_request_attention:{REPO}#7"


def _at(github, sha: str, merge_base: str = MAIN_BASE) -> None:
    """Pull request #7, open at `sha` into main, one document changed."""
    repo = github.repos[REPO]
    repo.pull_requests = [p for p in repo.pull_requests if p.number != 7]
    repo.pull_requests.append(
        PullRequest(
            number=7,
            url=f"https://github.test/{REPO}/pull/7",
            head_branch="feat/x",
            title="A change",
            head_sha=sha,
            base_branch=MAIN,
        )
    )
    repo.comparisons[(MAIN, sha)] = Comparison(
        files=[
            PullRequestFile(
                filename="docs/a.md", status="modified", additions=1, deletions=1, patch="@@ +x"
            )
        ],
        merge_base_sha=merge_base,
        # A commit naming its builder, so the reviewer rule (D-184) can pick.
        commits=[
            CommitInfo(
                sha=sha, message="A change\n\nCo-Authored-By: Claude Sonnet 4.6 <noreply@x.test>"
            )
        ],
    )


def _mint(client, admin_auth) -> dict[str, Any]:
    response = client.post(
        "/api/agents/credentials", json={"family": "claude-opus-5.5"}, headers=admin_auth
    )
    assert response.status_code == 201, response.text
    return response.json()


def _approved_at(client, admin_auth, github, agent: dict[str, Any], sha: str) -> dict[str, Any]:
    _at(github, sha)
    body = _request(client, _bearer(agent["token"])).json()
    assert _decide(client, admin_auth, body).json()["state"] == "approved"
    return body


def _rejected_then_approved(
    client, admin_auth, github
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The agent's request for #7 is rejected; it pushes, asks again and is
    approved: (agent, rejected request, approved request)."""
    github.repos[REPO].branch_heads = {MAIN: TIP}
    agent = _mint(client, admin_auth)
    _at(github, FIRST)
    rejected = _request(client, _bearer(agent["token"])).json()
    decided = _decide(client, admin_auth, rejected, verdict="reject").json()
    assert decided["state"] == "rejected"
    approved = _approved_at(client, admin_auth, github, agent, SECOND)
    return agent, rejected, approved


# -- How the platform retires an approval --------------------------------------


def _live(client) -> list[str]:
    """The live requests for #7, which #1312's pass retires when it closes."""
    with client.app.state.db.session() as session:
        return list(
            session.execute(
                select(ApprovalRequest.id).where(
                    ApprovalRequest.duty == pull_requests.DUTY,
                    ApprovalRequest.state.in_(pull_requests.LIVE),
                    ApprovalRequest.subject_ref.startswith(f"{REPO}#7@"),
                )
            ).scalars()
        )


def _merged(client, github) -> None:
    """#1312's pass reads #7 as merged and retires its live requests."""
    for pr in github.repos[REPO].pull_requests:
        pr.state, pr.merged = "closed", True
    pull_requests._retire(client.app.state.db, _live(client), pull_requests.MERGED)


def _closed(client, github) -> None:
    """#1312's pass reads #7 as closed without merging."""
    for pr in github.repos[REPO].pull_requests:
        pr.state = "closed"
    pull_requests._retire(client.app.state.db, _live(client), pull_requests.CLOSED)


def _head_moved(client, github) -> None:
    """#7 is pushed again; the pass retires the earlier head's approval."""
    _at(github, THIRD)
    _poll(client, utcnow())


def _base_changed(client, github) -> None:
    """main takes in commits the head has; the pass voids the approval."""
    github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
    _at(github, SECOND, MOVED_BASE)
    _poll(client, utcnow())


RETIRE: dict[str, Callable[[Any, Any], None]] = {
    "merged": _merged,
    "closed": _closed,
    "head_moved": _head_moved,
    "base_changed": _base_changed,
}


def _retired_after_approval(client, request_id: str) -> None:
    """What every route above leaves: `superseded`, approved first."""
    assert _state(client, request_id) == "superseded"
    events = [event for event, _ in _events(client, request_id)]
    assert APPROVED in events
    assert events.index("superseded") > events.index(APPROVED)


# -- The agent scorecard (AC1) --------------------------------------------------


def _requester(client, agent: dict[str, Any]) -> dict[str, Any]:
    """The agent's own `requester.rejected` and its requests by duty."""
    response = client.get(
        "/api/agent/scorecard",
        params={"instance": agent["instance"]},
        headers=_bearer(agent["token"]),
    )
    assert response.status_code == 200, response.text
    [group] = response.json()["instances"]
    [metric] = [m for m in group["metrics"] if m["name"] == "requester.rejected"]
    return {"rejected": metric, "by_duty": group["requests_by_duty"]}


class TestTheScorecard:
    @pytest.mark.parametrize("retired_by", sorted(RETIRE))
    def test_a_retired_approval_keeps_the_rejection_rate(
        self, client, admin_auth, github, retired_by: str
    ) -> None:
        agent, _, approved = _rejected_then_approved(client, admin_auth, github)
        before = _requester(client, agent)
        assert (before["rejected"]["value"], before["rejected"]["denominator"]) == (1, 2)
        assert before["rejected"]["breakdown"] == {"approved": 1, "rejected": 1}

        RETIRE[retired_by](client, github)

        _retired_after_approval(client, approved["id"])
        after = _requester(client, agent)
        assert after == before, "retiring an approval is no verdict on the request"

    def test_a_request_retired_before_anyone_decided_it_is_not_counted(
        self, client, admin_auth, github
    ) -> None:
        """Guard: only an approval retired since counts as approved. One the
        head moved past while it was pending decided nothing."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        agent = _mint(client, admin_auth)
        _at(github, FIRST)
        rejected = _request(client, _bearer(agent["token"])).json()
        assert _decide(client, admin_auth, rejected, verdict="reject").json()["state"] == "rejected"
        _at(github, SECOND)
        undecided = _request(client, _bearer(agent["token"])).json()

        _head_moved(client, github)

        assert _state(client, undecided["id"]) == "superseded"
        assert APPROVED not in [e for e, _ in _events(client, undecided["id"])]
        metric = _requester(client, agent)["rejected"]
        assert (metric["value"], metric["denominator"]) == (1, 1)
        assert metric["breakdown"] == {"rejected": 1, "superseded": 1}


# -- The agent work queue (AC2; the reviewer's probe R7) -------------------------


def _attention(client, agent: dict[str, Any]) -> list[str]:
    response = client.get("/api/agent/work", headers=_bearer(agent["token"]))
    assert response.status_code == 200, response.text
    return [i["item_id"] for i in response.json()["items"] if i["kind"] == "pull_request_attention"]


class TestTheWorkQueue:
    @pytest.mark.parametrize("retired_by", ["closed", "head_moved", "merged"])
    def test_a_retired_approval_still_answers_the_rejection_before_it(
        self, client, admin_auth, github, retired_by: str
    ) -> None:
        """A base change is left out: the pass asks again at once, and that
        newer request answers the rejection whatever this reader does."""
        github.repos[REPO].branch_heads = {MAIN: TIP}
        agent = _mint(client, admin_auth)
        _at(github, FIRST)
        rejected = _request(client, _bearer(agent["token"])).json()
        assert _decide(client, admin_auth, rejected, verdict="reject").json()["state"] == "rejected"
        assert _attention(client, agent) == [ITEM], "an unanswered rejection is work"
        approved = _approved_at(client, admin_auth, github, agent, SECOND)
        assert _attention(client, agent) == []

        RETIRE[retired_by](client, github)

        _retired_after_approval(client, approved["id"])
        assert _attention(client, agent) == [], "the answered rejection is work again"


# -- The shadow reviewer's report -----------------------------------------------


class TestTheShadowReport:
    @pytest.mark.parametrize("retired_by", ["head_moved", "merged"])
    def test_a_retired_approval_is_still_judged_against_the_approval(
        self, client, admin_auth, github, monkeypatch, retired_by: str
    ) -> None:
        settings = client.app.state.settings
        monkeypatch.setattr(settings, "reviewer_api_key", "test-key")
        monkeypatch.setattr(settings, "reviewer_mode", "shadow")
        fake = FakeAnthropic(answer=APPROVE)
        monkeypatch.setattr(
            "mykronos.approvals.reviewer.anthropic.Anthropic", lambda api_key: fake
        )
        github.repos[REPO].branch_heads = {MAIN: TIP}
        agent = _mint(client, admin_auth)
        _at(github, SECOND)
        body = _request(client, _bearer(agent["token"])).json()
        shadowed = client.post(
            f"/api/approvals/{body['id']}/independent-review", headers=_bearer(agent["token"])
        )
        assert shadowed.status_code == 200, shadowed.text
        assert shadowed.json()["shadow"] is True
        assert _decide(client, admin_auth, body).json()["state"] == "approved"

        def row() -> dict[str, Any]:
            report = client.get("/api/approvals/shadow-reviews", headers=admin_auth).json()
            [found] = [r for r in report["reviews"] if r["request_id"] == body["id"]]
            return found

        assert row()["agree"] is True

        RETIRE[retired_by](client, github)

        _retired_after_approval(client, body["id"])
        after = row()
        assert after["agree"] is True, "a retired approval read as undecided"
        assert after["state"] == "superseded", "the row still shows the state stored"
