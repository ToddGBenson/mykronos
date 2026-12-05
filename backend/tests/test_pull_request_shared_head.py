"""Two pull requests at one head share one `independent-review` check (TheHub #62711).

GitHub keeps a check run on a commit, not on a pull request, and branch
protection reads the newest one named `independent-review` on the head
commit. An approval of pull request A at commit X is therefore read by every
other pull request whose head is X, whatever base that one merges into. Base
binding (#62675) holds an approval to A's base, but it is A's request that is
bound: a pull request B opened at X into another base has no request at all,
so nothing voids, and before this change the check on X stayed green for B
until the platform asked about B after its grace period.

The check on a commit now says success only while every open pull request
whose head it is holds an approval of its own at that commit. Otherwise it is
held in progress, naming the pull request that has none.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from mykronos.approvals import pull_requests
from mykronos.approvals.policy import cached_policy
from mykronos.github.client import GitHubError, PullRequest
from mykronos.schemas import utcnow
from tests.conftest import REPO
from tests.test_onboarding import deliver, onboard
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
    _pending,
)
from tests.test_pull_request_review import _agent, _checks, _decide, _poll, _request


@pytest.fixture(autouse=True)
def required(client, admin_auth, github) -> None:
    onboard(client, admin_auth)
    github.repos[REPO].branch_protection[MAIN] = {
        "required_status_checks": {"checks": [{"context": pull_requests.CHECK_NAME}]}
    }
    pull_requests._first_seen.clear()


def _pr(github, number: int, base: str, *, draft: bool = False) -> None:
    """Pull request `number` with its head at `SHA`, merging into `base`."""
    repo = github.repos[REPO]
    repo.pull_requests = [p for p in repo.pull_requests if p.number != number]
    repo.pull_requests.append(
        PullRequest(
            number=number,
            url=f"https://github.test/{REPO}/pull/{number}",
            head_branch="feat/x",
            title="The same commit, another base",
            head_sha=SHA,
            base_branch=base,
            draft=draft,
        )
    )


def _close(github, number: int) -> None:
    repo = github.repos[REPO]
    repo.pull_requests = [p for p in repo.pull_requests if p.number != number]


def _second(github, *, draft: bool = False) -> None:
    """#8: the head #7 was approved at, opened into main, where the diff
    carries the side branch's policy edit."""
    _pr(github, 8, MAIN, draft=draft)
    _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)


def _publish_due(client) -> int:
    policy = cached_policy(client.app.state.settings.approval_policy_path)
    return asyncio.run(
        pull_requests.publish_due(client.app.state.db, policy, client.app.state.github_factory)
    )


def _latest(github) -> dict[str, Any]:
    return _checks(github)[-1]


def _opened(event: str, number: int = 8) -> dict[str, Any]:
    return {
        "action": event,
        "number": number,
        "pull_request": {"number": number, "head": {"sha": SHA}},
        "repository": {"full_name": REPO},
    }


class TestASecondPullRequestAtAnApprovedHead:
    def test_the_next_pass_holds_the_check(self, client, admin_auth, github) -> None:
        """The story's probe: #7 approved docs-only against a side branch,
        #8 opened at the same head into main. Within #8's grace period, so
        no request is opened for it, the check on the head leaves success."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)

        opened = _poll(client, utcnow())

        assert opened == [], "#8's own request still waits out its grace period"
        latest = _latest(github)
        assert latest["conclusion"] != "success", "#8 must not merge on #7's approval"
        assert latest["conclusion"] is None, "held in progress, not failed"
        assert "#8" in latest["title"]

    def test_a_draft_holds_it_too(self, client, admin_auth, github) -> None:
        """The pass asks about no draft; a green that waited for the draft to
        leave draft would last until a pass after it did."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github, draft=True)

        _poll(client, utcnow())

        assert _latest(github)["conclusion"] is None

    def test_the_approved_pull_request_being_closed_does_not_free_the_head(
        self, client, admin_auth, github
    ) -> None:
        """#7 merged into its side branch; its approval is still the newest
        check on the commit #8 now proposes for main."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _close(github, 7)
        _second(github)

        _poll(client, utcnow())

        assert _latest(github)["conclusion"] is None

    def test_publish_due_does_not_put_success_back(self, client, admin_auth, github) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)
        _poll(client, utcnow())

        _publish_due(client)
        _poll(client, utcnow())
        _publish_due(client)

        assert _latest(github)["conclusion"] is None

    def test_held_once_not_every_pass(self, client, admin_auth, github) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)
        _poll(client, utcnow())
        _publish_due(client)
        posted = len(_checks(github))

        _poll(client, utcnow())
        _publish_due(client)

        assert len(_checks(github)) == posted


class TestAnApprovalAtASharedHead:
    def test_is_not_posted_green_while_the_other_has_none(
        self, client, admin_auth, github
    ) -> None:
        """Ordering: #8 is already open at the head when #7 is approved. The
        decision itself must not post success."""
        _pr(github, 7, SIDE)
        _diff(github, SIDE, DOCS, SIDE_BASE)
        _second(github)
        body = _request(client, _agent(client, admin_auth)).json()

        decided = _decide(client, admin_auth, body)

        assert decided.json()["state"] == "approved"
        assert [c["conclusion"] for c in _checks(github)] == [None, None]
        assert "#8" in _latest(github)["title"]

    def test_turns_green_once_the_other_is_approved_too(
        self, client, admin_auth, github
    ) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)
        _poll(client, utcnow())
        other = _request(client, _agent(client, admin_auth), number=8).json()
        assert other["tier"] == "governance", "#8 is judged on its own diff"
        assert _latest(github)["conclusion"] is None

        assert _decide(client, admin_auth, other).json()["state"] == "approved"

        assert _latest(github)["conclusion"] == "success"
        _publish_due(client)
        _poll(client, utcnow())
        assert _latest(github)["conclusion"] == "success", "neither undoes the other"

    def test_turns_green_again_once_the_other_closes(
        self, client, admin_auth, github
    ) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)
        _poll(client, utcnow())
        _close(github, 8)

        _publish_due(client)

        assert _latest(github)["conclusion"] == "success"
        assert "Approved by" in _latest(github)["title"]

    def test_github_not_answering_posts_no_success(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """Whether another pull request shares the head is a question; with no
        answer the approval is not posted green, and the job asks again."""
        _pr(github, 7, SIDE)
        _diff(github, SIDE, DOCS, SIDE_BASE)
        body = _request(client, _agent(client, admin_auth)).json()

        async def down(*_: Any, **__: Any) -> Any:
            raise GitHubError("pulls -> 502", status=502)

        with monkeypatch.context() as patched:
            patched.setattr(github, "list_open_pull_requests", down)
            patched.setattr(github, "list_all_open_pull_requests", down)
            assert _decide(client, admin_auth, body).json()["state"] == "approved"
            assert _latest(github)["conclusion"] is None

        _publish_due(client)

        assert _latest(github)["conclusion"] == "success", "posted once GitHub answers"


class TestOnePullRequestAtAHead:
    def test_an_approval_is_posted_green_and_the_pass_posts_nothing_more(
        self, client, admin_auth, github
    ) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        posted = len(_checks(github))

        _poll(client, utcnow())
        _publish_due(client)

        assert len(_checks(github)) == posted
        assert _latest(github)["conclusion"] == "success"
        assert _pending(client, admin_auth) == []


class TestTheWebhook:
    @pytest.mark.parametrize("action", ["opened", "reopened", "synchronize"])
    def test_a_delivery_holds_the_check_without_waiting_for_a_pass(
        self, client, admin_auth, github, action: str
    ) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)

        response = deliver(client, "pull_request", _opened(action))

        assert response.status_code == 200, response.text
        assert response.json()["handled"] == f"pull_request.{action}"
        assert _latest(github)["conclusion"] is None
        assert "#8" in _latest(github)["title"]

    def test_the_approved_pull_request_s_own_delivery_changes_nothing(
        self, client, admin_auth, github
    ) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        posted = len(_checks(github))

        response = deliver(client, "pull_request", _opened("synchronize", number=7))

        assert response.status_code == 200, response.text
        assert len(_checks(github)) == posted
        assert _latest(github)["conclusion"] == "success"

    def test_github_not_answering_is_a_200(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """The pass is the backstop, as for a retarget (#62710)."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)

        async def down(*_: Any, **__: Any) -> Any:
            raise GitHubError("pulls -> 502", status=502)

        monkeypatch.setattr(github, "get_pull_request", down)

        response = deliver(client, "pull_request", _opened("opened"))

        assert response.status_code == 200, response.text
        assert response.json()["error"] == "GitHubError"


def _fillers(github, count: int = 99, first: int = 9) -> None:
    """`count` open pull requests at heads of their own, opened after #7."""
    repo = github.repos[REPO]
    for number in range(first, first + count):
        repo.pull_requests.append(
            PullRequest(
                number=number,
                url=f"https://github.test/{REPO}/pull/{number}",
                head_branch=f"feat/{number}",
                title="Another change",
                head_sha=f"{number:040x}",
                base_branch=MAIN,
            )
        )


class TestASharerPastTheFirstHundred:
    """TheHub #62869. GitHub lists open pull requests a hundred to a page, and
    the sharer lookup read one page: with #7 approved, 99 other pull requests
    and #8 at #7's head as the 101st, nothing saw #8 and the check stayed
    green, after the pass and after #8's own delivery."""

    def test_the_pass_holds_the_check(self, client, admin_auth, github) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _fillers(github)
        _second(github)

        _poll(client, utcnow())

        assert _latest(github)["conclusion"] is None, "#8 must not merge on #7's approval"
        assert "#8" in _latest(github)["title"]

    def test_the_approval_itself_is_not_posted_green(self, client, admin_auth, github) -> None:
        _pr(github, 7, SIDE)
        _diff(github, SIDE, DOCS, SIDE_BASE)
        _fillers(github)
        _second(github)
        body = _request(client, _agent(client, admin_auth)).json()

        assert _decide(client, admin_auth, body).json()["state"] == "approved"

        assert all(c["conclusion"] is None for c in _checks(github))
        assert "#8" in _latest(github)["title"]

    def test_the_sharer_s_own_delivery_holds_the_check(self, client, admin_auth, github) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _fillers(github)
        _second(github)

        response = deliver(client, "pull_request", _opened("synchronize"))

        assert response.status_code == 200, response.text
        assert _latest(github)["conclusion"] is None
        assert "#8" in _latest(github)["title"]

    def test_the_delivery_holds_even_when_the_listing_misses_the_sharer(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """on_head has read #8 from GitHub and knows it is open at the head
        with no approval: that is the decision's input, whatever a listing
        says (one that lags behind a just-opened pull request, say)."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)
        only_seven = [p for p in github.repos[REPO].pull_requests if p.number == 7]

        async def lagging(*_: Any, **__: Any) -> Any:
            return only_seven

        async def lagging_all(*_: Any, **__: Any) -> Any:
            from mykronos.github.client import OpenPullRequests  # type: ignore[attr-defined]

            return OpenPullRequests(only_seven, complete=True)

        monkeypatch.setattr(github, "list_open_pull_requests", lagging)
        monkeypatch.setattr(github, "list_all_open_pull_requests", lagging_all, raising=False)

        response = deliver(client, "pull_request", _opened("opened"))

        assert response.status_code == 200, response.text
        assert _latest(github)["conclusion"] is None
        assert "#8" in _latest(github)["title"]

    def test_the_delivery_holds_even_when_github_cannot_list(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)

        async def down(*_: Any, **__: Any) -> Any:
            raise GitHubError("pulls -> 502", status=502)

        monkeypatch.setattr(github, "list_open_pull_requests", down)
        monkeypatch.setattr(github, "list_all_open_pull_requests", down, raising=False)

        response = deliver(client, "pull_request", _opened("opened"))

        assert response.status_code == 200, response.text
        assert _latest(github)["conclusion"] is None
        assert "#8" in _latest(github)["title"]

    def test_a_listing_cut_short_is_no_answer_so_no_green(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """Past the page cap GitHub has not said who shares the head: the
        approval is held, not posted green, though no sharer was seen."""
        monkeypatch.setattr(pull_requests, "OPEN_PULL_REQUEST_PAGES", 1, raising=False)
        _pr(github, 7, SIDE)
        _diff(github, SIDE, DOCS, SIDE_BASE)
        _fillers(github)
        body = _request(client, _agent(client, admin_auth)).json()

        assert _decide(client, admin_auth, body).json()["state"] == "approved"

        assert all(c["conclusion"] is None for c in _checks(github))
        assert "did not list" in _latest(github)["title"]

    def test_the_pass_lists_every_repository_not_only_the_first(
        self, client, admin_auth, github
    ) -> None:
        """The pass's listing for one repository must not stand in for the
        next one's settings (a name clash would skip every repository after
        the first)."""
        other = "acme/second"
        github.add_repo(other)
        github.repos[other].branch_protection[MAIN] = {
            "required_status_checks": {"checks": [{"context": pull_requests.CHECK_NAME}]}
        }
        assert onboard(client, admin_auth, repo=other).status_code in (200, 201)

        _poll(client, utcnow())

        assert ("list_all_open_pull_requests", other) in github.calls

    def test_a_full_page_and_no_sharer_is_still_green(self, client, admin_auth, github) -> None:
        """Paginating is not failing closed: 150 open, none at the head."""
        _pr(github, 7, SIDE)
        _diff(github, SIDE, DOCS, SIDE_BASE)
        _fillers(github, count=149)
        body = _request(client, _agent(client, admin_auth)).json()

        assert _decide(client, admin_auth, body).json()["state"] == "approved"

        assert _latest(github)["conclusion"] == "success"
