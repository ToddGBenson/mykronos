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
import logging
from typing import Any

import pytest

from mykronos.approvals import pull_requests
from mykronos.approvals.policy import cached_policy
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
            return OpenPullRequests(only_seven, complete=True)

        monkeypatch.setattr(github, "list_open_pull_requests", lagging)
        monkeypatch.setattr(github, "list_all_open_pull_requests", lagging_all)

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
        monkeypatch.setattr(github, "list_all_open_pull_requests", down)

        response = deliver(client, "pull_request", _opened("opened"))

        assert response.status_code == 200, response.text
        assert _latest(github)["conclusion"] is None
        assert "#8" in _latest(github)["title"]

    def test_a_listing_cut_short_is_no_answer_so_no_green(
        self, client, admin_auth, github, monkeypatch, caplog
    ) -> None:
        """Past the page cap nobody has said who shares the head: the
        approval is held, not posted green, though no sharer was seen.

        Exactly the cap (#7 and 99 others, one page of 100): every page read
        was full, so there may be more. The check names MyKronos's cap and
        what clears it, not GitHub (N5), and the log does not say "more than"
        a count that is exactly it."""
        monkeypatch.setattr(pull_requests, "OPEN_PULL_REQUEST_PAGES", 1)
        _pr(github, 7, SIDE)
        _diff(github, SIDE, DOCS, SIDE_BASE)
        _fillers(github)
        body = _request(client, _agent(client, admin_auth)).json()

        with caplog.at_level(logging.WARNING, logger=pull_requests.__name__):
            assert _decide(client, admin_auth, body).json()["state"] == "approved"

        assert all(c["conclusion"] is None for c in _checks(github))
        latest = _latest(github)
        assert "at least 100 open pull requests" in latest["title"], latest["title"]
        assert "GitHub" not in latest["title"]
        assert "closing some clears that" in latest["summary"]
        assert "at least 100 open pull requests" in caplog.text
        assert "more than" not in caplog.text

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


# -- The REST client against GitHub's GET /pulls (TheHub #62869, B1 and N3) -----


def _item(number: int) -> dict[str, Any]:
    """One open pull request as `GET /repos/{repo}/pulls` lists it."""
    return {
        "number": number,
        "html_url": f"https://github.test/{REPO}/pull/{number}",
        "head": {"ref": f"feat/{number}", "sha": f"{number:040x}"},
        "base": {"ref": MAIN},
        "state": "open",
    }


class _Pulls:
    """GitHub's `GET /pulls` over `count` open pull requests, oldest first,
    as `RestGitHubClient._json` would return it: each call gets the slice its
    `page` and `per_page` name. `instead[page]` is answered in its place (an
    exception is raised)."""

    def __init__(self, count: int) -> None:
        self.items = [_item(n) for n in range(1, count + 1)]
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.instead: dict[int, Any] = {}

    async def json(self, method: str, path: str, **kw: Any) -> Any:
        params = dict(kw["params"])
        self.calls.append((method, path, params))
        page, per_page = params["page"], params["per_page"]
        if page in self.instead:
            answer = self.instead[page]
            if isinstance(answer, Exception):
                raise answer
            return answer
        return self.items[(page - 1) * per_page : page * per_page]

    def pages(self) -> list[int]:
        return [params["page"] for _, _, params in self.calls]


def _list_all(monkeypatch, server: _Pulls, **kw: Any) -> OpenPullRequests:
    """`RestGitHubClient.list_all_open_pull_requests` with `_json` answered
    by `server` (the pattern of test_pull_request_base_binding's client tests)."""

    async def fake_json(self: Any, method: str, path: str, **kwargs: Any) -> Any:
        return await server.json(method, path, **kwargs)

    monkeypatch.setattr(RestGitHubClient, "_json", fake_json)
    rest = RestGitHubClient.__new__(RestGitHubClient)
    return asyncio.run(rest.list_all_open_pull_requests(REPO, **kw))


class TestTheRestClientReadsEveryPage:
    """Every other test in this file runs the fake client. These hold the
    real one to what the fix needs: page after page, oldest first, and a
    listing that stopped at the cap, or on an answer that is not a page,
    never reported as all of them."""

    def test_two_hundred_and_fifty_open_are_three_pages_oldest_first(self, monkeypatch) -> None:
        server = _Pulls(250)

        listed = _list_all(monkeypatch, server)

        assert listed.complete is True
        assert [p.number for p in listed.pulls] == list(range(1, 251))
        assert server.calls == [
            (
                "GET",
                f"/repos/{REPO}/pulls",
                {
                    "state": "open",
                    "sort": "created",
                    "direction": "asc",
                    "per_page": 100,
                    "page": page,
                },
            )
            for page in (1, 2, 3)
        ]

    def test_fewer_than_a_hundred_is_one_call(self, monkeypatch) -> None:
        server = _Pulls(99)

        listed = _list_all(monkeypatch, server)

        assert (listed.complete, len(listed.pulls), server.pages()) == (True, 99, [1])

    def test_exactly_a_hundred_reads_the_empty_page_after_it(self, monkeypatch) -> None:
        """A full page does not say it is the last; the empty one after it does."""
        server = _Pulls(100)

        listed = _list_all(monkeypatch, server)

        assert (listed.complete, len(listed.pulls), server.pages()) == (True, 100, [1, 2])

    def test_exactly_the_cap_is_not_complete(self, monkeypatch) -> None:
        """Every page read was full, so nothing has said there are no more."""
        server = _Pulls(200)

        listed = _list_all(monkeypatch, server, max_pages=2)

        assert (listed.complete, len(listed.pulls), server.pages()) == (False, 200, [1, 2])

    def test_over_the_cap_is_not_complete_and_reads_no_further(self, monkeypatch) -> None:
        server = _Pulls(250)

        listed = _list_all(monkeypatch, server, max_pages=2)

        assert (listed.complete, len(listed.pulls), server.pages()) == (False, 200, [1, 2])

    def test_an_error_on_a_later_page_propagates(self, monkeypatch) -> None:
        """Half a listing is no answer: the caller holds, it does not go green."""
        server = _Pulls(250)
        server.instead[2] = GitHubError("GET /pulls -> 502: bad gateway", status=502)

        with pytest.raises(GitHubError, match="502"):
            _list_all(monkeypatch, server)

        assert server.pages() == [1, 2]

    @pytest.mark.parametrize("body", [{}, {"message": "Moved Permanently"}])
    def test_a_page_that_is_not_a_list_is_an_error_not_the_end(
        self, monkeypatch, body: dict[str, Any]
    ) -> None:
        """An empty body (`_json` reads it as `{}`) or an object on page 2
        ended the listing as complete with page 1 only, 150 unread (N3)."""
        server = _Pulls(250)
        server.instead[2] = body

        with pytest.raises(GitHubError):
            _list_all(monkeypatch, server)


# -- The pass when the listing stops at the cap (TheHub #62869, B2) -------------

OTHER = "b" * 40


def _approve_another(client, admin_auth, github, number: int, sha: str) -> None:
    """Pull request `number` at a head of its own, approved, its check green."""
    repo = github.repos[REPO]
    repo.pull_requests.append(
        PullRequest(
            number=number,
            url=f"https://github.test/{REPO}/pull/{number}",
            head_branch=f"feat/{number}",
            title="Another approved change",
            head_sha=sha,
            base_branch=SIDE,
        )
    )
    repo.comparisons[(SIDE, sha)] = Comparison(
        files=[
            PullRequestFile(
                filename="docs/b.md", status="modified", additions=1, deletions=1, patch="@@ +x"
            )
        ],
        merge_base_sha=SIDE_BASE,
    )
    body = _request(client, _agent(client, admin_auth), number=number).json()
    assert _decide(client, admin_auth, body).json()["state"] == "approved"
    assert _checks(github, sha)[-1]["conclusion"] == "success"


def _listings(github) -> int:
    return github.calls.count(("list_all_open_pull_requests", REPO))


class TestThePassPastTheCap:
    """Past the cap the pass cannot see who shares a head. A sharer in the
    unlisted tail (the newest) left an approval that was already green
    green, when its own delivery was lost: deliveries are lost on every
    backend restart. Nobody is ruled out, so every green approval of the
    repository is held."""

    def test_an_approval_already_green_is_held_when_its_sharer_is_past_the_cap(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """The reviewer's probe: #7 green, a cap of one page, 100 others,
        then #8 at #7's head as the 102nd. No delivery for #8: the pass alone."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        monkeypatch.setattr(pull_requests, "OPEN_PULL_REQUEST_PAGES", 1)
        _fillers(github, count=100)
        _second(github)

        _poll(client, utcnow())

        latest = _latest(github)
        assert latest["conclusion"] is None, "#8 must not merge on #7's approval"
        assert "at least 100 open pull requests" in latest["title"], latest["title"]

        _publish_due(client)
        assert _latest(github)["conclusion"] is None, "the job does not put success back"
        posted = len(_checks(github))
        _poll(client, utcnow())
        _publish_due(client)
        assert len(_checks(github)) == posted, "held once, not every pass"

    def test_every_green_approval_is_held_on_one_listing(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """Two approvals at different heads, one of them for a pull request
        that has since closed: either commit can be another's head. The
        pass hands its listing down, so the repository is listed once."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _approve_another(client, admin_auth, github, 6, OTHER)
        _close(github, 6)
        monkeypatch.setattr(pull_requests, "OPEN_PULL_REQUEST_PAGES", 1)
        _fillers(github, count=100)
        github.calls.clear()

        _poll(client, utcnow())

        assert _checks(github, SHA)[-1]["conclusion"] is None
        assert _checks(github, OTHER)[-1]["conclusion"] is None
        assert _listings(github) == 1

    def test_the_hold_clears_once_the_listing_is_complete_again(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """Failing closed is not failing for good: with #8 closed and fewer
        than the cap open, the next pass and job post the approval green."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        monkeypatch.setattr(pull_requests, "OPEN_PULL_REQUEST_PAGES", 1)
        _fillers(github, count=100)
        _second(github)
        _poll(client, utcnow())
        assert _latest(github)["conclusion"] is None
        for number in (8, 9, 10):
            _close(github, number)

        _poll(client, utcnow())
        _publish_due(client)

        assert _latest(github)["conclusion"] == "success"

    def test_under_the_cap_the_pass_lists_once_and_holds_the_sharer(
        self, client, admin_auth, github
    ) -> None:
        """The decision the pass makes for a listed sharer reads the pass's
        listing, not a second one per approval."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)
        github.calls.clear()

        _poll(client, utcnow())

        assert _latest(github)["conclusion"] is None
        assert "#8" in _latest(github)["title"]
        assert _listings(github) == 1


class TestTheHeldTextSaysWhy:
    def test_a_listing_that_failed_is_not_called_the_cap(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """#8's delivery holds the check on what on_head read, though the
        listing raised. The check says GitHub did not answer, not that the
        repository has too many open (N5)."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _second(github)

        async def down(*_: Any, **__: Any) -> Any:
            raise GitHubError("pulls -> 502", status=502)

        monkeypatch.setattr(github, "list_all_open_pull_requests", down)

        deliver(client, "pull_request", _opened("opened"))

        latest = _latest(github)
        assert latest["conclusion"] is None
        assert "#8" in latest["title"]
        assert "GitHub did not answer" in latest["summary"], latest["summary"]
        assert "at least" not in latest["summary"]
