"""A retarget voids a pull request approval within one webhook delivery (TheHub #62710).

#62675 binds an approval to the base branch and merge base its diff was taken
from, but only the `pull-request-stamps` pass enforced it. The webhook
ignored `pull_request.edited`, so for up to a pass (about 120 s) after a
retarget the `independent-review` check stayed green on an approval of a
different diff, and the merge queue (TheHub #62418) reads that check.

An `edited` delivery whose `changes` name the base now runs the pass's own
rule for that pull request at once: the stale request is superseded and a new
one opened on the diff as it stands. The payload is a trigger only; the pull
request is read from GitHub again, so a replay finds nothing to do.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mykronos.approvals import pull_requests
from mykronos.github.client import GitHubError
from mykronos.schemas import utcnow
from tests.conftest import REPO
from tests.test_onboarding import deliver, onboard, sign
from tests.test_pull_request_base_binding import (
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
    _pending,
    _state,
)
from tests.test_pull_request_review import _checks, _poll

#: GitHub's `pull_request.edited` delivery for a base change (#7 retargeted
#: from feat/stack onto main), trimmed to the fields a handler could read.
RECORDED = Path(__file__).parent / "fixtures" / "webhooks" / "pull_request_edited_base.json"


@pytest.fixture(autouse=True)
def required(client, admin_auth, github) -> None:
    onboard(client, admin_auth)
    github.repos[REPO].branch_protection[MAIN] = {
        "required_status_checks": {"checks": [{"context": pull_requests.CHECK_NAME}]}
    }
    pull_requests._first_seen.clear()


def _recorded() -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(RECORDED.read_text(encoding="utf-8"))
    assert payload["repository"]["full_name"] == REPO
    assert payload["pull_request"]["head"]["sha"] == SHA
    return payload


def _retargeted(github) -> None:
    """GitHub after the retarget: #7 merges into main, and its diff against
    main carries the side branch's policy edit."""
    _open(github, MAIN)
    _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)


def _github_calls(github, since: int) -> list[str]:
    return [name for name, _ in github.calls[since:]]


class TestARetargetDelivery:
    def test_supersedes_the_approval_within_that_delivery(
        self, client, admin_auth, github
    ) -> None:
        """AC1: no pass runs here; the delivery alone moves the check off green."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _retargeted(github)

        response = deliver(client, "pull_request", _recorded())

        assert response.status_code == 200, response.text
        assert _state(client, old["id"]) == "superseded", "voided by the delivery, not a pass"
        body = response.json()
        assert body["handled"] == "pull_request.edited"
        assert body["superseded"] == [old["id"]]
        [pending] = _pending(client, admin_auth)
        assert body["opened"] == [pending["id"]]
        assert pending["subject_ref"] == f"{REPO}#7@{SHA}"
        assert pending["tier"] == "governance", "the tier is recomputed on the new diff"
        latest = _checks(github)[-1]
        assert latest["conclusion"] is None, "independent-review is back in progress"
        moved = [p for e, p in _events(client, old["id"]) if e == "base_moved"]
        assert moved == [
            {
                "carried": False,
                "reason": "retargeted",
                "base_branch": MAIN,
                "previous_base_branch": SIDE,
                "previous_merge_base_sha": SIDE_BASE,
            }
        ]

    def test_a_replayed_delivery_is_idempotent(self, client, admin_auth, github) -> None:
        """GitHub redelivers. The second copy reads the same pull request and
        finds the new request already bound to main: nothing changes."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _retargeted(github)
        first = deliver(client, "pull_request", _recorded()).json()
        posted = len(_checks(github))

        again = deliver(client, "pull_request", _recorded())

        assert again.status_code == 200, again.text
        assert again.json()["superseded"] == [] and again.json()["opened"] == []
        assert [r["id"] for r in _pending(client, admin_auth)] == first["opened"]
        assert len(_checks(github)) == posted, "nothing posted twice"
        assert [e for e, _ in _events(client, old["id"])].count("base_moved") == 1

    def test_the_pass_after_it_finds_nothing_to_do(self, client, admin_auth, github) -> None:
        """Idempotent with the periodic pass: both apply one rule."""
        _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _retargeted(github)
        opened = deliver(client, "pull_request", _recorded()).json()["opened"]
        posted = len(_checks(github))

        assert _poll(client, utcnow()) == []
        assert [r["id"] for r in _pending(client, admin_auth)] == opened
        assert len(_checks(github)) == posted

    def test_github_not_answering_voids_nothing(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """The pull request is read again rather than trusted from the
        payload; when that read fails the pass retries, as for any question
        GitHub did not answer. The delivery still gets a 200."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _retargeted(github)

        async def down(*args: Any, **kwargs: Any) -> None:
            raise GitHubError("pulls -> 502", status=502)

        monkeypatch.setattr(github, "get_pull_request", down)

        response = deliver(client, "pull_request", _recorded())

        assert response.status_code == 200, response.text
        assert "error" in response.json()
        assert _state(client, old["id"]) == "approved"

    def test_a_pull_request_nobody_asked_about_gets_no_request(
        self, client, admin_auth, github
    ) -> None:
        """The delivery holds existing requests to their base; it does not
        open one where the job's grace period has not run."""
        _retargeted(github)

        response = deliver(client, "pull_request", _recorded())

        assert response.status_code == 200, response.text
        assert response.json()["opened"] == []
        assert _pending(client, admin_auth) == []


class TestOtherEditsAndForgeries:
    def test_an_edit_without_a_base_change_does_nothing(
        self, client, admin_auth, github
    ) -> None:
        """A title edit is not a retarget: GitHub is not even asked."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        payload = _recorded()
        payload["changes"] = {"title": {"from": "An older title"}}
        payload["pull_request"]["base"]["ref"] = SIDE
        before, posted = len(github.calls), len(_checks(github))

        response = deliver(client, "pull_request", payload)

        assert response.status_code == 200, response.text
        assert "ignored" in response.json()
        assert _state(client, old["id"]) == "approved"
        assert _github_calls(github, before) == []
        assert len(_checks(github)) == posted

    @pytest.mark.parametrize("secret", ["wrong", None])
    def test_a_forged_or_unsigned_delivery_is_refused(
        self, client, admin_auth, github, secret
    ) -> None:
        """The signature is the trust boundary, as for every other event:
        an unsigned retarget voids nothing and asks GitHub nothing."""
        old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
        _retargeted(github)
        before = len(github.calls)

        if secret is None:
            response = client.post(
                "/webhooks/github",
                content=json.dumps(_recorded()).encode(),
                headers={"X-GitHub-Event": "pull_request", "Content-Type": "application/json"},
            )
        else:
            response = deliver(client, "pull_request", _recorded(), secret=secret)

        assert response.status_code == 401
        assert _state(client, old["id"]) == "approved"
        assert _github_calls(github, before) == []

    def test_a_signed_body_that_is_not_an_object_is_refused(self, client) -> None:
        """Read before dispatch now, so a JSON array is a 400, not a 500."""
        body = b"[]"
        response = client.post(
            "/webhooks/github",
            content=body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": sign(body),
                "Content-Type": "application/json",
            },
        )
        assert response.status_code == 400
