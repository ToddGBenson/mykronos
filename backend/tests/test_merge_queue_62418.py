"""The merge queue's trust anchor, on the platform side (TheHub #62418).

The `independent-review` check run is the one thing every repository's
default branch requires from the platform's App. These tests hold the three
things that stamp must never do:

- pass for a reviewer that is a model the change names (the reviewer-model
  rule, one setting, checked when the reviewer is picked and again when the
  check is posted);
- pass at a head nobody approved, except where the platform itself finds the
  change is the same as an approved head's (a clean merge of the base);
- carry an approval across a change to the pull request's own files.
"""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from mykronos.approvals import pull_requests, reviewer
from mykronos.approvals.policy import cached_policy
from mykronos.db.models import ApprovalRequest, Delegation
from mykronos.github.client import CommitInfo, Comparison, PullRequest, PullRequestFile
from mykronos.schemas import utcnow
from tests.conftest import REPO
from tests.test_onboarding import onboard

SHA = "a" * 40
NEXT_SHA = "b" * 40
OPUS = "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
FABLE = "Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>"
SONNET = "Co-Authored-By: Claude Sonnet 4.6 <noreply@anthropic.com>"


def _commit(sha: str, trailer: str | None = OPUS, **kw: Any) -> CommitInfo:
    message = "feat: a change" + (f"\n\n{trailer}" if trailer else "")
    return CommitInfo(sha=sha, message=message, **kw)


def _file(path: str) -> PullRequestFile:
    return PullRequestFile(filename=path, status="modified", additions=1, deletions=1,
                           patch="@@ +x")


def _settings(**kw: Any) -> SimpleNamespace:
    base = {"pull_request_reviewer_rule": "per_pr", "reviewer_model": "claude-opus-5-5",
            "reviewer_alternate_model": "claude-fable-5-2"}
    return SimpleNamespace(**{**base, **kw})


def _evidence(*trailers: str | None, complete: bool | None = None, body: str = "") -> dict:
    commits = [_commit(f"{i:040x}", t) for i, t in enumerate(trailers)]
    models, whole = pull_requests.builder_models(commits, body, truncated=False)
    return {"builder_models": models,
            "builder_models_complete": whole if complete is None else complete}


# -- Builders: who the change says built it ------------------------------------


class TestBuilderModels:
    def test_trailers_are_read(self) -> None:
        models, complete = pull_requests.builder_models(
            [_commit("1" * 40, OPUS), _commit("2" * 40, FABLE)], "", truncated=False)
        assert models == ["Claude Fable 5.2", "Claude Opus 5.5"] and complete

    def test_an_unattributed_commit_leaves_the_builder_unknown(self) -> None:
        _, complete = pull_requests.builder_models(
            [_commit("1" * 40, OPUS), _commit("2" * 40, None)], "", truncated=False)
        assert complete is False

    def test_a_merge_and_a_signed_dependabot_commit_need_no_trailer(self) -> None:
        _, complete = pull_requests.builder_models(
            [_commit("1" * 40, OPUS), _commit("2" * 40, None, parents=2),
             _commit("3" * 40, None, author="dependabot[bot]", verified=True)],
            "", truncated=False)
        assert complete is True

    def test_an_unsigned_dependabot_commit_is_not_excused(self) -> None:
        _, complete = pull_requests.builder_models(
            [_commit("3" * 40, None, author="dependabot[bot]", verified=False)], "",
            truncated=False)
        assert complete is False

    def test_a_built_by_line_adds_a_model_and_a_cut_list_is_incomplete(self) -> None:
        models, complete = pull_requests.builder_models(
            [_commit("1" * 40, OPUS)], "Some text\nBuilt-by: Claude Fable 5.2\n", truncated=True)
        assert "Claude Fable 5.2" in models and complete is False


# -- The rule: which model reviews -----------------------------------------------


class TestTheReviewerModelRule:
    @pytest.mark.parametrize(
        ("trailers", "expected"),
        [
            ((OPUS,), "claude-fable-5-2"),    # an Opus build: Fable reviews
            ((FABLE,), "claude-opus-5-5"),    # a Fable build: Opus reviews
            ((SONNET,), "claude-opus-5-5"),   # a Sonnet build: Opus, as #855 does
            ((OPUS, FABLE), None),            # both named: a person approves
            (("Co-Authored-By: Claude <noreply@anthropic.com>",), None),  # bare Claude
            (("Co-Authored-By: Claude Opus <noreply@anthropic.com>",), "claude-fable-5-2"),
            ((OPUS, None), None),             # an unattributed commit
        ],
    )
    def test_per_pr_never_picks_a_model_the_change_names(self, trailers, expected) -> None:
        model, _ = pull_requests.reviewer_model_for(_settings(), _evidence(*trailers))
        assert model == expected

    def test_the_default_is_per_pr(self) -> None:
        from mykronos.config import Settings

        assert Settings.model_fields["pull_request_reviewer_rule"].default == "per_pr"
        unset = SimpleNamespace(reviewer_model="claude-opus-5-5",
                                reviewer_alternate_model="claude-fable-5-2")
        assert pull_requests.reviewer_model_for(unset, _evidence(OPUS))[0] == "claude-fable-5-2"

    def test_different_family_sends_every_claude_build_to_a_person(self) -> None:
        rule = _settings(pull_request_reviewer_rule="different_family")
        for trailer in (OPUS, FABLE, SONNET):
            assert pull_requests.reviewer_model_for(rule, _evidence(trailer))[0] is None

    def test_an_unknown_rule_picks_no_reviewer(self) -> None:
        model, why = pull_requests.reviewer_model_for(
            _settings(pull_request_reviewer_rule="anyone"), _evidence(OPUS))
        assert model is None and "not one of" in why

    def test_evidence_from_before_the_rule_picks_no_reviewer(self) -> None:
        assert pull_requests.reviewer_model_for(_settings(), {})[0] is None

    def test_no_alternate_means_an_opus_build_waits_for_a_person(self) -> None:
        model, _ = pull_requests.reviewer_model_for(
            _settings(reviewer_alternate_model=""), _evidence(OPUS))
        assert model is None


class TestTheStampChecksItAgain:
    def _decision(self, model: str, kind: str = "agent", verdict: str = "approve") -> Any:
        return SimpleNamespace(verdict=verdict, approver_kind=kind,
                               approver_provenance={"model": model, "family": model})

    def test_an_agent_of_the_builders_model_is_not_independent(self) -> None:
        why = pull_requests.independence_violation(
            _settings(), _evidence(OPUS), [self._decision("claude-opus-5-5")])
        assert why and "claude-opus-5-5" in why

    def test_another_model_and_a_person_are(self) -> None:
        ev = _evidence(OPUS)
        assert pull_requests.independence_violation(
            _settings(), ev, [self._decision("claude-fable-5-2")]) is None
        assert pull_requests.independence_violation(
            _settings(), ev, [self._decision("", kind="human")]) is None

    def test_an_agent_approval_with_the_builder_unknown_is_not_independent(self) -> None:
        assert pull_requests.independence_violation(
            _settings(), _evidence(OPUS, None), [self._decision("claude-fable-5-2")])


# -- End to end: the reviewer the platform starts -----------------------------------


@pytest.fixture
def onboarded(client, admin_auth):
    onboard(client, admin_auth)


def _open_pr(github, paths: list[str], *, sha: str = SHA, commits: list[CommitInfo] | None = None,
             number: int = 7) -> None:
    repo = github.repos[REPO]
    repo.pull_requests = [p for p in repo.pull_requests if p.number != number]
    repo.pull_requests.append(PullRequest(
        number=number, url=f"https://github.test/{REPO}/pull/{number}", head_branch="feat/x",
        title="A change", head_sha=sha, changed_files=len(paths)))
    repo.pull_request_files[number] = [_file(p) for p in paths]
    repo.comparisons[("main", sha)] = Comparison(
        files=[_file(p) for p in paths],
        commits=commits if commits is not None else [_commit(sha)], ahead_by=1)


def _checks(github, sha: str = SHA) -> list[dict[str, Any]]:
    return [c for c in github.repos[REPO].check_runs
            if c["head_sha"] == sha and c["name"] == pull_requests.CHECK_NAME]


def _live_reviewer(client, monkeypatch, seen: list[dict[str, Any]], verdict: str = "approve"):
    with client.app.state.db.session() as session:
        session.add(Delegation(
            granted_by="operator", grant_request_id="test", duty=pull_requests.DUTY,
            tiers=["routine"], approver_families=["claude-opus-5-5", "claude-fable-5-2"],
            sampling=0.0, expires_at=utcnow() + timedelta(days=1)))
    answer = {"verdict": verdict, "rationale": "Documentation only; no executable change.", "checks": []}

    def create(**kwargs: Any) -> Any:
        seen.append(kwargs)
        response = SimpleNamespace(
            stop_reason="end_turn", model=kwargs["model"],
            content=[SimpleNamespace(type="text", text=json.dumps(answer))])
        response._request_id = "req_62418"
        return response

    fake = SimpleNamespace(messages=SimpleNamespace(create=create))
    monkeypatch.setattr(client.app.state.settings, "reviewer_api_key", "test-key")
    monkeypatch.setattr(client.app.state.settings, "reviewer_mode", "live")
    monkeypatch.setattr(reviewer.anthropic, "Anthropic", lambda api_key: fake)


def _ask_and_review(client, admin_auth):
    body = client.post("/api/approvals/pull-requests",
                       json={"repo": REPO, "number": 7}, headers=admin_auth).json()
    response = client.post(f"/api/approvals/{body['id']}/independent-review", headers=admin_auth)
    return body, response


class TestAC2TheReviewerIsNeverTheBuildersModel:
    def test_an_opus_build_is_reviewed_by_fable_and_goes_green(
        self, client, admin_auth, github, onboarded, monkeypatch
    ) -> None:
        seen: list[dict[str, Any]] = []
        _live_reviewer(client, monkeypatch, seen)
        _open_pr(github, ["docs/a.md"])

        _, response = _ask_and_review(client, admin_auth)

        assert response.status_code == 200, response.text
        assert response.json()["state"] == "approved", response.text
        assert seen[0]["model"] == "claude-fable-5-2"
        assert _checks(github)[-1]["conclusion"] == "success"

    def test_with_no_other_model_the_review_does_not_run_and_nothing_goes_green(
        self, client, admin_auth, github, onboarded, monkeypatch
    ) -> None:
        seen: list[dict[str, Any]] = []
        _live_reviewer(client, monkeypatch, seen)
        monkeypatch.setattr(client.app.state.settings, "reviewer_alternate_model", "")
        _open_pr(github, ["docs/a.md"])

        body, response = _ask_and_review(client, admin_auth)

        assert seen == []
        assert response.status_code >= 400
        assert "model the change names" in response.text
        assert all(c["conclusion"] != "success" for c in _checks(github))

    def test_if_the_pick_were_wrong_the_stamp_still_refuses(
        self, client, admin_auth, github, onboarded, monkeypatch
    ) -> None:
        """A bug in the pick (simulated) does not reach the check: the stamp
        re-reads the approving model against the change's builders."""
        seen: list[dict[str, Any]] = []
        _live_reviewer(client, monkeypatch, seen)
        monkeypatch.setattr(pull_requests, "reviewer_model_for",
                            lambda settings, evidence: ("claude-opus-5-5", "forced"))
        _open_pr(github, ["docs/a.md"])

        _, response = _ask_and_review(client, admin_auth)

        assert seen[0]["model"] == "claude-opus-5-5"
        assert response.json()["state"] == "approved"
        latest = _checks(github)[-1]
        assert latest["conclusion"] == "failure"
        assert "Not independent" in latest["title"]


# -- Carrying an approval (and not) ------------------------------------------------


def _poll(client, now) -> list[str]:
    policy = cached_policy(client.app.state.settings.approval_policy_path)
    return asyncio.run(pull_requests.request_missing(
        client.app.state.db, policy, client.app.state.github_factory, now=now))


class TestAnApprovalCarriesOnlyAcrossTheSameChange:
    @pytest.fixture
    def approved(self, client, admin_auth, github, onboarded):
        github.repos[REPO].branch_protection["main"] = {
            "required_status_checks": {"checks": [{"context": pull_requests.CHECK_NAME}]}}
        pull_requests._first_seen.clear()
        _open_pr(github, ["docs/a.md"])
        credential = client.post("/api/agents/credentials", json={"family": "claude-opus-5.5"},
                                 headers=admin_auth)
        agent = {"Authorization": f"Bearer {credential.json()['token']}"}
        body = client.post("/api/approvals/pull-requests", json={"repo": REPO, "number": 7},
                           headers=agent).json()
        decided = client.post(f"/api/approvals/{body['id']}/decisions", json={
            "verdict": "approve", "rationale": "Read the diff; it is docs only.",
            "evidence_digest": body["evidence_digest"]}, headers=admin_auth)
        assert decided.json()["state"] == "approved", decided.text
        return body

    def _move(self, github, *, step_files: list[str], status: str = "ahead",
              head_files: list[str] = ("docs/a.md",)) -> None:
        """The pull request's head moves to NEXT_SHA (a merge of main)."""
        _open_pr(github, list(head_files), sha=NEXT_SHA,
                 commits=[_commit(SHA), _commit(NEXT_SHA, None, parents=2)])
        github.repos[REPO].comparisons[(SHA, NEXT_SHA)] = Comparison(
            files=[_file(p) for p in step_files], status=status, ahead_by=1)

    def test_a_clean_merge_of_main_carries_it(self, client, github, approved) -> None:
        self._move(github, step_files=["src/elsewhere.py"])

        assert _poll(client, utcnow()) == []  # no new request: it carried

        latest = _checks(github, NEXT_SHA)[-1]
        assert latest["conclusion"] == "success"
        assert "carried" in latest["title"]
        assert _poll(client, utcnow()) == []  # and is posted once
        assert len(_checks(github, NEXT_SHA)) == 1

    def test_a_change_to_the_prs_own_file_does_not(self, client, github, approved) -> None:
        self._move(github, step_files=["docs/a.md"])
        start = utcnow()

        assert _poll(client, start) == []
        assert _checks(github, NEXT_SHA) == []
        [opened] = _poll(client, start + timedelta(minutes=11))  # asks for a new approval
        with client.app.state.db.session() as session:
            assert session.get(ApprovalRequest, opened).subject_ref.endswith(NEXT_SHA)
        assert _checks(github, NEXT_SHA)[-1]["conclusion"] is None

    def test_a_new_file_in_the_pr_does_not(self, client, github, approved) -> None:
        self._move(github, step_files=["src/new.py"], head_files=["docs/a.md", "src/new.py"])
        _poll(client, utcnow())
        assert all(c["conclusion"] != "success" for c in _checks(github, NEXT_SHA))

    def test_a_head_that_does_not_descend_from_the_approved_one_does_not(
        self, client, github, approved
    ) -> None:
        self._move(github, step_files=["src/elsewhere.py"], status="diverged")
        _poll(client, utcnow())
        assert all(c["conclusion"] != "success" for c in _checks(github, NEXT_SHA))

    def test_a_cut_listing_does_not(self, client, github, approved) -> None:
        self._move(github, step_files=[f"src/f{i}.py" for i in range(300)])
        _poll(client, utcnow())
        assert all(c["conclusion"] != "success" for c in _checks(github, NEXT_SHA))
