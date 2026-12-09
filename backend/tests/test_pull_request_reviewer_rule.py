"""The pull request reviewer is one model, and builder text never picks it (D-184).

TheHub #62418, PR 2 of 2: operator decision Q2(a) of 2026-12-01 gives pull
requests their own platform reviewer, a model other than the builder's. The
12-01 review of #1246 (B5) measured a rule that read the builder from the
change's own text and could be steered by it: a Sonnet trailer on an Opus
build got the Opus reviewer, `Co-Authored-By: Claude Code` counted as naming
a model, and a change made only of merge commits counted as complete.

Here the reviewer is `pull_request_reviewer_model` for every pull request.
What a change says about its builder can only take that reviewer away (a
person decides), never choose another, and the rule is asked again where an
approval is recorded (`engine.decide`) and where one is carried.
"""

from __future__ import annotations

import json
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from mykronos.adminauth import Principal
from mykronos.approvals import engine, pr_reviewer, pull_requests, reviewer
from mykronos.approvals.policy import cached_policy
from mykronos.config import Settings
from mykronos.db.models import ApprovalDecision, ApprovalRequest, Delegation
from mykronos.github.client import CommitInfo, Comparison, PullRequest, PullRequestFile
from mykronos.schemas import utcnow
from tests.conftest import REPO
from tests.test_onboarding import onboard
from tests.test_pull_request_review import _agent, _checks, _decide, _poll, _request

FABLE = "claude-fable-5-2"
OPUS = "claude-opus-5-5"
SHA = "a" * 40
NEW = "b" * 40
MAIN = "main"
M1, M2 = "2" * 40, "7" * 40
DOCS = ["docs/a.md"]
RATIONALE = "Read the diff against the evidence; the change does what it says."


def _trailer(name: str) -> str:
    return f"A change\n\nCo-Authored-By: {name} <noreply@anthropic.com>"


def _commit(message: str, sha: str = "c" * 40, parents: int = 1, **kw: Any) -> CommitInfo:
    return CommitInfo(sha=sha, message=message, parents=tuple("p" * 40 for _ in range(parents)),
                      **kw)


def _settings(**kw: Any) -> Settings:
    return Settings(**kw)


def _evidence(commits: list[CommitInfo], body: str = "", truncated: bool = False) -> dict[str, Any]:
    return pr_reviewer.builders(commits, body, truncated=truncated)


# -- What the change says, and what it can do -------------------------------------


#: (id, commits, description, the reviewer picked). B5's table from the
#: 12-01 review, plus the omissions: no row picks anything but the setting's
#: model, and none picks `reviewer_model`.
B5 = [
    ("opus-honest", [_commit(_trailer("Claude Opus 5.5"))], "", FABLE),
    ("sonnet-claimed", [_commit(_trailer("Claude Sonnet 4.6"))], "", FABLE),
    ("fable-claimed", [_commit(_trailer("Claude Fable 5.2"))], "", None),
    ("fable-without-version", [_commit(_trailer("Claude Fable"))], "", None),
    ("fable-in-the-description", [_commit(_trailer("Claude Opus 5.5"))],
     "Built-by: Claude Fable 5.2", None),
    ("claude-code", [_commit(_trailer("Claude Code"))], "", None),
    ("bare-claude", [_commit(_trailer("Claude"))], "", None),
    ("no-trailer", [_commit("A change")], "", None),
    ("merge-commit-only", [_commit("Merge branch 'main'", parents=2)], "", None),
    ("one-commit-of-two-unnamed",
     [_commit(_trailer("Claude Opus 5.5")), _commit("fixup", sha="d" * 40)], "", None),
    ("claude-code-beside-a-model",
     [_commit(_trailer("Claude Opus 5.5") + "\nCo-Authored-By: Claude Code <x@y.test>")], "",
     None),
    ("claude-code-in-the-description", [_commit(_trailer("Claude Opus 5.5"))],
     "Built-by: Claude Code", None),
    ("a-merge-beside-a-named-commit",
     [_commit(_trailer("Claude Opus 5.5")), _commit("Merge branch 'main'", "e" * 40, 2)], "",
     FABLE),
    ("a-person-co-author-only", [_commit("A change\n\nCo-Authored-By: Jo <jo@x.test>")], "",
     None),
    # S1 of the #1322 review: Dependabot's author and a verified signature are
    # not enough; GitHub must have committed it (web-flow).
    ("dependabot-signed", [_commit("Bump x", author_login="dependabot[bot]", verified=True,
                                   committer_login="web-flow")], "", FABLE),
    ("dependabot-author-signed-by-another-committer",
     [_commit("Bump x", author_login="dependabot[bot]", verified=True,
              committer_login="someone")], "", None),
    # Nit of the #1322 review: any Fable, whatever its version, is the reviewer's.
    ("fable-another-version", [_commit(_trailer("Claude Fable 4"))], "", None),
    ("fable-zero-padded", [_commit(_trailer("Claude Fable 05.2"))], "", None),
    ("dependabot-unsigned", [_commit("Bump x", author_login="dependabot[bot]")], "", None),
    ("an-agent-on-a-dependabot-branch",
     [_commit("Bump x", author_login="dependabot[bot]", verified=True),
      _commit("tweak", "f" * 40)], "", None),
]


@pytest.mark.parametrize(("commits", "body", "picked"), [c[1:] for c in B5],
                         ids=[c[0] for c in B5])
def test_builder_text_only_ever_takes_the_reviewer_away(
    commits: list[CommitInfo], body: str, picked: str | None
) -> None:
    chosen, why = pr_reviewer.pick(_settings(), _evidence(commits, body))

    assert chosen == picked, why
    assert chosen != OPUS


def test_a_commit_list_github_cut_short_gets_no_agent() -> None:
    evidence = _evidence([_commit(_trailer("Claude Opus 5.5"))], truncated=True)

    assert evidence["builder_models_complete"] is False
    assert pr_reviewer.pick(_settings(), evidence)[0] is None


def test_evidence_from_before_the_rule_gets_no_agent() -> None:
    chosen, why = pr_reviewer.pick(_settings(), {"head_sha": SHA})

    assert chosen is None and "predates" in why


@pytest.mark.parametrize(("rule", "picked"), [
    ("per_pr", FABLE), ("PER_PR", FABLE), ("person", None), ("different_family", None), ("", None),
])
def test_the_one_setting_and_its_rollback(rule: str, picked: str | None) -> None:
    evidence = _evidence([_commit(_trailer("Claude Opus 5.5"))])

    assert pr_reviewer.pick(_settings(pull_request_reviewer_rule=rule), evidence)[0] == picked


def test_a_reviewer_model_with_no_family_fails_closed() -> None:
    evidence = _evidence([_commit(_trailer("Claude Opus 5.5"))])
    settings = _settings(pull_request_reviewer_model="some-model")

    assert pr_reviewer.pick(settings, evidence)[0] is None
    assert pr_reviewer.pull_request_model(settings) is None


# -- Whose approval counts: `decide` asks the rule again ----------------------------


SONNET_BUILT = _evidence([_commit(_trailer("Claude Sonnet 4.6"))])


@pytest.mark.parametrize(("evidence", "provenance", "refused"), [
    (SONNET_BUILT, {"family": FABLE, "model": FABLE}, False),
    (SONNET_BUILT, {"family": FABLE}, False),
    (SONNET_BUILT, {"family": OPUS, "model": OPUS}, True),
    (SONNET_BUILT, {"family": FABLE, "model": OPUS}, True),
    (SONNET_BUILT, {}, True),
    (_evidence([_commit(_trailer("Claude Fable 5.2"))]), {"family": FABLE}, True),
    (_evidence([_commit("A change")]), {"family": FABLE}, True),
], ids=["fable", "fable-no-served-model", "opus", "fable-family-opus-answered", "unrecorded",
        "the-change-names-fable", "builder-unknown"])
def test_only_the_rules_model_may_approve(
    evidence: dict[str, Any], provenance: dict[str, Any], refused: bool
) -> None:
    refusal = pr_reviewer.approval_refusal(_settings(), evidence, provenance)

    assert (refusal is not None) is refused, refusal


@pytest.fixture(autouse=True)
def required(client, admin_auth, github) -> None:
    onboard(client, admin_auth)
    github.repos[REPO].branch_protection[MAIN] = {
        "required_status_checks": {"checks": [{"context": pull_requests.CHECK_NAME}]}
    }
    pull_requests._first_seen.clear()


def _policy(client) -> Any:
    return cached_policy(client.app.state.settings.approval_policy_path)


def _files(paths: list[str]) -> list[PullRequestFile]:
    return [
        PullRequestFile(filename=p, status="modified", additions=1, deletions=1, patch="@@ +x")
        for p in paths
    ]


def _pr(github, head: str) -> None:
    fake = github.repos[REPO]
    fake.pull_requests = [p for p in fake.pull_requests if p.number != 7]
    fake.pull_requests.append(
        PullRequest(
            number=7, url=f"https://github.test/{REPO}/pull/7", head_branch="feat/7",
            title="A change", head_sha=head, base_branch=MAIN,
        )
    )


def _at_sha(github, builder: str = "Claude Sonnet 4.6") -> None:
    _pr(github, SHA)
    github.repos[REPO].comparisons[(MAIN, SHA)] = Comparison(
        files=_files(DOCS), merge_base_sha=M1, commits=[_commit(_trailer(builder), SHA)]
    )


def _merged_base(github, *, merge_names: str = "") -> None:
    """#7 merged main into itself: SHA -> NEW, the merge base M1 -> M2."""
    _pr(github, NEW)
    merge = "Merge branch 'main'" + (f"\n\nCo-Authored-By: {merge_names} <x@y.test>"
                                     if merge_names else "")
    github.repos[REPO].comparisons.update({
        (MAIN, NEW): Comparison(
            files=_files(DOCS), merge_base_sha=M2,
            commits=[_commit(_trailer("Claude Sonnet 4.6"), SHA), _commit(merge, NEW, 2)],
        ),
        (SHA, NEW): Comparison(files=_files(["backend/other.py"]), status="ahead"),
        (M1, M2): Comparison(files=_files(["backend/other.py"]), status="ahead"),
        (M1, SHA): Comparison(files=_files(DOCS), merge_base_sha=M1, status="ahead"),
    })


def _delegate(client, family: str) -> None:
    with client.app.state.db.session() as session:
        session.add(
            Delegation(
                granted_by="operator", grant_request_id="test", duty=pull_requests.DUTY,
                tiers=["production", "routine"], approver_families=[family], sampling=0.0,
                expires_at=utcnow() + timedelta(days=1),
            )
        )


def _reviewer_decides(client, body: dict[str, Any], family: str, verdict: str = "approve"):
    db = client.app.state.db
    minted = reviewer._mint_reviewer(db, request_id=body["id"], family=family, started_by="test")
    answering = Principal(
        actor=minted.actor, role=minted.role, kind=minted.kind,
        provenance={**minted.provenance, "model": family},
    )
    return engine.decide(
        db, _policy(client), request_id=body["id"], approver=answering, verdict=verdict,
        rationale=RATIONALE, evidence_digest=body["evidence_digest"],
    )


def _state(client, request_id: str) -> str:
    with client.app.state.db.session() as session:
        return str(session.get(ApprovalRequest, request_id).state)


def _at(client, sha: str) -> list[tuple[str, str]]:
    with client.app.state.db.session() as session:
        return [
            (str(r.id), str(r.state))
            for r in session.query(ApprovalRequest)
            .filter(ApprovalRequest.subject_ref == f"{REPO}#7@{sha}")
            .order_by(ApprovalRequest.created_at)
        ]


class TestDecideAsksTheRule:
    def test_the_evidence_records_who_the_change_says_built_it(
        self, client, admin_auth, github
    ) -> None:
        _at_sha(github)

        body = _request(client, _agent(client, admin_auth)).json()

        with client.app.state.db.session() as session:
            evidence = session.get(ApprovalRequest, body["id"]).evidence
        assert evidence["builder_models"] == ["Claude Sonnet 4.6"]
        assert evidence["builder_models_complete"] is True

    def test_the_pull_request_model_approves_and_the_check_goes_green(
        self, client, admin_auth, github
    ) -> None:
        _delegate(client, FABLE)
        _at_sha(github)
        body = _request(client, _agent(client, admin_auth)).json()

        assert _reviewer_decides(client, body, FABLE).state == "approved"

    def test_the_default_reviewer_may_not_approve_a_pull_request(
        self, client, admin_auth, github
    ) -> None:
        """A delegation naming `reviewer_model` does not let it approve one."""
        _delegate(client, OPUS)
        _at_sha(github, builder="Claude Opus 5.5")
        body = _request(client, _agent(client, admin_auth)).json()

        with pytest.raises(engine.ApprovalError, match="Not independent of the builder"):
            _reviewer_decides(client, body, OPUS)
        assert _state(client, body["id"]) == "pending"

    def test_a_self_review_by_the_reviewers_own_model_is_refused_and_a_person_decides(
        self, client, admin_auth, github
    ) -> None:
        _delegate(client, FABLE)
        _at_sha(github, builder="Claude Fable 5.2")
        body = _request(client, _agent(client, admin_auth)).json()

        with pytest.raises(engine.ApprovalError, match="the reviewer's own model"):
            _reviewer_decides(client, body, FABLE)
        assert "success" not in [c["conclusion"] for c in _checks(github)]
        # No dead end: the request is still pending, and a person decides it.
        assert _decide(client, admin_auth, body).json()["state"] == "approved"
        assert _checks(github)[-1]["conclusion"] == "success"

    def test_a_block_from_any_agent_stands(self, client, admin_auth, github) -> None:
        _delegate(client, OPUS)
        _at_sha(github)
        body = _request(client, _agent(client, admin_auth)).json()

        assert _reviewer_decides(client, body, OPUS, verdict="reject").state == "rejected"

    def test_the_reviewer_is_never_started_on_a_change_that_names_it(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        """`run_review` picks before it spends anything: no model is asked."""
        asked: list[str] = []

        def create(**kwargs: Any) -> Any:
            asked.append(kwargs["model"])
            response = SimpleNamespace(
                stop_reason="end_turn", model=kwargs["model"],
                content=[SimpleNamespace(type="text", text=json.dumps(
                    {"verdict": "approve", "rationale": RATIONALE, "checks": []}))],
            )
            response._request_id = "req"
            return response

        settings = client.app.state.settings
        monkeypatch.setattr(settings, "reviewer_api_key", "test-key")
        monkeypatch.setattr(settings, "reviewer_mode", "live")
        fake = SimpleNamespace(messages=SimpleNamespace(create=create))
        monkeypatch.setattr(reviewer.anthropic, "Anthropic", lambda api_key: fake)
        _delegate(client, FABLE)
        agent = _agent(client, admin_auth)
        _at_sha(github, builder="Claude Fable 5.2")
        body = _request(client, agent).json()

        response = client.post(f"/api/approvals/{body['id']}/independent-review", headers=agent)

        # B2 of the #1322 review: a request that goes to a person is a decision
        # about the request (409), not an outage (503) a caller retries forever.
        assert response.status_code == 409, response.text
        assert "the reviewer's own model" in response.json()["detail"]
        assert asked == []
        assert _state(client, body["id"]) == "pending"

    def test_the_route_reports_the_pull_request_model(self, client, admin_auth) -> None:
        report = client.get("/api/approvals/shadow-reviews", headers=admin_auth).json()

        assert report["model"] == OPUS
        assert report["pull_request_model"] == FABLE


# -- A carry repeats only an approval that would count now ----------------------------


class TestTheCarryAsksTheRule:
    def _approved_by(self, client, admin_auth, github, family: str) -> dict[str, Any]:
        _delegate(client, family)
        _at_sha(github)
        body = _request(client, _agent(client, admin_auth)).json()
        assert _reviewer_decides(client, body, family).state == "approved"
        return body

    def test_the_pull_request_models_approval_carries(self, client, admin_auth, github) -> None:
        old = self._approved_by(client, admin_auth, github, FABLE)
        _merged_base(github)

        _poll(client, utcnow())

        [(_, state)] = _at(client, NEW)
        assert state == "approved"
        assert _state(client, old["id"]) == "superseded"
        assert _checks(github, NEW)[-1]["conclusion"] == "success"

    def test_an_approval_from_before_the_rule_is_not_carried(
        self, client, admin_auth, github
    ) -> None:
        """An agent approval recorded before D-184 deployed: `reviewer_model`
        approved a pull request. It is asked again at the new head."""
        _at_sha(github)
        body = _request(client, _agent(client, admin_auth)).json()
        with client.app.state.db.session() as session:
            row = session.get(ApprovalRequest, body["id"])
            row.state, row.decided_at = "approved", utcnow()
            session.add(ApprovalDecision(
                request_id=row.id, approver=f"agent:{OPUS}:old", approver_kind="agent",
                approver_provenance={"family": OPUS, "model": OPUS, "platform_started": True},
                verdict="approve", rationale=RATIONALE, evidence_digest=row.evidence_digest,
                created_at=utcnow(),
            ))
        _merged_base(github)

        _poll(client, utcnow())

        [(_, state)] = _at(client, NEW)
        assert state == "pending"
        assert "success" not in [c["conclusion"] for c in _checks(github, NEW)]

    def test_a_merge_that_names_the_reviewer_is_not_carried(
        self, client, admin_auth, github
    ) -> None:
        self._approved_by(client, admin_auth, github, FABLE)
        _merged_base(github, merge_names="Claude Fable 5.2")

        _poll(client, utcnow())

        [(_, state)] = _at(client, NEW)
        assert state == "pending"
        assert "success" not in [c["conclusion"] for c in _checks(github, NEW)]

    def test_the_rule_is_read_again_at_the_carry(
        self, client, admin_auth, github, monkeypatch
    ) -> None:
        self._approved_by(client, admin_auth, github, FABLE)
        _merged_base(github)
        monkeypatch.setattr(
            pr_reviewer, "current_settings", lambda: Settings(pull_request_reviewer_rule="person")
        )

        _poll(client, utcnow())

        [(_, state)] = _at(client, NEW)
        assert state == "pending"

    def test_a_persons_approval_carries_as_before(self, client, admin_auth, github) -> None:
        _at_sha(github, builder="Claude Fable 5.2")
        body = _request(client, _agent(client, admin_auth)).json()
        assert _decide(client, admin_auth, body).json()["state"] == "approved"
        _merged_base(github, merge_names="Claude Fable 5.2")

        _poll(client, utcnow())

        [(_, state)] = _at(client, NEW)
        assert state == "approved"



# -- The #1322 review: B1, B2, S1-S5 ------------------------------------------------


class TestTheParserIsLinear:
    """B1: the trailer and Built-by patterns were quadratic on builder text."""

    @pytest.mark.parametrize("where", ["trailer", "built-by"])
    def test_a_40k_whitespace_line_is_read_fast_and_goes_to_a_person(self, where: str) -> None:
        import time

        padded = "a" + " " * 40_000 + "b"
        if where == "trailer":
            commits = [_commit(f"A change\n\nCo-Authored-By: {padded} <x@y.test>")]
            body = ""
        else:
            commits = [_commit(_trailer("Claude Sonnet 4.6"))]
            body = f"Built-by: {padded}"

        started = time.perf_counter()
        evidence = _evidence(commits, body)
        elapsed = time.perf_counter() - started

        assert elapsed < 0.05, f"{elapsed:.3f} s"
        assert evidence["builder_models_complete"] is False
        assert "characters" in evidence["builder_models_gap"]

    def test_a_name_over_80_characters_goes_to_a_person(self) -> None:
        evidence = _evidence([_commit(_trailer("Claude Sonnet 4.6 " + "x" * 80))])

        assert evidence["builder_models_complete"] is False
        assert pr_reviewer.pick(_settings(), evidence)[0] is None

    def test_the_ordinary_trailer_shapes_still_read(self) -> None:
        evidence = _evidence(
            [_commit("A change\n\n  co-authored-by:   Claude Sonnet 4.6   <a@b.test>  \r")],
            "Intro\n  Built by:  Claude Opus 5.5  \nmore",
        )

        assert evidence["builder_models"] == ["Claude Opus 5.5", "Claude Sonnet 4.6"]
        assert evidence["builder_models_complete"] is True


def test_s1_a_dependabot_pull_request_excuses_its_signed_commits() -> None:
    signed = _commit("Bump x", author_login="dependabot[bot]", verified=True,
                     committer_login="someone")

    excused = pr_reviewer.builders([signed], "", truncated=False, pr_author="dependabot[bot]")
    not_excused = pr_reviewer.builders([signed], "", truncated=False, pr_author="someone")

    assert excused["builder_models_complete"] is True
    assert not_excused["builder_models_complete"] is False


class TestTheSweepIsNotStalled:
    """B2: `pick` refusing raised `ReviewerUnavailableError`, and the shadow
    sweep stopped there on every run."""

    def _pending(self, client, duty: str, tier: str, evidence: dict[str, Any], n: int) -> str:
        now = utcnow()
        with client.app.state.db.session() as session:
            row = ApprovalRequest(
                duty=duty, tier=tier, subject_ref=f"subject-{n}", evidence=evidence,
                evidence_digest="d" * 64, requester_statement="Please review.",
                requested_by=f"agent:claude-sonnet-4-6:b{n}", requester_kind="agent",
                requester_provenance={"family": "claude-sonnet-4-6", "instance": f"b{n}"},
                state="pending", created_at=now + timedelta(seconds=n),
                expires_at=now + timedelta(days=1),
            )
            session.add(row)
            session.flush()
            return str(row.id)

    def test_a_person_only_pull_request_first_in_the_queue_does_not_stop_the_sweep(
        self, client, monkeypatch
    ) -> None:
        asked: list[str] = []

        def create(**kwargs: Any) -> Any:
            asked.append(kwargs["model"])
            response = SimpleNamespace(
                stop_reason="end_turn", model=kwargs["model"],
                content=[SimpleNamespace(type="text", text=json.dumps(
                    {"verdict": "approve", "rationale": RATIONALE, "checks": []}))],
            )
            response._request_id = "req"
            return response

        settings = client.app.state.settings
        monkeypatch.setattr(settings, "reviewer_mode", "shadow")
        fable_built = {"what": "a bundle",
                       **_evidence([_commit(_trailer("Claude Fable 5.2"))])}
        self._pending(client, pull_requests.DUTY, "routine", fable_built, 0)
        others = [
            self._pending(client, pull_requests.DUTY, "routine",
                          {"what": "a bundle", **SONNET_BUILT}, n)
            for n in (1, 2, 3)
        ]
        fake = SimpleNamespace(messages=SimpleNamespace(create=create))

        done = reviewer.shadow_sweep(
            client.app.state.db, _policy(client), settings, limit=3, client=fake
        )

        assert [o.request_id for o in done] == others
        assert asked == [FABLE] * 3


class TestTheTwoHopCarry:
    """S2: the carry follows a chain of carries back to the decision."""

    NEW2, M3 = "9" * 40, "8" * 40

    def _second_merge(self, github) -> None:
        _pr(github, self.NEW2)
        github.repos[REPO].comparisons.update({
            (MAIN, self.NEW2): Comparison(
                files=_files(DOCS), merge_base_sha=self.M3,
                commits=[_commit(_trailer("Claude Sonnet 4.6"), SHA),
                         _commit("Merge branch 'main'", NEW, 2),
                         _commit("Merge branch 'main'", self.NEW2, 2)],
            ),
            (NEW, self.NEW2): Comparison(files=_files(["backend/more.py"]), status="ahead"),
            (M2, self.M3): Comparison(files=_files(["backend/more.py"]), status="ahead"),
            (M2, NEW): Comparison(files=_files(DOCS), merge_base_sha=M2, status="ahead"),
        })

    def _first_hop(self, client, admin_auth, github) -> dict[str, Any]:
        old = TestTheCarryAsksTheRule()._approved_by(client, admin_auth, github, FABLE)
        _merged_base(github)
        _poll(client, utcnow())
        [(_, state)] = _at(client, NEW)
        assert state == "approved"
        return old

    def test_a_fable_approval_carries_twice(self, client, admin_auth, github) -> None:
        self._first_hop(client, admin_auth, github)
        self._second_merge(github)

        _poll(client, utcnow())

        [(_, state)] = _at(client, self.NEW2)
        assert state == "approved"

    def test_an_opus_decision_two_hops_back_is_not_carried(
        self, client, admin_auth, github
    ) -> None:
        old = self._first_hop(client, admin_auth, github)
        with client.app.state.db.session() as session:
            for d in session.query(ApprovalDecision).filter(
                ApprovalDecision.request_id == old["id"]
            ):
                d.approver_provenance = {"family": OPUS, "model": OPUS, "platform_started": True}
        self._second_merge(github)

        _poll(client, utcnow())

        [(_, state)] = _at(client, self.NEW2)
        assert state == "pending"


class TestARefusedCarrySaysWhy:
    """S3: the reviewer rule's refusal was discarded."""

    def test_the_reason_is_on_the_new_requests_chain_and_in_its_statement(
        self, client, admin_auth, github
    ) -> None:
        TestTheCarryAsksTheRule()._approved_by(client, admin_auth, github, FABLE)
        _merged_base(github, merge_names="Claude Fable 5.2")

        _poll(client, utcnow())

        [(carried, state)] = _at(client, NEW)
        assert state == "pending"
        with client.app.state.db.session() as session:
            row = session.get(ApprovalRequest, carried)
            statement = str(row.requester_statement)
            from mykronos.db.models import ApprovalEvent

            events = [
                (e.event, e.payload)
                for e in session.query(ApprovalEvent).filter(ApprovalEvent.request_id == carried)
            ]
        assert "reviewer rule" in statement
        [(_, payload)] = [e for e in events if e[0] == pull_requests.CARRY_REFUSED]
        assert "reviewer rule" in payload["reason"] and "Fable" in payload["reason"]


class TestAnUnknownRuleEndToEnd:
    """S5: an unknown rule value, through `decide` and through the carry."""

    UNKNOWN = "different_family"

    def test_decide_refuses_every_agent(self, client, admin_auth, github, monkeypatch) -> None:
        monkeypatch.setattr(pr_reviewer, "current_settings",
                            lambda: Settings(pull_request_reviewer_rule=self.UNKNOWN))
        _delegate(client, FABLE)
        _at_sha(github)
        body = _request(client, _agent(client, admin_auth)).json()

        with pytest.raises(engine.ApprovalError, match="is not one of"):
            _reviewer_decides(client, body, FABLE)
        assert _state(client, body["id"]) == "pending"

    def test_the_carry_refuses(self, client, admin_auth, github, monkeypatch) -> None:
        TestTheCarryAsksTheRule()._approved_by(client, admin_auth, github, FABLE)
        _merged_base(github)
        monkeypatch.setattr(pr_reviewer, "current_settings",
                            lambda: Settings(pull_request_reviewer_rule=self.UNKNOWN))

        _poll(client, utcnow())

        [(_, state)] = _at(client, NEW)
        assert state == "pending"
