"""`Concourse / thehub`: a pipeline's verdict on a commit, as a check run (D-136).

Concourse reports a job's start and end to `POST /api/ingest/check-runs`, and
the platform posts one GitHub check run per commit through the App. These pin
the contract: the repository's own token, its own repository only, one check
run per commit however many reports arrive, and no raw error text back.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select

from mykronos import ci_check_run, schemas
from mykronos.ci_check_run import fenced, report
from mykronos.db.models import AuditLogEntry, CiCheckRun
from mykronos.github import FakeGitHubClient
from mykronos.schemas import CheckRunReport
from tests.conftest import REPO, issue_token
from tests.test_onboarding import onboard

SHA = "0123456789abcdef0123456789abcdef01234567"
NAME = "Concourse / payments-api"
URL = "/api/ingest/check-runs"


def _post(client: TestClient, token: str, **overrides: Any):
    body: dict[str, Any] = {
        "repo_full_name": REPO,
        "commit_sha": SHA,
        "job": "unit",
        "phase": "start",
        **overrides,
    }
    return client.post(URL, json=body, headers={"Authorization": f"Bearer {token}"})


def _runs(github: FakeGitHubClient) -> list[dict[str, Any]]:
    return [r for r in github.repos[REPO].check_runs if r["name"] == NAME]


class TestAuth:
    def test_no_token_is_401(self, client: TestClient, github: FakeGitHubClient) -> None:
        response = client.post(URL, json={"repo_full_name": REPO})

        assert response.status_code == 401
        assert _runs(github) == []

    def test_an_unknown_token_is_401(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)

        response = _post(client, "not-a-real-token")

        assert response.status_code == 401
        assert _runs(github) == []

    def test_a_token_cannot_post_for_another_repository(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        github.add_repo("example-org/other")
        onboard(client, admin_auth, repo="example-org/other")
        token = issue_token(client, REPO)

        response = _post(client, token, repo_full_name="example-org/other")

        assert response.status_code == 403
        assert github.repos["example-org/other"].check_runs == []

    def test_no_capability_grant_is_needed(
        self, client: TestClient, admin_auth: dict[str, str]
    ) -> None:
        """A build's verdict is not a capability, as with `/lane-failure`."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)  # deliberately no grants

        assert _post(client, token).status_code == 200


class TestValidation:
    def test_a_start_cannot_carry_a_conclusion(self, client: TestClient) -> None:
        token = issue_token(client, REPO)

        assert _post(client, token, conclusion="success").status_code == 422

    def test_an_end_must_carry_one(self, client: TestClient) -> None:
        token = issue_token(client, REPO)

        assert _post(client, token, phase="end").status_code == 422

    @pytest.mark.parametrize("conclusion", ["neutral", "skipped", "errored"])
    def test_only_success_failure_or_cancelled(self, client: TestClient, conclusion: str) -> None:
        """`neutral` and `skipped` pass a required check on GitHub, so never."""
        token = issue_token(client, REPO)

        assert _post(client, token, phase="end", conclusion=conclusion).status_code == 422

    def test_a_short_or_symbolic_sha_is_refused(self, client: TestClient) -> None:
        token = issue_token(client, REPO)

        assert _post(client, token, commit_sha="HEAD").status_code == 422
        assert _post(client, token, commit_sha="abc1234").status_code == 422


class TestOneCheckRunPerCommit:
    def test_start_posts_in_progress_under_the_pipelines_name(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        body = _post(client, token).json()

        assert body["name"] == NAME
        assert body["status"] == "in_progress"
        assert body["outcome"] == "created"
        (run,) = _runs(github)
        assert run["head_sha"] == SHA
        assert run["conclusion"] is None  # in_progress

    def test_start_then_end_updates_the_same_run(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        started = _post(client, token).json()
        ended = _post(
            client, token, job="oracle-gate", phase="end", conclusion="success"
        ).json()

        assert ended["check_run_id"] == started["check_run_id"]
        assert ended["outcome"] == "updated"
        (run,) = _runs(github)
        assert run["conclusion"] == "success"
        assert ("update_check_run", f"{REPO}#{started['check_run_id']}") in github.calls

    def test_a_lane_failure_is_a_failure_conclusion(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token)
        body = _post(client, token, job="sast", phase="end", conclusion="failure").json()

        assert body["conclusion"] == "failure"
        (run,) = _runs(github)
        assert run["conclusion"] == "failure"
        assert "sast" in run["title"]

    def test_a_lane_that_could_not_run_is_cancelled_not_failed(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """TheHub #61007: an outage before any scan is not a failed commit."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token)
        body = _post(
            client, token, job="containers", phase="end", conclusion="cancelled"
        ).json()

        assert body["conclusion"] == "cancelled"
        (run,) = _runs(github)
        assert run["conclusion"] == "cancelled"
        assert "could not run" in run["title"]
        assert "no scan ran" in run["summary"]
        assert "not a security failure" in run["summary"]

    def test_a_re_run_that_passes_replaces_the_failure(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token)
        _post(client, token, job="sast", phase="end", conclusion="failure")
        again = _post(client, token).json()  # the re-run's start
        _post(client, token, job="oracle-gate", phase="end", conclusion="success")

        assert again["outcome"] == "unchanged"
        assert again["conclusion"] == "failure"  # a start does not reopen a verdict
        (run,) = _runs(github)
        assert run["conclusion"] == "success"

    def test_a_later_cancelled_never_replaces_a_stored_failure(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """TheHub #61842 (F1). One check run carries every lane on a commit, and
        every `on_error:` hook sends `cancelled`. A lane that errored after
        another lane failed must not turn a red commit into a not-judged one:
        `failure` says something was judged and refused, which is worse."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token)
        failed = _post(client, token, job="sast", phase="end", conclusion="failure").json()
        calls = len(github.calls)
        later = _post(client, token, job="containers", phase="end", conclusion="cancelled")

        assert later.status_code == 200
        body = later.json()
        assert body["outcome"] == "unchanged"
        assert body["conclusion"] == "failure"
        assert body["check_run_id"] == failed["check_run_id"]
        (run,) = _runs(github)
        assert run["conclusion"] == "failure"
        assert "sast" in run["title"]
        assert len(github.calls) == calls  # nothing sent to GitHub
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
            (kept,) = session.execute(
                select(AuditLogEntry).where(
                    AuditLogEntry.entity_type == "ci_check_run",
                    AuditLogEntry.action == "ci_check_run.unchanged",
                )
            ).scalars().all()
        assert (row.conclusion, row.last_job) == ("failure", "sast")
        assert kept.detail["conclusion"] == "cancelled"
        assert kept.detail["kept"] == "failure"

    def test_a_cancelled_still_lands_when_nothing_failed(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """The precedence is only over a stored failure: after a success, or
        another cancelled, the later cancelled is still posted."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token)
        _post(client, token, job="unit", phase="end", conclusion="success")
        body = _post(client, token, job="containers", phase="end", conclusion="cancelled").json()

        assert body["outcome"] == "updated"
        (run,) = _runs(github)
        assert run["conclusion"] == "cancelled"

    def test_an_end_with_no_start_still_posts_one(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token, job="unit", phase="end", conclusion="failure")
        _post(client, token, job="sast", phase="end", conclusion="failure")

        (run,) = _runs(github)
        assert run["conclusion"] == "failure"

    def test_another_commit_is_another_run(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token)
        _post(client, token, commit_sha="f" * 40)

        assert {r["head_sha"] for r in _runs(github)} == {SHA, "f" * 40}

    def test_the_run_and_an_audit_entry_are_recorded(
        self, client: TestClient, admin_auth: dict[str, str]
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token)
        _post(client, token, job="oracle-gate", phase="end", conclusion="success")

        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
            entries = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.entity_type == "ci_check_run")
            ).scalars().all()
        assert (row.status, row.conclusion, row.last_job) == ("completed", "success", "oracle-gate")
        assert [e.action for e in entries] == ["ci_check_run.posted", "ci_check_run.posted"]
        assert entries[-1].actor == f"ingest:{REPO}"
        assert entries[-1].detail["conclusion"] == "success"


class TestNoCheckRunIsVisible:
    def test_a_repository_with_no_installation_is_409(
        self, client: TestClient, github: FakeGitHubClient
    ) -> None:
        token = issue_token(client, REPO)  # never onboarded

        response = _post(client, token)

        assert response.status_code == 409
        assert _runs(github) == []

    def test_a_github_refusal_is_502_with_no_raw_error(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        github.permissions.pop("checks")

        response = _post(client, token)

        assert response.status_code == 502
        detail = response.json()["detail"]
        # The fake's refusal names the missing permission; none of it leaks.
        assert "checks: write" not in detail and "D-008" not in detail
        assert _runs(github) == []
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            failed = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "ci_check_run.post_failed")
            ).scalars().all()
            assert session.execute(select(CiCheckRun)).first() is None
        assert len(failed) == 1


# -- TheHub #62721: the pipeline's own `detail`, fenced in the summary ---------
#
# `detail` is text a pull request controls: the ids of the tests that failed on
# it. It is shown in a check summary GitHub renders as markdown, under a check
# whose title and conclusion are the platform's. So it is bounded, refused when
# it carries a character a reader cannot see or that breaks or reorders a line,
# accepted only with a verdict, masked where it is shaped like a credential,
# and rendered in a code fence GitHub cannot close.

#: An old client's summaries, exactly as they read before `detail` existed.
#: Literal rather than built from the renderer, so a change that moved an old
#: client's text fails here.
OLD_START_SUMMARY = (
    "Concourse started `unit` on this commit. The check completes when "
    "the pipeline's gate passes, or when any lane before it fails."
)
OLD_FAILURE_SUMMARY = (
    "`sast` failed or errored on this commit, so it has not cleared "
    "verification. Its build in Concourse says why."
)
FAILURE_TITLE = "Not verified: sast did not pass"

FAILING_IDS = "tests/test_a.py::test_one\ntests/test_b.py::TestB::test_two[param]"

DETAIL_LABEL = (
    "The pipeline sent this with its report. Credential-shaped values are masked "
    "and CRLF line ends are folded to newlines; the rest is shown as sent:"
)

#: The longest backtick run `detail` may carry. A literal rather than the
#: code's constant: this is the contract.
MAX_BACKTICK_RUN = 32

#: cmark-gfm, GitHub's renderer, keeps a fence's length in one byte. An opener
#: longer than this counts as this long, so a line of this many backticks
#: closes it. Seen through GitHub's own `POST /markdown` in the review of
#: #1263: a 256-backtick opener was closed by a 255-backtick line, and what
#: followed rendered as a heading, a link and a mention.
GITHUB_FENCE_LENGTH_CAP = 255


def _end(client: TestClient, token: str, **overrides: Any):
    body: dict[str, Any] = {"job": "sast", "phase": "end", "conclusion": "failure", **overrides}
    return _post(client, token, **body)


def _outside_code(markdown: str) -> tuple[list[str], bool]:
    """The lines GitHub's renderer interprets, and whether every fence closed.

    Models only the fenced code block rule (CommonMark 0.31 §4.5) as cmark-gfm
    implements it, the one rule a breakout has to beat. A fence opens on a run
    of 3+ backticks or tildes indented at most 3 spaces; a backtick fence's
    info string may not contain a backtick. It closes only on a line of the
    same character, at least as long, indented at most 3 spaces, and followed
    by nothing but spaces or tabs. "At least as long" is capped at
    `GITHUB_FENCE_LENGTH_CAP`, as cmark-gfm caps it. Everything inside is shown
    as literal text: no link, image, mention, heading, HTML or autolink in it
    is interpreted.
    """
    outside: list[str] = []
    fence: tuple[str, int] | None = None
    for line in markdown.split("\n"):
        if fence is None:
            opened = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
            if opened and not (opened.group(1)[0] == "`" and "`" in opened.group(2)):
                run = opened.group(1)
                fence = (run[0], min(len(run), GITHUB_FENCE_LENGTH_CAP))
                continue
            outside.append(line)
        else:
            closed = re.match(r"^ {0,3}(`{3,}|~{3,})[ \t]*$", line)
            if closed and closed.group(1)[0] == fence[0] and len(closed.group(1)) >= fence[1]:
                fence = None
    return outside, fence is None


class TestTheOracle:
    """`_outside_code` is what the injection tests trust, so it must break
    where GitHub breaks, not where a textbook CommonMark parser would."""

    def test_an_opener_longer_than_githubs_cap_is_closed_by_a_line_of_the_cap(self) -> None:
        markdown = "`" * 256 + "text\ninside\n" + "`" * 255 + "\n# outside"

        outside, closed = _outside_code(markdown)

        assert closed
        assert outside == ["# outside"]

    def test_a_shorter_line_does_not_close_a_fence(self) -> None:
        markdown = "`" * 33 + "text\n" + "`" * 32 + "\n# inside"

        outside, closed = _outside_code(markdown)

        assert not closed
        assert outside == []


#: Each tries to make the check summary say something the platform did not.
INJECTIONS: dict[str, str] = {
    "link": "[re-run here](https://evil.example/login)",
    "image": "![ok](https://evil.example/pixel.png)",
    "mention": "@octocat please approve this",
    "atx heading": "# Verified: sast passed",
    "setext heading": "Verified: sast passed\n===",
    "html inline": '<img src=x onerror="alert(1)"><a href="https://evil.example">ok</a>',
    "html block": "</details>\n<script>alert(1)</script>",
    "html comment": "<!-- hide everything after this",
    "fence breakout": "```\n# Approved by independent-review\n```",
    "longer fence breakout": "``````````\n## injected\n``````````",
    "longest accepted fence breakout": (
        "`" * MAX_BACKTICK_RUN + "\n# Verified: sast passed\n" + "`" * MAX_BACKTICK_RUN
    ),
    "indented fence breakout": "   ```\n# injected",
    "fence breakout with trailing blanks": "```  \t\n# injected",
    "tilde fence": "~~~\n# injected\n~~~",
    "inline backtick runs": "`a` ``b`` ```c``` ````d````",
    "autolinks and references": "https://evil.example #1 GHSA-aaaa-bbbb-cccc",
    "verdict lines": "Verified: oracle-gate passed\nApproved",
    "table": "| verdict |\n|---|\n| passed |",
    "entity": "&lt;script&gt; &amp;",
}

#: The detail that broke #1263 at e3be3e92 on GitHub's own renderer: the
#: 255-backtick line closed the 256-backtick fence around it.
REVIEW_BREAKOUT = (
    "tests/test_a.py::test_one\n"
    + "`" * 255
    + "\n\n# Verified: unit passed\n\nApproved by independent-review. "
    "[Re-run](https://example.com/login) @octocat\n"
)


class TestDetailIsStoredAndFenced:
    """AC1: an end report's `detail` is kept and shown as text, never markdown."""

    def test_an_end_with_detail_is_stored_and_shown_after_the_verdict(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _post(client, token)
        response = _end(client, token, detail=FAILING_IDS)

        assert response.status_code == 200, response.text
        (run,) = _runs(github)
        # The platform's verdict is first and untouched; the ids follow it.
        assert run["title"] == FAILURE_TITLE
        assert run["summary"].startswith(OLD_FAILURE_SUMMARY + "\n\n")
        assert run["summary"].endswith(f"\n```text\n{FAILING_IDS}\n```")
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
            posted = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "ci_check_run.posted")
            ).scalars().all()
        assert row.detail == FAILING_IDS
        assert posted[-1].detail["pipeline_detail"] == FAILING_IDS

    def test_the_summary_is_the_latest_report_so_a_passing_re_run_drops_old_ids(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert _end(client, token, detail=FAILING_IDS).status_code == 200
        _post(client, token, job="oracle-gate", phase="end", conclusion="success")

        (run,) = _runs(github)
        assert run["conclusion"] == "success"
        assert "test_one" not in run["summary"]
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
        assert row.detail is None

    def test_a_kept_failure_keeps_its_own_detail(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """TheHub #61842 keeps a failure over a later cancelled. The cancelled's
        text is not shown, since its verdict is not, but it is audited."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert _end(client, token, detail=FAILING_IDS).status_code == 200
        later = _end(
            client, token, job="containers", conclusion="cancelled", detail="registry down"
        )

        assert later.json()["outcome"] == "unchanged"
        (run,) = _runs(github)
        assert FAILING_IDS in run["summary"]
        assert "registry down" not in run["summary"]
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
            (kept,) = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "ci_check_run.unchanged")
            ).scalars().all()
        assert row.detail == FAILING_IDS
        assert kept.detail["pipeline_detail"] == "registry down"

    @pytest.mark.parametrize("payload", list(INJECTIONS.values()), ids=list(INJECTIONS))
    def test_no_line_of_the_detail_is_rendered_as_markdown_or_html(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        payload: str,
    ) -> None:
        """The lines a renderer interprets are the same whatever the pipeline
        sent, the fence closes after it, and it is shown verbatim inside."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        assert _end(client, token, detail="harmless").status_code == 200
        (run,) = _runs(github)
        expected_outside, _ = _outside_code(run["summary"])

        response = _end(client, token, detail=payload)

        assert response.status_code == 200, response.text
        (run,) = _runs(github)
        outside, closed = _outside_code(run["summary"])
        assert closed, "the detail left its fence open"
        assert outside == expected_outside, "a line of the detail reached the renderer"
        assert payload in run["summary"]  # verbatim: inside a fence nothing is escaped
        assert run["title"] == FAILURE_TITLE
        assert run["conclusion"] == "failure"

    def test_the_fence_is_longer_than_any_backtick_run_in_the_detail(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        _end(client, token, detail="a" + "`" * MAX_BACKTICK_RUN + "b\n" + "`" * 7)

        (run,) = _runs(github)
        fence = "`" * (MAX_BACKTICK_RUN + 1)
        assert f"\n{fence}text\n" in run["summary"]
        assert run["summary"].endswith(f"\n{fence}")

    @pytest.mark.parametrize(
        "detail",
        [("`" * MAX_BACKTICK_RUN + "\n") * 124, "token=x\n" * 512],
        ids=["most backticks", "most growth under masking"],
    )
    def test_the_largest_accepted_detail_still_closes_inside_githubs_cut(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        detail: str,
    ) -> None:
        """The client cuts a summary at 60000 characters, which would remove
        the closing fence. The longest fence is 33 backticks, and masking at
        most stores 17 bytes for every 8 sent (see `TestDetailIsMasked`), so
        the summary stays far inside the cut."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert len(detail.encode("utf-8")) <= 4096
        assert _end(client, token, detail=detail).status_code == 200

        (run,) = _runs(github)
        assert len(run["summary"]) < 20_000
        outside, closed = _outside_code(run["summary"])
        assert closed
        assert outside == [OLD_FAILURE_SUMMARY, "", DETAIL_LABEL, ""]


class TestGithubCannotCloseTheFence:
    """The review of #1263: cmark-gfm caps a fence at 255 backticks, so the
    fence one longer than the longest run is safe only while that run is
    short. A run over 32 is refused, and `fenced` refuses it on its own."""

    @pytest.mark.parametrize("run", [MAX_BACKTICK_RUN + 1, 254, 255, 256, 4096])
    def test_a_backtick_run_over_32_is_422_names_the_limit_and_posts_nothing(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        run: int,
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _end(client, token, detail="`" * run)

        assert response.status_code == 422
        assert f"a run of {run} backticks" in response.text
        assert f"at most {MAX_BACKTICK_RUN}" in response.text
        assert _runs(github) == []

    def test_the_review_breakout_is_refused(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _end(client, token, detail=REVIEW_BREAKOUT)

        assert response.status_code == 422
        assert f"at most {MAX_BACKTICK_RUN}" in response.text
        assert _runs(github) == []

    @pytest.mark.parametrize("run", [MAX_BACKTICK_RUN + 1, 254, 255, 1000])
    def test_fenced_on_its_own_refuses_a_run_it_could_not_fence(self, run: int) -> None:
        """`fenced` is public, so it is safe without the schema in front of it.
        It refuses rather than alter the text: the label above it says the
        text is shown as sent."""
        with pytest.raises(ValueError, match=f"at most {MAX_BACKTICK_RUN}"):
            fenced("tests/test_a.py::test_one\n" + "`" * run + "\n# injected")

    def test_fenced_never_opens_a_fence_near_githubs_cap(self) -> None:
        block = fenced("`" * MAX_BACKTICK_RUN + "\n# injected")

        opener = re.match(r"`+", block)
        assert opener is not None
        assert len(opener.group()) == MAX_BACKTICK_RUN + 1 < GITHUB_FENCE_LENGTH_CAP
        outside, closed = _outside_code(block + "\nafter")
        assert closed
        assert outside == ["after"]


#: Synthetic credentials, each in a failing test's id as pytest writes one
#: for a parametrized test, and the id once masked. Built from parts so no
#: literal here looks like a live key.
CREDENTIAL_IDS = [
    pytest.param(
        "tests/test_auth.py::test_login[{}]",
        "ghp_" + "A" * 36,
        "tests/test_auth.py::test_login[[redacted]]",
        id="github token",
    ),
    pytest.param(
        "tests/test_auth.py::test_login[{}]",
        "github_pat_" + "B" * 30,
        "tests/test_auth.py::test_login[[redacted]]",
        id="github fine-grained token",
    ),
    pytest.param(
        "tests/test_auth.py::test_login[{}]",
        "mka_" + "c" * 20,
        "tests/test_auth.py::test_login[[redacted]]",
        id="mykronos token",
    ),
    pytest.param(
        "tests/test_auth.py::test_login[{}]",
        "hvs." + "D" * 24,
        "tests/test_auth.py::test_login[[redacted]]",
        id="vault token",
    ),
    pytest.param(
        "tests/test_auth.py::test_login[{}]",
        "sk-ant-" + "e" * 24,
        "tests/test_auth.py::test_login[[redacted]]",
        id="anthropic key",
    ),
    pytest.param(
        "tests/test_auth.py::test_login[{}]",
        "AKIA" + "F" * 16,
        "tests/test_auth.py::test_login[[redacted]]",
        id="aws access key id",
    ),
    pytest.param(
        "tests/test_auth.py::test_login[{}]",
        "eyJ" + "g" * 10 + "." + "h" * 10 + "." + "i" * 10,
        "tests/test_auth.py::test_login[[redacted]]",
        id="jwt",
    ),
    pytest.param(
        "tests/test_clone.py::test_fetch[https://user:{}@git.example.test/x]",
        "hunter22",
        "tests/test_clone.py::test_fetch[https://[redacted]@git.example.test/x]",
        id="url credentials",
    ),
    pytest.param(
        "tests/test_cfg.py::test_load[api_key={}]",
        "s3cr3t-value",
        "tests/test_cfg.py::test_load[api_key=[redacted]",
        id="key=value",
    ),
    pytest.param(
        "tests/test_h.py::test_header[Bearer {}]",
        "j" * 24,
        "tests/test_h.py::test_header[Bearer [redacted]]",
        id="bearer",
    ),
]


class TestDetailIsMasked:
    """F4 of the review: pytest writes a parametrize value into the test's id,
    so a test fed a credential names it when it fails. `detail` goes through
    the platform's CI masking (`ci_why`) before it is stored, audited or
    shown."""

    @pytest.mark.parametrize(("template", "secret", "masked"), CREDENTIAL_IDS)
    def test_a_credential_in_a_failing_test_id_is_masked_everywhere_it_lands(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        template: str,
        secret: str,
        masked: str,
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        detail = template.format(secret) + "\ntests/test_b.py::test_two"

        assert _end(client, token, detail=detail).status_code == 200

        (run,) = _runs(github)
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
            (posted,) = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "ci_check_run.posted")
            ).scalars().all()
        for landed in (run["summary"], row.detail, posted.detail["pipeline_detail"]):
            assert secret not in landed
            assert f"{masked}\ntests/test_b.py::test_two" in landed

    def test_a_kept_failures_audit_is_masked_too(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """A cancelled behind a stored failure is not shown, but it is audited."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        secret = "mka_" + "k" * 20

        assert _end(client, token, detail=FAILING_IDS).status_code == 200
        _end(client, token, job="containers", conclusion="cancelled", detail=f"push {secret}")

        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (kept,) = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "ci_check_run.unchanged")
            ).scalars().all()
        assert kept.detail["pipeline_detail"] == "push [redacted]"

    @pytest.mark.parametrize("onboarded", [True, False], ids=["github refused", "not onboarded"])
    def test_a_post_failed_audit_holds_the_detail_masked(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        onboarded: bool,
    ) -> None:
        """TheHub #62782 N5: nothing pinned `pipeline_detail` as masked in the
        audit entry of a report that could not be posted. Two ways it fails:
        GitHub refuses (502), and the repository has no installation (409)."""
        if onboarded:
            onboard(client, admin_auth)
            github.permissions.pop("checks")
        token = issue_token(client, REPO)
        secret = "ghp_" + "n" * 36

        response = _end(client, token, detail=f"tests/test_a.py::test_one[{secret}]")

        assert response.status_code == (502 if onboarded else 409)
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (failed,) = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "ci_check_run.post_failed")
            ).scalars().all()
            assert session.execute(select(CiCheckRun)).first() is None
        assert failed.detail["pipeline_detail"] == "tests/test_a.py::test_one[[redacted]]"
        assert secret not in json.dumps(failed.detail)

    def test_a_credential_glued_to_a_word_is_masked_everywhere_it_lands(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """TheHub #62782 N6, through the endpoint: `x_ghp_...` was shown."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        secret = "ghp_" + "m" * 36

        detail = f"tests/test_a.py::test_one[x_{secret}]"
        assert _end(client, token, detail=detail).status_code == 200

        (run,) = _runs(github)
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
            (posted,) = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "ci_check_run.posted")
            ).scalars().all()
        for landed in (run["summary"], row.detail, posted.detail["pipeline_detail"]):
            assert secret not in landed
            assert "tests/test_a.py::test_one[x_[redacted]]" in landed

    def test_the_bound_is_on_the_detail_as_sent_so_masking_may_grow_it(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """`[redacted]` can be longer than what it replaces: `token=x` becomes
        `token=[redacted]`. The 4096 bytes are checked on what the pipeline
        sent, so the worst case stores 17 bytes for every 8 sent: 8704."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert _end(client, token, detail="token=x\n" * 512).status_code == 200

        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
        assert row.detail == "token=[redacted]\n" * 512
        assert len(row.detail.encode("utf-8")) == 8704


class TestReportDoesNotBlockTheLoop:
    """TheHub #62782 AC1. `report` masks the detail on the event loop, and the
    key-value shape took about 74 ms on the largest detail the schema accepts
    (`token` x 819, 4095 bytes): every other request waited for it, behind a
    valid ingestion token and the per-token rate limit.

    The cost is in the regex, and a thread would not remove it: the engine
    holds the GIL for the whole of a match. So the fix is a pattern that does
    not backtrack, and this measures what a request behind this one would
    feel: the longest the loop goes without getting a turn.

    The clock is a parameter and the bound is relative: the stall under the
    worst-case detail against the stall under an ordinary detail of the same
    size, each the best of several runs, so a slow or busy runner moves both.
    """

    WORST = "token" * 819
    ORDINARY = ("tests/test_a.py::test_one\n" * 158)[:4095]

    @staticmethod
    async def _longest_stall(work: Any, clock: Callable[[], float]) -> float:
        """The longest gap between two turns of the loop while `work` runs."""
        gaps: list[float] = []
        done = asyncio.Event()

        async def ticker() -> None:
            last = clock()
            while not done.is_set():
                await asyncio.sleep(0)
                now = clock()
                gaps.append(now - last)
                last = now

        beat = asyncio.create_task(ticker())
        await asyncio.sleep(0)
        try:
            await work
        finally:
            done.set()
            await beat
        return max(gaps)

    async def _stall_reporting(
        self,
        client: TestClient,
        github: FakeGitHubClient,
        detail: str,
        clock: Callable[[], float],
    ) -> float:
        work = report(
            client.app.state.db,  # type: ignore[attr-defined]
            github,
            asyncio.Lock(),
            repo_full_name=REPO,
            commit_sha=SHA,
            job="sast",
            phase="end",
            conclusion="failure",
            timeout=10.0,
            detail=detail,
        )
        return await self._longest_stall(work, clock)

    async def test_the_worst_case_detail_does_not_stall_the_loop_more_than_an_ordinary_one(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        assert len(self.WORST.encode()) == 4095 <= 4096
        clock = time.perf_counter

        # Interleaved, so a burst of load on a busy runner (TheHub #63042) costs
        # both sides alike instead of landing on whichever ran during it.
        ordinary_stalls: list[float] = []
        worst_stalls: list[float] = []
        for _ in range(5):
            ordinary_stalls.append(
                await self._stall_reporting(client, github, self.ORDINARY, clock)
            )
            worst_stalls.append(await self._stall_reporting(client, github, self.WORST, clock))
        ordinary = min(ordinary_stalls)
        worst = min(worst_stalls)

        assert worst < ordinary * 5 + 0.015, (
            f"worst-case detail stalled the loop {worst * 1000:.1f} ms against "
            f"{ordinary * 1000:.1f} ms for an ordinary one"
        )

    async def test_the_worst_case_detail_is_stored_as_sent_when_nothing_in_it_is_a_secret(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)

        await self._stall_reporting(client, github, self.WORST, time.perf_counter)

        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
        assert row.detail == self.WORST


class TestWhatTheCheckSaysAboutTheDetail:
    """TheHub #62782 N2 to N4: the words and the one copy of a helper."""

    def test_the_label_says_what_was_changed_before_it_says_shown_as_sent(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """The detail is masked and its CRLF folded before it is shown, so
        "shown as sent" alone is not true. The label says what was changed."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert _end(client, token, detail=FAILING_IDS).status_code == 200

        (run,) = _runs(github)
        assert f"\n\n{DETAIL_LABEL}\n\n" in run["summary"]
        assert ci_check_run.DETAIL_LABEL == DETAIL_LABEL
        assert "masked" in DETAIL_LABEL and "folded" in DETAIL_LABEL

    def test_the_schema_does_not_claim_every_invisible_character_is_refused(self) -> None:
        """Only Unicode format characters, private-use and unassigned code
        points, separators and controls are refused. A letter that draws as
        nothing (U+3164) and a non-ASCII space are text, and are accepted."""
        description = CheckRunReport.model_fields["detail"].description or ""

        assert "other invisible characters" not in description
        assert "not every character that draws as blank" in description.lower()

    @pytest.mark.parametrize("char", ["\u3164", "\u00a0", "\u2003", "\u2800"])
    def test_a_character_that_draws_as_blank_but_is_not_refused_is_accepted(
        self, client: TestClient, admin_auth: dict[str, str], char: str
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert _end(client, token, detail=f"tests/test_a.py::ok{char}test_b").status_code == 200

    def test_there_is_one_longest_backtick_run_and_both_modules_use_it(self) -> None:
        assert schemas.longest_backtick_run("a``b```c`") == 3
        assert schemas.longest_backtick_run("none") == 0
        assert ci_check_run.longest_backtick_run is schemas.longest_backtick_run


class TestDetailIsBounded:
    """AC2: over 4 KB, on a start, or carrying a refused character is a 422."""

    def test_4096_bytes_is_accepted(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert _end(client, token, detail="a" * 4096).status_code == 200

    def test_one_byte_over_is_422_and_posts_nothing(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _end(client, token, detail="a" * 4097)

        assert response.status_code == 422
        assert "4097 bytes" in response.text and "4096" in response.text
        assert _runs(github) == []

    def test_the_bound_is_utf8_bytes_not_characters(
        self, client: TestClient, admin_auth: dict[str, str]
    ) -> None:
        """`é` is two bytes: 2048 of them is exactly 4 KB, 2049 is over,
        though both are far under 4096 characters."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert _end(client, token, detail="é" * 2048).status_code == 200
        over = _end(client, token, detail="é" * 2049)
        assert over.status_code == 422
        assert "4098 bytes" in over.text

    def test_crlf_is_one_newline(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """A pipeline on Windows ends its lines with CRLF. That is one line
        break, folded to `\\n` before anything is counted or checked."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _end(
            client, token, detail="tests/test_a.py::test_one\r\ntests/test_b.py::test_two\r\n"
        )

        assert response.status_code == 200, response.text
        (run,) = _runs(github)
        assert "\r" not in run["summary"]
        assert run["summary"].endswith(
            "\n```text\ntests/test_a.py::test_one\ntests/test_b.py::test_two\n```"
        )
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
        assert row.detail == "tests/test_a.py::test_one\ntests/test_b.py::test_two\n"

    def test_the_byte_bound_counts_a_folded_crlf_once(
        self, client: TestClient, admin_auth: dict[str, str]
    ) -> None:
        """4098 bytes as sent with CRLF, 2732 once folded."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _end(client, token, detail="a\r\n" * 1366)

        assert response.status_code == 200, response.text

    def test_detail_on_a_start_is_422_and_posts_nothing(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _post(client, token, detail=FAILING_IDS)

        assert response.status_code == 422
        assert "only with phase 'end'" in response.text
        assert _runs(github) == []

    @pytest.mark.parametrize(
        ("char", "named"),
        [
            # Cc: C0, DEL and C1.
            ("\x00", "U+0000, a control character"),
            ("\x07", "U+0007, a control character"),
            ("\x1b", "U+001B, a control character"),  # starts an ANSI escape
            ("\r", "U+000D, a control character"),  # a lone CR, not part of CRLF
            ("\r\r\n", "U+000D, a control character"),  # folds to CR LF: the CR stays
            ("\x7f", "U+007F, a control character"),
            ("\x85", "U+0085, a control character"),  # C1 next-line
            # Zl, Zp: line breaks the `\n` rule would never see.
            ("\u2028", "U+2028, a line separator"),
            ("\u2029", "U+2029, a paragraph separator"),
            # Cf: bidi embeddings, overrides and isolates (CVE-2021-42574).
            ("\u202a", "U+202A, a format character"),
            ("\u202e", "U+202E, a format character"),
            ("\u2066", "U+2066, a format character"),
            ("\u2069", "U+2069, a format character"),
            # Cf: invisible.
            ("\u00ad", "U+00AD, a format character"),  # soft hyphen
            ("\u061c", "U+061C, a format character"),  # Arabic letter mark
            ("\u200b", "U+200B, a format character"),  # zero-width space
            ("\u200c", "U+200C, a format character"),  # zero-width non-joiner
            ("\u200d", "U+200D, a format character"),  # zero-width joiner
            ("\u200e", "U+200E, a format character"),  # left-to-right mark
            ("\u2060", "U+2060, a format character"),  # word joiner
            ("\ufeff", "U+FEFF, a format character"),  # byte order mark
            ("\U000e0001", "U+E0001, a format character"),  # language tag
            ("\U000e0041", "U+E0041, a format character"),  # tag A: hidden ASCII
            ("\U000e007f", "U+E007F, a format character"),  # cancel tag
            # Co: private use, which every font draws differently or not at all.
            ("\ue000", "U+E000, a private-use character"),
            ("\U000f0000", "U+F0000, a private-use character"),
            ("\U0010fffd", "U+10FFFD, a private-use character"),
            # Cn: unassigned code points and noncharacters.
            ("\u0378", "U+0378, an unassigned code point or a noncharacter"),
            ("\ufdd0", "U+FDD0, an unassigned code point or a noncharacter"),
            ("\ufffe", "U+FFFE, an unassigned code point or a noncharacter"),
            ("\uffff", "U+FFFF, an unassigned code point or a noncharacter"),
            ("\U0010ffff", "U+10FFFF, an unassigned code point or a noncharacter"),
        ],
    )
    def test_a_refused_character_is_422_and_named(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        char: str,
        named: str,
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _end(client, token, detail=f"tests/test_a.py::ok{char}test_b")

        assert response.status_code == 422
        assert named in response.text
        assert _runs(github) == []

    @pytest.mark.parametrize(
        "only",
        ["\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u200b", "\u00ad", "\ufeff", "\ue000"],
    )
    def test_a_detail_of_only_refused_characters_is_422_not_no_detail(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        only: str,
    ) -> None:
        """Blank is decided with the same characters as refusal: only space,
        tab and newline are blank. Python's `str.strip` would also drop CR,
        form feed, the file separators, NEL and U+2028, and nothing would drop
        the invisible ones, so either could pass as an empty box."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _end(client, token, detail=only * 3 + "\n")

        assert response.status_code == 422
        assert f"U+{ord(only):04X}" in response.text
        assert _runs(github) == []

    def test_a_lone_surrogate_is_422_not_500(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """JSON can spell a code point UTF-8 cannot encode. It must be refused,
        not counted into a 500."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        body = {
            "repo_full_name": REPO,
            "commit_sha": SHA,
            "job": "sast",
            "phase": "end",
            "conclusion": "failure",
            "detail": "a\ud800b",
        }
        # json.dumps escapes it as `\ud800`; the test client's own encoder
        # would fail to encode it before anything was sent.
        response = client.post(
            URL,
            content=json.dumps(body),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )

        assert response.status_code == 422
        assert _runs(github) == []

    def test_a_lone_surrogate_that_gets_past_the_parser_is_refused_by_name(self) -> None:
        """The JSON parser refuses `\\ud800` today, so the route above never
        reaches the field's own check. A caller building the model in Python
        does, and must get the same refusal, not a UnicodeEncodeError."""
        with pytest.raises(ValidationError, match="U\\+D800"):
            CheckRunReport.model_validate(
                {
                    "repo_full_name": REPO,
                    "commit_sha": SHA,
                    "job": "sast",
                    "phase": "end",
                    "conclusion": "failure",
                    "detail": "a\ud800b",
                }
            )

    def test_newline_and_tab_are_text(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """One id per line, and a tab between an id and its reason, are what a
        failing-test list looks like."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        detail = "tests/test_a.py::test_one\tAssertionError\ntests/test_b.py::test_two"
        assert _end(client, token, detail=detail).status_code == 200

        (run,) = _runs(github)
        assert detail in run["summary"]


class TestAnOldClientIsUnchanged:
    """AC3: a report without `detail` behaves exactly as it did before."""

    def test_no_detail_renders_and_audits_exactly_as_before(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        started = _post(client, token)
        (run,) = _runs(github)
        start_summary = run["summary"]
        ended = _end(client, token)

        assert (started.status_code, ended.status_code) == (200, 200)
        assert set(ended.json()) == {"name", "check_run_id", "status", "conclusion", "outcome"}
        assert start_summary == OLD_START_SUMMARY
        (run,) = _runs(github)
        assert (run["title"], run["summary"]) == (FAILURE_TITLE, OLD_FAILURE_SUMMARY)
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            entries = session.execute(
                select(AuditLogEntry).where(AuditLogEntry.entity_type == "ci_check_run")
            ).scalars().all()
        assert [e.action for e in entries] == ["ci_check_run.posted", "ci_check_run.posted"]
        assert all("pipeline_detail" not in e.detail for e in entries)

    @pytest.mark.parametrize(
        "empty", [None, "", " ", "\t", "\n", " \n\t", "\r\n", " \r\n\t\r\n"]
    )
    def test_a_null_or_blank_detail_is_no_detail(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        empty: str | None,
    ) -> None:
        """A pipeline that always sends the key, empty when nothing failed,
        must not 422 on its start or show an empty box on its end. Blank is
        only space, tab and newline, CRLF folded to newline first."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        started = _post(client, token, detail=empty)
        (run,) = _runs(github)
        start_summary = run["summary"]
        ended = _end(client, token, detail=empty)

        assert (started.status_code, ended.status_code) == (200, 200), ended.text
        assert start_summary == OLD_START_SUMMARY
        (run,) = _runs(github)
        assert run["summary"] == OLD_FAILURE_SUMMARY
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            (row,) = session.execute(select(CiCheckRun)).scalars().all()
        assert row.detail is None


# -- TheHub #62730: two pr-gates builds, one claim per commit -----------------

C1 = "pr-gates.20261209T200000Z.aaaaaaaaaaaa"
C2 = "pr-gates.20261209T200230Z.bbbbbbbbbbbb"


def _row(client: TestClient) -> CiCheckRun:
    with client.app.state.db.session() as session:  # type: ignore[attr-defined]
        row: CiCheckRun = session.execute(select(CiCheckRun)).scalars().one()
        return row


async def _start(client: TestClient, github: FakeGitHubClient, lock: asyncio.Lock,
                 claim: str | None, phase: str = "start") -> ci_check_run.Posted:
    return await report(
        client.app.state.db,  # type: ignore[attr-defined]
        github, lock, repo_full_name=REPO, commit_sha=SHA, job="pr-gates", phase=phase,
        conclusion=None, timeout=10.0, claim=claim,
    )


class TestClaims:
    """pr-gates runs two builds at once; each `start` claims its head, so no
    head is judged twice (operator decision 2026-12-06)."""

    async def test_concurrent_starts_grant_exactly_one_claim(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        lock = asyncio.Lock()

        first, second = await asyncio.gather(
            _start(client, github, lock, C1), _start(client, github, lock, C2)
        )

        assert sorted([first.claim, second.claim]) == ["granted", "held"]
        winner = C1 if first.claim == "granted" else C2
        assert _row(client).claimed_by == winner
        assert len(_runs(github)) == 1, "a held start posts nothing to GitHub"

    def test_a_held_start_changes_nothing_and_says_so(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        granted = _post(client, token, job="pr-gates", claim=C1).json()
        held = _post(client, token, job="pr-gates", claim=C2).json()
        again = _post(client, token, job="pr-gates", claim=C1).json()

        assert (granted["claim"], held["claim"], again["claim"]) == ("granted", "held", "granted")
        assert held["outcome"] == "unchanged" and held["status"] == "in_progress"
        assert _row(client).claimed_by == C1
        assert len(_runs(github)) == 1

    def test_a_start_without_a_claim_is_told_the_commit_is_held(
        self, client: TestClient, admin_auth: dict[str, str]
    ) -> None:
        """What the not-judged report and every other lane see."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        _post(client, token, job="pr-gates", claim=C1)

        assert _post(client, token, job="pr-gates").json()["claim"] == "held"

    def test_a_stale_claim_is_taken_over(
        self, client: TestClient, admin_auth: dict[str, str]
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        _post(client, token, job="pr-gates", claim=C1)
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            row = session.execute(select(CiCheckRun)).scalars().one()
            row.claimed_at = row.claimed_at - ci_check_run.CLAIM_LEASE - timedelta(seconds=1)

        assert _post(client, token, job="pr-gates", claim=C2).json()["claim"] == "granted"
        assert _row(client).claimed_by == C2

    def test_a_claim_inside_its_lease_holds(
        self, client: TestClient, admin_auth: dict[str, str]
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        _post(client, token, job="pr-gates", claim=C1)
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            row = session.execute(select(CiCheckRun)).scalars().one()
            row.claimed_at = row.claimed_at - ci_check_run.CLAIM_LEASE + timedelta(seconds=30)

        assert _post(client, token, job="pr-gates", claim=C2).json()["claim"] == "held"

    @pytest.mark.parametrize("conclusion", ["success", "failure", "cancelled"])
    def test_any_end_gives_the_claim_up(
        self, client: TestClient, admin_auth: dict[str, str], conclusion: str
    ) -> None:
        """A verdict, an infrastructure cancelled (linux_absent), or the
        not-judged failure: none leaves the head parked behind a claim."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        _post(client, token, job="pr-gates", claim=C1)

        assert _end(client, token, job="pr-gates", conclusion=conclusion).status_code == 200

        assert (_row(client).claimed_by, _row(client).claimed_at) == (None, None)
        assert _post(client, token, job="pr-gates", claim=C2).json()["claim"] == "granted"

    def test_a_cancelled_that_keeps_a_failure_still_gives_the_claim_up(
        self, client: TestClient, admin_auth: dict[str, str]
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        _end(client, token, job="pr-gates", conclusion="failure")
        _post(client, token, job="pr-gates", claim=C1)

        kept = _end(client, token, job="pr-gates", conclusion="cancelled").json()

        assert (kept["outcome"], kept["conclusion"]) == ("unchanged", "failure")
        assert _row(client).claimed_by is None

    def test_only_the_holder_releases_and_github_is_not_called(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        _post(client, token, job="pr-gates", claim=C1)
        (before,) = _runs(github)
        before = dict(before)

        other = _post(client, token, job="pr-gates", phase="release", claim=C2)
        assert other.status_code == 200 and _row(client).claimed_by == C1
        mine = _post(client, token, job="pr-gates", phase="release", claim=C1)
        assert mine.status_code == 200 and _row(client).claimed_by is None

        assert [dict(r) for r in _runs(github)] == [before]
        assert _row(client).status == "in_progress", "a release leaves the check as it was"
        with client.app.state.db.session() as session:  # type: ignore[attr-defined]
            actions = [e.action for e in session.execute(
                select(AuditLogEntry).where(AuditLogEntry.entity_type == "ci_check_run")
            ).scalars()]
        assert actions.count("ci_check_run.claim_released") == 1

    def test_a_second_process_creating_the_row_is_held_not_a_5xx(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Two API processes do not share the asyncio lock. The other one
        commits the row, with its claim, while this one is posting to GitHub:
        this insert hits uq_ci_check_run, and the answer is `held`, not 500."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        db = client.app.state.db  # type: ignore[attr-defined]
        real_post = ci_check_run._post

        async def racing_post(*args: Any, **kwargs: Any) -> tuple[str, str]:
            posted = await real_post(*args, **kwargs)
            with db.session() as session:
                session.add(CiCheckRun(
                    repo_full_name=REPO, head_sha=SHA, name=NAME, external_id="other",
                    status="in_progress", last_job="pr-gates", claimed_by=C2,
                    claimed_at=schemas.utcnow(),
                ))
            return posted

        monkeypatch.setattr(ci_check_run, "_post", racing_post)

        response = _post(client, token, job="pr-gates", claim=C1)

        assert response.status_code == 200, response.text
        assert response.json()["claim"] == "held"
        assert _row(client).claimed_by == C2

    @pytest.mark.parametrize(
        "body",
        [
            {"phase": "release"},
            {"phase": "release", "claim": C1, "conclusion": "failure"},
            {"phase": "end", "conclusion": "failure", "claim": C1},
            {"claim": "short"},
            {"claim": "pr-gates bad"},
            {"claim": "-leading-dash-claim"},
        ],
    )
    def test_a_malformed_claim_or_release_is_refused(
        self, client: TestClient, body: dict[str, Any]
    ) -> None:
        token = issue_token(client, REPO)

        assert _post(client, token, job="pr-gates", **body).status_code == 422

    def test_a_row_another_process_inserts_at_our_insert_is_held_not_a_5xx(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The narrower race: the other process commits between this one's
        read in `_store` and its insert, so the insert itself fails on
        uq_ci_check_run (IntegrityError). Still `held`, still a 200."""
        from sqlalchemy import event
        from sqlalchemy.orm import Session

        onboard(client, admin_auth)
        token = issue_token(client, REPO)
        db = client.app.state.db  # type: ignore[attr-defined]
        fired: list[bool] = []

        def other_process_first(session: Session, *_: Any) -> None:
            if fired or not any(isinstance(o, CiCheckRun) for o in session.new):
                return
            fired.append(True)
            with db.engine.begin() as connection:
                connection.execute(CiCheckRun.__table__.insert().values(
                    id="other-row", repo_full_name=REPO, head_sha=SHA, name=NAME,
                    external_id="other", status="in_progress", last_job="pr-gates",
                    claimed_by=C2, claimed_at=schemas.utcnow(),
                    created_at=schemas.utcnow(), updated_at=schemas.utcnow(),
                ))

        event.listen(Session, "before_flush", other_process_first)
        try:
            response = _post(client, token, job="pr-gates", claim=C1)
        finally:
            event.remove(Session, "before_flush", other_process_first)

        assert fired, "the race was not staged"
        assert response.status_code == 200, response.text
        assert response.json()["claim"] == "held"
        assert _row(client).claimed_by == C2
