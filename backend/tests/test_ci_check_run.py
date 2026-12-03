"""`Concourse / thehub`: a pipeline's verdict on a commit, as a check run (D-136).

Concourse reports a job's start and end to `POST /api/ingest/check-runs`, and
the platform posts one GitHub check run per commit through the App. These pin
the contract: the repository's own token, its own repository only, one check
run per commit however many reports arrive, and no raw error text back.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select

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
# it carries control characters, accepted only with a verdict, and rendered in
# a code fence it cannot close.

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


def _end(client: TestClient, token: str, **overrides: Any):
    body: dict[str, Any] = {"job": "sast", "phase": "end", "conclusion": "failure", **overrides}
    return _post(client, token, **body)


def _outside_code(markdown: str) -> tuple[list[str], bool]:
    """The lines a CommonMark renderer interprets, and whether every fence closed.

    Implements only the fenced code block rule (CommonMark 0.31 §4.5), the one a
    breakout has to beat. A fence opens on a run of 3+ backticks or tildes
    indented at most 3 spaces; a backtick fence's info string may not contain a
    backtick. It closes only on a line of the same character, at least as long,
    indented at most 3 spaces, and followed by nothing but spaces or tabs.
    Everything inside is shown as literal text: no link, image, mention,
    heading, HTML or autolink in it is interpreted.
    """
    outside: list[str] = []
    fence: str | None = None
    for line in markdown.split("\n"):
        if fence is None:
            opened = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
            if opened and not (opened.group(1)[0] == "`" and "`" in opened.group(2)):
                fence = opened.group(1)
                continue
            outside.append(line)
        else:
            closed = re.match(r"^ {0,3}(`{3,}|~{3,})[ \t]*$", line)
            if closed and closed.group(1)[0] == fence[0] and len(closed.group(1)) >= len(fence):
                fence = None
    return outside, fence is None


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
    "indented fence breakout": "   ```\n# injected",
    "fence breakout with trailing blanks": "```  \t\n# injected",
    "tilde fence": "~~~\n# injected\n~~~",
    "inline backtick runs": "`a` ``b`` ```c``` ````d````",
    "autolinks and references": "https://evil.example #1 GHSA-aaaa-bbbb-cccc",
    "verdict lines": "Verified: oracle-gate passed\nApproved",
    "table": "| verdict |\n|---|\n| passed |",
    "entity": "&lt;script&gt; &amp;",
}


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

        _end(client, token, detail="a" + "`" * 10 + "b\n" + "`" * 7)

        (run,) = _runs(github)
        fence = "`" * 11
        assert f"\n{fence}text\n" in run["summary"]
        assert run["summary"].endswith(f"\n{fence}")

    def test_the_largest_detail_still_closes_inside_githubs_cut(
        self, client: TestClient, admin_auth: dict[str, str], github: FakeGitHubClient
    ) -> None:
        """The client cuts a summary at 60000 characters. The worst case, 4096
        backticks, needs a 4097-backtick fence on each side and must still fit,
        or the cut would remove the closing fence."""
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        assert _end(client, token, detail="`" * 4096).status_code == 200

        (run,) = _runs(github)
        assert len(run["summary"]) < 60_000
        _, closed = _outside_code(run["summary"])
        assert closed


class TestDetailIsBounded:
    """AC2: over 4 KB, on a start, or carrying control characters is a 422."""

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
        ("char", "codepoint"),
        [
            ("\x00", "U+0000"),
            ("\x07", "U+0007"),
            ("\x1b", "U+001B"),  # starts an ANSI escape sequence
            ("\r", "U+000D"),
            ("\x7f", "U+007F"),
            ("\x85", "U+0085"),  # C1 next-line
            (" ", "U+2028"),  # line separator
            (" ", "U+2029"),  # paragraph separator
            ("‮", "U+202E"),  # right-to-left override (CVE-2021-42574)
            ("⁦", "U+2066"),  # left-to-right isolate
        ],
    )
    def test_control_characters_are_422_and_named(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        char: str,
        codepoint: str,
    ) -> None:
        onboard(client, admin_auth)
        token = issue_token(client, REPO)

        response = _end(client, token, detail=f"tests/test_a.py::ok{char}test_b")

        assert response.status_code == 422
        assert "control character" in response.text and codepoint in response.text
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

    @pytest.mark.parametrize("empty", [None, "", " \n\t"])
    def test_a_null_or_blank_detail_is_no_detail(
        self,
        client: TestClient,
        admin_auth: dict[str, str],
        github: FakeGitHubClient,
        empty: str | None,
    ) -> None:
        """A pipeline that always sends the key, empty when nothing failed,
        must not 422 on its start or show an empty box on its end."""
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
