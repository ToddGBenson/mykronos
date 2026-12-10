"""Concourse's verdict on a commit, as a GitHub Check Run (D-136, TheHub #60509).

Concourse cannot post to GitHub itself. The only GitHub credential its
pipelines hold is ``((github-token))``, an installation token minted when the
pipeline is applied and dead an hour later. So a job reports its start and end
here, with the repository's ingestion token, and the platform posts the check
run through the GitHub App, minting its own installation token the same way the
risk decision and ``independent-review`` already do.

**One check run per (repository, commit, name).** The first report creates it
and every later one updates it, so a lane that fails, is re-run and passes ends
as one check with the latest answer rather than a red and a green side by side.

**A cancelled never replaces a failure (TheHub #61842).** Every lane on a
commit reports into that one check, and every `on_error:` hook sends
`cancelled`. So a lane that errored after another lane failed would turn a
refused commit into a not-judged one. Against a stored failure, a later
cancelled is answered `unchanged` and nothing is sent to GitHub. A success
still replaces a failure: that is a re-run passing.

**A start never reopens a verdict.** A re-run of the first lane on a commit
that already has an answer leaves that answer where it is. The re-run's own end
replaces it.

**No report means no check run, and that is the safe direction.** A missing
App credential, a repository with no installation, or a pipeline that never
called means GitHub has nothing under this name, and a required check with
nothing under its name blocks.

**An end report's `detail` is the pull request's text, not the platform's
(TheHub #62721).** It is the failing test ids, so a pull request decides what
it says. Credential shapes in it are masked first, as the platform masks CI
text everywhere else (`ci_why.mask_credentials`). It goes after the
platform's verdict, under a label, in a code fence GitHub's renderer cannot
close (`fenced` says why that needs a bound on backtick runs), so it cannot
add a heading, a link, a mention or HTML to the summary, or a line that reads
as a verdict. The title and conclusion never depend on it.

**A start can claim the commit (TheHub #62730).** pr-gates runs two builds at
once, and each picks the oldest head nobody has judged. A `start` that names
a `claim` is `granted` the commit when no other run holds it, or when that
hold is older than `CLAIM_LEASE` (the run died without an end), and is told
`held` otherwise, with nothing changed. The grant is one conditional UPDATE,
so it holds across API processes too, and a second process creating the same
row loses on `uq_ci_check_run` and is answered `held`, never a 5xx. Any `end`
gives the claim up, whatever it says (a verdict, an infrastructure
`cancelled`, or "not judged: no Linux worker"), and so does a `release` from
the run that holds it. A report without `claim` behaves as before.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.exc import IntegrityError

from mykronos.ci_why import mask_credentials
from mykronos.db.models import CiCheckRun
from mykronos.github import GitHubClient
from mykronos.github.client import GitHubError
from mykronos.logsafe import scrub
from mykronos.schemas import CHECK_RUN_DETAIL_MAX_BACKTICK_RUN, longest_backtick_run, utcnow

logger = logging.getLogger(__name__)

CHECK_NAME_PREFIX = "Concourse / "

#: How long a claim holds without an end (TheHub #62730). A pr-gates build
#: that judges a head takes about 10 minutes and its timed steps bound it near
#: 75; a claim older than this belongs to a build that died without an end or
#: a release, and the next start takes it over. Too short costs a second
#: judgement of a slow head; too long parks a dead build's head.
CLAIM_LEASE = timedelta(minutes=60)

def check_name_for(repo_full_name: str) -> str:
    """`ToddGBenson/TheHub` -> `Concourse / thehub`, the pipeline's own name."""
    return CHECK_NAME_PREFIX + repo_full_name.partition("/")[2].lower()


class CheckRunNotPostedError(Exception):
    """The check run could not be posted. Carries a message safe to return."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class Posted:
    name: str
    check_run_id: str
    status: str
    conclusion: str | None
    #: created | updated | unchanged
    outcome: str
    #: granted | held, or None when the report asked for no claim and no
    #: other run holds the commit (TheHub #62730).
    claim: str | None = None


#: Says where the platform's words end and the pipeline's begin, and what the
#: platform did to the pipeline's words: it masks credential-shaped values and
#: folds CRLF to newlines, and shows the rest as sent (TheHub #62782 N2).
DETAIL_LABEL = (
    "The pipeline sent this with its report. Credential-shaped values are masked "
    "and CRLF line ends are folded to newlines; the rest is shown as sent:"
)


def fenced(text: str) -> str:
    """`text` as a code block that no line of it can close on GitHub (TheHub #62721).

    Nothing in a fenced code block is interpreted: links, images, mentions,
    headings, HTML and autolinks are shown as text, and entities are not
    decoded, so nothing inside needs escaping. A backtick fence closes only on
    a line of at least as many backticks (CommonMark §4.5), and tildes never
    close one, so a fence one longer than the longest backtick run in `text`
    holds, with one catch. cmark-gfm, GitHub's renderer, keeps a fence's
    length in one byte: an opener of more than 255 backticks counts as 255,
    and a line of 255 closes it (the review of #1263).

    So a run longer than `CHECK_RUN_DETAIL_MAX_BACKTICK_RUN` (32) is refused
    with `ValueError`, and the fence is never longer than 33. The schema
    refuses such a detail first; this holds without it, because this function
    is public. It refuses rather than alter the text, because the label above
    the block tells the reader the rest is shown as sent.
    """
    longest = longest_backtick_run(text)
    if longest > CHECK_RUN_DETAIL_MAX_BACKTICK_RUN:
        raise ValueError(
            f"text has a run of {longest} backticks; at most "
            f"{CHECK_RUN_DETAIL_MAX_BACKTICK_RUN} in a row can be fenced so that GitHub "
            "cannot close the fence"
        )
    fence = "`" * max(3, longest + 1)
    body = text.rstrip("\n")
    return f"{fence}text\n{body}\n{fence}"


def _render(
    job: str, phase: str, conclusion: str | None, detail: str | None = None
) -> tuple[str, str]:
    title, summary = _render_verdict(job, phase, conclusion)
    if detail:
        summary = f"{summary}\n\n{DETAIL_LABEL}\n\n{fenced(detail)}"
    return title, summary


def _render_verdict(job: str, phase: str, conclusion: str | None) -> tuple[str, str]:
    if phase == "start":
        return (
            f"Verifying: {job} started",
            f"Concourse started `{job}` on this commit. The check completes when "
            "the pipeline's gate passes, or when any lane before it fails.",
        )
    if conclusion == "success":
        return (
            f"Verified: {job} passed",
            f"`{job}` passed, and it runs only after every lane before it passed on "
            "this commit.",
        )
    if conclusion == "cancelled":
        # TheHub #61007: a 21-second GitHub outage failed the uploader install
        # before any scan ran, and the check said the commit had failed.
        return (
            f"Not verified: {job} could not run",
            f"`{job}` stopped on an infrastructure fault before it reached a "
            "verdict, so no scan ran and nothing on this commit was judged. "
            "This is not a security failure. Re-run the job; its build in "
            "Concourse says what was unreachable.",
        )
    return (
        f"Not verified: {job} did not pass",
        f"`{job}` failed or errored on this commit, so it has not cleared "
        "verification. Its build in Concourse says why.",
    )


async def report(
    db: Any,
    github: GitHubClient | None,
    lock: asyncio.Lock,
    *,
    repo_full_name: str,
    commit_sha: str,
    job: str,
    phase: str,
    conclusion: str | None,
    timeout: float,
    detail: str | None = None,
    claim: str | None = None,
) -> Posted:
    """Create or update this commit's check run, and audit what happened.

    `lock` serialises reports, so two lanes failing at once cannot both find no
    row and each create a check run. One lock for the app is enough: the
    platform runs one uvicorn worker, a build sends a handful of these, and the
    table's unique constraint is the backstop.

    `detail` arrives checked by `CheckRunReport`: bounded, an end's only, free
    of control, invisible and unassigned characters, and with no backtick run
    over 32. It is masked here, before it is stored, audited or rendered, and
    rendered here and nowhere else.
    """
    # The review of #1263 (F4): pytest writes a parametrize value into the
    # test's id, so a test fed a credential names it when it fails. Masked
    # once, here, so the row, the audit entry and the summary all hold the
    # same text. The 4096-byte bound was checked on the text as sent, and
    # `[redacted]` can be longer than what it replaces (`token=x` becomes
    # `token=[redacted]`), so the stored text can grow, by at most 17 bytes
    # per 8 sent: 8704 bytes, far inside GitHub's 65535-character summary.
    #
    # This runs on the event loop, not in a thread (TheHub #62782): a regex
    # match holds the GIL, so a thread would stall the loop just the same. The
    # shapes are linear in the text instead, and a test holds them to it.
    if detail is not None:
        detail = mask_credentials(detail)
    name = check_name_for(repo_full_name)
    async with lock:
        return await _report_locked(
            db, github, name, repo_full_name, commit_sha, job, phase, conclusion, timeout,
            detail, claim,
        )


async def _report_locked(
    db: Any,
    github: GitHubClient | None,
    name: str,
    repo: str,
    sha: str,
    job: str,
    phase: str,
    conclusion: str | None,
    timeout: float,
    detail: str | None,
    claim: str | None = None,
) -> Posted:
    # Only when sent, so an old client's audit entries are exactly as before.
    reported: dict[str, Any] = {"pipeline_detail": detail} if detail is not None else {}
    if claim is not None:
        reported["claim"] = claim
    now = utcnow()

    with db.session() as session:
        row = session.execute(
            select(CiCheckRun).where(
                CiCheckRun.repo_full_name == repo,
                CiCheckRun.head_sha == sha,
                CiCheckRun.name == name,
            )
        ).scalar_one_or_none()
        existing_id = (row.external_id or None) if row is not None else None
        existing_status = row.status if row is not None else None
        existing_conclusion = row.conclusion if row is not None else None
        # [TheHub #62730] Another run's live claim. Read here to answer early;
        # the grant itself is decided by `_take_claim`'s UPDATE, not by this.
        held_by_other = (
            row is not None
            and row.claimed_by is not None
            and row.claimed_by != claim
            and row.claimed_at is not None
            and row.claimed_at > now - CLAIM_LEASE
        )

    def audit(action: str, **extra: Any) -> None:
        with db.session() as session:
            db.audit(
                session,
                actor=f"ingest:{repo}",
                action=action,
                entity_type="ci_check_run",
                entity_id=f"{repo}@{sha}",
                name=name,
                job=job,
                phase=phase,
                conclusion=conclusion,
                **reported,
                **extra,
            )

    def unchanged(claim_answer: str | None) -> Posted:
        audit("ci_check_run.unchanged", check_run_id=existing_id or "", claim_answer=claim_answer)
        return Posted(
            name, existing_id or "", existing_status or "", existing_conclusion, "unchanged",
            claim_answer,
        )

    # [TheHub #62730] A release touches only the claim: no GitHub call, so it
    # works for a repository whatever its installation's state.
    if phase == "release":
        released = _release_claim(db, repo, sha, name, only=claim)
        audit("ci_check_run.claim_released" if released else "ci_check_run.unchanged")
        return Posted(
            name, existing_id or "", existing_status or "", existing_conclusion, "unchanged"
        )

    if github is None:
        audit("ci_check_run.post_failed", error="not onboarded")
        raise CheckRunNotPostedError(
            409,
            f"{repo} is not onboarded, so there is no GitHub App installation to post "
            f"'{name}' through. No check run was posted.",
        )

    # [TheHub #62730] Another run holds the commit: a start, claiming or not,
    # changes nothing. A claiming one is told `held` and judges another head.
    if phase == "start" and held_by_other:
        return unchanged("held")

    if phase == "start" and existing_id:
        if claim is not None:
            return unchanged("granted" if _take_claim(db, repo, sha, name, claim) else "held")
        audit("ci_check_run.unchanged", check_run_id=existing_id)
        return Posted(name, existing_id, existing_status or "", existing_conclusion, "unchanged")

    # [TheHub #61842] Worst wins between a failure and a cancelled. One check
    # run carries every lane on the commit, and every `on_error:` hook sends
    # `cancelled`, so the last report used to decide: a lane that errored after
    # another lane FAILED turned a refused commit into a not-judged one. A
    # failure is a verdict and a cancelled says no verdict was reached, so a
    # cancelled never replaces a stored failure for the same commit. A success
    # still does: that is a re-run passing, which is the way out of a red.
    if (
        phase == "end"
        and conclusion == "cancelled"
        and existing_id
        and existing_conclusion == "failure"
    ):
        # An end, so the claim goes, whichever conclusion stands.
        _release_claim(db, repo, sha, name)
        audit("ci_check_run.unchanged", check_run_id=existing_id, kept="failure")
        return Posted(name, existing_id, existing_status or "", existing_conclusion, "unchanged")

    target = None if phase == "start" else conclusion
    title, summary = _render(job, phase, conclusion, detail)
    try:
        external_id, outcome = await asyncio.wait_for(
            _post(github, repo, sha, name, existing_id, target, title, summary),
            timeout=timeout,
        )
    except (GitHubError, TimeoutError) as exc:
        error = scrub(str(exc) or type(exc).__name__)[:500]
        logger.warning("Could not post %s for %s@%s: %s", name, scrub(repo), sha, error)
        audit("ci_check_run.post_failed", error=error)
        raise CheckRunNotPostedError(
            502,
            f"GitHub did not accept '{name}' for this commit. No check run was "
            "changed; the reason is in the platform log and audit log.",
        ) from None

    status = "in_progress" if target is None else "completed"
    try:
        _store(
            db, repo, sha, name, external_id, status, target, job, phase, conclusion,
            detail, claim, outcome, reported,
        )
    except (IntegrityError, _ClaimLostError):
        # [TheHub #62730] Another API process created this commit's row between
        # our read and our insert (`uq_ci_check_run`). Its row stands; a
        # claiming start asks for the claim on it like any other, and nothing
        # here becomes a 5xx.
        logger.info("%s for %s@%s was created by another process", name, scrub(repo), sha)
        if phase != "start":
            raise
        granted = claim is not None and _take_claim(db, repo, sha, name, claim)
        audit("ci_check_run.unchanged", check_run_id=external_id, raced=True)
        return Posted(
            name, external_id, status, target, "unchanged",
            ("granted" if granted else "held") if claim is not None else None,
        )
    if phase == "start" and claim is not None:
        return Posted(name, external_id, status, target, outcome, "granted")
    return Posted(name, external_id, status, target, outcome)


class _ClaimLostError(Exception):
    """Another process made this commit's row, and holds its claim."""


def _store(
    db: Any,
    repo: str,
    sha: str,
    name: str,
    external_id: str,
    status: str,
    target: str | None,
    job: str,
    phase: str,
    conclusion: str | None,
    detail: str | None,
    claim: str | None,
    outcome: str,
    reported: dict[str, Any],
) -> None:
    now = utcnow()
    with db.session() as session:
        row = session.execute(
            select(CiCheckRun).where(
                CiCheckRun.repo_full_name == repo,
                CiCheckRun.head_sha == sha,
                CiCheckRun.name == name,
            )
        ).scalar_one_or_none()
        if row is None:
            row = CiCheckRun(repo_full_name=repo, head_sha=sha, name=name, created_at=now)
            session.add(row)
            if phase == "start" and claim is not None:
                # Claimed as it is made: a second process inserting the same
                # row fails on the constraint and asks `_take_claim` instead.
                row.claimed_by, row.claimed_at = claim, now
        elif (
            phase == "start"
            and claim is not None
            and not _claim_where(session, row.id, claim, now)
        ):
            # Another process made this row after our first read, and holds
            # its claim. Claimed only the way that is safe between processes.
            raise _ClaimLostError
        if phase == "end":
            row.claimed_by, row.claimed_at = None, None
        row.external_id = external_id
        row.status = status
        row.conclusion = target
        row.last_job = job
        # The summary is the latest report's, so is its detail: a passing
        # re-run must not keep the ids of the run it replaced.
        row.detail = detail
        row.updated_at = now
        db.audit(
            session,
            actor=f"ingest:{repo}",
            action="ci_check_run.posted",
            entity_type="ci_check_run",
            entity_id=f"{repo}@{sha}",
            name=name,
            job=job,
            phase=phase,
            conclusion=conclusion,
            check_run_id=external_id,
            outcome=outcome,
            **reported,
        )


def _claim_where(session: Any, row_id: str, claim: str, now: Any) -> bool:
    """Claim one row if no other run holds it live: one conditional UPDATE.

    The condition is evaluated by the database against the row as committed,
    so two processes asking at once cannot both be granted it.
    """
    result = session.execute(
        update(CiCheckRun)
        .where(
            CiCheckRun.id == row_id,
            or_(
                CiCheckRun.claimed_by.is_(None),
                CiCheckRun.claimed_by == claim,
                CiCheckRun.claimed_at.is_(None),
                CiCheckRun.claimed_at <= now - CLAIM_LEASE,
            ),
        )
        .values(claimed_by=claim, claimed_at=now)
        .execution_options(synchronize_session=False)
    )
    return bool(result.rowcount == 1)


def _take_claim(db: Any, repo: str, sha: str, name: str, claim: str) -> bool:
    """`claim` takes this commit's existing row, unless another run holds it live."""
    with db.session() as session:
        row_id = session.execute(
            select(CiCheckRun.id).where(
                CiCheckRun.repo_full_name == repo,
                CiCheckRun.head_sha == sha,
                CiCheckRun.name == name,
            )
        ).scalar_one_or_none()
        return row_id is not None and _claim_where(session, row_id, claim, utcnow())


def _release_claim(db: Any, repo: str, sha: str, name: str, only: str | None = None) -> bool:
    """Give the commit's claim up: any claim, or only `only`'s. True if one went."""
    with db.session() as session:
        query = update(CiCheckRun).where(
            CiCheckRun.repo_full_name == repo,
            CiCheckRun.head_sha == sha,
            CiCheckRun.name == name,
            CiCheckRun.claimed_by.is_not(None),
        )
        if only is not None:
            query = query.where(CiCheckRun.claimed_by == only)
        result = session.execute(
            query.values(claimed_by=None, claimed_at=None).execution_options(
                synchronize_session=False
            )
        )
        return bool(result.rowcount)


async def _post(
    github: GitHubClient,
    repo: str,
    sha: str,
    name: str,
    existing_id: str | None,
    conclusion: str | None,
    title: str,
    summary: str,
) -> tuple[str, str]:
    if existing_id and conclusion is not None:
        try:
            await github.update_check_run(
                repo, existing_id, conclusion=conclusion, title=title, summary=summary
            )
            return existing_id, "updated"
        except GitHubError as exc:
            # A check run deleted on GitHub's side. Anything else is a real
            # refusal and is raised.
            if exc.status != 404:
                raise
    created = await github.create_check_run(
        repo, name=name, head_sha=sha, conclusion=conclusion, title=title, summary=summary
    )
    return created, "created"
