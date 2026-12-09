"""Pull request review and merge as a governed duty (spec 34 §6.1).

Every commit, review and merge on GitHub reads as one shared account
(spec 34 §1.2), so a GitHub "approve" cannot tell reviewer from author. The
separation lives here instead:

- **The evidence is the platform's.** `POST /api/approvals/pull-requests`
  names a repository and a number, nothing else. The platform reads the pull
  request from GitHub - head sha, every changed file and its patch - and that
  snapshot is the evidence. The generic approvals route refuses this duty, so
  a requester cannot hand in a diff of their own choosing.
- **The tier is computed.** Each file gets a change class from the globs in
  `approval-policy-v1.yaml`; the pull request takes the most restrictive
  (spec 34 §3.2). A renamed file is classified under both names, so moving a
  governance file out of its directory is still a governance change. A
  listing GitHub truncated is classified as the most restrictive class: files
  nobody saw are not assumed routine.
- **The approval is of one commit.** The subject is `repo#number@sha`, and
  the `independent-review` check run is posted on that sha. A new push has a
  new sha with no green check, which is what makes branch protection hold.
- **...and of one diff** (TheHub #62675). GitHub reads that check against
  whatever base the pull request names now, so the evidence also binds the
  base branch and the merge base the diff was taken from. A retarget, or a
  base that moves so the merge base changes, supersedes the request and the
  platform asks again on the new diff; a base that only moves forward leaves
  the diff as it was, and the approval carries, recorded on its chain.
- **...and of one pull request** (TheHub #62711). GitHub keeps the check on
  the commit, so every pull request whose head is that commit reads it. The
  check shows an approval as green only while every open pull request at that
  head holds an approval of its own there; otherwise it is held in progress,
  naming the one that has none.
- **...and says so to whoever reads it** (TheHub #62418). The check's
  summary ends with a JSON binding: the record, its state, the pull request
  number, head, base ref and full merge base. A consumer that merges on the
  check compares every field with the live pull request and refuses on any
  mismatch (`binding_mismatch`), instead of trusting a green on a commit.
- **A rejection stands** (TheHub #63158). A reviewer's BLOCK is an answer,
  not a question to put again: no platform path asks about a rejected head
  or carries an approval onto it. Only a named requester asks again there,
  citing the rejection by its record (`cites_rejection`), and the new
  request's evidence says whose rejection it reopens and when.
- **...and by a model other than the builder's** (D-184, TheHub #62418).
  The evidence records what the change says built it; an agent's approval
  counts only from the model `pr_reviewer.pick` names for it, which builder
  text can take away but never choose. A carry repeats only an approval
  that would count now.

The check run is the stamp: it names the requesting and approving principals
and the record, which is what an audit cites instead of the GitHub account.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

from sqlalchemy import func, select

from mykronos.adminauth import ActorKind, Principal, Role
from mykronos.approvals import pr_reviewer
from mykronos.approvals.engine import (
    ApprovalError,
    Subject,
    _append_event,
    create_request,
    register_adapter,
    register_agent_approval_check,
    register_dedicated_route,
)
from mykronos.approvals.policy import ApprovalPolicy, Duty
from mykronos.db.models import (
    ApprovalDecision,
    ApprovalEvent,
    ApprovalRequest,
    ApprovalStamp,
    RepoOnboarding,
)
from mykronos.github import GitHubClient, GitHubError, PullRequest
from mykronos.github.client import Comparison, OpenPullRequests, PullRequestFile
from mykronos.github.factory import GitHubClientFactory
from mykronos.schemas import utcnow

logger = logging.getLogger(__name__)

DUTY = "pull_request_merge"
ROUTE = "/api/approvals/pull-requests"
CHECK_NAME = "independent-review"

#: A reviewer reads the evidence; one enormous generated file should not
#: crowd out the rest of the diff.
MAX_PATCH_CHARS = 20_000
MAX_TOTAL_PATCH_CHARS = 200_000

#: request state -> check run conclusion (`None` posts it in progress).
#: `superseded` posts nothing: see `_supersede`.
CONCLUSIONS: dict[str, str | None] = {
    "pending": None,
    "approved": "success",
    "rejected": "failure",
    "expired": "failure",
}

#: A request in one of these states still speaks for its head: a decision can
#: still be made on it, or it is the one the check shows green.
LIVE = ("pending", "approved")


# -- Classification ------------------------------------------------------------


@lru_cache(maxsize=256)
def _glob(pattern: str) -> re.Pattern[str]:
    """`**` crosses directories, `*` and `?` do not; anchored at the root."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out + r"\Z")


def classify_path(duty: Duty, path: str) -> str:
    for change_class, globs in duty.change_classes:
        if any(_glob(g).match(path) for g in globs):
            return change_class
    return duty.default_class


def _most_restrictive(duty: Duty, classes: list[str]) -> str:
    """The tiers are listed most restrictive first; that order decides."""
    order = list(duty.tiers)
    return min(classes, key=order.index)


def classify_file(duty: Duty, path: str, previous: str | None = None) -> str:
    names = [path] + ([previous] if previous and previous != path else [])
    return _most_restrictive(duty, [classify_path(duty, n) for n in names])


# -- Evidence ------------------------------------------------------------------


def subject_ref(repo: str, number: int, head_sha: str) -> str:
    return f"{repo}#{number}@{head_sha}"


async def snapshot(
    github: GitHubClient, duty: Duty, repo: str, number: int
) -> dict[str, Any]:
    """The evidence bundle, read from GitHub by the platform."""
    pr = await github.get_pull_request(repo, number)
    if pr is None:
        raise ApprovalError(f"No pull request {repo}#{number}.")
    if pr.merged or pr.state != "open":
        raise ApprovalError(f"{repo}#{number} is {'merged' if pr.merged else pr.state}.")
    if not pr.head_sha:
        raise ApprovalError(f"GitHub reported no head commit for {repo}#{number}.")
    # What the head changes against its base branch as it is NOW, not
    # `/pulls/{n}/files`: that diffs against GitHub's `base.sha`, which does
    # not always move with the branch. After the approval queue merged main
    # into #775 it listed 42 files, main's among them, for a 9-file change,
    # and the operator was asked to approve main's changes as the PR's (D-152).
    base = pr.base_branch or str((await github.get_repo(repo)).get("default_branch") or "main")
    comparison = await github.compare(repo, base, pr.head_sha)
    listed = comparison.files

    files: list[dict[str, Any]] = []
    budget = MAX_TOTAL_PATCH_CHARS
    for f in listed:
        patch = f.patch or ""
        room = max(0, min(MAX_PATCH_CHARS, budget))
        truncated = len(patch) > room
        shown = patch[:room]
        budget -= len(shown)
        files.append(
            {
                "path": f.filename,
                "previous_path": f.previous_filename,
                "status": f.status,
                "additions": f.additions,
                "deletions": f.deletions,
                "class": classify_file(duty, f.filename, f.previous_filename),
                "patch": shown,
                "patch_truncated": truncated,
                "binary_or_unrendered": f.patch is None,
            }
        )

    # GitHub's `changed_files` shares `base.sha`'s staleness, so it cannot
    # say the listing is short; the comparison's own cap can.
    incomplete = comparison.truncated
    # TheHub #62418 (D-184): what the change says built it. Claims, read only
    # to take the agent reviewer away (`pr_reviewer`).
    builders = pr_reviewer.builders(
        comparison.commits, pr.body, truncated=comparison.commits_truncated, pr_author=pr.author
    )
    classes = [f["class"] for f in files]
    if incomplete or not classes:
        # Files nobody saw are not assumed routine, and an empty listing is
        # not a change with nothing in it.
        classes.append(next(iter(duty.tiers)))
    return {
        "subject_ref": subject_ref(repo, number, pr.head_sha),
        "repo": repo,
        "number": number,
        "title": pr.title,
        "head_sha": pr.head_sha,
        "head_branch": pr.head_branch,
        "base_branch": base,
        "merge_base_sha": comparison.merge_base_sha,
        # The base's tip when the diff was read: where the job starts from
        # when it asks whether the base has moved since (TheHub #62675).
        "base_sha": comparison.base_sha,
        "change_class": _most_restrictive(duty, classes),
        "files_listed": len(listed),
        "files_listing_incomplete": incomplete,
        **builders,
        "files": files,
    }


def _adapter(subject: str, context: dict[str, Any]) -> Subject:
    snap = context.get("snapshot")
    if not snap or snap.get("subject_ref") != subject:
        raise ApprovalError(
            f"Pull request approvals are created through {ROUTE}, which reads the "
            "pull request from GitHub and computes the tier from its files."
        )
    return Subject(tier=snap["change_class"], evidence=snap)


def client_for(db: Any, github_factory: GitHubClientFactory, repo: str) -> GitHubClient | None:
    with db.session() as session:
        onboarding = (
            session.execute(
                select(RepoOnboarding).where(RepoOnboarding.github_repo_full_name == repo)
            )
            .scalars()
            .first()
        )
        installation = onboarding.github_installation_id if onboarding else None
    if installation is None:
        return None
    return github_factory.for_installation(installation)


# -- A rejection stands at its head (TheHub #63158) -----------------------------
#
# The pass counted a head as asked only while a request there was live, and a
# rejected one is not: ten minutes after a BLOCK it asked again at the same
# commit, saying nobody had asked, and an approval of that retry turned the
# check green with nothing pushed. Now nothing the platform does on its own
# puts a rejected head back in front of a reviewer: the pass does not ask
# about it (`request_missing`), a void there is not replaced (`rebind`, through
# `propose`) and no approval is carried onto it (`_blocked`). All of them read
# the one rejection `_rejection_of` finds.

#: Who may ask again at a rejected head: a requester the record can name. An
#: automation (the pass, the Dependabot autopilot) never does.
NAMED_REQUESTERS = (ActorKind.HUMAN, ActorKind.AGENT)


@dataclass(frozen=True)
class Rejection:
    """The rejection that stands at a head."""

    request_id: str
    rejected_by: str
    decided_at: datetime | None

    def when(self) -> str:
        return self.decided_at.isoformat(timespec="seconds") + "Z" if self.decided_at else ""

    def cited(self) -> dict[str, str]:
        """As the evidence of a request that cites it records it."""
        return {
            "request_id": self.request_id,
            "rejected_by": self.rejected_by,
            "decided_at": self.decided_at.isoformat() if self.decided_at else "",
        }


def _rejection_of(session: Any, repo: str, number: int, head: str) -> Rejection | None:
    """The newest rejection of `repo#number@head` itself, however old, or None.

    However old: no request opened at the head since lifts it, because only a
    named requester citing it could have opened one. A rejection of another
    head of the pull request, or of another pull request at the same commit,
    is not this head's. Who rejected and when are read from the record."""
    row = session.execute(
        select(ApprovalRequest.id, ApprovalRequest.decided_at)
        .where(
            ApprovalRequest.duty == DUTY,
            ApprovalRequest.state == "rejected",
            func.lower(ApprovalRequest.subject_ref) == subject_ref(repo, number, head).lower(),
        )
        .order_by(ApprovalRequest.created_at.desc())
        .limit(1)
    ).first()
    if row is None:
        return None
    request_id, decided_at = row
    by = session.execute(
        select(ApprovalDecision.approver)
        .where(ApprovalDecision.request_id == request_id, ApprovalDecision.verdict == "reject")
        .order_by(ApprovalDecision.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    return Rejection(str(request_id), str(by or "unknown"), decided_at)


def _described(session: Any, request_id: str) -> str:
    """What record `request_id` is, for a refusal that names it."""
    row = session.get(ApprovalRequest, request_id)
    if row is None or row.duty != DUTY:
        return f"there is no pull request approval {request_id!r}"
    return f"request {request_id} is {row.state}, for {row.subject_ref}"


def _citation(
    session: Any,
    requested_by: Principal,
    repo: str,
    number: int,
    head: str,
    cites: str | None,
) -> dict[str, str] | None:
    """What a request at `repo#number@head` records of the rejection that
    stands there (`Rejection.cited`), or None when none stands; ApprovalError
    when that rejection does not admit the request.

    No automation asks again over a rejection, cited or not. A named
    requester does, by citing it: `cites` must be the id of the newest
    rejection of this very head, not one of another head or pull request,
    nor an older one a newer rejection has answered, nor a record that is no
    rejection. Only the id comes from the requester; the platform reads who
    rejected and when from its own records. A citation where no rejection
    stands is refused too, rather than carried into the evidence as a claim."""
    ref = subject_ref(repo, number, head)
    standing = _rejection_of(session, repo, number, head)
    if standing is None:
        if cites:
            raise ApprovalError(
                f"{ref} has no rejection to cite, and {_described(session, cites)}. "
                "cites_rejection names the rejection of the head being asked about, or is "
                "left out."
            )
        return None
    said = (
        f"{ref} was rejected by {standing.rejected_by} at "
        f"{standing.when() or 'an unknown time'} (request {standing.request_id})"
    )
    if requested_by.kind not in NAMED_REQUESTERS:
        raise ApprovalError(
            f"{said}. The platform does not ask again over a rejection: a new head is "
            "asked about as usual, and this one only by a named requester citing it "
            f"(cites_rejection, POST {ROUTE})."
        )
    if cites != standing.request_id:
        wrong = f" {_described(session, cites)}, which is not it." if cites else ""
        raise ApprovalError(
            f"{said}. Asking again at this head cites that rejection: send "
            f'"cites_rejection": "{standing.request_id}".' + wrong
        )
    return standing.cited()


async def propose(
    db: Any,
    policy: ApprovalPolicy,
    github: GitHubClient,
    *,
    requested_by: Principal,
    repo: str,
    number: int,
    statement: str = "",
    cites_rejection: str | None = None,
) -> ApprovalRequest:
    """A request for the pull request at its head, its evidence read from
    GitHub (`snapshot`). At a head a reviewer rejected, only a named
    requester citing that rejection is admitted (`_citation`, TheHub
    #63158), and the citation is frozen into the evidence."""
    duty = policy.duty(DUTY)
    snap = await snapshot(github, duty, repo, number)
    ref = snap["subject_ref"]
    with db.session() as session:
        cited = _citation(
            session, requested_by, repo, number, snap["head_sha"], cites_rejection
        )
    if cited is not None:
        snap["cites_rejection"] = cited
    stale: list[tuple[str, dict[str, Any]]] = []
    with db.session() as session:
        for existing in session.execute(
            select(ApprovalRequest).where(
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.subject_ref == ref,
                ApprovalRequest.state.in_(LIVE),
            )
        ).scalars():
            evidence = dict(existing.evidence or {})
            reason = base_change(evidence, snap["base_branch"], snap["merge_base_sha"])
            if reason is None:
                raise ApprovalError(
                    f"{ref} already has approval request {existing.id} ({existing.state})."
                )
            # Approved against another base: it covers a different diff, so
            # it gives way to this request rather than refusing it (#62675).
            current = {
                "base_branch": snap["base_branch"],
                "base_sha": snap["base_sha"],
                "merge_base_sha": snap["merge_base_sha"],
            }
            stale.append((existing.id, _found(evidence, reason, current)))
    for request_id, found in stale:
        _void(db, request_id, snap["head_sha"], found)
    return create_request(
        db,
        policy,
        duty=DUTY,
        subject_ref=ref,
        requested_by=requested_by,
        statement=statement,
        context={"snapshot": snap},
    )


register_adapter(DUTY, _adapter)
register_dedicated_route(DUTY, ROUTE)


def _agent_approval_check(request: ApprovalRequest, approver: Principal) -> str | None:
    """`engine.decide`'s question for this duty: the reviewer rule (D-184)."""
    return pr_reviewer.approval_refusal(
        pr_reviewer.current_settings(), dict(request.evidence or {}), approver.provenance
    )


register_agent_approval_check(DUTY, _agent_approval_check)


# -- The stamp: the independent-review check run --------------------------------


def _summary(session: Any, policy: ApprovalPolicy, request: ApprovalRequest) -> tuple[str, str]:
    ev = request.evidence
    tier = policy.duty(DUTY).tiers.get(request.tier)
    rules = sorted(r.value for r in tier.independence) if tier else []
    decisions = list(
        session.execute(
            select(ApprovalDecision)
            .where(ApprovalDecision.request_id == request.id)
            .order_by(ApprovalDecision.created_at)
        ).scalars()
    )
    carried = session.execute(
        select(ApprovalEvent.payload).where(
            ApprovalEvent.request_id == request.id, ApprovalEvent.event == CARRIED_FROM
        )
    ).scalar_one_or_none()
    approved_by = (
        decisions[-1].approver
        if decisions
        else f"carry from {carried['request_id']}, the same change"
        if carried
        else "unknown"
    )
    titles = {
        "pending": f"Waiting for an independent approval ({request.tier})",
        "approved": f"Approved by {approved_by}",
        "rejected": "Rejected",
        "expired": "Expired without a decision",
    }
    lines = [
        f"**Approval record** `{request.id}` - duty `{DUTY}`, tier **{request.tier}**, "
        f"policy `{request.policy_version}`.",
        "",
        f"**Requested by** `{request.requested_by}` ({request.requester_kind}).",
        f"**Commit** `{ev.get('head_sha', '')}`"
        + (
            f" into `{ev['base_branch']}` from merge base "
            f"`{str(ev.get('merge_base_sha') or '')[:12]}`"
            if ev.get("base_branch")
            else ""
        )
        + ". An approval covers this diff only; a new push, a retarget or a merge base "
        "that moves needs a new one.",
        f"**Independence required**: {', '.join(rules) or 'none'}.",
        "",
        "GitHub shows one shared account for every action on this repository. The "
        "principals above and below are who acted (spec 34 §1.2).",
    ]
    if decisions:
        lines += ["", "**Decisions**"]
        for d in decisions:
            prov = d.approver_provenance or {}
            who = f"`{d.approver}` ({d.approver_kind}"
            if prov.get("model"):
                who += f", model `{prov['model']}`"
            if prov.get("platform_started"):
                who += ", platform-started"
            who += ")"
            rationale = d.rationale.strip().replace("\n", " ")
            if len(rationale) > 600:
                rationale = rationale[:600] + "…"
            lines.append(f"- **{d.verdict}** by {who}: {rationale}")
    cited = ev.get("cites_rejection")
    if cited:
        lines += [
            "",
            f"**Asked again over a rejection**: `{request.requested_by}` cites request "
            f"`{cited.get('request_id')}`, rejected by `{cited.get('rejected_by')}` at "
            f"{cited.get('decided_at') or 'an unknown time'}. That rejection stays on the "
            "record.",
        ]
    if request.state == "rejected":
        # What the check at a rejected head says for as long as nothing is
        # pushed: the pass posts nothing over it (TheHub #63158).
        lines += [
            "",
            "**This commit stays rejected.** The platform does not ask about it again. "
            "Push a change and the new head is asked about as usual, or ask again at this "
            "commit under your own name, citing this record: "
            f'`POST {ROUTE}` with `"cites_rejection": "{request.id}"`.',
        ]
    counts: dict[str, int] = {}
    for f in ev.get("files", []):
        counts[f["class"]] = counts.get(f["class"], 0) + 1
    lines += [
        "",
        "**Files by class**: "
        + ", ".join(f"{c} {n}" for c, n in sorted(counts.items()))
        + (" - listing incomplete, classed as the strictest" if ev.get("files_listing_incomplete")
           else ""),
    ]
    return titles.get(request.state, request.state), "\n".join(lines)


def _expire_overdue(db: Any) -> None:
    """A pending request past its TTL is expired, on its own chain; otherwise
    its check would sit `in_progress` for ever."""
    now = utcnow()
    with db.session() as session:
        for request in session.execute(
            select(ApprovalRequest).where(
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.state == "pending",
                ApprovalRequest.expires_at <= now,
            )
        ).scalars():
            request.state = "expired"
            _append_event(session, request.id, "expired", "job:pull-request-stamps", {})


#: The conclusion a pending request's check takes when the reviewer cannot run
#: because its key is refused (TheHub #61596). `failure`, not `neutral`: a
#: required check counts `neutral` as passing, which would let the merge through.
UNAVAILABLE_CONCLUSION = "failure"


def _last_stamp(session: Any, request_id: str) -> ApprovalStamp | None:
    """The newest stamp GitHub accepted for this request."""
    stamp: ApprovalStamp | None = (
        session.execute(
            select(ApprovalStamp)
            .where(ApprovalStamp.request_id == request_id, ApprovalStamp.error.is_(None))
            .order_by(ApprovalStamp.created_at.desc())
        )
        .scalars()
        .first()
    )
    return stamp


def _unavailable_shown(stamp: ApprovalStamp | None) -> bool:
    """True when the check shows a pending request whose reviewer cannot run."""
    return (
        stamp is not None
        and stamp.state == "pending"
        and stamp.conclusion == UNAVAILABLE_CONCLUSION
    )


#: The stamp state of an approval the check does not show as green, because
#: another open pull request at the same head has no approval of its own
#: (TheHub #62711). Posted in progress: that one is waiting for a decision.
HELD = "held"

#: The stamp state of an approval the check does not show as green because
#: the pass could not check it (TheHub #62714): GitHub did not list the open
#: pull requests, or did not answer the read of its pull request, or the
#: pass had read as many as it may. Posted in progress. Only a pass that
#: has checked it again puts it back (`publish(checked=True)`); the publish
#: step, a webhook and a decision leave it as it is.
UNCHECKED = "unchecked"


def _parse_ref(ref: str) -> tuple[str, int, str] | None:
    """`repo#number@sha` -> (repo casefolded, number, sha), or None."""
    repo, _, rest = ref.partition("#")
    number, _, sha = rest.partition("@")
    if not repo or not number.isdigit() or not sha:
        return None
    return repo.casefold(), int(number), sha


def _approved_at(db: Any, sha: str) -> dict[str, str]:
    """Approved requests for any pull request whose head was `sha`:
    casefolded subject_ref -> request id."""
    with db.session() as session:
        rows = session.execute(
            select(ApprovalRequest.id, ApprovalRequest.subject_ref).where(
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.state == "approved",
                ApprovalRequest.subject_ref.endswith(f"@{sha}", autoescape=True),
            )
        ).all()
    return {str(ref).casefold(): str(request_id) for request_id, ref in rows}


#: How many pages of a hundred open pull requests the sharer lookup reads
#: before it stops and calls the answer incomplete (TheHub #62869). When
#: every page read is full, nobody is ruled out, so a repository with at
#: least this many hundred open has its approvals held, not green: a
#: decision posts held (`publish`), and the pass holds every approval whose
#: check shows green (`_hold_shared_heads`), its webhook delivered or not.
#: Once fewer are open, the job posts green again each approval requested
#: within its window (`publish_due`); an older one stays held (TheHub 62870).
OPEN_PULL_REQUEST_PAGES = 10

#: Why the sharer lookup could not rule out another pull request at a head:
#: every page it read was full (`CAPPED`), or GitHub's listing raised and only
#: the pull request the caller already knew of counted (`UNLISTED`).
CAPPED = "capped"
UNLISTED = "unlisted"


def _listing_cap() -> int:
    """How many open pull requests the sharer lookup reads at most."""
    return 100 * OPEN_PULL_REQUEST_PAGES


async def _unapproved_sharers(
    db: Any,
    github_factory: GitHubClientFactory,
    repo: str,
    sha: str,
    number: int,
    *,
    known: int | None = None,
    listing: OpenPullRequests | None = None,
) -> tuple[list[int], str | None] | None:
    """The open pull requests other than `number` whose head is `sha` and
    that hold no approval of their own at it, and why another is not ruled
    out (`CAPPED`, `UNLISTED`), None when the listing was complete; None
    altogether when GitHub did not answer and nothing is known.

    The check run is the commit's, not the pull request's: branch protection
    reads the newest `independent-review` on the head commit, whatever base
    the pull request merges into. An approval of #A at X is green for #B at X
    too, and base binding (#62675) cannot void it, because #B has no request
    to bind. So an approval is shown as green only when no such #B is open.

    Every page is read, not the first hundred (TheHub #62869): a sharer past
    them was missed and the check stayed green. `known` is a pull request the
    caller has just read from GitHub open at `sha`: it counts whatever the
    listing says, since a listing can lag a pull request opened a moment ago,
    or fail. `listing` is one the caller has just read (the pass's), used
    instead of reading the repository again for each approval.
    """
    others = {known} if known is not None and known != number else set()
    gap: str | None = UNLISTED
    if listing is None:
        github = client_for(db, github_factory, repo)
        if github is None:
            return [], None
        try:
            listing = await github.list_all_open_pull_requests(
                repo, max_pages=OPEN_PULL_REQUEST_PAGES
            )
        except Exception as exc:  # noqa: BLE001 - not answered is not "nobody shares it"
            logger.warning("Could not list who shares %s@%s: %s", repo, sha, exc)
            if not others:
                return None
        else:
            if not listing.complete:
                logger.warning(
                    "%s has at least %d open pull requests, as many as the sharer "
                    "lookup reads; whether another shares %s is not known",
                    repo, _listing_cap(), sha,
                )
    if listing is not None:
        gap = None if listing.complete else CAPPED
        others |= {p.number for p in listing.pulls if p.head_sha == sha and p.number != number}
    if not others:
        return [], gap
    approved = _approved_at(db, sha)
    sharers = [n for n in sorted(others) if subject_ref(repo, n, sha).casefold() not in approved]
    return sharers, gap


def _not_ruled_out(gap: str) -> str:
    """Why another pull request at the commit is not ruled out, and what ends it."""
    if gap == CAPPED:
        cap = _listing_cap()
        return (
            f"This repository has at least {cap:,} open pull requests and MyKronos reads "
            f"only the oldest {cap:,}, so whether a newer one shares this commit is not "
            f"known: the check is held until fewer than {cap:,} are open, and closing "
            "some clears that."
        )
    return (
        "GitHub did not answer when MyKronos listed this repository's open pull "
        "requests, so whether another one shares this commit is not known; the next "
        "pass lists them again."
    )


def _held(
    request_id: str, number: int, sharers: list[int], body: str, *, gap: str | None = None
) -> tuple[str, str]:
    if not sharers:
        title = (
            f"Held: this repository has at least {_listing_cap():,} open pull requests, "
            "so another at this commit is not ruled out"
            if gap == CAPPED
            else "Held: GitHub did not list the open pull requests, so another at this "
            "commit is not ruled out"
        )
        summary = "\n".join(
            [
                f"**Approval record** `{request_id}` approved pull request #{number} at this "
                "commit. GitHub keeps this check on the commit, not on a pull request, so "
                "every pull request whose head is this commit reads it. "
                + _not_ruled_out(gap or UNLISTED),
                "",
                body,
            ]
        )
        return title, summary
    names = ", ".join(f"#{n}" for n in sharers)
    one = len(sharers) == 1
    title = (
        f"Held: pull request{'' if one else 's'} {names} "
        f"{'shares' if one else 'share'} this commit and "
        f"{'has' if one else 'have'} no approval of {'its' if one else 'their'} own"
    )
    summary = "\n".join(
        [
            f"**Approval record** `{request_id}` approved pull request #{number} at this "
            "commit. GitHub keeps this check on the commit, not on a pull request, so every "
            f"pull request whose head is this commit reads it. {names} "
            f"{'is' if one else 'are'} open at this commit without an approval, so the "
            "check is not shown as green for any of them. Ask for an approval of "
            f"{'it' if one else 'each'} (`POST {ROUTE}`), or close "
            f"{'it' if one else 'them'}; the check turns green once none is left."
            + ("" if gap is None else f" {_not_ruled_out(gap)}"),
            "",
            body,
        ]
    )
    return title, summary


async def publish(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    request_id: str,
    *,
    reopen: bool = False,
    recheck: bool = False,
    sharer: int | None = None,
    listing: OpenPullRequests | None = None,
    checked: bool = False,
) -> ApprovalStamp | None:
    """Post the check run for a request's current state, if it is not posted yet.

    A failed post is recorded with its error and retried by the job: the
    decision stands whether or not GitHub heard about it.

    `reopen` is for a review that ran and left the request pending: a check
    that said the reviewer could not run goes back to in progress. The job
    never passes it, so it does not undo that check on its own.

    An approval is posted green only when no other open pull request at the
    same head lacks one (`_unapproved_sharers`, TheHub #62711); otherwise the
    check is held in progress, and the job posts the success once none is
    left. When GitHub cannot say, nothing is posted and the job asks again.
    `recheck` asks that of an approval whose success is already posted: a
    pull request at its head may have opened since. `sharer` is one the
    caller knows is open at the head with no approval (`on_head`), held on
    whatever the listing says (TheHub #62869). A listing that stopped at
    `OPEN_PULL_REQUEST_PAGES` full pages is no answer, and holds the check
    too. `listing` is the pass's, read once for the repository and used
    for each approval it rechecks instead of a listing per approval.

    An approval held `UNCHECKED` stays held until the pass has checked it
    again and says so with `checked` (TheHub #62714).

    A superseded request posts nothing, with one exception: a void GitHub
    did not hear is posted again (`_unheard_void`, TheHub #62713, #62714),
    or the check would stay at the success of an approval that no longer
    covers the diff, or no longer speaks for the commit.
    """
    unheard: tuple[str | None, str, str] | None = None
    with db.session() as session:
        request = session.get(ApprovalRequest, request_id)
        if request is None or request.duty != DUTY:
            return None
        if request.state == "superseded":
            unheard = _unheard_void(session, request)
            repo = str(request.evidence.get("repo", ""))
            sha = str(request.evidence.get("head_sha", ""))
    if unheard is not None:
        void_conclusion, void_title, void_summary = unheard
        stamp = await _post(
            db, github_factory, request_id, repo, sha, "superseded", void_conclusion,
            void_title, void_summary,
        )
        if stamp.error is not None:
            _abandon_if_spent(db, request_id)
        return stamp
    with db.session() as session:
        request = session.get(ApprovalRequest, request_id)
        if request is None or request.duty != DUTY or request.state not in CONCLUSIONS:
            return None
        last = _last_stamp(session, request_id)
        state = request.state
        if last is not None and last.state == UNCHECKED and not checked:
            return None
        unchanged = last is not None and last.state == state
        if (
            unchanged
            and not (reopen and _unavailable_shown(last))
            and not (recheck and state == "approved")
        ):
            return None
        held_before = last is not None and last.state == HELD
        repo = str(request.evidence.get("repo", ""))
        sha = str(request.evidence.get("head_sha", ""))
        number = int(request.evidence.get("number") or 0)
        no_merge_base = _names_no_merge_base(dict(request.evidence or {}))
        title, summary = _summary(session, policy, request)

    if state == "approved" and no_merge_base:
        # GitHub named no merge base when the diff was read, so no approval
        # can say which diff it covers: never green, while the next pass
        # voids it and the job waits to ask again (TheHub #62714, AC9(b)).
        if held_before:
            return None
        return await _post(
            db, github_factory, request_id, repo, sha, HELD, "failure",
            MERGE_BASE_UNKNOWN_TITLE, _no_merge_base_summary(request_id, summary),
        )
    if state == "approved":
        found = await _unapproved_sharers(
            db, github_factory, repo, sha, number, known=sharer, listing=listing
        )
        if found is None:
            return None
        sharers, gap = found
        if sharers or gap is not None:
            if held_before:
                return None
            held_title, held_summary = _held(request_id, number, sharers, summary, gap=gap)
            return await _post(
                db, github_factory, request_id, repo, sha, HELD, None, held_title, held_summary
            )
        if unchanged:
            return None

    return await _post(
        db, github_factory, request_id, repo, sha, state, CONCLUSIONS[state], title, summary
    )


async def publish_unavailable(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    request_id: str,
    reason: str,
) -> ApprovalStamp | None:
    """Conclude a pending request's check as failed because the reviewer's key
    is refused, with the reason, instead of leaving it in progress (TheHub #61596).

    The request stays pending: a person may still decide it, and that decision
    posts its own conclusion over this one. Posted once per refusal, not once
    per attempt.
    """
    with db.session() as session:
        request = session.get(ApprovalRequest, request_id)
        if request is None or request.duty != DUTY or request.state != "pending":
            return None
        if _unavailable_shown(_last_stamp(session, request_id)):
            return None
        repo = str(request.evidence.get("repo", ""))
        sha = str(request.evidence.get("head_sha", ""))
        _, body = _summary(session, policy, request)
    title = "The independent reviewer could not run: its model key is refused"
    summary = "\n".join(
        [
            f"**Why**: {reason}",
            "",
            "The platform reviewer's key must be replaced (MYKRONOS_REVIEWER_API_KEY) "
            "before an agent review can run. The request stays pending: a person can "
            "still approve it, and starting a review again after the key is replaced "
            "puts this check back in progress.",
            "",
            body,
        ]
    )
    return await _post(
        db, github_factory, request_id, repo, sha, "pending", UNAVAILABLE_CONCLUSION, title,
        summary,
    )


# -- The binding the check carries (TheHub #62418) ------------------------------

#: Names the JSON block at the end of every `independent-review` summary. In
#: the summary rather than `external_id`: any reader of the check run gets it
#: from the same API call, with no MyKronos credential, and a person reading
#: the check sees what a merge tool compares. It is only as trustworthy as
#: the check's author: a consumer accepts it from the platform App alone.
BINDING_SCHEMA = "mykronos.independent-review.binding/1"
_BINDING_BLOCK = re.compile(r"```json\n(\{[^`]*\})\n```")
_FULL_SHA = re.compile(r"[0-9a-f]{40}\Z")

#: The most of a summary GitHub is sent: the client keeps the first 60,000
#: characters (`create_check_run`). `_post` clips the body, not the block.
SUMMARY_LIMIT = 60_000


def binding_of(request_id: str, evidence: Mapping[str, Any], state: str) -> dict[str, Any]:
    """What a check posted for this request at this state is bound to."""
    return {
        "schema": BINDING_SCHEMA,
        "request_id": request_id,
        "state": state,
        "repo": str(evidence.get("repo") or ""),
        "pull_request": int(evidence.get("number") or 0),
        "head_sha": str(evidence.get("head_sha") or ""),
        "base_ref": str(evidence.get("base_branch") or ""),
        "merge_base_sha": str(evidence.get("merge_base_sha") or ""),
    }


def binding_block(binding: Mapping[str, Any]) -> str:
    """The binding as the summary's last lines. A backtick (a branch may be
    named with one) is written as its JSON escape, so it cannot end the fence."""
    return (
        "\n\n**Binding** (a merge tool compares every field with the live pull request "
        "and refuses on any mismatch):\n\n```json\n"
        + json.dumps(dict(binding), sort_keys=True).replace("`", "\\u0060")
        + "\n```"
    )


def read_binding(summary: str) -> dict[str, Any] | None:
    """The binding a check's summary ends with, or None."""
    for block in reversed(_BINDING_BLOCK.findall(summary or "")):
        try:
            found = json.loads(block)
        except ValueError:
            continue
        if isinstance(found, dict) and found.get("schema") == BINDING_SCHEMA:
            return found
    return None


def binding_mismatch(
    binding: Mapping[str, Any] | None,
    *,
    repo: str,
    number: int,
    head_sha: str,
    base_ref: str,
    merge_base_sha: str,
) -> str | None:
    """Why `binding` does not let the live pull request merge, or None.

    Every field is compared with what the caller read from GitHub just now;
    anything missing refuses. A merge base must be a full sha on both sides:
    twelve characters name a commit for a person, not for a gate."""
    if not binding or binding.get("schema") != BINDING_SCHEMA:
        return "the check carries no binding"
    if binding.get("state") != "approved":
        return f"the binding is {binding.get('state')!r}, not approved"
    if str(binding.get("repo") or "").casefold() != repo.casefold():
        return f"the approval is for repository {binding.get('repo')!r}, not {repo!r}"
    if binding.get("pull_request") != number:
        return f"the approval is for pull request #{binding.get('pull_request')}, not #{number}"
    if binding.get("head_sha") != head_sha:
        return f"the approval is of head {binding.get('head_sha')!r}, not {head_sha!r}"
    if binding.get("base_ref") != base_ref:
        return f"the approval is against base {binding.get('base_ref')!r}, not {base_ref!r}"
    bound = str(binding.get("merge_base_sha") or "")
    if not (_FULL_SHA.match(bound) and _FULL_SHA.match(merge_base_sha or "")):
        return "the merge base is not a full sha on both sides"
    if bound != merge_base_sha:
        return f"the approval is from merge base {bound}, the pull request is now {merge_base_sha}"
    return None


def bound_mismatch(db: Any, request_id: str, **live: Any) -> str | None:
    """`binding_mismatch` for a request as the platform holds it."""
    with db.session() as session:
        request = session.get(ApprovalRequest, request_id)
        if request is None or request.duty != DUTY:
            return f"no pull request approval {request_id}"
        binding = binding_of(request_id, dict(request.evidence or {}), str(request.state))
    return binding_mismatch(binding, **live)


async def _post(
    db: Any,
    github_factory: GitHubClientFactory,
    request_id: str,
    repo: str,
    sha: str,
    state: str,
    conclusion: str | None,
    title: str,
    summary: str,
) -> ApprovalStamp:
    with db.session() as session:
        request = session.get(ApprovalRequest, request_id)
        evidence = dict(request.evidence or {}) if request is not None else {}
    block = binding_block(binding_of(request_id, evidence, state))
    if len(summary) + len(block) > SUMMARY_LIMIT:
        # GitHub's cut would take the block, which is last: clip the body.
        cut = "\n\n(Summary cut to fit GitHub's limit.)"
        summary = summary[: SUMMARY_LIMIT - len(block) - len(cut)] + cut
    summary += block
    stamp = ApprovalStamp(
        request_id=request_id,
        target=f"github_check:{repo}@{sha}",
        state=state,
        conclusion=conclusion or "in_progress",
        created_at=utcnow(),
    )
    github = client_for(db, github_factory, repo)
    if github is None:
        stamp.error = f"{repo} is not onboarded; no installation to post through."
    else:
        try:
            stamp.external_id = await github.create_check_run(
                repo,
                name=CHECK_NAME,
                head_sha=sha,
                conclusion=conclusion,
                title=title,
                summary=summary,
            )
        except Exception as exc:  # noqa: BLE001 - recorded and retried, never raised
            stamp.error = f"{type(exc).__name__}: {exc}"[:2000]
            logger.warning("Could not post %s for %s: %s", CHECK_NAME, request_id, exc)
    with db.session() as session:
        session.add(stamp)
        db.audit(
            session,
            actor="platform",
            action="approval.stamped" if stamp.error is None else "approval.stamp_failed",
            entity_type="approval_request",
            entity_id=request_id,
            target=stamp.target,
            conclusion=stamp.conclusion,
            error=stamp.error,
        )
        session.flush()
        session.expunge(stamp)
    return stamp


async def publish_due(
    db: Any, policy: ApprovalPolicy, github_factory: GitHubClientFactory
) -> int:
    """The job: every recent request whose check does not show its state yet.

    With them, any request, however old, whose void GitHub did not hear
    recently: an approval granted days ago is voided today, and its check
    must reach GitHub as a new request's would (TheHub #62713). That one is
    found by its errored post, or, when its post never ran, by the void on
    its chain (TheHub #62714).
    """
    _expire_overdue(db)
    since = utcnow() - timedelta(hours=policy.request_ttl_hours + 24)
    with db.session() as session:
        ids = list(
            session.execute(
                select(ApprovalRequest.id).where(
                    ApprovalRequest.duty == DUTY, ApprovalRequest.created_at >= since
                )
            ).scalars()
        )
        recent = set(ids)
        ids += [
            request_id
            for request_id in session.execute(
                select(ApprovalStamp.request_id)
                .where(
                    ApprovalStamp.state == "superseded",
                    ApprovalStamp.error.is_not(None),
                    ApprovalStamp.created_at >= since,
                )
                .distinct()
            ).scalars()
            if request_id not in recent
        ]
        found = set(ids)
        for request_id, payload in session.execute(
            select(ApprovalEvent.request_id, ApprovalEvent.payload)
            .join(ApprovalRequest, ApprovalRequest.id == ApprovalEvent.request_id)
            .where(
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.state == "superseded",
                ApprovalEvent.event == "superseded",
                ApprovalEvent.created_at >= since,
            )
        ).all():
            owes = (payload or {}).get("reason") == "base_changed" or (payload or {}).get(
                CLEARS_CHECK
            )
            if owes and request_id not in found:
                ids.append(request_id)
                found.add(request_id)
    posted = 0
    for request_id in ids:
        stamp = await publish(db, policy, github_factory, request_id)
        if stamp is not None and stamp.error is None:
            posted += 1
    return posted


# -- Requests nobody made -------------------------------------------------------

#: How long a new head commit waits for someone to ask before the platform
#: does. An agent that opened the PR asks under its own name within this
#: window, and the record then says who; after it, the platform asks, so a
#: required check never leaves a PR waiting on a request nobody remembered.
REQUEST_GRACE = timedelta(minutes=10)

AUTO_REQUESTER = Principal(
    actor="job:pull-request-requests", role=Role.VIEWER, kind=ActorKind.AUTOMATION
)

#: subject_ref -> when the job first saw that head. In memory on purpose: a
#: restart only restarts the grace period, which errs towards waiting.
_first_seen: dict[str, datetime] = {}


def _requires_check(protection: dict[str, Any] | None) -> bool:
    checks = ((protection or {}).get("required_status_checks") or {})
    names = {c.get("context") for c in checks.get("checks") or []}
    names |= set(checks.get("contexts") or [])
    return CHECK_NAME in names


async def _supersede(
    db: Any, github_factory: GitHubClientFactory, refs: Collection[str], head_sha: str
) -> list[str]:
    """Retire the live requests for a pull request's earlier heads, pending
    and approved alike, with reason `head_moved` (`_retire`).

    Approving a pending one covers a commit the pull request no longer
    merges, and left pending it sat in every pending list until it expired
    (TheHub #61953). An approved one speaks for a commit the pull request
    has left, so it is no longer live either (TheHub #62714); its decisions
    stay as the record. Nothing is posted on the old commit for a pending
    one: it can be another pull request's head, and a conclusion posted
    there would read as that one's. An approval whose success the check
    there may still show clears it, unless another approval covers that
    commit (`_clear`).
    """
    with db.session() as session:
        ids = list(
            session.execute(
                select(ApprovalRequest.id).where(
                    ApprovalRequest.duty == DUTY,
                    ApprovalRequest.state.in_(LIVE),
                    ApprovalRequest.subject_ref.in_(list(refs)),
                )
            ).scalars()
        )
    superseded, clear = _retire(db, ids, HEAD_MOVED, head_sha=head_sha)
    await _clear(db, github_factory, clear)
    return superseded


# -- The base an approval is bound to (TheHub #62675) ---------------------------

#: The chain event recording what the job found when a live request's base
#: moved: `carried` (the diff is the one approved) or not, and why.
BASE_EVENT = "base_moved"
BASE_CHANGED_TITLE = "The base changed: the approval no longer covers this pull request"

#: GitHub's comparison named no merge base, so no approval can say which diff
#: it covers. Such a void is not re-requested at once: a request opened now
#: would have none either and be voided on the next pass (TheHub #62713).
MERGE_BASE_UNKNOWN = "merge_base_unknown"
MERGE_BASE_UNKNOWN_TITLE = (
    "Merge base unknown: GitHub did not say which diff this pull request merges"
)
#: How long the job waits after such a void before asking about the head
#: again: at most one request per head per this long.
MERGE_BASE_RETRY = timedelta(hours=1)

#: The most posts made of one void's check, the first included (TheHub
#: #62714). The first retry is at once; each after it waits
#: `VOID_RETRY_BACKOFF`, doubled for each failure before the last, from the
#: last failure: about eight and a half hours of retries, then one
#: `approval.stamp_abandoned` audit and no more posts.
VOID_POST_ATTEMPTS = 10
VOID_RETRY_BACKOFF = timedelta(minutes=2)


def _void_retry_due(failed: list[datetime], now: datetime) -> bool:
    """Whether a void whose posts failed at `failed` (oldest first) may be
    posted again at `now`."""
    if len(failed) >= VOID_POST_ATTEMPTS:
        return False
    if len(failed) < 2:
        return True
    return now >= failed[-1] + VOID_RETRY_BACKOFF * (1 << (len(failed) - 2))


def _abandon_if_spent(db: Any, request_id: str) -> None:
    """After a failed post of a void's check: once that makes
    `VOID_POST_ATTEMPTS`, say so, on the request's chain and in the audit
    log, once. Nothing is posted after it (TheHub #62714)."""
    with db.session() as session:
        failed = session.execute(
            select(ApprovalStamp.target, ApprovalStamp.error)
            .where(
                ApprovalStamp.request_id == request_id,
                ApprovalStamp.state == "superseded",
                ApprovalStamp.error.is_not(None),
            )
            .order_by(ApprovalStamp.created_at)
        ).all()
        if len(failed) != VOID_POST_ATTEMPTS:
            return
        target, error = failed[-1]
        _append_event(
            session, request_id, "stamp_abandoned", "platform",
            {"attempts": len(failed), "target": target},
        )
        db.audit(
            session,
            actor="platform",
            action="approval.stamp_abandoned",
            entity_type="approval_request",
            entity_id=request_id,
            target=target,
            attempts=len(failed),
            error=error,
        )
    logger.error(
        "Gave up posting the void of %s after %d attempts: %s", request_id, len(failed), error
    )


def _names_no_merge_base(evidence: dict[str, Any]) -> bool:
    """Evidence read when GitHub's comparison named no merge base."""
    branch = str(evidence.get("base_branch") or "")
    return base_change(evidence, branch) == MERGE_BASE_UNKNOWN


def _no_merge_base_summary(request_id: str, body: str) -> str:
    return "\n".join(
        [
            f"**Approval record** `{request_id}` approved this commit, but GitHub named no "
            "merge base when its diff was read, so no approval can say which diff it "
            "covers. This check is not shown as green on it: the job voids it on its next "
            "pass and asks about the commit again once GitHub names one.",
            "",
            body,
        ]
    )


def base_change(
    evidence: dict[str, Any], base_branch: str, merge_base_sha: str | None = None
) -> str | None:
    """Why a request no longer covers its pull request merging into
    `base_branch` from `merge_base_sha`, or None while it still does.

    The diff a pull request merges is its head against the merge base with
    its base branch; with the head fixed, the same branch and merge base mean
    the same diff, however far the branch's tip has moved. Evidence naming
    neither predates D-152: nothing says which diff it approved, so it fails
    closed. `merge_base_sha` None means it was not looked up, and only the
    branch is compared.

    Evidence that names the branch but an empty merge base was read when
    GitHub gave none: it is `merge_base_unknown` as a comparison with none
    is, not `unbound`, so the job does not re-request it on every pass
    (TheHub #62713).
    """
    bound_branch = str(evidence.get("base_branch") or "")
    bound_merge_base = str(evidence.get("merge_base_sha") or "")
    read_without_one = bool(bound_branch) and "merge_base_sha" in evidence
    if not bound_branch or not (bound_merge_base or read_without_one):
        return "unbound"
    if base_branch != bound_branch:
        return "retargeted"
    if not bound_merge_base:
        return MERGE_BASE_UNKNOWN
    if merge_base_sha is None:
        return None
    if not merge_base_sha:
        return MERGE_BASE_UNKNOWN
    return None if merge_base_sha == bound_merge_base else "merge_base_moved"


def _found(evidence: dict[str, Any], reason: str, current: dict[str, Any]) -> dict[str, Any]:
    """The `base_moved` payload for a request that does not carry."""
    found = {"reason": reason, **current}
    if evidence.get("base_branch") != current["base_branch"]:
        found["previous_base_branch"] = str(evidence.get("base_branch") or "")
    found["previous_merge_base_sha"] = str(evidence.get("merge_base_sha") or "")
    return found


def _void(db: Any, request_id: str, head_sha: str, found: dict[str, Any]) -> bool:
    """Supersede a live request whose base no longer matches, saying why on
    its chain. Its decisions stay as the record of what was approved."""
    with db.session() as session:
        request = session.get(ApprovalRequest, request_id)
        if request is None or request.state not in LIVE:
            return False
        request.state = "superseded"
        _append_event(session, request.id, BASE_EVENT, "platform", {"carried": False, **found})
        _append_event(
            session, request.id, "superseded", "platform",
            {"head_sha": head_sha, "reason": "base_changed"},
        )
        db.audit(
            session,
            actor="platform",
            action="approval.base_changed",
            entity_type="approval_request",
            entity_id=request.id,
            reason=found["reason"],
        )
    return True


def _seen_tip(session: Any, request: ApprovalRequest) -> str:
    """The base tip this request was last held against: its newest carry,
    else what its evidence recorded ("" for evidence older than #62675)."""
    payload = session.execute(
        select(ApprovalEvent.payload)
        .where(ApprovalEvent.request_id == request.id, ApprovalEvent.event == BASE_EVENT)
        .order_by(ApprovalEvent.seq.desc())
        .limit(1)
    ).scalar_one_or_none()
    source = payload if payload is not None else (request.evidence or {})
    return str(source.get("base_sha") or "")


def _base_void_check(
    request_id: str, found: dict[str, Any], draft: bool | None
) -> tuple[str, str]:
    """The failure check posted for a void no request replaced. `draft` None
    is a re-post by the job, which does not read the pull request again."""
    was = found.get("previous_base_branch", found["base_branch"])
    was_from = str(found.get("previous_merge_base_sha") or "")[:12] or "unknown"
    now_from = str(found.get("merge_base_sha") or "")[:12]
    covered = (
        f"**Approval record** `{request_id}` covered the diff against `{was}` from "
        f"merge base `{was_from}`. "
    )
    if found["reason"] == MERGE_BASE_UNKNOWN:
        return MERGE_BASE_UNKNOWN_TITLE, "\n".join(
            [
                covered + f"GitHub's comparison of this commit with `{found['base_branch']}` "
                f"names no merge base ({found['reason']}), so no approval can say which "
                "diff it covers.",
                "",
                "This check does not stay green on it. The platform asks about this commit "
                f"again in {int(MERGE_BASE_RETRY.total_seconds() // 60)} minutes; until "
                "GitHub names a merge base, a request it opens is voided the same way.",
            ]
        )
    out_of_draft = {
        True: " once it is out of draft",
        False: "",
        None: " (a draft once it is out of draft)",
    }[draft]
    return BASE_CHANGED_TITLE, "\n".join(
        [
            covered + f"The pull request now merges into `{found['base_branch']}`"
            + (f" from merge base `{now_from}`" if now_from else "")
            + f" ({found['reason']}).",
            "",
            "An approval covers one diff, so this check does not stay green on it. Ask for "
            "an approval of the pull request as it stands"
            + out_of_draft
            + f": `POST {ROUTE}`.",
        ]
    )


def _base_voids(session: Any, since: datetime) -> dict[str, tuple[str, datetime]]:
    """subject_ref -> (reason, when) for each head whose newest request was
    voided for its base since `since` (TheHub #62713). A head asked about
    again since, whatever became of that request, is not in it."""
    voided: dict[str, tuple[str, datetime, datetime]] = {}
    for ref, created, payload, at in session.execute(
        select(
            ApprovalRequest.subject_ref,
            ApprovalRequest.created_at,
            ApprovalEvent.payload,
            ApprovalEvent.created_at,
        )
        .join(ApprovalEvent, ApprovalEvent.request_id == ApprovalRequest.id)
        .where(
            ApprovalRequest.duty == DUTY,
            ApprovalRequest.state == "superseded",
            ApprovalEvent.event == BASE_EVENT,
            ApprovalEvent.created_at >= since,
        )
        .order_by(ApprovalEvent.created_at)
    ).all():
        if not (payload or {}).get("carried", True):
            voided[ref] = (str(payload.get("reason") or ""), at, created)
    if not voided:
        return {}
    newest = dict(
        session.execute(
            select(ApprovalRequest.subject_ref, func.max(ApprovalRequest.created_at))
            .where(
                ApprovalRequest.duty == DUTY, ApprovalRequest.subject_ref.in_(list(voided))
            )
            .group_by(ApprovalRequest.subject_ref)
        ).all()
    )
    return {
        ref: (reason, at)
        for ref, (reason, at, created) in voided.items()
        if newest.get(ref) == created
    }


def _unheard_void(
    session: Any, request: ApprovalRequest, now: datetime | None = None
) -> tuple[str | None, str, str] | None:
    """The check to post again, (conclusion, title, summary), for a void
    GitHub never heard: no post of it was taken, whether its posts errored
    or none was ever made (the process died between the void and its post),
    and no request for the same head has been opened since, whose own check
    speaks for it now.

    Two voids are re-posted (TheHub #62713, #62714): a base void, whose
    check fails, and a retired approval that owes its commit a cleared
    check (`CLEARS_CHECK`), unless another approval covers that commit
    since. Nothing else superseded is ever re-posted. The retries back off
    from the last failure and stop at `VOID_POST_ATTEMPTS` posts
    (`_void_retry_due`).
    """
    posts = session.execute(
        select(ApprovalStamp.created_at, ApprovalStamp.error)
        .where(ApprovalStamp.request_id == request.id, ApprovalStamp.state == "superseded")
        .order_by(ApprovalStamp.created_at)
    ).all()
    if any(error is None for _, error in posts):
        return None
    if not _void_retry_due([at for at, _ in posts], now or utcnow()):
        return None
    events = {
        event: payload
        for event, payload in session.execute(
            select(ApprovalEvent.event, ApprovalEvent.payload)
            .where(
                ApprovalEvent.request_id == request.id,
                ApprovalEvent.event.in_((BASE_EVENT, "superseded")),
            )
            .order_by(ApprovalEvent.seq)
        ).all()
    }
    found = dict(events.get(BASE_EVENT) or {})
    superseded = dict(events.get("superseded") or {})
    base_void = superseded.get("reason") == "base_changed" and not found.get("carried", True)
    if not base_void and not superseded.get(CLEARS_CHECK):
        return None
    newer = session.execute(
        select(ApprovalRequest.id).where(
            ApprovalRequest.duty == DUTY,
            ApprovalRequest.subject_ref == request.subject_ref,
            ApprovalRequest.created_at > request.created_at,
        )
    ).first()
    if newer is not None:
        return None
    if not base_void:
        if _approved_beside(session, request):
            return None
        number = int((request.evidence or {}).get("number") or 0)
        return (None, *_cleared_check(request.id, number, superseded))
    found.pop("carried", None)
    return ("failure", *_base_void_check(request.id, found, None))


# -- Retiring a live request (TheHub #62714) ----------------------------------

#: Why a live request was retired with no decision made on it: its pull
#: request moved on to another head, or was closed, or merged.
HEAD_MOVED = "head_moved"
CLOSED = "pull_request_closed"
MERGED = "pull_request_merged"

#: On the `superseded` event of a retired approval whose success may still be
#: the check its commit shows, with no other approval there: the platform
#: owes GitHub the post that takes the green off (`_clear`).
CLEARS_CHECK = "clears_check"


def _approved_beside(session: Any, request: ApprovalRequest) -> bool:
    """Whether another approval of the same repository is at this request's
    commit: the check there speaks for that one too."""
    parsed = _parse_ref(str(request.subject_ref))
    if parsed is None:
        return False
    repo, _, sha = parsed
    return any(
        (other := _parse_ref(str(ref))) is not None and other[0] == repo
        for ref in session.execute(
            select(ApprovalRequest.subject_ref).where(
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.state == "approved",
                ApprovalRequest.id != request.id,
                ApprovalRequest.subject_ref.endswith(f"@{sha}", autoescape=True),
            )
        ).scalars()
    )


def _retire(
    db: Any, request_ids: Collection[str], reason: str, **detail: Any
) -> tuple[list[str], list[str]]:
    """Supersede each of `request_ids` that is still live, for `reason`, with
    `detail` on its chain: the ids retired, and those whose green must be
    cleared (`_clear`).

    The decisions stay as the record of what was approved. An approval is
    the newest check on its commit until something else is posted there,
    and GitHub shows it to any pull request whose head that commit is: one
    opened there later, or this one moved back. While it was `approved`,
    `_hold_shared_heads` held it for them; retired, nothing would. So an
    approval whose success the check may still show, with no other approval
    at the commit, clears it. One held, or never posted, shows no green.
    """
    retired: list[str] = []
    clear: list[str] = []
    if not request_ids:
        return retired, clear
    with db.session() as session:
        for request in session.execute(
            select(ApprovalRequest)
            .where(
                ApprovalRequest.id.in_(list(request_ids)),
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.state.in_(LIVE),
            )
            .order_by(ApprovalRequest.created_at)
        ).scalars():
            was = request.state
            last = _last_stamp(session, request.id)
            clears = (
                was == "approved"
                and last is not None
                and last.state == "approved"
                and not _approved_beside(session, request)
            )
            request.state = "superseded"
            payload: dict[str, Any] = {**detail, "reason": reason}
            if clears:
                payload[CLEARS_CHECK] = True
                clear.append(request.id)
            _append_event(session, request.id, "superseded", AUTO_REQUESTER.actor, payload)
            if was == "approved" or reason != HEAD_MOVED:
                db.audit(
                    session,
                    actor="platform",
                    action="approval.retired",
                    entity_type="approval_request",
                    entity_id=request.id,
                    reason=reason,
                )
            retired.append(request.id)
    return retired, clear


def _cleared_check(request_id: str, number: int, found: dict[str, Any]) -> tuple[str, str]:
    """The check posted on the commit a retired approval leaves."""
    if found.get("reason") == MERGED:
        why = f"pull request #{number} was merged"
    elif found.get("reason") == CLOSED:
        why = f"pull request #{number} was closed"
    else:
        why = f"pull request #{number} moved on to `{str(found.get('head_sha') or '')[:12]}`"
    return f"No longer approved here: {why}", "\n".join(
        [
            f"**Approval record** `{request_id}` approved pull request #{number} at this "
            f"commit. Since then {why}, so that approval no longer speaks for this commit.",
            "",
            "GitHub keeps this check on the commit, not on a pull request, so a pull "
            "request whose head is this commit would read the old approval as its own. "
            "The check stays in progress until one is approved here: "
            f"`POST {ROUTE}`.",
        ]
    )


async def _clear(
    db: Any, github_factory: GitHubClientFactory, request_ids: Collection[str]
) -> None:
    """Post the cleared check for each retired approval in `request_ids`. A
    post GitHub does not take is retried by `publish_due` (`_unheard_void`)."""
    for request_id in request_ids:
        with db.session() as session:
            request = session.get(ApprovalRequest, request_id)
            if request is None:
                continue
            found = session.execute(
                select(ApprovalEvent.payload)
                .where(ApprovalEvent.request_id == request_id, ApprovalEvent.event == "superseded")
                .order_by(ApprovalEvent.seq.desc())
                .limit(1)
            ).scalar_one_or_none()
            evidence = dict(request.evidence or {})
        title, summary = _cleared_check(
            request_id, int(evidence.get("number") or 0), dict(found or {})
        )
        await _post(
            db, github_factory, request_id, str(evidence.get("repo", "")),
            str(evidence.get("head_sha", "")), "superseded", None, title, summary,
        )


async def rebind(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    github: GitHubClient,
    repo: str,
    pr: PullRequest,
    tips: dict[str, str],
) -> list[str]:
    """Hold each live request for `pr`'s head to the base it was approved
    against; the ids of any requests opened in place of one.

    A retarget voids it. Otherwise, once the base's tip (`tips`, read once a
    pass per branch) has moved since the request last looked, one comparison
    says whether the merge base is the one approved: if so the request
    carries, recorded on its chain; if not it is voided. A voided request is
    replaced at once by a request for the same head, its tier computed from
    the diff as it is now, which puts the check back in progress. For a
    draft, or when no request can be opened (at a head a reviewer rejected
    the platform may not open one, TheHub #63158), the check is failed with
    the reason instead: it never stays green on a diff nobody approved. If
    GitHub does not hear that failure, or the post never runs, `publish_due`
    posts it again until it does, backing off, up to `VOID_POST_ATTEMPTS`
    (TheHub #62713, #62714). A void because GitHub names no merge base is not
    replaced at once either: a request opened now would name none and be
    voided on the next pass, so its check is failed and `request_missing`
    asks again after `MERGE_BASE_RETRY`.

    A retarget is read from `pr` as listed, so it voids without asking
    GitHub anything more. The other base checks need GitHub (the base's tip,
    the comparison); their errors propagate to the job, which retries next
    pass: a question nobody answered is not a change, and voids nothing.
    """
    ref = subject_ref(repo, pr.number, pr.head_sha)
    with db.session() as session:
        live = [
            (r.id, dict(r.evidence or {}), _seen_tip(session, r))
            for r in session.execute(
                select(ApprovalRequest)
                .where(
                    ApprovalRequest.duty == DUTY,
                    ApprovalRequest.subject_ref == ref,
                    ApprovalRequest.state.in_(LIVE),
                )
                # Oldest first, so the void posted for is the newest, and
                # each other one has a newer request at the head and is
                # not posted for again (`_unheard_void`).
                .order_by(ApprovalRequest.created_at)
            ).scalars()
        ]
    if not live:
        return []
    # As `snapshot` reads it, so the two agree on what the base is.
    base = pr.base_branch or str((await github.get_repo(repo)).get("default_branch") or "main")
    comparison: Comparison | None = None
    voided: list[tuple[str, dict[str, Any]]] = []
    for request_id, evidence, seen in live:
        reason = base_change(evidence, base)
        if reason is not None:
            found = _found(evidence, reason, {"base_branch": base})
        else:
            if base not in tips:
                tips[base] = await github.get_branch_sha(repo, base)
            if tips[base] == seen:
                continue
            comparison = comparison or await github.compare(repo, base, pr.head_sha)
            current = {
                "base_branch": base,
                # The tip the gate above compared, not the comparison's own
                # (read later, possibly newer): the next pass's gate then
                # compares like with like, and a tip that moved in between
                # costs one more comparison, never a skipped one (#62713).
                "base_sha": tips[base],
                "previous_base_sha": seen,
                "merge_base_sha": comparison.merge_base_sha,
            }
            reason = base_change(evidence, base, comparison.merge_base_sha)
            if reason is None:
                with db.session() as session:
                    _append_event(
                        session, request_id, BASE_EVENT, "platform",
                        {"carried": True, "reason": "merge_base_unchanged", **current},
                    )
                continue
            found = _found(evidence, reason, current)
        if _void(db, request_id, pr.head_sha, found):
            voided.append((request_id, found))
    if not voided:
        return []

    last_id, found = voided[-1]
    if not pr.draft and found["reason"] != MERGE_BASE_UNKNOWN:
        try:
            request = await propose(
                db,
                policy,
                github,
                requested_by=AUTO_REQUESTER,
                repo=repo,
                number=pr.number,
                statement=(
                    f"Opened by the platform: request {last_id} for this commit was approved "
                    f"against another base ({found['reason']}), and an approval covers one "
                    "diff. The tier is computed from the diff against the base as it is now."
                ),
            )
        except (ApprovalError, GitHubError) as exc:
            logger.warning("Could not ask again about %s: %s", ref, exc)
        else:
            await publish(db, policy, github_factory, request.id)
            return [request.id]
    title, summary = _base_void_check(last_id, found, pr.draft)
    await _post(
        db, github_factory, last_id, repo, pr.head_sha, "superseded", "failure", title, summary
    )
    return []


# -- Carrying an approval to a new head (TheHub #62418) --------------------------
#
# A review stands across a merge of the base when the change is unchanged
# (operator decision 2026-11-14). The platform decides that from its own
# reading of GitHub, never from anything the requester says, and only into a
# request of the new head's own, bound to the live base: a retarget or a
# moved merge base then voids it as it voids any other (`rebind`). It never
# carries over a rejection a reviewer gave since (`_blocked`).

#: The chain events linking a carried approval and the one it came from.
CARRIED_FROM = "carried_from"
CARRIED_TO = "carried_to"


def _newest_approved(db: Any, refs: Collection[str]) -> tuple[str, dict[str, Any]] | None:
    """(id, evidence) of the newest approved request among `refs`."""
    with db.session() as session:
        row = (
            session.execute(
                select(ApprovalRequest)
                .where(
                    ApprovalRequest.duty == DUTY,
                    ApprovalRequest.state == "approved",
                    ApprovalRequest.subject_ref.in_(list(refs)),
                )
                .order_by(ApprovalRequest.created_at.desc())
            )
            .scalars()
            .first()
        )
        return None if row is None else (str(row.id), dict(row.evidence or {}))


def _blocked(session: Any, repo: str, number: int, head: str, from_id: str) -> str | None:
    """Why a rejection stops carrying approval `from_id` to `head`, or None.

    A carry repeats an approval with no reviewer acting, so it never repeats
    one over a reviewer's later word (B1 of the #1319 review): a rejection
    of `head` itself, however old, refuses, and so does a rejection of any
    head of the pull request decided once `from_id` had been asked for. A
    rejection from before then is the ordinary path (BLOCK, fix, approve)
    and does not. The first is `_rejection_of`, the same rejection the pass
    will not ask over (TheHub #63158): carry and request agree on it."""
    here = _rejection_of(session, repo, number, head)
    if here is not None:
        return f"{here.request_id} rejected this head"
    since = session.execute(
        select(ApprovalRequest.created_at).where(ApprovalRequest.id == from_id)
    ).scalar_one_or_none()
    for request_id, ref, decided in session.execute(
        select(ApprovalRequest.id, ApprovalRequest.subject_ref, ApprovalRequest.decided_at)
        .where(
            ApprovalRequest.duty == DUTY,
            ApprovalRequest.state == "rejected",
            func.lower(ApprovalRequest.subject_ref).startswith(
                f"{repo}#{number}@".lower(), autoescape=True
            ),
        )
        .order_by(ApprovalRequest.created_at)
    ).all():
        if since is None or decided is None or decided >= since:
            return f"{request_id} rejected {ref} after approval {from_id} was asked for"
    return None


#: How far back a carry follows a chain of carries to the approval's decision.
CARRY_CHAIN_LIMIT = 64


def _reviewer_refusal(session: Any, from_id: str, evidence: Mapping[str, Any]) -> str | None:
    """Why the approval carried from `from_id` would not count on `evidence`
    under the reviewer rule now (D-184), or None.

    A carried request has no decision of its own, so the chain of carries is
    followed back to the request a decision approved. A person's approval
    carries as it did; an agent's only if `pr_reviewer.approval_refusal`
    accepts that agent for the new head's evidence: an approval recorded
    before the rule, or by a model the rule no longer picks, is asked again."""
    seen: set[str] = set()
    current: str | None = from_id
    while current and current not in seen and len(seen) < CARRY_CHAIN_LIMIT:
        seen.add(current)
        decisions = list(
            session.execute(
                select(ApprovalDecision).where(
                    ApprovalDecision.request_id == current,
                    ApprovalDecision.verdict == "approve",
                )
            ).scalars()
        )
        if decisions:
            settings = pr_reviewer.current_settings()
            for decision in decisions:
                if decision.approver_kind != ActorKind.AGENT.value:
                    continue
                refused = pr_reviewer.approval_refusal(
                    settings, evidence, decision.approver_provenance or {}
                )
                if refused:
                    return f"approval {current} by {decision.approver}: {refused}"
            return None
        payload = session.execute(
            select(ApprovalEvent.payload)
            .where(ApprovalEvent.request_id == current, ApprovalEvent.event == CARRIED_FROM)
            .order_by(ApprovalEvent.seq.desc())
            .limit(1)
        ).scalar_one_or_none()
        current = str((payload or {}).get("request_id") or "") or None
    return f"no decision approved {from_id} or the approvals it was carried from"


#: On a carried request's chain: the reviewer rule refused the carry, and why
#: (S3 of the #1322 review).
CARRY_REFUSED = "carry_refused"


def _reviewer_allows(
    session: Any, request_id: str, from_id: str, evidence: Mapping[str, Any]
) -> bool:
    """Whether the reviewer rule lets `from_id` carry to `request_id`; a
    refusal is written on `request_id`'s chain and logged, with its reason."""
    refused = _reviewer_refusal(session, from_id, evidence)
    if refused is None:
        return True
    reason = f"the reviewer rule (D-184) refuses the carry: {refused}"
    _append_event(
        session, request_id, CARRY_REFUSED, "platform",
        {CARRIED_FROM: from_id, "reason": reason[:2000]},
    )
    logger.info("Not carrying %s to %s: %s", from_id, request_id, reason)
    return False


def _paths(files: list[PullRequestFile]) -> set[str]:
    return {p for f in files for p in (f.filename, f.previous_filename) if p}


def _change(files: list[PullRequestFile]) -> list[tuple[str, ...]] | None:
    """The change, file by file with its patch; None when a patch is missing."""
    if any(f.patch is None for f in files):
        return None
    return sorted((f.filename, f.status, f.previous_filename or "", f.patch or "") for f in files)


async def _carry_refusal(
    github: GitHubClient, repo: str, base: str, evidence: dict[str, Any], head: str
) -> tuple[str | None, str]:
    """(why `head` may not carry the approval in `evidence`, or None; the
    merge base `head` has with `base`).

    It carries only when the approval was against the live base, `head`
    descends from the approved head, the base moved only forward, nothing
    the base changed since the approved merge base touches a file the pull
    request changes (else a merge that kept the pull request's copy of such
    a file would pass, B3 of the 12-01 review), and the diff against the new
    merge base is the approved one, patch for patch. A listing GitHub cut
    short, or a patch it did not render, refuses."""
    old = str(evidence.get("head_sha") or "")
    was = str(evidence.get("merge_base_sha") or "")
    if evidence.get("base_branch") != base:
        return f"approved against {evidence.get('base_branch')!r}, now merging into {base!r}", ""
    if not old or not was:
        return "the approval names no head or merge base", ""
    after = await github.compare(repo, base, head)
    now = after.merge_base_sha
    if not now:
        return "GitHub named no merge base for the new head", ""
    step = await github.compare(repo, old, head)
    before = await github.compare(repo, was, old)
    moved = await github.compare(repo, was, now) if now != was else Comparison(files=[])
    if any(c.truncated for c in (after, step, before, moved)):
        return "GitHub cut a listing short", now
    if step.status != "ahead":
        return "the new head does not descend from the approved one", now
    if now != was and moved.status != "ahead":
        return "the base did not only move forward", now
    touched = sorted(_paths(moved.files) & _paths(before.files))
    if touched:
        return "the base changed a file this pull request changes: " + ", ".join(touched[:5]), now
    approved = _change(before.files)
    if approved is None or approved != _change(after.files):
        return "the diff against the new merge base is not the approved one", now
    return None, now


async def carry(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    github: GitHubClient,
    repo: str,
    pr: PullRequest,
    from_id: str,
    evidence: dict[str, Any],
) -> str | None:
    """Carry approval `from_id` (its `evidence`) to `pr`'s new head; the id of
    the request opened for that head, or None when it does not carry.

    The new head gets a request of its own, read from GitHub like any other
    (`propose`), and is approved on its chain as carried, naming the approval
    it came from and the binding it was carried to. If that request's
    reading disagrees with the one the carry was decided on (the base moved
    in between), a rejection has come in since (`_blocked`), its tier is
    not the approved one's, or the approval would not count on it under the
    reviewer rule (`_reviewer_refusal`, D-184), it stays pending for an
    ordinary decision. A
    carry that is refused opens nothing, so the head goes the ordinary way:
    asked about, reviewed, decided (B4), except a head that was itself
    rejected, which stays rejected until someone asks again by name
    (`request_missing`, TheHub #63158). A rejection refuses it before
    GitHub is asked anything, and is checked again as it is approved."""
    with db.session() as session:
        blocked = _blocked(session, repo, pr.number, pr.head_sha, from_id)
    if blocked is not None:
        logger.info("Not carrying %s to %s: %s", from_id, pr.head_sha, blocked)
        return None
    base = pr.base_branch or str((await github.get_repo(repo)).get("default_branch") or "main")
    refused, merge_base = await _carry_refusal(github, repo, base, evidence, pr.head_sha)
    if refused is not None:
        logger.info("Not carrying %s to %s: %s", from_id, pr.head_sha, refused)
        return None
    how = (
        f"the new head merges {base} into the approved change, and the diff against "
        "the new merge base is the approved one"
        if merge_base != evidence.get("merge_base_sha")
        else f"the new head descends from the approved one, its merge base with {base} "
        "did not move, and the diff is the approved one"
    )
    request = await propose(
        db,
        policy,
        github,
        requested_by=AUTO_REQUESTER,
        repo=repo,
        number=pr.number,
        statement=(
            f"Opened by the platform to carry approval {from_id} from "
            f"{str(evidence.get('head_sha'))[:12]}: when it was opened, {how}. If it is "
            "still pending, the carry did not hold (the base moved meanwhile, a rejection "
            "came in, the tier differs, or the reviewer rule of D-184 does not count the "
            "approval at this head; its chain says which) and it needs an ordinary decision."
        ),
    )
    snap = dict(request.evidence or {})
    with db.session() as session:
        row = session.get(ApprovalRequest, request.id)
        if (
            row is not None
            and row.state == "pending"
            and snap.get("head_sha") == pr.head_sha
            and snap.get("base_branch") == base
            and snap.get("merge_base_sha") == merge_base
            and snap.get("change_class") == evidence.get("change_class")
            and _blocked(session, repo, pr.number, pr.head_sha, from_id) is None
            and _reviewer_allows(session, row.id, from_id, snap)
        ):
            row.state = "approved"
            row.decided_at = utcnow()
            binding = {
                "request_id": from_id,
                "head_sha": str(evidence.get("head_sha") or ""),
                "previous_merge_base_sha": str(evidence.get("merge_base_sha") or ""),
                "pull_request": pr.number,
                "base_ref": base,
                "merge_base_sha": merge_base,
            }
            _append_event(session, row.id, CARRIED_FROM, "platform", binding)
            _append_event(session, row.id, "approved", "platform", {CARRIED_FROM: from_id})
            _append_event(
                session, from_id, CARRIED_TO, "platform",
                {"request_id": row.id, "head_sha": pr.head_sha},
            )
            db.audit(
                session,
                actor="platform",
                action="approval.carried",
                entity_type="approval_request",
                entity_id=row.id,
                carried_from=from_id,
            )
    await publish(db, policy, github_factory, request.id)
    return str(request.id)


async def on_retarget(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    repo: str,
    number: int,
) -> dict[str, list[str]]:
    """`rebind` for one pull request now, on GitHub saying its base changed
    (TheHub #62710), instead of on the next pass up to ~120 s later: until
    then the check stays green on an approval of another diff.

    The delivery is only the trigger. The pull request is read from GitHub
    again and held to the same rule the pass applies, so a replayed or
    out-of-order delivery acts on the pull request as it is now, and the
    pass after it finds nothing left to do. Nothing is opened for a head
    nobody asked about: that is the pass's, after its grace period. GitHub
    errors propagate and the pass retries: one reading the pull request
    voids nothing, while a retarget, once read, voids without asking GitHub
    anything more (`rebind`).
    """
    github = client_for(db, github_factory, repo)
    if github is None:
        return {"superseded": [], "opened": []}
    pr = await github.get_pull_request(repo, number)
    if pr is None or pr.merged or pr.state != "open" or not pr.head_sha:
        return {"superseded": [], "opened": []}
    ref = subject_ref(repo, number, pr.head_sha)
    with db.session() as session:
        live = list(
            session.execute(
                select(ApprovalRequest.id).where(
                    ApprovalRequest.duty == DUTY,
                    ApprovalRequest.subject_ref == ref,
                    ApprovalRequest.state.in_(LIVE),
                )
            ).scalars()
        )
    opened = await rebind(db, policy, github_factory, github, repo, pr, {}) if live else []
    with db.session() as session:
        superseded = [
            request_id
            for request_id in live
            if (row := session.get(ApprovalRequest, request_id)) is not None
            and row.state == "superseded"
        ]
    return {"superseded": superseded, "opened": opened}


async def request_missing(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    *,
    now: datetime | None = None,
    request_repos: Collection[str] = (),
) -> list[str]:
    """Open an approval request for every open PR head nobody asked about.

    On repositories whose default branch requires `independent-review`, and
    on those in `request_repos` (`pull_request_auto_request_repos`), whose
    merge waits on the approval at the head although no check is required:
    TheHub's develop (TheHub #61953). Elsewhere a request would be paperwork
    nothing reads. The requester is an automation principal, which is safe
    because every tier an agent may approve demands `fresh_context` - so a
    request the platform opened can be approved by a person or a
    platform-started reviewer, never by the agent that wrote the change.

    A live request, pending or approved, for a head the pull request has
    moved past is superseded on sight, whoever filed it (`_supersede`,
    TheHub #62714). A live request for the head it is still at is held to
    its base (`rebind`, TheHub #62675).

    A head whose request was voided for its base has been asked about
    already, so it does not wait out `REQUEST_GRACE` (TheHub #62713): until
    it is asked again its check shows only the void. One voided because
    GitHub names no merge base is asked again `MERGE_BASE_RETRY` after it.

    A head a reviewer rejected is never asked about again, however many
    passes run (TheHub #63158): a request there is a named requester's to
    open, citing the rejection (`_citation`), and its check stays the
    rejection's failure until then or until a new head is pushed, which is
    asked about as any other. A void there is not replaced either: `propose`
    refuses the platform at a rejected head, so `rebind` posts the void's
    failure instead.

    Every live request is checked each pass, its pull request listed or not
    (TheHub #62714). One whose pull request the listing does not show (past
    the listing's cap, or the listing failed) has that pull request read on
    its own, at most `UNLISTED_READS` a repository a pass (`_check_unlisted`).
    A failed listing never leaves an approval green: each is held
    `UNCHECKED`, and a pass that lists and checks it again puts it back.
    """
    now = now or utcnow()
    with db.session() as session:
        repos = [
            (r.github_repo_full_name, r.github_installation_id)
            for r in session.execute(
                # Whether the branch requires the check is the real test,
                # asked of GitHub below; this only skips what was removed.
                select(RepoOnboarding).where(RepoOnboarding.status != "removed")
            ).scalars()
        ]
        held = session.execute(
            select(ApprovalRequest.subject_ref, ApprovalRequest.state).where(
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.state.in_(("pending", "approved")),
            )
        ).all()
        voids = _base_voids(session, now - timedelta(hours=policy.request_ttl_hours + 24))
    asked = {ref for ref, _ in held}
    listed = {r.casefold() for r in request_repos}
    opened: list[str] = []
    for repo, installation in repos:
        if installation is None:
            continue
        github = github_factory.for_installation(installation)
        every: OpenPullRequests | None = None
        try:
            # A listed repository is not asked about its protection: there is
            # no check to find, and reading it needs administration access.
            if repo.casefold() not in listed:
                branch = str((await github.get_repo(repo)).get("default_branch") or "main")
                if not _requires_check(await github.get_branch_protection(repo, branch)):
                    continue
            # Every page: a pull request past the first hundred is still
            # one to ask about and one that can share a head (TheHub #62869).
            every = await github.list_all_open_pull_requests(
                repo, max_pages=OPEN_PULL_REQUEST_PAGES
            )
        except Exception as exc:  # noqa: BLE001 - one repository never stops the rest
            # Not answered is not "nothing open": the live requests are still
            # checked, one by one, below (TheHub #62714).
            logger.warning("Could not list pull requests for %s: %s", repo, exc)
        pulls = every.pulls if every is not None else []
        if every is not None and not every.complete:
            # What was listed is still asked about. Past the cap nobody is
            # ruled out at any head: `_hold_shared_heads` holds every
            # approval of the repository whose check shows green.
            logger.warning(
                "%s has at least %d open pull requests, as many as the pass reads; "
                "listed %d",
                repo, _listing_cap(), len(pulls),
            )
        tips: dict[str, str] = {}
        #: Heads whose live requests this pass held to their base.
        checked: set[str] = set()
        for pr in pulls:
            if not pr.head_sha:
                continue
            ref = subject_ref(repo, pr.number, pr.head_sha)
            earlier = {r for r in asked if r.startswith(f"{repo}#{pr.number}@")} - {ref}
            if earlier:
                before = _newest_approved(db, earlier)
                for request_id in await _supersede(db, github_factory, earlier, pr.head_sha):
                    logger.info("Superseded %s: the pull request is now %s", request_id, ref)
                asked -= earlier
                if before is not None and ref not in asked and not pr.draft:
                    try:
                        carried = await carry(
                            db, policy, github_factory, github, repo, pr, *before
                        )
                    except Exception as exc:  # noqa: BLE001 - not carried is the ordinary path
                        logger.warning("Could not carry %s to %s: %s", before[0], ref, exc)
                        carried = None
                    if carried is not None:
                        asked.add(ref)
                        opened.append(carried)
                        continue
            if ref in asked:
                # Drafts too: an approval retargeted while in draft must not
                # be green when the pull request comes out of it.
                try:
                    opened += await rebind(db, policy, github_factory, github, repo, pr, tips)
                except Exception as exc:  # noqa: BLE001 - retried next pass
                    # What GitHub did not answer voided nothing; a retarget
                    # needs no answer and may have voided already (`rebind`).
                    logger.warning("Could not check the base of %s: %s", ref, exc)
                else:
                    checked.add(ref)
                continue
            if pr.draft:
                continue
            with db.session() as session:
                rejection = _rejection_of(session, repo, pr.number, pr.head_sha)
            if rejection is not None:
                # A BLOCK is an answer (TheHub #63158): the check stays the
                # rejection's failure until a new head is pushed, or a named
                # requester asks again citing it. Read before the grace, so
                # a rejected head is never even timed.
                logger.debug("Not asking about %s: %s rejected it", ref, rejection.request_id)
                continue
            void = voids.get(ref)
            if void is None:
                first = _first_seen.setdefault(ref, now)
                if now - first < REQUEST_GRACE:
                    continue
                statement = (
                    "Opened by the platform: nobody asked for an approval of this "
                    f"commit within {int(REQUEST_GRACE.total_seconds() // 60)} minutes "
                    "of it being seen. The author is not known to the platform."
                )
            elif void[0] == MERGE_BASE_UNKNOWN and now - void[1] < MERGE_BASE_RETRY:
                continue
            else:
                statement = (
                    "Opened by the platform: the last request for this commit was voided "
                    f"because its base changed ({void[0]}), and an approval covers one diff. "
                    "The tier is computed from the diff against the base as it is now."
                )
            try:
                request = await propose(
                    db,
                    policy,
                    github,
                    requested_by=AUTO_REQUESTER,
                    repo=repo,
                    number=pr.number,
                    statement=statement,
                )
            except (ApprovalError, GitHubError) as exc:
                # Asked again next pass; the job's publish step still runs.
                logger.info("Not requesting %s: %s", ref, exc)
                continue
            _first_seen.pop(ref, None)
            await publish(db, policy, github_factory, request.id)
            opened.append(request.id)
        found, read = await _check_unlisted(
            db, policy, github_factory, github, repo, every, tips, now
        )
        opened += found
        checked |= read
        if every is None:
            await _hold_unchecked(
                db, policy, github_factory, _approvals_of(db, repo),
                "GitHub did not list this repository's open pull requests, so whether "
                "another one shares this commit is not known. The next pass lists them "
                "again.",
            )
            continue
        await _recheck(db, policy, github_factory, repo, checked, every)
        await _hold_shared_heads(db, policy, github_factory, repo, every)
    return opened


#: How many pull requests a pass reads one by one, per repository, for the
#: live requests whose pull request its listing does not show (TheHub #62714).
UNLISTED_READS = 30

#: (repository casefolded, number) -> when a pass last read that pull
#: request on its own. In memory, as `_first_seen` is: a restart only
#: changes which is read first.
_last_read: dict[tuple[str, int], datetime] = {}


def _live_of(db: Any, repo: str) -> list[tuple[str, int, str, str]]:
    """(id, number, head, state) of every live request of `repo`."""
    with db.session() as session:
        rows = session.execute(
            select(ApprovalRequest.id, ApprovalRequest.subject_ref, ApprovalRequest.state)
            .where(ApprovalRequest.duty == DUTY, ApprovalRequest.state.in_(LIVE))
            .order_by(ApprovalRequest.created_at)
        ).all()
    out: list[tuple[str, int, str, str]] = []
    for request_id, ref, state in rows:
        parsed = _parse_ref(str(ref))
        if parsed is not None and parsed[0] == repo.casefold():
            out.append((str(request_id), parsed[1], parsed[2], str(state)))
    return out


def _approvals_of(db: Any, repo: str) -> list[str]:
    return [rid for rid, _, _, state in _live_of(db, repo) if state == "approved"]


async def _check_unlisted(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    github: GitHubClient,
    repo: str,
    listing: OpenPullRequests | None,
    tips: dict[str, str],
    now: datetime,
) -> tuple[list[str], set[str]]:
    """Check every live request of `repo` whose pull request the listing
    does not show (TheHub #62714): the ids of requests opened, and the
    heads held to their base. One for a pull request the listing shows is
    the listed pass's (`request_missing`).

    Each pull request is read on its own, those read longest ago first, at
    most `UNLISTED_READS` a pass. Closed or merged, its requests are
    retired without a base check; moved on, those for earlier heads are;
    at the head, they are held to their base (`rebind`). One GitHub did
    not answer for is held `UNCHECKED` and read again next pass. One past
    the limit is read on a later pass; until then, unless the listing was
    complete (its pull request is then not open, and `_hold_shared_heads`
    still holds its commit for any that is), it is held `UNCHECKED` too.
    """
    shown = {p.number for p in (listing.pulls if listing else [])}
    unlisted: dict[int, list[tuple[str, str]]] = {}
    for request_id, number, sha, _ in _live_of(db, repo):
        if number not in shown:
            unlisted.setdefault(number, []).append((request_id, sha))

    key = repo.casefold()
    order = sorted(unlisted, key=lambda n: (_last_read.get((key, n), datetime.min), n))
    opened: list[str] = []
    checked: set[str] = set()
    for number in order[:UNLISTED_READS]:
        _last_read[(key, number)] = now
        requests = unlisted[number]
        try:
            pr = await github.get_pull_request(repo, number)
        except Exception as exc:  # noqa: BLE001 - held, and read again next pass
            logger.warning("Could not read %s#%d: %s", repo, number, exc)
            pr = None
            answered = False
        else:
            answered = pr is None or pr.merged or pr.state != "open" or bool(pr.head_sha)
        if not answered:
            await _hold_unchecked(
                db, policy, github_factory, [rid for rid, _ in requests],
                f"GitHub did not answer when MyKronos read pull request #{number}, so "
                "whether it still merges the diff that was approved is not known. The "
                "next pass reads it again.",
            )
            continue
        if pr is None or pr.merged or pr.state != "open":
            _, clear = _retire(
                db, [rid for rid, _ in requests], MERGED if pr is not None and pr.merged else CLOSED
            )
            await _clear(db, github_factory, clear)
            continue
        earlier = [rid for rid, sha in requests if sha != pr.head_sha]
        if earlier:
            _, clear = _retire(db, earlier, HEAD_MOVED, head_sha=pr.head_sha)
            await _clear(db, github_factory, clear)
        if len(earlier) == len(requests):
            continue
        ref = subject_ref(repo, number, pr.head_sha)
        try:
            opened += await rebind(db, policy, github_factory, github, repo, pr, tips)
        except Exception as exc:  # noqa: BLE001 - retried next pass
            logger.warning("Could not check the base of %s: %s", ref, exc)
        else:
            checked.add(ref)
    if listing is None or not listing.complete:
        for number in order[UNLISTED_READS:]:
            await _hold_unchecked(
                db, policy, github_factory, [rid for rid, _ in unlisted[number]],
                f"The pass reads at most {UNLISTED_READS} pull requests the listing does "
                "not show, one by one, and this one is read on a later pass.",
            )
    for stale in [k for k in _last_read if k[0] == key and k[1] not in unlisted]:
        del _last_read[stale]
    return opened, checked


async def _hold_unchecked(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    request_ids: Collection[str],
    why: str,
) -> list[str]:
    """Hold each approval in `request_ids` whose check may show green as
    `UNCHECKED`, saying `why`: the ids held (TheHub #62714). One held
    already, or never posted green, is left as it is."""
    held: list[str] = []
    for request_id in request_ids:
        with db.session() as session:
            request = session.get(ApprovalRequest, request_id)
            if request is None or request.duty != DUTY or request.state != "approved":
                continue
            last = _last_stamp(session, request_id)
            if last is None or last.state != "approved":
                continue
            evidence = dict(request.evidence or {})
            _, body = _summary(session, policy, request)
        number = int(evidence.get("number") or 0)
        await _post(
            db, github_factory, request_id, str(evidence.get("repo", "")),
            str(evidence.get("head_sha", "")), UNCHECKED, None,
            "Held: MyKronos could not check this approval on this pass",
            "\n".join(
                [
                    f"**Approval record** `{request_id}` approved pull request #{number} at "
                    f"this commit. {why}",
                    "",
                    body,
                ]
            ),
        )
        held.append(request_id)
    return held


async def _recheck(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    repo: str,
    checked: set[str],
    listing: OpenPullRequests,
) -> None:
    """Post again each approval held `UNCHECKED` whose head this pass held to
    its base, against the pass's listing: green, or held for a sharer."""
    for request_id, number, sha, state in _live_of(db, repo):
        if state != "approved" or subject_ref(repo, number, sha) not in checked:
            continue
        with db.session() as session:
            last = _last_stamp(session, request_id)
        if last is not None and last.state == UNCHECKED:
            await publish(
                db, policy, github_factory, request_id, recheck=True, listing=listing,
                checked=True,
            )


async def _hold_shared_heads(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    repo: str,
    listing: OpenPullRequests,
) -> None:
    """Hold every approval whose head is now also the head of another open
    pull request with no approval of its own (TheHub #62711).

    Drafts count: the check is the commit's, and a green that waited for a
    draft to leave draft would last until the pass after it did. An
    approval whose own pull request has closed counts until the pass reads
    that pull request and retires it (`_check_unlisted`), which takes its
    green off the commit (`_retire`).

    A listing that stopped at the cap rules nobody out (TheHub #62869): a
    pull request past it, the newest, can be at any approved head, and its
    webhook delivery can be lost. So every approval of the repository whose
    check shows green is held. Each decision reads `listing`, not a listing
    of its own.
    """
    heads: dict[str, set[int]] = {}
    for pr in listing.pulls:
        if pr.head_sha:
            heads.setdefault(pr.head_sha, set()).add(pr.number)
    if not heads and listing.complete:
        return
    # One read for the repository, as `request_missing` reads what is held.
    with db.session() as session:
        rows = session.execute(
            select(ApprovalRequest.id, ApprovalRequest.subject_ref).where(
                ApprovalRequest.duty == DUTY, ApprovalRequest.state == "approved"
            )
        ).all()
        mine: dict[tuple[int, str], str] = {}
        for request_id, ref in rows:
            parsed = _parse_ref(str(ref))
            if parsed is not None and parsed[0] == repo.casefold():
                mine[(parsed[1], parsed[2])] = str(request_id)
        if listing.complete:
            approved = {key: rid for key, rid in mine.items() if key[1] in heads}
            due = [
                request_id
                for (number, sha), request_id in approved.items()
                if any((n, sha) not in approved for n in heads[sha] - {number})
            ]
        else:
            # Held ones are left alone: each green one is posted held once.
            due = [
                request_id
                for request_id in mine.values()
                if (last := _last_stamp(session, request_id)) is not None
                and last.state == "approved"
            ]
    for request_id in due:
        await publish(db, policy, github_factory, request_id, recheck=True, listing=listing)


async def on_head(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    repo: str,
    number: int,
) -> dict[str, list[str]]:
    """`_hold_shared_heads` for one pull request now, on GitHub saying it was
    opened, reopened or pushed to (TheHub #62711), instead of on the next pass.
    A live request at the head it now names is first held to its base
    (`rebind`, TheHub #62418).

    As for a retarget (`on_retarget`), the delivery is only the trigger: the
    pull request is read from GitHub again. GitHub errors propagate, holding
    nothing, and the pass retries.
    """
    github = client_for(db, github_factory, repo)
    if github is None:
        return {"held": []}
    pr = await github.get_pull_request(repo, number)
    if pr is None or pr.merged or pr.state != "open" or not pr.head_sha:
        return {"held": []}
    ref = subject_ref(repo, number, pr.head_sha)
    with db.session() as session:
        live = session.execute(
            select(ApprovalRequest.id).where(
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.subject_ref == ref,
                ApprovalRequest.state.in_(LIVE),
            )
        ).first()
    # A head pushed back to an approved commit after a retarget (F1 in the
    # #1262 review): its request is held to the live base now, as a
    # retarget's delivery holds it, not on the next pass (TheHub #62418).
    opened = await rebind(db, policy, github_factory, github, repo, pr, {}) if live else []
    approved = _approved_at(db, pr.head_sha)
    if ref.casefold() in approved:
        return {"held": [], "opened": opened}
    held: list[str] = []
    for ref, request_id in approved.items():
        parsed = _parse_ref(ref)
        if parsed is None or parsed[0] != repo.casefold():
            continue
        # This pull request was read from GitHub just now, open at the head
        # with no approval: the decision gets it, not only a fresh listing
        # that may lag it or miss it (TheHub #62869).
        stamp = await publish(
            db, policy, github_factory, request_id, recheck=True, sharer=number
        )
        if stamp is not None and stamp.state == HELD:
            held.append(request_id)
    return {"held": held, "opened": opened}
