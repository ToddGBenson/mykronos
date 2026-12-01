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

The check run is the stamp: it names the requesting and approving principals
and the record, which is what an audit cites instead of the GitHub account.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Collection
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

from sqlalchemy import select

from mykronos.adminauth import ActorKind, Principal, Role
from mykronos.approvals.engine import (
    ApprovalError,
    Subject,
    _append_event,
    create_request,
    model_lineage,
    register_adapter,
    register_dedicated_route,
)
from mykronos.approvals.policy import ApprovalPolicy, Duty
from mykronos.db.models import (
    ApprovalDecision,
    ApprovalRequest,
    ApprovalStamp,
    RepoOnboarding,
)
from mykronos.github import GitHubClient
from mykronos.github.client import PullRequestFile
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


# -- Builders and the reviewer-model rule (TheHub #62418) ---------------------
#
# "A model different from the builder" needs the builder's model. GitHub cannot
# say which agent wrote a commit (spec 34 §1.2), so the platform reads what the
# change claims: every commit's `Co-Authored-By: Claude ...` trailer and a
# `Built-by:` line in the pull request's description. Claims, so they only
# ever narrow who may review: a builder that names more models gets fewer
# reviewers, and a commit that names none leaves the builder unknown, which no
# agent reviewer can be shown to differ from - a person approves it.

_TRAILER = re.compile(r"(?i)^\s*co-authored-by:\s*(.+?)\s*<[^>]*>\s*$")
_BUILT_BY = re.compile(r"(?im)^\s*built[- ]by:\s*(.+?)\s*$")
_MODEL_WORD = re.compile(r"(?i)\b(claude|opus|sonnet|haiku|fable)\b")
#: Authors that are not agents and carry no model trailer, when GitHub
#: verified the commit's signature (as the agent-review gate reads them).
_BOT_AUTHORS = frozenset({"dependabot[bot]"})

#: The rule's values. `per_pr` is option (b) of TheHub #62418, the operator's
#: decided policy (2026-12-01), not merely a default: the platform
#: picks, per pull request, the first reviewer model that is not a model the
#: change names (`reviewer_model`, then `reviewer_alternate_model`). With the
#: defaults that is #855's matrix: Opus reviews a Sonnet or Fable build, Fable
#: reviews an Opus build.
#: `different_family` is option (a): the pinned reviewer only, and only when
#: its vendor lineage is not the builder's - so a Claude build waits for a
#: person. Anything else picks no reviewer: the rule fails closed.
REVIEWER_RULES = ("per_pr", "different_family")


def model_key(name: str) -> str:
    """'Claude Opus 5.5', 'claude-opus-5-5' and 'Opus 5.5' all become 'opus-5-5'.
    A bare 'Claude' becomes '', which matches every model."""
    tokens = re.findall(r"[a-z]+|[0-9]+", name.lower())
    return "-".join(t for t in tokens if t != "claude")


def same_model(a: str, b: str) -> bool:
    """Whether two model keys can name one model. A key without a version
    ('opus') matches every version of it; an empty key matches everything."""
    if not a or not b:
        return True
    ta, tb = a.split("-"), b.split("-")
    n = min(len(ta), len(tb))
    return ta[:n] == tb[:n]


def _lineage(name: str) -> str:
    return "anthropic" if _MODEL_WORD.search(name or "") else model_lineage(name)


def builder_models(commits: list[Any], body: str, *, truncated: bool) -> tuple[list[str], bool]:
    """(the models the change names, whether every commit names one).

    A merge commit names none and needs none; so does a Dependabot commit
    GitHub verified. Any other commit without a model trailer, or a commit
    list GitHub cut short, makes the answer incomplete."""
    names: set[str] = set()
    complete = not truncated
    for c in commits:
        found = {m.group(1) for line in (c.message or "").splitlines()
                 if (m := _TRAILER.match(line.rstrip("\r"))) and _MODEL_WORD.search(m.group(1))}
        names |= found
        if found or getattr(c, "parents", 1) > 1:
            continue
        if getattr(c, "author", "") in _BOT_AUTHORS and getattr(c, "verified", False):
            continue
        complete = False
    for m in _BUILT_BY.finditer(body or ""):
        if _MODEL_WORD.search(m.group(1)):
            names.add(m.group(1))
    return sorted(names), complete


def _rule(settings: Any) -> str:
    """The rule's value. Unset is the default, `per_pr`; set to anything that
    is not a rule, it is kept as it is and picks no reviewer."""
    value = getattr(settings, "pull_request_reviewer_rule", None)
    return "per_pr" if value is None else str(value).strip().lower()


def reviewer_model_for(settings: Any, evidence: dict[str, Any]) -> tuple[str | None, str]:
    """(the model the platform reviewer runs for this pull request, why).

    None when no candidate may review it: the builder is not fully named, or
    every candidate is a model the change names. The request then waits for
    a person. THE ONE SETTING: `pull_request_reviewer_rule`."""
    rule = _rule(settings)
    builders = evidence.get("builder_models")
    if rule not in REVIEWER_RULES:
        return None, f"pull_request_reviewer_rule {rule!r} is not one of {REVIEWER_RULES}"
    if builders is None or not evidence.get("builder_models_complete"):
        return None, ("not every commit names its builder model, so no agent reviewer "
                      "can be shown to differ from it")
    primary = str(getattr(settings, "reviewer_model", "") or "")
    if rule == "different_family":
        candidates = [primary]
        ok = [m for m in candidates
              if m and all(_lineage(b) != model_lineage(m) for b in builders)]
    else:
        alternate = str(getattr(settings, "reviewer_alternate_model", "") or "")
        candidates = [m for m in (primary, alternate) if m]
        ok = [m for m in candidates
              if not any(same_model(model_key(m), model_key(b)) for b in builders)]
    if not ok:
        return None, (f"every reviewer model ({', '.join(candidates) or 'none'}) is a model "
                      f"the change names ({', '.join(builders) or 'none'}) under rule {rule}")
    return ok[0], f"rule {rule}; builders {', '.join(builders) or 'none'}"


def independence_violation(settings: Any, evidence: dict[str, Any],
                           decisions: list[Any]) -> str | None:
    """Why an approval may not be stamped as independent, or None.

    Checked when the stamp is posted, whoever approved: an agent approval
    counts only from a model `reviewer_model_for` could have picked. A
    person's approval is a person's."""
    for d in decisions:
        if d.verdict != "approve" or d.approver_kind != ActorKind.AGENT.value:
            continue
        prov = d.approver_provenance or {}
        model = str(prov.get("model") or prov.get("family") or "")
        rule = _rule(settings)
        builders = evidence.get("builder_models")
        if rule not in REVIEWER_RULES:
            return f"pull_request_reviewer_rule {rule!r} is not a known rule"
        if builders is None or not evidence.get("builder_models_complete"):
            return ("an agent approved, but not every commit names its builder model, so it "
                    "cannot be shown to be a different model; a person approves this one")
        if rule == "different_family":
            clash = [b for b in builders if _lineage(b) == model_lineage(model)]
        else:
            clash = [b for b in builders if same_model(model_key(model), model_key(b))]
        if not model or clash:
            return (f"the approving reviewer runs {model or 'an unrecorded model'}, which is "
                    f"a model the change names ({', '.join(clash) or 'unknown'})")
    return None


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
    builders, builders_complete = builder_models(
        comparison.commits, pr.body, truncated=comparison.commits_truncated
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
        "change_class": _most_restrictive(duty, classes),
        "files_listed": len(listed),
        "files_listing_incomplete": incomplete,
        # TheHub #62418: who the change says built it, for the reviewer-model rule.
        "builder_models": builders,
        "builder_models_complete": builders_complete,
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


async def propose(
    db: Any,
    policy: ApprovalPolicy,
    github: GitHubClient,
    *,
    requested_by: Principal,
    repo: str,
    number: int,
    statement: str = "",
) -> ApprovalRequest:
    duty = policy.duty(DUTY)
    snap = await snapshot(github, duty, repo, number)
    ref = snap["subject_ref"]
    with db.session() as session:
        existing = (
            session.execute(
                select(ApprovalRequest).where(
                    ApprovalRequest.duty == DUTY,
                    ApprovalRequest.subject_ref == ref,
                    ApprovalRequest.state.in_(("pending", "approved")),
                )
            )
            .scalars()
            .first()
        )
        if existing is not None:
            raise ApprovalError(
                f"{ref} already has approval request {existing.id} ({existing.state})."
            )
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
    titles = {
        "pending": f"Waiting for an independent approval ({request.tier})",
        "approved": f"Approved by {decisions[-1].approver if decisions else 'unknown'}",
        "rejected": "Rejected",
        "expired": "Expired without a decision",
    }
    lines = [
        f"**Approval record** `{request.id}` - duty `{DUTY}`, tier **{request.tier}**, "
        f"policy `{request.policy_version}`.",
        "",
        f"**Requested by** `{request.requested_by}` ({request.requester_kind}).",
        f"**Commit** `{ev.get('head_sha', '')}`. An approval covers this commit only; "
        "a new push needs a new one.",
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


async def publish(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    request_id: str,
    *,
    reopen: bool = False,
    settings: Any = None,
) -> ApprovalStamp | None:
    """Post the check run for a request's current state, if it is not posted yet.

    An approval by an agent whose model is one the change names is posted as
    a failure, not a pass (TheHub #62418, `independence_violation`): the
    stamp is where independence from the builder is enforced, whatever
    started the reviewer.

    A failed post is recorded with its error and retried by the job: the
    decision stands whether or not GitHub heard about it.

    `reopen` is for a review that ran and left the request pending: a check
    that said the reviewer could not run goes back to in progress. The job
    never passes it, so it does not undo that check on its own.
    """
    with db.session() as session:
        request = session.get(ApprovalRequest, request_id)
        if request is None or request.duty != DUTY or request.state not in CONCLUSIONS:
            return None
        last = _last_stamp(session, request_id)
        unchanged = last is not None and last.state == request.state
        if unchanged and not (reopen and _unavailable_shown(last)):
            return None
        state = request.state
        repo = str(request.evidence.get("repo", ""))
        sha = str(request.evidence.get("head_sha", ""))
        title, summary = _summary(session, policy, request)
        conclusion = CONCLUSIONS[state]
        if state == "approved":
            violation = independence_violation(
                _settings(settings), request.evidence, _decisions(session, request_id)
            )
            if violation:
                conclusion = "failure"
                title = "Not independent of the builder"
                summary = f"**Why**: {violation}.\n\n" + summary

    return await _post(
        db, github_factory, request_id, repo, sha, state, conclusion, title, summary
    )


def _settings(settings: Any) -> Any:
    if settings is not None:
        return settings
    from mykronos.config import get_settings  # late: config imports nothing from here

    return get_settings()


def _decisions(session: Any, request_id: str) -> list[ApprovalDecision]:
    return list(
        session.execute(
            select(ApprovalDecision)
            .where(ApprovalDecision.request_id == request_id)
            .order_by(ApprovalDecision.created_at)
        ).scalars()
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
    """The job: every recent request whose check does not show its state yet."""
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


def _supersede(db: Any, refs: Collection[str], head_sha: str) -> list[str]:
    """Mark the pending requests for a pull request's earlier heads superseded.

    Approving one covers a commit the pull request no longer merges, and left
    pending it sat in every pending list until it expired (TheHub #61953).
    Nothing is posted on the old commit: it can be another pull request's
    head, and a conclusion posted there would read as that one's. An approved
    request is left alone; its decision is a record, not a queue entry.
    """
    superseded: list[str] = []
    with db.session() as session:
        for request in session.execute(
            select(ApprovalRequest).where(
                ApprovalRequest.duty == DUTY,
                ApprovalRequest.state == "pending",
                ApprovalRequest.subject_ref.in_(list(refs)),
            )
        ).scalars():
            request.state = "superseded"
            _append_event(
                session, request.id, "superseded", AUTO_REQUESTER.actor, {"head_sha": head_sha}
            )
            superseded.append(request.id)
    return superseded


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

    A pending request for a head the pull request has moved past is
    superseded on sight, whoever filed it.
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
    asked = {ref for ref, _ in held}
    pending = {ref for ref, state in held if state == "pending"}
    listed = {r.casefold() for r in request_repos}
    opened: list[str] = []
    for repo, installation in repos:
        if installation is None:
            continue
        github = github_factory.for_installation(installation)
        try:
            # A listed repository is not asked about its protection: there is
            # no check to find, and reading it needs administration access.
            if repo.casefold() not in listed:
                branch = str((await github.get_repo(repo)).get("default_branch") or "main")
                if not _requires_check(await github.get_branch_protection(repo, branch)):
                    continue
            pulls = await github.list_open_pull_requests(repo)
        except Exception as exc:  # noqa: BLE001 - one repository never stops the rest
            logger.warning("Could not list pull requests for %s: %s", repo, exc)
            continue
        for pr in pulls:
            if not pr.head_sha:
                continue
            ref = subject_ref(repo, pr.number, pr.head_sha)
            earlier = {r for r in pending if r.startswith(f"{repo}#{pr.number}@")} - {ref}
            if earlier:
                for request_id in _supersede(db, earlier, pr.head_sha):
                    logger.info("Superseded %s: the pull request is now %s", request_id, ref)
                pending -= earlier
            if pr.draft or ref in asked:
                continue
            try:
                if await carry(db, policy, github_factory, github, repo, pr):
                    continue
            except Exception as exc:  # noqa: BLE001 - a failed carry only means asking again
                logger.warning("Could not check %s for a carried approval: %s", ref, exc)
            first = _first_seen.setdefault(ref, now)
            if now - first < REQUEST_GRACE:
                continue
            try:
                request = await propose(
                    db,
                    policy,
                    github,
                    requested_by=AUTO_REQUESTER,
                    repo=repo,
                    number=pr.number,
                    statement=(
                        "Opened by the platform: nobody asked for an approval of this "
                        f"commit within {int(REQUEST_GRACE.total_seconds() // 60)} minutes "
                        "of it being seen. The author is not known to the platform."
                    ),
                )
            except ApprovalError as exc:
                logger.info("Not requesting %s: %s", ref, exc)
                continue
            _first_seen.pop(ref, None)
            await publish(db, policy, github_factory, request.id)
            opened.append(request.id)
    return opened


# -- Carrying an approval to a new head (TheHub #62418) -------------------------
#
# The operator decided (2026-11-14) that a review stands across a merge of the
# base branch when the change is unchanged. The merge queue's train merges the
# base into a BEHIND pull request; that is a new head with no check on it, and
# without this every train step would wait for a second review of the same
# change. The platform decides it here, from its own reading of GitHub - never
# from anything the requester says - and stamps the new head only when:
#
#   * the new head descends from the approved one (`ahead`),
#   * the pull request changes the same files in the same way against the
#     base, before and after, and
#   * nothing between the two heads touches a file the pull request changes.
#
# That is what a clean merge of the base leaves. A conflict resolved by hand,
# a fixup commit, or a base change to one of the PR's own files fails it, and
# the new head waits for an approval of its own. Any listing GitHub cut short
# fails it too.


def _paths(files: list[PullRequestFile]) -> set[str]:
    return {p for f in files for p in (f.filename, f.previous_filename) if p}


def _shape(files: list[PullRequestFile]) -> list[tuple[str, str, str]]:
    return sorted((f.filename, f.status, f.previous_filename or "") for f in files)


async def same_change(github: GitHubClient, repo: str, base: str, old: str, new: str) -> bool:
    """Whether `new` makes exactly `old`'s change, as a clean merge of `base` would."""
    if old == new:
        return True
    try:
        before = await github.compare(repo, base, old)
        after = await github.compare(repo, base, new)
        step = await github.compare(repo, old, new)
    except Exception:  # noqa: BLE001 - unknown is not the same
        return False
    if before.truncated or after.truncated or step.truncated:
        return False
    if step.status != "ahead":
        return False
    if _shape(before.files) != _shape(after.files):
        return False
    return not (_paths(step.files) & (_paths(before.files) | _paths(after.files)))


async def carry(
    db: Any,
    policy: ApprovalPolicy,
    github_factory: GitHubClientFactory,
    github: GitHubClient,
    repo: str,
    pr: Any,
    *,
    settings: Any = None,
) -> bool:
    """Stamp `pr`'s head from an approval at an earlier head of it, when the
    change is the same. True when the head is stamped (now or before)."""
    prefix = f"{repo}#{pr.number}@"
    with db.session() as session:
        approved = (
            session.execute(
                select(ApprovalRequest)
                .where(
                    ApprovalRequest.duty == DUTY,
                    ApprovalRequest.state == "approved",
                    ApprovalRequest.subject_ref.startswith(prefix),
                )
                .order_by(ApprovalRequest.created_at.desc())
            )
            .scalars()
            .first()
        )
        if approved is None:
            return False
        request_id = approved.id
        old = str(approved.evidence.get("head_sha", ""))
        base = str(approved.evidence.get("base_branch") or pr.base_branch or "")
        target = f"github_check:{repo}@{pr.head_sha}"
        done = (
            session.execute(
                select(ApprovalStamp).where(
                    ApprovalStamp.request_id == request_id,
                    ApprovalStamp.target == target,
                    ApprovalStamp.error.is_(None),
                )
            )
            .scalars()
            .first()
        )
        if done is not None:
            return True
        evidence = dict(approved.evidence)
        _, body = _summary(session, policy, approved)
        violation = independence_violation(
            _settings(settings), evidence, _decisions(session, request_id)
        )
    if not old or not base or not await same_change(github, repo, base, old, pr.head_sha):
        return False
    conclusion = "failure" if violation else "success"
    title = (
        "Not independent of the builder" if violation
        else f"Approved at {old[:8]}, carried: the same change"
    )
    summary = "\n".join(
        [
            f"**Carried from** `{old}` to `{pr.head_sha}` (TheHub #62418): the new head "
            "descends from the approved one, changes the same files in the same way "
            "against the base, and nothing between the two touches a file this pull "
            "request changes. The platform read all of this from GitHub itself.",
            *([f"**Why not**: {violation}."] if violation else []),
            "",
            body,
        ]
    )
    stamp = await _post(
        db, github_factory, request_id, repo, pr.head_sha, "approved", conclusion, title, summary
    )
    with db.session() as session:
        _append_event(
            session, request_id, "carried", AUTO_REQUESTER.actor,
            {"from": old, "to": pr.head_sha, "conclusion": conclusion,
             "error": stamp.error},
        )
    return stamp.error is None
