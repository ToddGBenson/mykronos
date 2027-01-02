"""Oracle API (spec 09 §7).

Two audiences with different credentials, which is why the auth differs per
endpoint:

- **`/evaluate`** is called by the `oracle-gate` workflow inside an onboarded
  repo, so it authenticates with that repo's ingestion token and requires the
  `oracle` capability grant. The repo comes from the token, never the payload.
- **Everything else** is a human reading or overriding decisions, so it uses
  the admin session.

`GET /policy` is deliberately readable by any authenticated caller. spec 09 §7
calls it transparency: anyone whose pull request Oracle judges is entitled to
see exactly how the number was produced.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from mykronos import read_coverage, risk_gate_notice
from mykronos.adminauth import HumanDep, PrincipalDep
from mykronos.api.dashboard import _in_a_read_slot, _repo_read_coverage, _resolve_repo
from mykronos.api.ingest import TokenDep
from mykronos.api.refusals import CapabilityRefusedError
from mykronos.change_verdict import ChangeVerdict, Posture, change_of, posture_of
from mykronos.dashboard import DashboardQueries
from mykronos.db.models import CapabilityConfig, RepoOnboarding
from mykronos.knowledge.capture import capture_override, safe_capture
from mykronos.lake.catalog import Catalog
from mykronos.logsafe import scrub
from mykronos.notify import Notification
from mykronos.oracle import deploy_gate
from mykronos.oracle.gate_deadline import (
    BoundedCatalog,
    Deadline,
    EvaluationStoppedError,
    SingleFlight,
)
from mykronos.oracle.service import OracleService, PublishedDecision, decision_to_row
from mykronos.schemas import utcnow

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/oracle", tags=["oracle"])


class EvaluateRequest(BaseModel):
    """What the gate workflow sends.

    No `repo_full_name`: it comes from the ingestion token, so a workflow
    cannot request a decision about somebody else's repository.
    """

    model_config = ConfigDict(extra="forbid")

    decision_type: str = Field(pattern="^(pr_gate|commit_gate|release_gate|portfolio)$")
    commit_sha: str = Field(min_length=1, max_length=64)
    pr_number: int | None = None
    release_tag: str | None = Field(default=None, max_length=255)


class EvaluateResult(BaseModel):
    decision_id: str
    decision_type: str = Field(
        default="portfolio",
        description=(
            "The scope the decision was **recorded** under, which is not "
            "always the one that was requested (issue #275). A `portfolio` "
            "request carrying a commit sha is a verdict about one change, not "
            "a standing posture, so it is filed as `commit_gate` — or "
            "`pr_gate` when it names a pull request. Read this rather than "
            "echoing what you sent: where they differ, the caller is a "
            "pipeline or workflow that needs re-applying."
        ),
    )
    overall_risk_score: int
    recommendation: str
    reasoning: str
    policy_version: str
    blocking: bool
    check_run_id: str | None = None
    check_run_error: str | None = None
    introduced: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Open findings this commit introduced, by severity (D-048). The "
            "question a gate on a commit should ask, as distinct from "
            "`overall_risk_score`, which describes the whole backlog and "
            "therefore refuses every commit once the backlog is large."
        ),
    )
    disclosed: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Open findings this commit's scans saw first that the commit did "
            "not introduce: a container image the previous scan had already "
            "seen byte for byte (#734), or a dependency the baseline already "
            "carried at that version or that this commit's own manifests fix "
            "(TheHub #61063). The advisory moved, not the commit. Reported so "
            "they are not lost, and excluded from `introduced` and the floor."
        ),
    )
    remediates: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Of `disclosed`, the findings this commit's own tree fixes, by "
            "severity: read from an SBOM of what runs, while the commit's "
            "manifests move the package to the fixed version (TheHub #61063)."
        ),
    )
    introduced_blocking: bool = Field(
        default=False,
        description=(
            "Whether this commit introduced an open finding at or above the "
            "severity floor. Unambiguous, and it does not drift as the "
            "backlog grows - which is why it replaces the composite score as "
            "the thing CI blocks on."
        ),
    )


class OverrideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(
        min_length=1,
        max_length=2000,
        description=(
            "Required, and validated as non-empty (spec 09 §9). An override "
            "without a reason is the single most valuable retro signal in the "
            "system thrown away (spec 11 §4)."
        ),
    )
    accepted_recommendation: str | None = Field(
        default=None,
        pattern="^(go|review_recommended|no_go)$",
        description="What the human decided instead. Defaults to 'go'.",
    )


class OverrideResult(BaseModel):
    decision_id: str
    original_recommendation: str
    accepted_recommendation: str
    overridden_by: str
    overridden_at: datetime


def _service(request: Request, catalog: Catalog | None = None) -> OracleService:
    return OracleService(
        catalog or request.app.state.catalog,
        request.app.state.buffer,
        request.app.state.oracle_policy,
        request.app.state.knowledge,
        db=request.app.state.db,
    )


def _repo_blocking(request: Request, repo_full_name: str) -> bool:
    """Whether this repo opted Oracle into blocking (spec 09 §6).

    Off unless someone deliberately turned it on, per capability, per repo.
    """
    with request.app.state.db.session() as session:
        onboarding = session.execute(
            select(RepoOnboarding).where(
                RepoOnboarding.github_repo_full_name == repo_full_name
            )
        ).scalars().first()
        if onboarding is None:
            return False
        config = session.execute(
            select(CapabilityConfig)
            .where(CapabilityConfig.repo_onboarding_id == onboarding.id)
            .where(CapabilityConfig.capability == "oracle")
        ).scalars().first()
        return bool((config.config_json or {}).get("blocking")) if config else False


def _installation_client(request: Request, repo_full_name: str) -> Any:
    with request.app.state.db.session() as session:
        onboarding = session.execute(
            select(RepoOnboarding).where(
                RepoOnboarding.github_repo_full_name == repo_full_name
            )
        ).scalars().first()
    if onboarding is None:
        return None
    return request.app.state.github_factory.for_installation(
        onboarding.github_installation_id
    )


@router.post("/evaluate", response_model=EvaluateResult)
async def evaluate(
    request: Request,
    body: EvaluateRequest,
    token: TokenDep,
    background: BackgroundTasks,
) -> EvaluateResult:
    """Score a commit and publish the result (spec 09 §7, §8)."""
    # The lake and database work runs on worker threads (TheHub #63360). The
    # loop watchdog caught this route holding the event loop in the engine's
    # `_blast_radius` lake query; the risk-decision gate's ~120 s timeouts
    # were probably this. The scoring (in `evaluate_and_publish`), the
    # onboarding reads and everything after the score are threaded; the check
    # run's GitHub await stays on the loop. Each worker opens and closes its
    # own database sessions; what crosses back is the decision, a dataclass.
    # (A comment, not the docstring: the docstring is the OpenAPI description.)
    if not token.permits("oracle"):
        raise CapabilityRefusedError(token.repo_full_name, "oracle", token.granted_capabilities)

    blocking = await asyncio.to_thread(_repo_blocking, request, token.repo_full_name)
    github = await asyncio.to_thread(_installation_client, request, token.repo_full_name)
    published = await _service(request).evaluate_and_publish(
        token.repo_full_name,
        decision_type=body.decision_type,
        commit_sha=body.commit_sha,
        pr_number=body.pr_number,
        release_tag=body.release_tag,
        blocking=blocking,
        github=github,
    )
    result, note = await asyncio.to_thread(
        _after_the_score, request, token.repo_full_name, body, published
    )
    if note is not None:
        background.add_task(request.app.state.notifier.send, note)
    return result


def _after_the_score(
    request: Request, repo_full_name: str, body: EvaluateRequest, published: PublishedDecision
) -> tuple[EvaluateResult, Notification | None]:
    """The commit's own findings, the ratchet's latch and the Slack notice for
    a published decision: lake reads and database writes, so run on a worker
    thread (TheHub #63360)."""
    # A no_go is the one decision that stops a deploy, and the pipeline that
    # asked has already exited by the time anyone looks at it. Posted when the
    # repo's decision changes rather than per commit (TheHub #61197), and sent
    # as a background task so a slow webhook cannot add latency to a gate
    # every build waits on (spec 16 §14).
    # The severity floor. Deliberately a constant rather than policy: a floor
    # an operator can lower under pressure is a floor that reaches zero.
    queries = DashboardQueries(request.app.state.catalog)
    introduced = queries.introduced_by(repo_full_name, body.commit_sha)
    disclosed = queries.disclosed_by(repo_full_name, body.commit_sha)
    remediates = queries.remediated_by(repo_full_name, body.commit_sha)
    introduced_blocking = bool(
        introduced.get("critical", 0) or introduced.get("high", 0)
    )
    # Said in the reasoning the gate job prints and Slack carries, so a
    # finding kept out of `introduced` is never kept out of sight.
    reasoning = published.decision.reasoning or ""
    disclosure = disclosure_sentence(disclosed, remediates)
    if disclosure:
        reasoning = f"{reasoning} {disclosure}".strip()

    _note_ratchet_score(request, repo_full_name, published, body.commit_sha)

    note = _gate_notice(
        request,
        repo_full_name,
        published,
        reasoning=reasoning,
        commit_sha=body.commit_sha,
        introduced_blocking=introduced_blocking,
    )
    return EvaluateResult(
        decision_id=published.decision.decision_id,
        decision_type=published.decision.decision_type,
        overall_risk_score=published.decision.overall_risk_score,
        recommendation=published.decision.recommendation,
        reasoning=reasoning,
        policy_version=published.decision.policy_version,
        blocking=published.blocking,
        check_run_id=published.check_run_id,
        check_run_error=published.check_run_error,
        introduced=introduced,
        disclosed=disclosed,
        remediates=remediates,
        introduced_blocking=introduced_blocking,
    ), note


def _note_ratchet_score(
    request: Request, repo_full_name: str, published: PublishedDecision, commit_sha: str
) -> None:
    """Latch the deploy ratchet when a recorded score is the repository's first
    below No-Go (D-183 (b)). Best effort: a store that cannot be written here
    leaves the latch for the next decision or the next ratchet check, and the
    gate's answer to the pipeline must not depend on it."""
    totals = (published.decision.inputs_snapshot or {}).get("totals") or {}
    if "raw_score" not in totals:
        return
    try:
        deploy_gate.note_score(
            request.app.state.db,
            repo_full_name,
            raw_score=float(totals["raw_score"]),
            recommendation=published.decision.recommendation,
            policy=request.app.state.oracle_policy,
            commit_sha=commit_sha,
            source="decision",
        )
    except Exception:
        logger.exception(
            "Could not record the deploy ratchet's latch for %s.", scrub(repo_full_name)
        )


def _gate_notice(
    request: Request,
    repo_full_name: str,
    published: PublishedDecision,
    *,
    reasoning: str,
    commit_sha: str,
    introduced_blocking: bool,
) -> Notification | None:
    """The Slack post this decision earns, if any (TheHub #61197).

    Posted when the repo's decision for this scope changes, not per commit:
    `risk_gate_notice` holds the rule and the stored state. If that store
    fails, every refusal posts, as it did before: a duplicate beats silence.
    """
    decision = published.decision
    score = decision.overall_risk_score
    refused_detail = (
        f"Commit `{commit_sha}`. Score {score}. "
        + (
            "Blocking is on: the check run is red. "
            if published.blocking
            else "Advisory only: blocking is off for this repository. "
        )
        + (reasoning or "No reasoning recorded.")
    )
    try:
        outcome = risk_gate_notice.record(
            request.app.state.db,
            repo_full_name,
            risk_gate_notice.subject_of(decision.decision_type, decision.pr_number),
            recommendation=decision.recommendation,
            introduced_blocking=introduced_blocking,
            commit_sha=commit_sha,
            score=score,
        )
    except Exception:  # noqa: BLE001 - bookkeeping must never fail the gate
        logger.warning(
            "Could not read or record the risk gate's notice state for %s; "
            "posting every refusal until it can.",
            scrub(repo_full_name),
            exc_info=True,
        )
        outcome = risk_gate_notice.Outcome(
            post=risk_gate_notice.POST_REFUSED if decision.recommendation == "no_go" else None
        )

    if outcome.post == risk_gate_notice.POST_REFUSED:
        return Notification(
            title="A risk decision refused a commit",
            detail=refused_detail
            + " Further refusals at any score are not posted until it passes.",
            repo_full_name=repo_full_name,
            level="critical",
        )
    if outcome.post == risk_gate_notice.POST_NEW_BLOCKING:
        return Notification(
            title="A refused commit added a new blocking finding",
            detail=refused_detail,
            repo_full_name=repo_full_name,
            level="critical",
        )
    if outcome.post == risk_gate_notice.POST_CLEARED:
        since = outcome.previous_since_sha
        return Notification(
            title="The risk gate passes again",
            detail=(
                f"Commit `{commit_sha}`. Score {score}, {decision.recommendation}. "
                + (f"Refused since commit `{since}`; " if since else "")
                + f"{outcome.previous_held} later refusal(s) were not posted."
            ),
            repo_full_name=repo_full_name,
            level="info",
        )
    return None


def disclosure_sentence(disclosed: dict[str, int], remediates: dict[str, int]) -> str:
    """One sentence naming what was newly disclosed rather than introduced,
    and how much of it this commit fixes (TheHub #61063). Empty when nothing
    was."""
    total = sum(disclosed.values())
    if not total:
        return ""
    order = ("critical", "high", "medium", "low", "info")
    tally = ", ".join(
        f"{disclosed[s]} {s}" for s in [*order, *sorted(set(disclosed) - set(order))]
        if disclosed.get(s)
    )
    sentence = (
        f"Newly disclosed, not introduced by this commit: {tally} - advisories "
        "published against a version the baseline or production already ran."
    )
    fixed = sum(remediates.values())
    if fixed:
        sentence += f" This commit remediates {fixed}."
    return sentence


@router.get("/policy")
async def active_policy(request: Request, principal: PrincipalDep) -> dict[str, Any]:
    """The policy currently in force, verbatim (spec 09 §7).

    Readable by viewers as well as admins. Anyone whose pull request the
    risk-decision engine judges is entitled to see how the number was
    produced — a risk score you
    are not allowed to inspect is one people learn to route around.
    """
    policy = request.app.state.oracle_policy
    return {
        "version": policy.version,
        "source": policy.raw,
        "note": (
            "Every score is reproducible from this file and the decision's "
            "inputs_snapshot. Changing it requires a pull request and a "
            "re-baseline of the golden tests."
        ),
    }


@router.get("/policy/history")
async def policy_history(request: Request, principal: PrincipalDep) -> dict[str, Any]:
    """Which policy version scored what, and when (spec 21 §5).

    Readable by viewers, on the same reasoning as `/policy` itself: somebody
    looking at a decision they disagree with is entitled to know whether the
    rules that produced it are the rules in force today.
    """
    return {
        "current_version": request.app.state.oracle_policy.version,
        # A lake read, so in a read slot on a worker (TheHub #63285).
        "versions": await _in_a_read_slot(_service(request).policy_history),
        "note": (
            "Derived from the decisions themselves — every row records the "
            "policy version that produced it — not from the policy file's "
            "commit history. A textual diff between two versions needs the "
            "GitHub App installed on the Mykronos repository, which is the "
            "same thing blocking automatic policy-proposal pull requests and "
            "is not yet true. Until then the file's history is in git."
        ),
    }


@router.get("/shadow-mode")
async def shadow_mode(
    request: Request,
    principal: PrincipalDep,
    days: Annotated[int, Query(ge=1, le=730)] = 90,
    repo_id: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
    """What blocking mode would have done, had it been on (spec 09 §6).

    Advisory-by-default is not just a safety choice, it is a measurement: every
    `no_go` that merged anyway is a merge blocking mode would have stopped.
    This endpoint is the evidence anyone should have to produce before
    proposing that the gate start failing builds.

    Ordered before `/decisions/{repo_id}` because a literal path must not be
    shadowed by the parameterised one.
    """
    since = utcnow() - timedelta(days=days)
    # The onboarding and lake reads run in read slots on workers (TheHub #63285).
    repo_full_name = await _in_a_read_slot(_resolve_repo, request, repo_id) if repo_id else None
    report = await _in_a_read_slot(
        _service(request).shadow_mode_report, since=since, repo_full_name=repo_full_name
    )
    return {
        "window_days": days,
        "since": since.isoformat(),
        "repo_full_name": repo_full_name,
        **report,
    }


@router.get("/environmental-shadow")
async def environmental_shadow(
    request: Request,
    principal: PrincipalDep,
    days: Annotated[int, Query(ge=1, le=730)] = 30,
    repo_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
) -> dict[str, Any]:
    """Environmental severity in shadow: where it would have changed a verdict
    (TheHub #60830).

    Every decision since policy 1.13 records the score and verdict Oracle
    would have reached counting findings by environmental effective severity.
    This compares them with the verdicts actually given, and with the merge
    outcome where one was recorded, naming the findings and scoring contexts
    behind each difference. It is the evidence oracle-policy-v1.yaml's go-live
    conditions ask for. Readable by viewers, like `/shadow-mode`.

    Ordered before `/decisions/{repo_id}` for the same reason `/shadow-mode`
    is.
    """
    since = utcnow() - timedelta(days=days)
    # The onboarding and lake reads run in read slots on workers (TheHub #63285).
    repo_full_name = await _in_a_read_slot(_resolve_repo, request, repo_id) if repo_id else None
    report = await _in_a_read_slot(
        _service(request).environmental_shadow_report,
        since=since,
        repo_full_name=repo_full_name,
        limit=limit,
    )
    return {
        "window_days": days,
        "since": since.isoformat(),
        "repo_full_name": repo_full_name,
        **report,
    }


@router.get("/term-analytics")
async def term_analytics(
    request: Request,
    principal: PrincipalDep,
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    """What is driving risk across the fleet, term by term (spec 21 §3).

    The question a portfolio page could not answer: is the score coming from
    aging findings, KEV boosts, insider risk, or the risk profile? Every
    decision already stores its terms; nothing aggregated them.

    Ordered before `/decisions/{repo_id}` for the same reason `/shadow-mode`
    is — a literal path must not be shadowed by the parameterised one.
    """
    # A lake read, so in a read slot on a worker (TheHub #63285).
    return await _in_a_read_slot(_service(request).term_analytics, days=days)


class CommitDecisionOut(BaseModel):
    """What a deploy host gets back when it asks about a sha (#60487)."""

    model_config = ConfigDict(extra="forbid")

    commit_sha: str = Field(description="The sha that was asked about, as sent.")
    found: bool = Field(
        description=(
            "Whether any decision exists for this commit. **False is not a "
            "pass.** A commit nothing ever scored is unjudged, which is a "
            "different fact from judged and cleared, and a caller that "
            "collapses the two has rebuilt the gap D-125 recorded."
        )
    )
    recommendation: str | None = Field(
        default=None, description="As recorded: go | review_recommended | no_go."
    )
    effective_recommendation: str | None = Field(
        default=None,
        description=(
            "What stands today: the override's `accepted_recommendation` when "
            "a human has overridden this decision through `/override`, "
            "otherwise `recommendation`. A recorded override IS the human "
            "decision, so a gate that ignored it would demand the same call "
            "be made twice."
        ),
    )
    overridden: bool = False
    override_reason: str | None = None
    decision_id: str | None = None
    decision_type: str | None = None
    repo_full_name: str | None = None
    overall_risk_score: int | None = None
    reasoning: str | None = None
    policy_version: str | None = None
    evaluated_at: str | None = None
    introduced: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Open findings this commit introduced, by severity, judged now "
            "(D-048) - the same count `/evaluate` returns to the gate job."
        ),
    )
    disclosed: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Newly disclosed in unchanged images (#734) or on dependencies the "
            "baseline already carried or this commit fixes (TheHub #61063); "
            "never blocking."
        ),
    )
    remediates: dict[str, int] = Field(
        default_factory=dict,
        description="Of `disclosed`, what this commit's own tree fixes (TheHub #61063).",
    )
    introduced_blocking: bool = Field(
        default=False,
        description=(
            "Whether this commit introduced an open critical or high - the "
            "floor the gate job refuses on (#735). `recommendation` describes "
            "the whole backlog and is almost never `no_go`, so a deploy host "
            "that read only the recommendation shipped commits the gate had "
            "refused. Judged now, so a finding dispositioned since no longer "
            "counts."
        ),
    )
    change: ChangeVerdict | None = Field(
        default=None,
        description=(
            "What THIS commit did, the headline a developer acts on (TheHub "
            "#60914): `change: clean` or `change: introduces N blocking`, by "
            "the same rule as `introduced_blocking`. Null when `found` is false."
        ),
    )
    posture: Posture | None = Field(
        default=None,
        description=(
            "The standing posture: `recommendation` and `overall_risk_score` "
            "as recorded, labelled as posture (D-048). It describes the whole "
            "backlog, not this commit. Null when `found` is false."
        ),
    )


class DeployGateReason(BaseModel):
    code: str = Field(
        description=(
            "Stable. Refusals: `no_decision`, `not_assessed`, `baseline_unknown`, "
            "`baseline_disagrees`, `evaluation_failed`, `introduced_blocking`, "
            "`score_raised`, `not_enforceable`. Allows: `not_raised`, `lowered`, "
            "`unchanged_while_no_go`, `lowered_while_no_go`, `no_worse_while_latched`."
        )
    )
    message: str


class DeployGateLatch(BaseModel):
    latched: bool = Field(
        description=(
            "Whether the repository's score has ever been below the No-Go threshold. "
            "Once true, a No-Go deploy must be no worse than what runs (D-183 (b), D-185)."
        )
    )
    latched_at: str | None = None
    commit_sha: str | None = None
    raw_score: float | None = None
    source: str | None = None


class DeployGateOut(BaseModel):
    """The deploy ratchet's answer about one deploy (D-183)."""

    repo_full_name: str
    commit_sha: str = Field(description="The commit to deploy, full when the lake knows it.")
    deployed_sha: str | None = Field(
        default=None, description="The baseline: the commit the repository runs now."
    )
    baseline_source: str = Field(
        description=(
            "Where `deployed_sha` came from: `caller`, `deployment probe`, or, for this "
            "platform's own repository, `this process (MYKRONOS_BUILD_SHA)`."
        )
    )
    probe_revision: str | None = Field(
        default=None,
        description="The deployment probe's last reading, reported beside a caller's claim.",
    )
    verdict: str = Field(description="`allow` or `refuse`. Anything else is a refusal.")
    allow: bool
    reasons: list[DeployGateReason]
    candidate_score: float | None = Field(
        default=None, description="The commit's unclamped raw score, measured now."
    )
    baseline_score: float | None = Field(
        default=None,
        description=(
            "The deployed commit's raw score over the SAME findings snapshot: the "
            "candidate's score with the range's introduced findings removed and its "
            "fixes put back. Never a stored decision's score."
        ),
    )
    score_delta: float | None = None
    tolerance: float = Field(
        description=(
            "The total rise deploys may add, summed across deploys: `score_raised` "
            "refuses when `accepted_creep` plus this deploy's rise exceeds it."
        )
    )
    accepted_creep: float | None = Field(
        default=None,
        description=(
            "The rise earlier allowed deploys already shipped (the creep ledger), "
            "confirmed when their commit was later seen running. Null when not read."
        ),
    )
    confirmed_sha: str | None = Field(
        default=None,
        description=(
            "The commit the creep ledger holds as last confirmed, which rises are "
            "measured from. A GET never moves it; a recorded question moves it to the "
            "running commit. Null when the ledger holds none."
        ),
    )
    fix_credit_pending: int = Field(
        default=0,
        description=(
            "Open findings this commit's latest scan no longer reports that absence "
            "reconciliation has not closed yet: not credited until a second scan."
        ),
    )
    error_id: str | None = Field(
        default=None,
        description=(
            "Set on `evaluation_failed` from an exception: the backend log carries the "
            "detail under this id. The response never carries the exception text."
        ),
    )
    no_go_threshold: float
    policy_version: str
    direction: str = Field(description="`forward`, `rollback` or `same`.")
    branch: str | None = None
    range_commits: list[str] = Field(
        default_factory=list, description="Commits between the baseline and the candidate."
    )
    introduced: dict[str, int] = Field(
        default_factory=dict,
        description="Open findings the deploy brings that the running commit lacks, by severity.",
    )
    fixed: dict[str, int] = Field(
        default_factory=dict,
        description="Findings the running commit carries that the deploy removes, by severity.",
    )
    introduced_blocking_ids: list[str] = Field(
        default_factory=list,
        description="The critical and high finding ids in `introduced`; any refuses.",
    )
    candidate_decision: dict[str, Any] | None = Field(
        default=None, description="The newest recorded decision for the commit, for reference."
    )
    baseline_decision: dict[str, Any] | None = Field(
        default=None, description="The newest recorded decision for the baseline, if any."
    )
    latch: DeployGateLatch
    evaluated_at: str


class DeployGateUnanswered(BaseModel):
    """Why the deploy gate gave no verdict (TheHub #63535)."""

    code: str = Field(
        description=(
            "`evaluation_timed_out`: the evaluation did not finish in time and was "
            "stopped. `evaluation_in_progress`: an earlier one is still running, so "
            "this question started none."
        )
    )
    message: str
    running_since: str | None = Field(
        default=None, description="When the evaluation that is still running started, if one is."
    )


class DeployGateUnansweredOut(BaseModel):
    detail: DeployGateUnanswered


_GATE_UNANSWERED: dict[int | str, dict[str, Any]] = {
    status.HTTP_503_SERVICE_UNAVAILABLE: {
        "model": DeployGateUnansweredOut,
        "description": "Nothing was judged: no verdict, and never a pass.",
    }
}

_RepoQuery = Annotated[
    str, Query(min_length=3, max_length=255, pattern=r"^[\w.-]+/[\w.-]+$")
]
_CommitQuery = Annotated[str, Query(pattern=r"^[0-9a-fA-F]{7,40}$")]
_DeployedQuery = Annotated[str | None, Query(max_length=64)]


@router.get("/deploy-gate", response_model=DeployGateOut, responses=_GATE_UNANSWERED)
async def deploy_gate_check(
    request: Request,
    principal: PrincipalDep,
    repo: _RepoQuery,
    commit: _CommitQuery,
    deployed: _DeployedQuery = None,
) -> DeployGateOut:
    """May this commit be deployed over what the repository runs now? (D-183)

    The deploy ratchet. Refuses a deploy that raises the repository's risk
    score beyond a 0.5 tolerance (summed across deploys) or brings an open
    critical or high the running commit lacks (by severity, KEV boost or a
    toxic combination). Once the repository has been below No-Go it is
    latched, and a deploy must be no worse than what runs: the same two
    refusals, nothing more (D-185, operator decision 2026-12-03). Allows a
    fix that lowers the score while it is still No-Go.

    **Read-only** (TheHub #62760): it sets no latch and writes nothing to the
    creep ledger; `accepted_creep` is what the next recorded deploy would
    settle. The deploy itself asks `POST` on this path, which does the writes.

    **MyKronos only, for now.** Any other repository is refused
    `not_enforceable`: its baseline would be the caller's word, and its scan
    history (feature-branch pushes, pull requests) cannot yet be placed.

    **Fails closed, and says why.** No recorded decision for the commit, an
    unknown or disputed baseline, or an evaluation error is `allow: false`
    with a named `reasons[].code` and a 200: a caller must read `allow`,
    and must treat a non-200, an unparseable body or a missing `allow` as a
    refusal too.

    **Bounded, one evaluation at a time** (TheHub #63535). An evaluation that
    does not finish in 45 seconds is stopped and answered with a 503 whose
    `detail.code` is `evaluation_timed_out`. A question asked while another is
    being evaluated waits its turn inside the same 45 seconds; if that one is
    still running at the end of them, the answer is a 503
    `evaluation_in_progress` and nothing new was started. Neither carries a
    verdict.

    Both scores are measured over one findings snapshot, now, so a CVE
    published since the deployed commit was scanned moves both equally.

    Readable by viewers as `/decisions/by-commit` is.

    An answer is reused for a few seconds while nothing it read has changed
    (the lake's files, the latch, the creep ledger), so a caller polling it
    cannot make the backend evaluate the whole backlog on every request.
    Database-side inputs (KEV matches, risk acceptances, remediation in
    flight, the policy) are not in the key; the 15-second lifetime bounds
    how stale they can be.
    """
    # The key globs the lake's files and reads the ratchet rows: on a worker
    # (TheHub #63285), as `_deploy_gate`'s evaluation is, and like it not in
    # the dashboard's read slots, so a deploy's check never queues behind a
    # page load.
    key = await asyncio.to_thread(_deploy_gate_key, request, repo, commit, deployed)
    return _kept_answer(request, key) or await _deploy_gate(
        request, repo, commit, deployed, record=False, key=key
    )


@router.post("/deploy-gate", response_model=DeployGateOut, responses=_GATE_UNANSWERED)
async def deploy_gate_record(
    request: Request,
    principal: HumanDep,
    repo: _RepoQuery,
    commit: _CommitQuery,
    deployed: _DeployedQuery = None,
) -> DeployGateOut:
    """The deploy's own question: the GET's answer, recorded (TheHub #62760).

    Judged exactly as `GET` on this path, and then written: the repository's
    latch is set if this measurement is its first below No-Go, the creep
    ledger is settled against the running commit, and an allowed rise is
    recorded as pending until that commit is seen running. `deploy.ps1` asks
    this before it pulls anything; a watch, a dashboard or a readiness check
    asks the GET.

    The admin token only (`HumanDep`), as `POST /api/releases` is: it is held
    by the deploy host, and an agent credential may read the gate but not
    move its ledger. Never cached: every call is evaluated and recorded.
    """
    return await _deploy_gate(request, repo, commit, deployed, record=True)


async def _deploy_gate(
    request: Request,
    repo: str,
    commit: str,
    deployed: str | None,
    *,
    record: bool,
    key: tuple[Any, ...] | None = None,
) -> DeployGateOut:
    deadline = Deadline(deploy_gate.DEADLINE_SECONDS)
    flight = _deploy_gate_flight(request)
    while not flight.begin(commit.lower()):
        # Waiting holds no thread, and a hand deploy that asks during the
        # watcher's tick gets its answer a few seconds late, not a refusal.
        if deadline.remaining() <= 0:
            raise _gate_unanswered(deploy_gate.EVALUATION_IN_PROGRESS, flight)
        await asyncio.sleep(_DEPLOY_GATE_TURN_SECONDS)
    # Looked up again now it is this question's turn: the one it waited for
    # may have been the same.
    kept = _kept_answer(request, key)
    if kept is not None:
        flight.end()
        return kept

    def judged() -> DeployGateOut:
        try:
            catalog = BoundedCatalog(request.app.state.catalog.root, deadline)
            with deadline.enforced():
                gate = deploy_gate.evaluate(
                    _service(request, catalog).engine,
                    DashboardQueries(catalog),
                    request.app.state.db,
                    repo,
                    commit,
                    deployed,
                    self_build_sha=str(
                        getattr(request.app.state.settings, "build_sha", "") or ""
                    ),
                    record=record,
                    deadline=deadline,
                )
            out = _deploy_gate_out(gate)
            _keep_answer(request, key, out)  # before `end`, or the next in line misses it
            return out
        finally:
            flight.end()

    # Off the event loop: a full evaluation reads the lake for seconds.
    # `asyncio.wait` leaves the thread alone when it gives up or the request is
    # cancelled, so the flight stays taken for as long as the work really runs.
    work = asyncio.ensure_future(asyncio.to_thread(judged))
    work.add_done_callback(lambda done: None if done.cancelled() else done.exception())
    await asyncio.wait({work}, timeout=deadline.remaining() + deploy_gate.ANSWER_GRACE_SECONDS)
    if not work.done():
        raise _gate_unanswered(deploy_gate.EVALUATION_TIMED_OUT, flight)
    try:
        return work.result()
    except EvaluationStoppedError:
        raise _gate_unanswered(deploy_gate.EVALUATION_TIMED_OUT, None) from None


def _deploy_gate_out(gate: deploy_gate.DeployGate) -> DeployGateOut:
    return DeployGateOut(
        repo_full_name=gate.repo_full_name,
        commit_sha=gate.commit_sha,
        deployed_sha=gate.deployed_sha,
        baseline_source=gate.baseline_source,
        probe_revision=gate.probe_revision,
        verdict=gate.verdict,
        allow=gate.allow,
        reasons=[DeployGateReason(**r.to_json()) for r in gate.reasons],
        candidate_score=gate.candidate_score,
        baseline_score=gate.baseline_score,
        score_delta=gate.score_delta,
        tolerance=gate.tolerance,
        accepted_creep=gate.accepted_creep,
        confirmed_sha=gate.confirmed_sha,
        fix_credit_pending=gate.fix_credit_pending,
        error_id=gate.error_id,
        no_go_threshold=gate.no_go_threshold,
        policy_version=gate.policy_version,
        direction=gate.direction,
        branch=gate.branch,
        range_commits=gate.range_commits,
        introduced=gate.introduced,
        fixed=gate.fixed,
        introduced_blocking_ids=gate.introduced_blocking_ids,
        candidate_decision=gate.candidate_decision,
        baseline_decision=gate.baseline_decision,
        latch=DeployGateLatch(**gate.latch.to_json()),
        evaluated_at=gate.evaluated_at.isoformat(),
    )


#: How often a question waiting for its turn looks again.
_DEPLOY_GATE_TURN_SECONDS = 0.2


def _deploy_gate_flight(request: Request) -> SingleFlight:
    flight = getattr(request.app.state, "deploy_gate_flight", None)
    if not isinstance(flight, SingleFlight):
        flight = request.app.state.deploy_gate_flight = SingleFlight()
    return flight


def _gate_unanswered(code: str, flight: SingleFlight | None) -> HTTPException:
    """No verdict, said as a 503 and not as a refusal: nothing was judged.
    deploy.ps1 refuses on either, but while it waits for a first decision a
    refusal ends the wait and a poll that went unanswered does not."""
    running = flight.running if flight is not None else None
    since = running.since.isoformat(timespec="seconds") + "Z" if running is not None else None
    if code == deploy_gate.EVALUATION_IN_PROGRESS:
        message = (
            "An earlier deploy-gate evaluation"
            + (f" (of {running.commit[:12]}, started {since})" if running is not None else "")
            + " is still running on the server, so this question started none."
        )
    else:
        message = f"The evaluation did not finish in {deploy_gate.DEADLINE_SECONDS:g} s and " + (
            f"has not stopped yet (started {since}); no other starts until it has."
            if running is not None
            else "was stopped."
        )
    logger.warning("Deploy gate gave no verdict (%s): %s", code, scrub(message))
    return HTTPException(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=DeployGateUnanswered(
            code=code, message=message + " Nothing was judged; the gate fails closed.",
            running_since=since,
        ).model_dump(),
    )


#: How long a deploy-gate answer is reused while nothing it read changed.
_DEPLOY_GATE_TTL_SECONDS = 15.0
_DEPLOY_GATE_CACHE_MAX = 256


def _deploy_gate_cache(request: Request) -> dict[Any, tuple[float, DeployGateOut]]:
    cache = getattr(request.app.state, "deploy_gate_cache", None)
    if not isinstance(cache, dict):
        cache = {}
        request.app.state.deploy_gate_cache = cache
    return cache


def _kept_answer(request: Request, key: tuple[Any, ...] | None) -> DeployGateOut | None:
    hit = _deploy_gate_cache(request).get(key) if key is not None else None
    return hit[1] if hit is not None and hit[0] > time.monotonic() else None


def _keep_answer(request: Request, key: tuple[Any, ...] | None, out: DeployGateOut) -> None:
    """Only the evaluation that holds the flight writes the cache."""
    if key is None:
        return
    cache = _deploy_gate_cache(request)
    for stale in [k for k, (until, _) in cache.items() if until <= time.monotonic()]:
        cache.pop(stale, None)
    if len(cache) < _DEPLOY_GATE_CACHE_MAX:
        cache[key] = (time.monotonic() + _DEPLOY_GATE_TTL_SECONDS, out)


def _deploy_gate_key(
    request: Request, repo: str, commit: str, deployed: str | None
) -> tuple[Any, ...] | None:
    """What a deploy-gate answer depends on, cheaply: the question, the build
    answering, the lake's files, and the two ratchet rows. None (no caching)
    when any of it cannot be read."""
    try:
        catalog = request.app.state.catalog
        stamp: list[Any] = []
        for table in ("findings", "scan_runs", "risk_decisions", "remediation_events"):
            files = catalog.all_files(table)
            stamp.append((len(files), max((f.stat().st_mtime_ns for f in files), default=0)))
        latch, creep = deploy_gate.ratchet_state(request.app.state.db, repo)
    except Exception:
        return None
    return (
        repo, commit.lower(), (deployed or "").strip().lower(),
        str(getattr(request.app.state.settings, "build_sha", "") or ""),
        tuple(stamp), latch, creep,
    )


@router.get("/decisions/by-commit/{commit_sha}", response_model=CommitDecisionOut)
async def decision_for_commit(
    request: Request, commit_sha: str, principal: PrincipalDep
) -> CommitDecisionOut:
    """The risk decision for one commit, for the deploy host (#60487, D-125).

    D-125 retired `:latest` and with it the tag the Oracle gate used to hold,
    leaving the gate advisory at deploy time — nothing mechanically stopped a
    `no_go` sha shipping. `deploy.ps1` closes that by asking this endpoint
    before it pulls anything.

    **A missing decision is 200 with `found: false`, never 404.** To a script,
    a 404 for "no decision about this sha" is indistinguishable from a 404 for
    "this backend is too old to have the route" or "the proxy rewrote the
    path" — and under the fail-open posture the operator chose, an
    indistinguishable error is an open gate. The two outcomes must look
    different on the wire because the deploy says different things about them.

    Readable by viewers as well as admins, on `/policy`'s reasoning and one of
    its own: the deploy host holds a token in `backend/.env`, and making this
    need the admin token would push the most privileged credential in the
    system onto a machine that only needs to read one word.

    Ordered before `/decisions/{repo_id}` because a literal path must not be
    shadowed by the parameterised one.
    """
    # A worker in a read slot (TheHub #63285): `commit_decision` is several
    # lake queries, and the Risk page asks for one per repository at once.
    # On the loop, each held /healthz for as long as its queries took. Not
    # `@off_the_loop`: FastAPI would read this module's annotations in
    # api/dashboard's globals, the wrapper's.
    return await _in_a_read_slot(
        commit_decision, _service(request), request.app.state.catalog, commit_sha
    )


def commit_decision(service: OracleService, catalog: Any, commit_sha: str) -> CommitDecisionOut:
    """`/decisions/by-commit`'s body. Also what the Today run sheet reads
    (TheHub #61141), so the two can never compute the floor differently."""
    record = service.decision_for_commit(commit_sha)
    if record is None:
        return CommitDecisionOut(commit_sha=commit_sha, found=False)

    override = record.get("human_override")
    override = override if isinstance(override, dict) else None
    recommendation = str(record["recommendation"])
    effective = (
        str(override.get("accepted_recommendation") or recommendation)
        if override
        else recommendation
    )
    # The lake hands this back as a datetime, but a compacted row read through
    # a different path can be a string; serialised either way so the deploy
    # host gets one shape.
    raw_evaluated_at = record.get("evaluated_at")
    if raw_evaluated_at is None:
        evaluated_at = None
    elif isinstance(raw_evaluated_at, datetime):
        evaluated_at = raw_evaluated_at.isoformat()
    else:
        evaluated_at = str(raw_evaluated_at)
    # Keyed by the sha the decision was filed under, which is the full one:
    # scan runs carry 40 characters, and the operator may have typed 7.
    queries = DashboardQueries(catalog)
    repo = str(record["repo_full_name"])
    filed_sha = str(record.get("commit_sha") or commit_sha)
    introduced = queries.introduced_by(repo, filed_sha)
    change = change_of(introduced, overridden=override is not None)
    return CommitDecisionOut(
        commit_sha=commit_sha,
        found=True,
        recommendation=recommendation,
        effective_recommendation=effective,
        overridden=override is not None,
        override_reason=str(override.get("reason")) if override else None,
        decision_id=str(record["decision_id"]),
        decision_type=str(record["decision_type"]),
        repo_full_name=str(record["repo_full_name"]),
        overall_risk_score=int(record["overall_risk_score"]),
        reasoning=str(record.get("reasoning") or ""),
        policy_version=str(record.get("policy_version") or ""),
        evaluated_at=evaluated_at,
        introduced=introduced,
        disclosed=queries.disclosed_by(repo, filed_sha),
        remediates=queries.remediated_by(repo, filed_sha),
        # The same floor as `/evaluate`, from the same constant rule.
        introduced_blocking=bool(introduced.get("critical") or introduced.get("high")),
        change=change,
        posture=posture_of(recommendation, int(record["overall_risk_score"])),
    )


@router.get("/decisions/{repo_id}")
async def decisions_for_repo(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    decision_type: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict[str, Any]:
    """Decision history for one repo, newest first (spec 09 §7).

    `confidence_note` qualifies the newest verdict with how much of the code
    the analysers read (TheHub #60962, decision 60814 option 2): "go - read
    31% of the code" under the configured threshold, "go - read coverage
    unknown" when it could not be measured, null otherwise. It is computed
    when the history is read and never changes a recorded verdict.
    """
    # The onboarding and history reads run on a worker in a read slot, and so
    # does read coverage's lake read; its GitHub read is awaited here, holding
    # no slot (TheHub #63285). The Risk page asks this once per repository at
    # once; on the loop each held /healthz for as long as its queries took.
    repo_full_name, installation_id, decisions = await _in_a_read_slot(
        _decision_history, request, repo_id, decision_type, limit
    )

    threshold = float(request.app.state.settings.oracle_read_coverage_threshold)
    measured: read_coverage.ReadCoverage | None
    try:
        measured = await _repo_read_coverage(request, repo_full_name, installation_id)
    except Exception:  # noqa: BLE001
        # The note degrades to "unknown"; it never takes the history with it.
        logger.warning("Could not measure read coverage for %s", scrub(repo_full_name))
        measured = None
    newest = str(decisions[0]["recommendation"]) if decisions else None
    coverage_out: dict[str, Any] = (
        read_coverage.as_dict(measured)
        if measured is not None
        else {"available": False, "reason": "Read coverage could not be measured."}
    )

    return {
        "repo_full_name": repo_full_name,
        "decisions": decisions,
        "read_coverage": {**coverage_out, "threshold": threshold},
        "confidence_note": read_coverage.confidence_note(measured, newest, threshold),
    }


def _decision_history(
    request: Request, repo_id: str, decision_type: str | None, limit: int
) -> tuple[str, int | None, list[dict[str, Any]]]:
    """`decisions_for_repo`'s reads: the repository, or 404, and its history.
    Its own session, opened and closed here; what leaves is plain values."""
    with request.app.state.db.session() as session:
        onboarding = session.get(RepoOnboarding, repo_id)
        found = (
            None
            if onboarding is None
            else (str(onboarding.github_repo_full_name), onboarding.github_installation_id)
        )
    if found is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No repo {repo_id!r}. This takes the onboarding id.",
        )
    repo_full_name, installation_id = found

    decisions = _service(request).recent_decisions(
        repo_full_name,
        decision_type=decision_type,
        limit=limit,
    )
    return repo_full_name, installation_id, decisions


@router.post("/decisions/{decision_id}/override", response_model=OverrideResult)
async def override_decision(
    request: Request, decision_id: str, body: OverrideRequest, principal: HumanDep
) -> OverrideResult:
    """Record a human overriding a recommendation (spec 09 §6).

    A person only (`HumanDep`), not any writer. A recorded override clears the
    deploy floor (D-048), so an agent credential admitted here could ship past
    a `no_go` without the `deploy_override` duty a person must approve
    (spec 34 §6.3).

    The decision itself is never rewritten — spec 09 §10 needs past decisions
    to stay reproducible. The override is recorded *alongside* it, so the
    history shows both what the risk decision said and what the human did
    about it.

    spec 09 §6 calls these "exactly the data that should most influence policy
    tuning over time", which is why the reason is mandatory rather than
    encouraged.
    """
    service = _service(request)
    existing = service.find_decision(decision_id)
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No decision {decision_id}."
        )
    if existing.get("human_override"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This decision has already been overridden. Overrides are "
                "append-only history, not a field to edit — re-evaluate the "
                "commit if the situation changed."
            ),
        )

    actor = principal.actor
    accepted = body.accepted_recommendation or "go"
    override = {
        "overridden_by": actor,
        "overridden_at": utcnow().isoformat(),
        "reason": body.reason,
        "original_recommendation": existing["recommendation"],
        "accepted_recommendation": accepted,
    }

    # Upserts only human_override on the existing row (see compaction's
    # risk_decisions rule); score, snapshot and reasoning stay untouched.
    request.app.state.buffer.append(
        "risk_decisions",
        [
            {
                **decision_to_row(_stub_decision(decision_id, existing)),
                "human_override": json.dumps(override, ensure_ascii=False),
            }
        ],
    )

    with request.app.state.db.session() as session:
        request.app.state.db.audit(
            session,
            actor=actor,
            action="oracle.override",
            entity_type="risk_decision",
            entity_id=decision_id,
            repo=existing["repo_full_name"],
            original=existing["recommendation"],
            accepted=accepted,
            reason=body.reason,
        )

    # spec 11 §4. spec 09 §6 calls overrides "exactly the data that should
    # most influence policy tuning over time"; this is what makes that true
    # rather than aspirational.
    safe_capture(
        capture_override,
        request.app.state.knowledge,
        repo_full_name=existing["repo_full_name"],
        decision_id=decision_id,
        original_recommendation=existing["recommendation"],
        accepted_recommendation=accepted,
        reason=body.reason,
        score=int(existing["overall_risk_score"]),
    )

    logger.info(
        "Oracle decision %s overridden by %s: %s -> %s",
        scrub(decision_id),
        scrub(actor),
        scrub(existing["recommendation"]),
        scrub(accepted),
    )
    return OverrideResult(
        decision_id=decision_id,
        original_recommendation=existing["recommendation"],
        accepted_recommendation=accepted,
        overridden_by=actor,
        overridden_at=utcnow(),
    )


def _stub_decision(decision_id: str, existing: dict[str, Any]) -> Any:
    """The minimum row shape needed to carry an override through compaction.

    Compaction's upsert for `risk_decisions` only reads `human_override` and
    `github_check_run_id` from the incoming row, so the rest of these fields
    are never written over the stored decision — but they have to be present
    and correctly typed for the row to parse.
    """
    from mykronos.oracle.engine import Decision

    return Decision(
        decision_id=decision_id,
        repo_full_name=existing["repo_full_name"],
        decision_type=existing["decision_type"],
        commit_sha="",
        pr_number=existing.get("pr_number"),
        release_tag=None,
        overall_risk_score=int(existing["overall_risk_score"]),
        recommendation=existing["recommendation"],
        reasoning="",
        inputs_snapshot={},
        policy_version="",
        evaluated_at=utcnow(),
    )
