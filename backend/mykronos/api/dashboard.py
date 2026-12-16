"""Dashboard API (spec 10 §4).

Read-only except for one endpoint: marking a finding as a false positive or
accepted risk. That write is the seed of the whole learning loop — spec 11 §4
turns it into a retro signal that eventually dampens the rule in Oracle's
policy — which is why it demands a reason.
"""

from __future__ import annotations

import asyncio
import dataclasses
import functools
import inspect
import json
import logging
import time
import weakref
from collections.abc import Callable, Coroutine
from datetime import UTC, date, datetime
from typing import Annotated, Any, Literal, ParamSpec, TypeVar, overload

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from mykronos import (
    atlas_source,
    briefing,
    briefing_sources,
    ci_stall,
    composition,
    consult,
    control_observations,
    controls,
    cvss,
    environment,
    exploitability,
    finding_disposition,
    finding_record,
    findings_export,
    governance,
    guidance,
    incident,
    inventory,
    jump_search,
    platform_health,
    reachability_evidence,
    read_coverage,
    regression,
    reown,
    rescore_panel,
    reviewer_key,
    risk_profile_builder,
    ssdf,
    supply_chain,
    surfaces,
    taint_reachability,
    test_estate,
    worklist,
)
from mykronos import jobs as jobs_module
from mykronos.adapters.registry import default_tool
from mykronos.adminauth import PrincipalDep
from mykronos.analysers import read_languages
from mykronos.api.ingest import (
    installation_client_for_repo,
    profile_owner_for_repo,
)
from mykronos.api.lanes import annotate as annotate_lanes
from mykronos.approvals.engine import ApprovalError
from mykronos.approvals.engine import create_request as create_approval_request
from mykronos.approvals.policy import cached_policy as cached_approval_policy
from mykronos.ci import (
    ACTIONS,
    ALL_STAGES,
    ActionsClient,
    ConcourseClient,
    LaneResult,
    PipelineStatus,
    StatusCache,
    capability_by_workflow,
    coverage,
    latest_lane_by_capability,
    pipeline_name_for,
    reconcile,
)
from mykronos.ci import (
    browser_url as ci_browser_url,
)
from mykronos.ci_why import ConcourseWhyReader, explain_failures, recent_records
from mykronos.dashboard import (
    STRIDE_CATEGORIES,
    DashboardQueries,
    PortfolioSummary,
    ranking_inputs,
    with_lanes,
)
from mykronos.db.models import (
    AutoTriageAction,
    CapabilityGrant,
    DataflowReachabilityReport,
    EnvironmentalScore,
    GatingLaneState,
    JobRun,
    ReachabilityReport,
    RepoControl,
    RepoOnboarding,
    RepoSurface,
    RiskProfile,
    ThreatIntelMatch,
    capability_config_for,
)
from mykronos.deployments import (
    DeploymentLag,
    DeploymentState,
    latest_scanned_revisions,
    probe_setup_for,
    stored_lag,
)
from mykronos.jobs import self_check as jobs_self_check
from mykronos.knowledge.capture import (
    capture_classification_rejected,
    capture_dismissal,
    safe_capture,
)
from mykronos.lake.mutate import locate_findings, update_findings
from mykronos.logsafe import scrub
from mykronos.maturity import assess as maturity_assess
from mykronos.maturity import mean_time_to_fix, throughput, trend_series
from mykronos.pull_requests import open_pull_requests
from mykronos.read_coverage import ReadCoverage
from mykronos.scan_run_report import ScanRunReport
from mykronos.schemas import Capability, FindingStatus, Severity, utcnow
from mykronos.threat_intel import extract_cve

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

#: How many dashboard routes run at once, each on a worker thread (TheHub
#: #63285). The portfolio page asks for about 38 together; on the event loop
#: they ran one after another and /healthz waited behind them all. Off it and
#: unbounded, they would open 38 DuckDBs at once and take every worker of the
#: default executor, which the scheduled jobs use too. That executor has
#: min(32, cpus + 4) workers: 18 on the production host today, but only 8 on a
#: 4-CPU host, where the dashboard could hold every one. A request past the
#: bound waits on the loop, where waiting is free.
#:
#: The slots carry every threaded route, the writes included: a write also
#: holds the one write slot (`DASHBOARD_WRITE_SLOTS`), so this stays the bound
#: on the dashboard's threads, reads and writes together.
#:
#: Eight slow requests (a non-dry-run `reindex_inventory`, a large
#: `repo_findings_export`) hold every slot, and the rest of the dashboard then
#: waits for one with no timeout. /healthz is not a dashboard route and keeps
#: answering, which is what this bound is for.
DASHBOARD_READ_SLOTS = 8

#: How many dashboard writes run at once: one (Fable F1 on #1339). On the
#: loop they ran one after another, and code under them relies on it: two
#: `update_findings` at once (`reopen_finding`, `set_finding_owner`) give one
#: of them a DuckDB "Catalog write-write conflict" on the writable catalog,
#: after the partition may already be rewritten and before the route's audit
#: row; `claim_finding` reads the holder before it writes ("first write
#: wins"). The threaded write routes hold it for their whole body; the write
#: routes still on the loop (`apply_finding_status`, so the status, the
#: classification-review, the batch-disposition and the cluster routes;
#: `reown_findings`; `triage_batch`'s worklist actions) hold it around their
#: synchronous write with `async with _the_write_slot()` (Fable D1). That
#: restores the order among the findings and worklist writes of the dashboard
#: and the cluster route. It does not order them against compaction or the
#: sweeps, which write from their own threads; that was so before #63285 too.
#:
#: A write whose thread never ends holds the slot until the process restarts,
#: and a slow one queues every other dashboard write behind it: a non-dry-run
#: `reindex_inventory` holds every claim, snooze, status and owner change
#: until it finishes.
DASHBOARD_WRITE_SLOTS = 1

_Slots = weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]
_read_slots: _Slots = weakref.WeakKeyDictionary()
_write_slots: _Slots = weakref.WeakKeyDictionary()

_P = ParamSpec("_P")
_R = TypeVar("_R")


def _slots_on_this_loop(slots: _Slots, size: int) -> asyncio.Semaphore:
    """The loop's own semaphore: an asyncio primitive never crosses loops."""
    loop = asyncio.get_running_loop()
    semaphore = slots.get(loop)
    if semaphore is None:
        semaphore = slots[loop] = asyncio.Semaphore(size)
    return semaphore


async def _in_a_read_slot(work: Callable[_P, _R], *args: _P.args, **kwargs: _P.kwargs) -> _R:
    """Run synchronous database or lake work on a worker thread, once one of
    the loop's read slots is free.

    Safe for work that opens and closes its own session (`db.session()`) and
    reads the lake through `Catalog.query`, which opens its own DuckDB per
    call: nothing it holds crosses threads, and no ORM object leaves it.
    `to_thread` copies the context, so the caller's principal goes with it.

    A cancelled request (a client that disconnects behind a
    `BaseHTTPMiddleware`, as the perimeter gate is, may cancel the handler)
    frees its slot at once while its thread runs on to the end, as
    `_in_a_worker` does: after a burst of abandoned requests more than
    `DASHBOARD_READ_SLOTS` threads can be busy for a while. Writes do not do
    this; see `_in_the_write_slot`.
    """
    async with _slots_on_this_loop(_read_slots, DASHBOARD_READ_SLOTS):
        return await asyncio.to_thread(work, *args, **kwargs)


def _the_write_slot() -> asyncio.Semaphore:
    """The loop's one write slot, for a write that runs on the loop's thread:
    `async with _the_write_slot():` around the synchronous write, with no
    `await` inside, so it can neither be cancelled part-way nor wait on
    another write while it holds the slot."""
    return _slots_on_this_loop(_write_slots, DASHBOARD_WRITE_SLOTS)


async def _in_the_write_slot(
    work: Callable[_P, _R], *args: _P.args, **kwargs: _P.kwargs
) -> _R:
    """Run a synchronous dashboard write on a worker thread, holding the one
    write slot and a read slot until the thread has finished.

    The write slot is taken first, so a write waiting its turn does not hold
    a read slot meanwhile. Unlike a read, a cancelled request keeps both
    slots until its thread ends: freeing the write slot while the write runs
    on would let the next write overlap it, which is the thing this slot is
    for. Cancelled while still waiting, it takes nothing and writes nothing.
    """
    writes = _the_write_slot()
    reads = _slots_on_this_loop(_read_slots, DASHBOARD_READ_SLOTS)
    await writes.acquire()
    try:
        await reads.acquire()
    except BaseException:
        writes.release()
        raise

    def release(thread: asyncio.Future[_R]) -> None:
        reads.release()
        writes.release()
        if thread.cancelled():
            return
        failure = thread.exception()  # retrieved, so asyncio does not complain
        if failure is not None and abandoned:
            # Its request has gone, so nobody else will see this. The type
            # only, scrubbed: a database error's text can carry the query.
            logger.warning(
                "An abandoned dashboard write %s failed: %s",
                scrub(getattr(work, "__name__", "?")),
                scrub(type(failure).__name__),
            )

    try:
        thread = asyncio.ensure_future(asyncio.to_thread(work, *args, **kwargs))
    except BaseException:
        reads.release()
        writes.release()
        raise
    abandoned = False
    thread.add_done_callback(release)
    try:
        return await asyncio.shield(thread)
    except asyncio.CancelledError:
        abandoned = not thread.done()
        raise


def _served_off_the_loop(
    route: Callable[_P, _R], *, write: bool
) -> Callable[_P, Coroutine[Any, Any, _R]]:
    slot = _in_the_write_slot if write else _in_a_read_slot

    async def serve(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        return await slot(route, *args, **kwargs)

    functools.update_wrapper(serve, route)
    del serve.__dict__["__wrapped__"]
    serve.__dict__["__signature__"] = inspect.signature(route)
    return serve


@overload
def off_the_loop(route: Callable[_P, _R]) -> Callable[_P, Coroutine[Any, Any, _R]]: ...


@overload
def off_the_loop(
    *, write: bool
) -> Callable[[Callable[_P, _R]], Callable[_P, Coroutine[Any, Any, _R]]]: ...


def off_the_loop(
    route: Callable[_P, _R] | None = None, *, write: bool = False
) -> (
    Callable[_P, Coroutine[Any, Any, _R]]
    | Callable[[Callable[_P, _R]], Callable[_P, Coroutine[Any, Any, _R]]]
):
    """Serve a synchronous route body on a worker thread, in a read slot;
    `@off_the_loop(write=True)` for a route that writes, which also holds the
    one write slot so the dashboard's writes run one at a time.

    FastAPI sees the route's own signature, name and docstring, so the
    OpenAPI document does not change. `__wrapped__` is dropped so that it
    judges the wrapper, a coroutine function, and awaits it on the loop: a
    plain `def` route would go to its own pool instead, unbounded by the slots.
    """
    if route is not None:
        return _served_off_the_loop(route, write=write)

    def decorate(route: Callable[_P, _R]) -> Callable[_P, Coroutine[Any, Any, _R]]:
        return _served_off_the_loop(route, write=write)

    return decorate

#: Dispositions a human may set from the dashboard (spec 10 §2.2).
#:
#: `open` and `fixed` are deliberately absent: those are observations the
#: scanners and the reconciler own. Letting a person hand-set `fixed` would
#: put a claim in the lake that no scan supports, and mean-time-to-fix would
#: start measuring opinions.
HUMAN_DISPOSITIONS = {
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.ACCEPTED_RISK,
    FindingStatus.SUPPRESSED,
}


class CapabilityStateOut(BaseModel):
    capability: str
    has_scanned: bool
    enabled: bool = Field(
        default=True,
        description=(
            "Whether this repository asked for the capability. Every "
            "capability the platform has gets a row, so a stage nobody "
            "enabled is named rather than missing — `enabled: false` and "
            "`has_scanned: false` is 'not configured here', while "
            "`enabled: true` with `has_scanned: false` is enabled and silent, "
            "which is somebody's problem. They used to be the same absence."
        ),
    )
    last_scan_at: datetime | None = None
    last_scan_status: str | None = None
    open_findings: int = 0
    lane_ci: Literal["concourse", "github_actions"] | None = Field(
        default=None,
        description=(
            "Where the lane that produces this capability runs. The `lane_*` "
            "fields are all null when no lane maps to the capability or the CI "
            "could not be read — unknown, never assumed green."
        ),
    )
    lane_pipeline: str | None = None
    lane_job: str | None = None
    lane_status: str | None = Field(
        default=None,
        description=(
            "The lane's last finished build: succeeded, failed, errored, "
            "aborted or skipped. Where several jobs produce the capability, "
            "this is the most recently finished build across them."
        ),
    )
    lane_build_name: str | None = None
    lane_build_url: str | None = None
    lane_finished_at: datetime | None = None
    last_run_failed: bool = Field(
        default=False,
        description=(
            "The capability's latest state is a failure: its last scan run did "
            "not succeed, or the lane that produces it last failed or errored "
            "(a lane can fail without producing a scan run at all). The "
            "portfolio draws this red, never green."
        ),
    )
    last_refused_at: datetime | None = Field(
        default=None,
        description=(
            "The last upload of this capability turned away because it is not "
            "granted (TheHub #60813). Null: never refused."
        ),
    )
    refused: bool = Field(
        default=False,
        description=(
            "Refused more recently than any scan was accepted: a lane is running "
            "and being turned away at the door. Told apart from 'never sent', "
            "which leaves the same absence of scan runs behind."
        ),
    )


class DeployLagOut(BaseModel):
    """How far a repository's production is behind its branch (#452).

    The deployment-probe job's cached GitHub compare; reading it calls nothing.
    Null on a repository with no probe, which has no production to be behind.
    """

    #: behind | at_head | diverged | unknown. Unknown is never "current".
    status: str
    branch: str = ""
    #: Commits on the branch production does not run. Null when unknown.
    behind_by: int | None = None
    #: Commits production runs that the branch does not contain.
    not_on_branch: int | None = None
    deployed_revision: str | None = None
    deployed_committed_at: datetime | None = None
    checked_at: datetime | None = None
    #: Why `unknown`.
    detail: str = ""


def deploy_lag_out(lag: DeploymentLag | None) -> DeployLagOut | None:
    if lag is None:
        return None
    return DeployLagOut(
        status=lag.status,
        branch=lag.branch,
        behind_by=lag.behind_by,
        not_on_branch=lag.not_on_branch,
        deployed_revision=lag.deployed_revision,
        deployed_committed_at=lag.deployed_committed_at,
        checked_at=lag.checked_at,
        detail=lag.detail,
    )


def unrecorded_lag(row: Any, *, probed: bool | None = None) -> DeploymentLag | None:
    """The stored lag, or an `unknown` one for a probe no sweep has answered.

    `probed` says whether the repository has a probe when it may be derived
    (TheHub #60918); without it, a probe is a stored URL.
    """
    if probed is None:
        probed = bool((row.deployment_probe_url or "").strip())
    lag = stored_lag(row, probed=probed)
    if lag is None and probed:
        return DeploymentLag(
            repo_full_name=row.github_repo_full_name,
            branch=str(row.default_branch or ""),
            detail="the deployment-probe job has not recorded an answer yet.",
        )
    return lag


class PortfolioRowOut(BaseModel):
    repo_id: str
    repo_full_name: str
    status: str
    #: Where this repository lives and where it is built. On every row rather
    #: than only the drill-down page: "which pipeline produced this" is a
    #: question people ask from the portfolio, and answering it should not
    #: cost a navigation.
    github_url: str = ""
    pipeline_url: str | None = None
    synthetic: bool = Field(
        default=False,
        description=(
            "A seeded benchmark corpus (spec 23 §1.2). Scanned and browsable "
            "like any other repository, and counted in none of the summary "
            "totals beside it — which the row says, because a repository "
            "excluded from every number with nothing on the page explaining "
            "why is how somebody comes to distrust the numbers."
        ),
    )
    enabled_capabilities: list[str]
    pending_capabilities: list[str] | None
    severity_counts: dict[str, int]
    total_open: int
    last_scan_at: datetime | None
    awaiting_first_scan: bool
    is_stale: bool
    capability_states: list[CapabilityStateOut]
    risk_score: int | None = Field(
        default=None,
        description=(
            "The standing risk score from the latest portfolio decision. Null "
            "means not judged — deliberately not 0, which would read as "
            "'assessed, no risk'. Risk decisions are opt-in, so a repo that "
            "never enabled them stays null."
        ),
    )
    recommendation: str | None = None
    raw_risk_score: float | None = Field(
        default=None,
        description=(
            "Pre-clamp score. Ranking has to survive the clamp (D-018): two "
            "repos both displaying 100 still need an order."
        ),
    )
    risk_assessed_at: datetime | None = None
    #: "prod N behind" (#452). Null when the repository has no probe.
    deploy_lag: DeployLagOut | None = None


class EstateOut(BaseModel):
    """What exists against what is watched (B-051).

    The platform has always known what it was told about and never what
    exists, so "four of eleven repositories are watched" came from a person
    reading the account rather than from here — and nothing could notice a
    repository nobody onboarded. `binnacle` sat unscanned with 30 shell
    scripts in it until somebody looked.
    """

    #: Repositories the GitHub App installation can see. `None` when it could
    #: not be read, which is a different answer from zero and must render as
    #: one: an unreadable installation would otherwise report an estate of
    #: nothing.
    visible: int | None = None
    onboarded: int = 0
    #: Visible and not onboarded, named rather than counted. A number tells
    #: somebody there is a gap; the names tell them which repository to look
    #: at, which is the whole difference between this and the sentence it
    #: replaces.
    unwatched: list[str] = Field(default_factory=list)
    #: Said out loud, because the count is only as wide as the grant. An
    #: installation scoped to five repositories reports five of five and is
    #: telling the truth about itself while saying nothing about the account.
    note: str = ""


class PortfolioOut(BaseModel):
    summary: PortfolioSummary
    repos: list[PortfolioRowOut]
    estate: EstateOut = Field(default_factory=EstateOut)


class ClaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    by: str = Field(
        min_length=1,
        max_length=255,
        description="A handle. An anonymous claim tells nobody anything.",
    )


class SnoozeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    until: date = Field(description="A date, not a timestamp — 'come back on Tuesday'.")
    reason: str = Field(
        min_length=1,
        max_length=2000,
        description=(
            "Required. A row that reappears with no reason recorded is a "
            "deferral nobody can review."
        ),
    )


class BatchRequest(BaseModel):
    """One action over a selection (spec 27 §3.1)."""

    model_config = ConfigDict(extra="forbid")

    finding_ids: list[str] = Field(min_length=1, max_length=100)
    action: Literal["claim", "release", "snooze", "wake", "disposition"]
    by: str | None = None
    until: date | None = None
    reason: str = Field(
        default="",
        max_length=2000,
        description=(
            "Applied to every finding in the batch. Batching must not become "
            "a way to skip the reason field — see the endpoint."
        ),
    )
    #: `disposition` only. The verdict to record on every finding in the set.
    #:
    #: A scanner rule that is wrong is wrong for every finding it raised, so the
    #: verdict genuinely belongs to the set rather than to each row. Until this
    #: existed the only route was one request per finding, and the docstring on
    #: `review_classification` records what that cost: 43 false positives ever
    #: recorded, every one of them `sast` or `secrets`, because those arrive
    #: singly and DAST arrives twenty-five at a time from one cause (#405).
    status: FindingStatus | None = None
    accepted_until: date | None = None
    indefinite: bool = False
    accepted_reason_code: AcceptanceReason | None = None


class BatchResult(BaseModel):
    applied: list[str]
    refused: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "finding_id -> why. A batch reports per-row outcomes rather than "
            "failing whole: one claimed row must not stop the other ninety-nine."
        ),
    )


class TriageStateOut(BaseModel):
    """Who holds this row, and until when (spec 27 §3)."""

    claimed_by: str | None = None
    claim_expires_at: datetime | None = None
    claim_lapsing: bool = False
    snoozed_until: date | None = None
    snooze_reason: str | None = None


class RankTermOut(BaseModel):
    """One contribution to a queue row's rank (spec 27 §1.1).

    Modelled rather than a bare dict for the reason `FindingOut`'s docstring
    gives: a `dict[str, Any]` types the whole frontend as `unknown` and pushes
    the guessing into a cast — and this is the field whose entire purpose is
    to be read.
    """

    key: str
    points: float
    detail: str


ExploitVerdict = Literal[
    "exploited",
    "weaponized",
    "public_poc",
    "elevated_epss",
    "no_known_exploit",
    "not_checked",
    "no_cve",
]


class TriageItem(BaseModel):
    """One row of the cross-portfolio work queue."""

    finding_id: str
    repo_id: str
    repo_full_name: str
    capability: str
    rule_id: str
    title: str
    severity: Severity
    file_path: str | None = None
    line_start: int | None = None
    package_name: str | None = None
    package_version: str | None = None
    #: What `package_version` describes (B-063). `declared_floor` means the
    #: version a requirement permits at its lower bound, which is very likely
    #: not the version running -- reading one as the other reported four HIGH
    #: advisories against a package no container had installed for months.
    version_basis: str | None = None
    source_note: str | None = Field(
        default=None,
        description=(
            "For an atlas finding read out of a committed SBOM document: its date, "
            "its age at the scan and whether the manifests changed after it "
            "(TheHub #60921). Null otherwise."
        ),
    )
    source_stale: bool | None = Field(
        default=None,
        description=(
            "The stale-source flag (TheHub #60921): true when a manifest the "
            "committed SBOM document covers was committed after the document's "
            "date. Null for other findings and when it could not be told."
        ),
    )
    address: str | None = Field(
        default=None,
        description="A network finding's host or IP (spec 14 §5). Null for anything with a file.",
    )
    port: int | None = None
    asset: str | None = Field(
        default=None,
        description=(
            "`address` and `port` as one string (`192.0.2.5:445`), the host a "
            "network finding is about. Network lanes file against the repository "
            "that scanned (TheHub #60813, option A), so this - not the repository - "
            "says which machine. Null for findings with a file or package."
        ),
    )
    triage: str = Field(
        default="needs_human_judgment",
        description=(
            "What the classifier concluded about this row, and why. Carried "
            "on every row rather than only when filtered, so a queue can show "
            "it without a second request (B-019)."
        ),
    )
    triage_rationale: str = Field(
        default="",
        description=(
            "The sentence behind the classification. spec 01 §6 makes an "
            "unexplained verdict a bug, and a row labelled 'needs human "
            "judgment' with nothing saying why is one."
        ),
    )
    first_seen_at: datetime | None = None
    repo_recommendation: str | None = Field(
        default=None,
        description=(
            "The repo's standing risk verdict, carried per row so the queue "
            "reads without cross-referencing the portfolio. The same critical "
            "means something different in a repo already called no_go."
        ),
    )
    cve_id: str | None = Field(
        default=None,
        description="Extracted from rule_id/title, if either names one (spec 17 §4.2).",
    )
    in_kev: bool | None = Field(
        default=None,
        description="Null when cve_id is null — see FindingGroupOut's field for the same rule.",
    )
    epss_score: float | None = Field(default=None, description="0-1, null if not scored yet.")
    exploit_verdict: ExploitVerdict | None = Field(
        default=None,
        description=(
            "The exploitability ladder (TheHub #60890): exploited (KEV), weaponized "
            "(Metasploit), public_poc, elevated_epss, no_known_exploit, not_checked, "
            "or no_cve. The finding record lists the sources behind it."
        ),
    )
    owner: str | None = Field(
        default=None, description="From CODEOWNERS or the risk profile (spec 24 §1)."
    )
    due_state: str | None = Field(
        default=None, description="overdue | due_soon | on_track | no_target (spec 24 §2.4)."
    )
    effort: str | None = Field(
        default=None,
        description=(
            "one_click | small | investigation (spec 27 §2). Three bands, not "
            "an hour estimate: an estimate this platform cannot verify is a "
            "number nobody should plan against."
        ),
    )
    blast_radius_repos: int | None = Field(
        default=None, description="Repositories carrying a finding on this package."
    )
    rank: float | None = Field(
        default=None, description="Only when ordering by rank (spec 27 §1)."
    )
    state: TriageStateOut = Field(
        default_factory=TriageStateOut,
        description="Claim and snooze, from the operational store (spec 27 §3.2).",
    )
    rank_terms: list[RankTermOut] = Field(
        default_factory=list,
        description=(
            "Every term that produced `rank`, with its points and a sentence. "
            "A rank a person cannot argue with is a rank they will ignore."
        ),
    )


class NotConsulted(BaseModel):
    """A ranking input this deployment could not use, and why."""

    input: str
    reason: str


class EnvironmentalRankOut(BaseModel):
    """The environmental rank term, its weight, and how far it reaches
    (TheHub #60829).

    `scored + lapsed + unscored` is every open finding. Only `scored` rows
    move the rank: a lapsed score rests on an expired lowering fact and counts
    zero until the next rescore, exactly like no score at all.
    """

    weight_per_band: float
    scored: int
    lapsed: int
    unscored: int
    description: str


class RankingInputs(BaseModel):
    """What the order is actually made of (B-033).

    The rank already carries its working — every term it used, with points.
    This is the other half: what it could not use. Without it a queue ordered
    by severity and threat intel presents itself as ordered by risk, and those
    are different claims about the same list.
    """

    consulted: list[str]
    not_consulted: list[NotConsulted]
    repos_without_a_risk_profile: list[str]
    environmental: EnvironmentalRankOut


class TriageQueue(BaseModel):
    items: list[TriageItem]
    open_by_severity: dict[str, int]
    total_open: int
    ranking: RankingInputs
    truncated: bool = Field(
        description=(
            "Whether the limit cut the list short. A queue that silently stops "
            "at 100 reads as 'that is all of it'."
        ),
    )


class AutoTriageActionOut(BaseModel):
    """Something the platform closed by itself, on what evidence, and how to
    put it back (TheHub #60888, D-169)."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    finding_id: str
    repo_full_name: str
    capability: str
    severity: str
    rule: Literal["fix_verified", "vex_not_affected", "exact_duplicate", "unreachable"]
    new_status: str
    evidence: dict[str, Any] = Field(
        description="`type` and `ref` name the record the rule rested on; the rest describes it."
    )
    summary: str
    prior_state: dict[str, Any] = Field(
        description="What an undo writes back: status, resolved_at, accepted_until, reason code."
    )
    applied_at: datetime
    undone_at: datetime | None = None
    undone_by: str | None = None
    undo_reason: str | None = None


class AutoTriageDigestOut(BaseModel):
    """What auto-triage closed in a window, by lane (TheHub #60888)."""

    since: datetime
    hours: int
    total: int
    undone: int
    by_rule: dict[str, int]
    actions: list[AutoTriageActionOut]


class SourceObservationOut(BaseModel):
    """One observation of what runs, beside a finding read out of a committed
    SBOM document (TheHub #60921)."""

    kind: Literal["deployment_probe", "image_scan"]
    summary: str
    observed_at: datetime | None = None
    #: The deployed revision, for a `deployment_probe`.
    revision: str | None = None
    #: Whether the deployed revision is the commit this finding was scanned
    #: at; null when either is unknown.
    matches_scan: bool | None = None
    #: The image and the version it reported, for an `image_scan`.
    image: str | None = None
    package_version: str | None = None
    #: That container finding's status.
    status: str | None = None


class FixPullRequestOut(BaseModel):
    """An open dependency-bot pull request that would close a finding (TheHub #60915)."""

    repo_full_name: str
    number: int
    url: str
    title: str
    package: str
    to_version: str


async def _fix_pull_requests(
    request: Request, finding_id: str, repo_full_name: str
) -> tuple[list[FixPullRequestOut], bool]:
    """(the pull requests, whether GitHub could not be asked) for one finding."""
    from mykronos import dependency_prs as dep

    findings = dep.package_findings(request.app.state.catalog, finding_id=finding_id)
    if not findings or not repo_full_name:
        return [], False
    installs = dep.installs_of(request.app.state.db, [repo_full_name])
    if not installs:
        return [], False
    prs = await dep.open_bot_prs(request.app.state.github_factory, installs)
    if prs is None:
        return [], True
    linked = dep.fixes_for(findings[0], prs)
    return [FixPullRequestOut(**dataclasses.asdict(p)) for p in linked], False


class FindingOut(BaseModel):
    """One finding as the dashboard serves it.

    Modelled rather than passed through as a bare dict so the OpenAPI schema —
    and therefore the generated TypeScript — describes the real shape. A
    `dict[str, Any]` response types the whole frontend as `unknown` and pushes
    the guessing into a cast.

    `code_snippet` and `raw_finding_json` are null for viewer roles rather than
    absent. The security property is that the *value* is not transmitted
    (spec 12 §5); a stable key shape costs nothing and spares every caller an
    optional-property dance.
    """

    finding_id: str
    capability: str
    rule_id: str
    title: str
    description: str = ""
    severity: Severity
    cvss_score: float | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    symbol: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    #: What `package_version` describes (B-063). `declared_floor` means the
    #: version a requirement permits at its lower bound, which is very likely
    #: not the version running -- reading one as the other reported four HIGH
    #: advisories against a package no container had installed for months.
    version_basis: str | None = None
    source_kind: str | None = Field(
        default=None,
        description=(
            "What an atlas finding was read out of (TheHub #60921): `manifest` "
            "(a requirements file, lockfile or package.json), `sbom_document` (a "
            "committed CycloneDX or SPDX file) or `other`. Null for other "
            "capabilities and for findings scanned before it was recorded."
        ),
    )
    source_note: str | None = Field(
        default=None,
        description=(
            "For a finding read out of a committed SBOM document: the document's "
            "date, its age at the scan and whether the manifests changed after it. "
            "Null otherwise. Filled on the detail and record routes only."
        ),
    )
    source_stale: bool | None = Field(
        default=None,
        description=(
            "The stale-source flag (TheHub #60921): true when a manifest the "
            "committed SBOM document covers was committed after the document's "
            "date, false when none was, null for other findings and when it "
            "could not be told. Filled on the detail and record routes only."
        ),
    )
    source_observations: list[SourceObservationOut] = Field(
        default_factory=list,
        description=(
            "For a finding read out of a committed SBOM document: what the "
            "platform has observed about what runs, beside it (TheHub #60921) - "
            "the deployment probe's revision and container scans naming the same "
            "package. Empty when nothing was observed, and for other findings. "
            "Filled on the detail and record routes only."
        ),
    )
    address: str | None = Field(
        default=None,
        description="A network finding's host or IP (spec 14 §5). Null for anything with a file.",
    )
    port: int | None = None
    asset: str | None = Field(
        default=None,
        description=(
            "`address` and `port` as one string (`192.0.2.5:445`), the host a "
            "network finding is about. Network lanes file against the repository "
            "that scanned (TheHub #60813, option A), so this - not the repository - "
            "says which machine. Null for findings with a file or package."
        ),
    )
    status: str
    #: Who this is addressed to, and where that answer came from (spec 24 §1).
    #: `owner_source` is codeowners | profile | manual | unresolved — the four
    #: are behaviourally different, and a bare null owner could be any of them.
    owner: str | None = None
    owner_source: str | None = None

    #: Why a risk was accepted and when the acceptance lapses (spec 24 §3.2).
    #: Absent from this model until now, so `GET /findings/{id}` reported
    #: `status: accepted_risk` with no way to see the reason or the expiry --
    #: and an acceptance whose expiry you cannot read is indistinguishable
    #: from a permanent suppression. The lake has held both throughout; only
    #: this surface was silent, which is how it misled a reader into recording
    #: that an acceptance was undated when it was not (#378).
    accepted_reason_code: str | None = None
    accepted_until: date | None = None
    #: When this is due and who set that date (spec 24 §2). `due_source` is
    #: kev | policy | manual; null means no target applies to this severity.
    due_at: datetime | None = None
    due_source: str | None = None
    fingerprint_version: str | None = None
    #: Set only when `status == "superseded"` (spec 05 §5a) — the finding_id
    #: that replaced this record. Previously not selected at all, so a
    #: superseded row had no way to point at what replaced it (spec 17 §5.1).
    superseded_by: str | None = None
    #: Which machine withdrew it: reprocess | carry_forward (spec 05 §5a,
    #: D-124). `superseded_by` cannot answer this — §5a permits reprocessing
    #: to name a replacement too — and only `carry_forward` means the defect
    #: is still live under a new id, so a reader deciding whether to go and
    #: look needs this and not the pointer.
    superseded_source: str | None = None
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    resolved_at: datetime | None = None
    code_snippet: str | None = None
    raw_finding_json: Any = None
    auto_triage: list[AutoTriageActionOut] = Field(
        default_factory=list,
        description=(
            "Every auto-triage action on this finding, newest first, undone ones "
            "included (TheHub #60888). Filled on the detail route only."
        ),
    )
    fix_pull_requests: list[FixPullRequestOut] = Field(
        default_factory=list,
        description=(
            "Open dependency-bot pull requests that bump this finding's package to "
            "its fixed version or above (TheHub #60915). Filled on the detail route only."
        ),
    )
    fix_pull_requests_unread: bool = Field(
        default=False,
        description="True when GitHub could not be asked, so an empty list means nothing.",
    )


class FindingsPage(BaseModel):
    total: int
    limit: int
    offset: int
    findings: list[FindingOut]
    raw_output_included: bool = Field(
        description="False for viewer roles; raw output is admin-only (spec 12 §5)."
    )


class FindingLocationOut(BaseModel):
    """One occurrence of a grouped finding.

    Every occurrence keeps its own `finding_id`, because a disposition is
    recorded against a finding and not against a group — accepting the risk of
    one instance of a rule is not accepting it everywhere it fires.
    """

    finding_id: str
    capability: str
    severity: Severity
    file_path: str | None = None
    line_start: int | None = None
    package_version: str | None = None
    #: What that version describes (B-063). A `declared_floor` names what the
    #: repository permits rather than what it runs, and the two were the same
    #: row until this told them apart.
    version_basis: str | None = None
    asset: str | None = Field(
        default=None,
        description="The host, for a network finding (`address:port`); null otherwise.",
    )
    first_seen_at: datetime | None = None
    effective_severity: Severity | None = Field(
        default=None,
        description=(
            "The scanner's severity shifted by the bands the stored "
            "environmental score moved (TheHub #60828). Null when no score is "
            "stored: the finding is not rescorable, and the scanner's word in "
            "its place would claim a re-reading nobody did."
        ),
    )


#: `classify()`'s own vocabulary (`patchwork/triage.py`) plus the
#: group-level `toxic_combination` `_group_findings` adds on top of it — the
#: same four values `FindingGroupOut.triage` already renders, now also a
#: filter (spec 18 §5.1).
#: The `due` query filter (spec 24 §2.4). A Literal so a typo is a 422 with
#: the allowed values in it, rather than a silently empty list.
DueFilter = Literal["overdue", "due_soon", "on_track", "no_target"]

TriageFilter = Literal[
    "true_positive", "likely_false_positive", "needs_human_judgment", "toxic_combination"
]

#: Where a finding's stored environmental score left its severity (#60828).
RescoredFilter = Literal["down", "up", "unchanged", "not_rescorable"]

#: `none`: findings no declared surface places (#60828).
ComponentFilter = Literal["none"]

#: Where the declared surface placing a finding sits (`RepoSurface.exposure`),
#: or `unplaced` when no surface places it — the Findings tab's Exposure filter.
ExposureFilter = Literal["internet", "internal", "local", "unknown", "unplaced"]


def _split_commas(value: Any) -> Any:
    """One query value or several: `?severity=high,critical` and
    `?severity=high&severity=critical` mean the same, and `?severity=high`
    means what it always did. Duplicates collapse; blanks are dropped."""
    if value is None:
        return None
    items = value if isinstance(value, list) else [value]
    out: list[str] = []
    for item in items:
        for part in str(item).split(","):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    return out or None


#: Marks a list query parameter as accepting comma-separated values too. Each
#: value is still validated against the list's item type, so a typo is a 422
#: naming the allowed values rather than a silently empty list.
CommaList = BeforeValidator(_split_commas)


def _blank_is_unset(value: Any) -> Any:
    """`?min_epss=` means the same as leaving `min_epss` out (TheHub #60964).

    A form, a bookmark or a scanner sends every filter with nothing in it;
    that is no filter, not a value to parse and refuse."""
    if isinstance(value, str) and not value.strip():
        return None
    return value


#: Marks a single-valued query parameter as unset when it is blank. The
#: parameter's own bounds go on its inner type (`Annotated[int, Field(ge=1)]
#: | None`), where they apply to a value and never to the unset `None`.
BlankIsUnset = BeforeValidator(_blank_is_unset)


class PriorDispositionOut(BaseModel):
    """A decision recorded under an identifier that has since been replaced (#280).

    Evidence, never a verdict. A Debian `TEMP-` id becoming a CVE changes the
    `finding_id`, so the acceptance stays on the retired row and the new one
    arrives untriaged — the same investigation, asked twice. This names the
    earlier decision so a person can see they have already answered it.

    It deliberately does **not** carry the status forward. Four placeholders
    became six CVEs on 2026-09-11, so there is no pairing to infer, and
    applying an old acceptance to a vulnerability nobody has looked at would
    suppress a real finding.
    """

    finding_id: str
    rule_id: str
    status: str
    package_name: str
    package_version: str
    #: From `resolved_at`. Null for a row written before that column was
    #: populated — reported as absent rather than guessed.
    decided_at: datetime | None = None
    accepted_reason_code: str | None = None
    accepted_until: date | None = None
    summary: str = Field(
        description="One sentence naming the earlier decision, for somebody "
        "deciding whether to look further."
    )


class FindingGroupOut(BaseModel):
    """One problem, however many times it was reported."""

    group_key: str
    rule_id: str
    title: str
    description: str | None = None
    severity: Severity = Field(
        description="The worst member's. Two scanners disagreeing about one "
        "CVE is common, and the lower number is never the safe one to show."
    )
    effective_severity: Severity | None = Field(
        default=None,
        description=(
            "The worst effective severity among the occurrences that have a "
            "stored environmental score (TheHub #60828); null when none does."
        ),
    )
    package_name: str | None = None
    cvss_score: float | None = None
    capabilities: list[str] = Field(
        description="Which scanners reported it. More than one is the "
        "cross-scanner duplicate this grouping exists to collapse."
    )
    occurrences: int
    locations: list[FindingLocationOut]
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    age_days: int | None = None
    triage: str = Field(
        description=(
            "The auto-remediation classification (`patchwork/triage.py`), plus "
            "`toxic_combination` for a group that cannot be judged alone."
        )
    )
    triage_rationale: str
    #: The decision this group is about to re-ask, if a provisional
    #: advisory id was replaced under it (#280). Null when there is none.
    prior_disposition: PriorDispositionOut | None = None
    toxic_combination_ids: list[str] = []
    cve_id: str | None = Field(
        default=None,
        description="Extracted from rule_id/title, if either names one (spec 17 §4.2). "
        "Null means this group names no CVE at all — distinct from `in_kev: false`, "
        "which means one was found and checked.",
    )
    in_kev: bool | None = Field(
        default=None,
        description="Whether that CVE is in CISA's KEV catalog. False only when it "
        "was checked and is not listed. Null when cve_id is null, or when the "
        "threat-intel refresh has never fetched the CVE: not checked is unknown, "
        "never 'not listed' (TheHub #61349).",
    )
    epss_score: float | None = Field(default=None, description="0-1, null if not scored yet.")
    fixable: bool | None = Field(
        default=None,
        description=(
            "Whether auto-remediation produced a fix for any occurrence in this "
            "group (spec 19 §3.2). Read from what it actually did, not "
            "predicted — a fixer cannot say whether it applies without the "
            "file content, and a prediction would never self-correct. Null "
            "means nobody has looked yet, which is distinct from `false`: "
            "looked, and there is no mechanical fix."
        ),
    )
    due_at: datetime | None = Field(
        default=None,
        description=(
            "The soonest deadline among this group's occurrences (spec 24 §2). "
            "Null means no target applies — `info` findings, or a deployment "
            "with no remediation targets configured."
        ),
    )
    due_source: str | None = Field(
        default=None,
        description="kev | policy | manual. A KEV date on any occurrence wins.",
    )
    owner: str | None = Field(
        default=None,
        description=(
            "The owner, when every occurrence in this group has the same one "
            "(spec 24 §1). Null when they disagree — see `owner_split` — or "
            "when no CODEOWNERS rule matched."
        ),
    )
    owner_split: bool = Field(
        default=False,
        description=(
            "True when occurrences have different owners. One rule firing "
            "across two teams' files is one decision with two people "
            "answerable for it, and naming either would misroute half of it."
        ),
    )
    cwe_ids: list[str] = Field(
        default_factory=list,
        description="What the reporting tool declared, normalised (spec 28 §1).",
    )
    mapping_resolution: str | None = Field(
        default=None,
        description=(
            "How this row was placed in its STRIDE categories: `cwe` when the "
            "tool named one this platform maps, `capability` otherwise. Per "
            "row, because a repository is routinely mixed."
        ),
    )
    due_state: str = Field(
        default="no_target",
        description=(
            "overdue | due_soon | on_track | no_target. `no_target` is not "
            "'on track': it is unmeasured, and showing it as on track would "
            "report compliance nobody assessed."
        ),
    )


class ToxicCombinationMemberOut(BaseModel):
    finding_id: str
    capability: str
    rule_id: str
    title: str
    severity: Severity
    #: Always a counting status: `false_positive` and `accepted_risk`
    #: members no longer count toward a combination (TheHub #60965).
    status: str | None = None
    file_path: str | None = None
    qualifies: str = Field(
        default="",
        description="Which half of the rule this member satisfies, and why: "
        "the pattern it matched or the listed alert it is, and any severity floor.",
    )


class ToxicCombinationOut(BaseModel):
    """A set of findings that together mean more than they do apart."""

    combination_id: str
    rule_id: str
    name: str
    severity: Severity = Field(
        description="Worse than the worst member by the Oracle policy's "
        "`escalate_steps`, and critical when a member is KEV-listed."
    )
    partly_accepted: bool = False
    rationale: str
    members: list[ToxicCombinationMemberOut]


class ComponentCountOut(BaseModel):
    """One declared surface, or `none`, and how many findings it places."""

    value: str
    label: str
    exposure: str
    count: int


class OpenFindingsPage(BaseModel):
    """The outstanding-work view for one repository."""

    repo_full_name: str
    finding_status: str = Field(
        description="Which status this is a view of. `open` unless asked."
    )
    total: int = Field(description="Findings of this status, before filters.")
    matching: int = Field(description="How many the severity/capability filters kept.")
    shown: int = Field(description="Occurrences actually returned, after the limit.")
    deduplicated: int = Field(
        description="How many rows the grouping removed — the size of the "
        "difference between the record and this view."
    )
    by_severity: dict[str, int]
    by_capability: dict[str, int] = Field(
        default_factory=dict,
        description="Findings of this status per scan type, before filters — "
        "the same scope as `total` and `by_severity`, so each sums to `total`.",
    )
    by_rescoring: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Findings of this status by where the stored environmental score "
            "left their severity: `down`, `up`, `unchanged`, `not_rescorable` "
            "(TheHub #60828). Same scope as `total`, so it sums to it, and "
            "each count is what `rescored=<state>` lists. `down` is verified "
            "by the resolver's rule: a lowering fact applies only when "
            "observed or confirmed. Scores are kept for open findings only."
        ),
    )
    by_effective_severity: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Findings of this status per stored effective severity, before "
            "filters. Not-rescorable findings are in no bucket."
        ),
    )
    by_status: dict[str, int] = Field(
        default_factory=dict,
        description="Every finding this repository holds, per status, whatever "
        "status the list is showing — the Status filter's counts.",
    )
    by_owner: dict[str, int] = Field(
        default_factory=dict,
        description="Findings of this status per owner, before filters. Unowned "
        "findings count under `unresolved`, the value that lists them.",
    )
    by_exposure: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Findings of this status by the declared exposure of the surface "
            "placing them (`internet`, `internal`, `local`, `unknown`), or "
            "`unplaced`. Same scope as `total`, so it sums to it, and each "
            "count is what `exposure=<value>` lists."
        ),
    )
    by_component: list[ComponentCountOut] = Field(
        default_factory=list,
        description="Findings of this status per declared surface, plus `none` "
        "for those no surface places. `value` is what `component=` takes.",
    )
    groups: list[FindingGroupOut]
    toxic_combinations: list[ToxicCombinationOut]
    truncated: bool


class InsiderRiskOut(BaseModel):
    """One insider-risk assessment (spec 06 §3).

    `author_login` and `signal_breakdown` are null for non-admin callers
    rather than absent — a stable key shape, and the same choice made for raw
    output. `detail_included` on the page says which you are looking at, so
    "withheld" is never mistaken for "nothing recorded".
    """

    signal_id: str
    pr_number: int
    commit_sha: str
    insider_risk_score: int
    recommendation: str
    ai_authorship_flag: bool | None = Field(
        default=None,
        description=(
            "True if likely AI and undisclosed, false if evaluated and human, "
            "null if not evaluated (spec 06 §3)."
        ),
    )
    evaluated_at: datetime | None = None
    github_check_run_id: str | None = None
    author_login: str | None = None
    signal_breakdown: Any = None


class InsiderRiskPage(BaseModel):
    repo_full_name: str
    signals: list[InsiderRiskOut]
    detail_included: bool = Field(
        description=(
            "False for viewer roles. The author and the breakdown are withheld "
            "at the query layer, not hidden in the UI (spec 06 §9)."
        )
    )
    governance: str = Field(
        description=(
            "Served with the data on purpose. A consumer of this endpoint "
            "should not have to read spec 06 §9 to learn that these rows are "
            "not a per-person rating."
        )
    )
    blocking: bool = Field(
        default=False,
        description=(
            "Whether this repository's insider-risk Check Run can fail a pull "
            "request, or is advisory (spec 06 §7, spec 20 §3.2). Per repo, "
            "and off by default. Stated here rather than left to the reader "
            "because the gap between what an admin configured and what a "
            "reviewer believes is happening is exactly where a governance "
            "note stops being one."
        ),
    )


class SscsEvidenceOut(BaseModel):
    evidence_id: str
    commit_sha: str
    tag_or_release: str | None = None
    sbom_ref: str | None = None
    dependency_count: int = 0
    vulnerable_dependency_count: int = 0
    #: Null means the scan resolved nothing, so nothing was assessed
    #: (spec 07 §5a). The old default here was 100 — a repository declaring
    #: version ranges rather than pinned versions got a perfect supply-chain
    #: score for a scan that inspected no dependencies at all.
    trust_score: int | None = None
    raw_trust_score: float | None = Field(
        default=None,
        description=(
            "Pre-clamp. Ranking has to survive the floor at 0, the same way "
            "the risk decision's raw_score survives the ceiling at 100 (D-018)."
        ),
    )
    provenance_json: Any = None
    ecosystems_json: Any = None
    evaluated_at: datetime | None = None


class SscsPage(BaseModel):
    repo_full_name: str
    evidence: list[SscsEvidenceOut]
    latest: SscsEvidenceOut | None = Field(
        default=None,
        description="Convenience for the header; the same row as evidence[0].",
    )


class ThreatModelSupplyChainOut(BaseModel):
    """The dependency graph as a whole — context, not a finding (spec 18 §8)."""

    trust_score: int | None = None
    dependency_count: int = 0
    vulnerable_dependency_count: int = 0


class ControlOut(BaseModel):
    """A declared mitigation (spec 28 §3)."""

    control_id: str
    stride: str
    kind: str
    description: str = ""
    evidence_ref: str = ""
    evidence: str = Field(
        description=(
            "`referenced` when the control names a file, route, policy or "
            "test; `asserted` when it does not. Both are allowed — refusing "
            "the second would mean the register only ever holds the controls "
            "somebody had time to document — and the tab renders the second "
            "as the weaker claim it is."
        )
    )
    verified_by_capability: str = ""
    checkable: bool = Field(
        description=(
            "Whether any capability in this platform could contradict this "
            "control. False is stated rather than left implied: a control "
            "nothing can check is not a verified control."
        )
    )
    last_verified_at: datetime | None = None
    stale: bool = Field(
        description=(
            "Nobody has re-confirmed this in 90 days. A mitigation nobody has "
            "checked since last quarter is a belief, and the tab says which "
            "of the two it is showing."
        )
    )
    declared_by: str = ""
    declared_at: datetime
    applies_to_surface_id: str | None = Field(
        default=None,
        description=(
            "The surface this control guards, when it guards one rather than "
            "the whole repository (TheHub #60825). Null is repository scope."
        ),
    )
    declared_via: Literal["api", "manifest"] = Field(
        default="api",
        description=(
            "`manifest` when `.sdlc/threat-model.yaml` declared it. Such a "
            "control is read-only here: it changes by pull request."
        ),
    )
    read_only: bool = False
    manifest_key: str | None = Field(
        default=None, description="The control's `id` in the manifest, if it has one."
    )


class ThreatModelCategoryOut(BaseModel):
    stride: str = Field(description="One of STRIDE_CATEGORIES (dashboard.py).")
    findings: list[FindingGroupOut]
    state: str = Field(
        default="findings_open",
        description=(
            "`findings_open` | `unmitigated` | `mitigated` | `unscanned` "
            "(spec 28 §4). `unscanned` is the one that matters: a category "
            "nothing has ever reported into used to render identically to a "
            "clean one, which made an absence of looking read as good news."
        ),
    )
    controls: list[ControlOut] = Field(default_factory=list)
    contradicted: bool = Field(
        default=False,
        description=(
            "Findings open *and* a control declared here. Shown rather than "
            "resolved: a control that exists while findings accumulate under "
            "it is either wrong, bypassed, or narrower than its description, "
            "and the platform has no basis to decide which."
        ),
    )
    reason: str = Field(default="", description="Why this category is in this state.")


class ComponentCoverageOut(BaseModel):
    """How much of the open backlog the declared surfaces place (#60828)."""

    open_findings: int
    unplaced: int = Field(
        description=(
            "Open findings no declared surface's selectors place. They are "
            "rescored on repository-level facts only, where lowering needs "
            "observed evidence. The Findings tab lists them with "
            "`component=none`."
        )
    )
    surfaces: int = Field(description="Surfaces declared for this repository.")
    located_surfaces: int = Field(
        description="Of those, how many carry at least one selector. A surface "
        "with none places nothing."
    )


class ThreatModelOut(BaseModel):
    """A STRIDE-categorized attack-surface inventory (spec 18 §6)."""

    repo_full_name: str
    mapping_resolution: str = Field(
        description=(
            "`cwe`, `capability`, or `mixed` (spec 28 §2). Until CWEs were "
            "read out of SARIF this was always `capability` — the finest "
            "resolution the data then supported. `mixed` is the common case "
            "now and is why every row carries its own: CodeQL tags its rules, "
            "Trivy does not, and a page-level label would be wrong for half "
            "of a real repository."
        )
    )
    unmapped_cwes: list[str] = Field(
        default_factory=list,
        description=(
            "CWEs the tools declared and `stride-map-v1.yaml` does not know. "
            "Those rows fall back to capability mapping and are named here so "
            "the gap gets closed by somebody adding a row, rather than "
            "resolving to whatever category looked closest."
        ),
    )
    categories: list[ThreatModelCategoryOut]
    nothing_scanned: bool = Field(
        default=False,
        description=(
            "No capability that feeds any STRIDE category has ever reported "
            "here. Said once at the top rather than six times (spec 28 §6): "
            "it is one fact about the repository, not six about its "
            "categories."
        ),
    )
    supply_chain: ThreatModelSupplyChainOut | None = None
    component_coverage: ComponentCoverageOut | None = None


#: What an acceptance rests on (spec 24 §3.2).
#:
#: The free text stays and is still what a person reads. The code is what
#: makes an acceptance machine-revisitable — and only one of these is a
#: premise a scan can contradict, which is why the sweep re-opens
#: `no_vendor_fix` and nothing else.
AcceptanceReason = Literal[
    "no_vendor_fix",
    "not_exploitable_here",
    "compensating_control",
    "cost_exceeds_risk",
    "other",
]


class ClassificationReview(BaseModel):
    """A person's verdict on what the classifier concluded (B-020)."""

    model_config = ConfigDict(extra="forbid")

    agrees: bool = Field(
        description=(
            "True confirms the classifier and dispositions the finding. False "
            "records that it was wrong and leaves the finding open."
        )
    )
    reason: str = Field(
        default="",
        max_length=2000,
        description=(
            "Why. Required when agreeing, because a dismissal without one is "
            "recorded as low-confidence and barred from promotion (spec 11 "
            "§4) -- and dampening, which these dispositions feed, needs the "
            "reason rather than the click."
        ),
    )


class ClassificationReviewResult(BaseModel):
    finding_id: str
    agreed: bool
    status: str
    recorded: str


class StatusChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: FindingStatus
    reason: str = Field(
        default="",
        max_length=2000,
        description=(
            "Why. spec 11 §4: a bare click with no reason is recorded but "
            "flagged low-confidence and barred from promotion, because reasons "
            "are what make a learning actionable rather than a statistic."
        ),
    )
    accepted_until: date | None = Field(
        default=None,
        description=(
            "Review date for an accepted risk (spec 24 §3.2). Required unless "
            "`indefinite` is set: an acceptance with no end is a decision "
            "nobody revisits, and this platform is currently carrying 243 of "
            "them that each said no vendor fix exists."
        ),
    )
    indefinite: bool = Field(
        default=False,
        description=(
            "Accept with no review date. Deliberately an explicit choice "
            "rather than the default — it is rarer than people expect once a "
            "date is the easy option."
        ),
    )
    accepted_reason_code: AcceptanceReason | None = Field(
        default=None,
        description="Required when accepting a risk. See `AcceptanceReason`.",
    )



class StatusChangeResult(BaseModel):
    finding_id: str
    status: str
    reason_supplied: bool
    retro_signal: str


class OwnerChange(BaseModel):
    """Reassign a finding by hand (spec 24 §1.2)."""

    model_config = ConfigDict(extra="forbid")

    owner: str | None = Field(
        default=None,
        max_length=255,
        description=(
            "A GitHub handle or team slug. Null hands the finding back to "
            "CODEOWNERS — the next scan re-resolves it, rather than the "
            "finding staying permanently unowned because somebody cleared "
            "the field."
        ),
    )


class OwnerChangeResult(BaseModel):
    finding_id: str
    owner: str | None
    owner_source: str


class ChecksOut(BaseModel):
    total: int
    passed: int
    failed: int
    pending: int


class PullRequestOut(BaseModel):
    repo_full_name: str
    number: int
    url: str
    kind: str
    title: str
    draft: bool
    branch: str
    opened_at: datetime | None
    changed_files: int | None
    summary: str
    detail: str
    capabilities: list[str]
    finding_id: str | None
    human_edited: bool
    #: Null means the check-runs call failed, which is not the same answer as
    #: a repository that has no checks configured.
    checks: ChecksOut | None


class UnreachableRepoOut(BaseModel):
    repo_full_name: str
    reason: str


class PullRequestsPage(BaseModel):
    pull_requests: list[PullRequestOut]
    #: Reported rather than silently dropped: a shorter list of outstanding
    #: work reads as progress, and a failed API call is not progress.
    unreachable: list[UnreachableRepoOut]


def _queries(request: Request) -> DashboardQueries:
    return DashboardQueries(request.app.state.catalog)


def _an_installation(request: Request) -> int | None:
    with request.app.state.db.session() as session:
        row = (
            session.execute(select(RepoOnboarding).where(RepoOnboarding.status != "removed"))
            .scalars()
            .first()
        )
        return row.github_installation_id if row else None


async def _estate(request: Request, onboarded: set[str]) -> EstateOut:
    """Read the installation's scope and compare it to what is onboarded.

    Fails soft in the direction that claims least: a listing that cannot be
    read leaves `visible` as `None` and names nothing, because "the App could
    not tell us" and "the account has no other repositories" are different
    facts and only one of them is good news.
    """
    visible: list[str] | None = None
    factory = getattr(request.app.state, "github_factory", None)
    if factory is not None:
        installation_id = await _in_a_read_slot(_an_installation, request)
        if installation_id is not None:
            try:
                client = factory.for_installation(installation_id)
                visible = await client.installation_repositories()
            except Exception:  # noqa: BLE001
                logger.warning("Could not read the installation's repository list")

    if visible is None:
        return EstateOut(
            visible=None,
            onboarded=len(onboarded),
            note=(
                "The App's repository list could not be read, so this is what "
                "Mykronos was told about and not what exists."
            ),
        )

    unwatched = sorted(set(visible) - onboarded)
    return EstateOut(
        visible=len(visible),
        onboarded=len(onboarded),
        unwatched=unwatched,
        note=(
            "Counted from what the GitHub App installation can see. A "
            "repository outside the installation's scope is invisible here, so "
            "this is the estate as the App is granted it."
        ),
    )


#: The longest the landing page waits on GitHub Actions for lane state. Past
#: it, those repositories' lanes are reported unknown and the page renders
#: anyway: the portfolio must not hang on a CI server.
PORTFOLIO_LANES_TIMEOUT = 5.0


async def _portfolio_lanes(
    request: Request, targets: list[tuple[str, str, int | None]]
) -> dict[str, dict[str, LaneResult]]:
    """Per repository, per capability, the producing lane's last build.

    Concourse is asked which pipelines exist ONCE and then for each pipeline's
    jobs — not `status_for` per repository, which repeats the pipelines read —
    off the event loop, because the client is synchronous. Actions goes
    through `_ci_status`, so the same `StatusCache` the repository CI page
    uses protects the installation's rate limit.

    Never raises. A repository missing from the result has unknown lanes,
    and its cells fall back to the scan-run half of `last_run_failed`.
    """
    settings = request.app.state.settings
    out: dict[str, dict[str, LaneResult]] = {}

    concourse_repos = [
        repo for repo, scanned_by, _ in targets if scanned_by not in ("github_actions", "none")
    ]
    if concourse_repos and settings.concourse_url:
        client = ConcourseClient(
            settings.concourse_url,
            team=settings.concourse_team,
            external_url=settings.concourse_external_url,
            ca_cert=settings.concourse_ca_cert,
        )

        def read_concourse() -> dict[str, dict[str, LaneResult]]:
            available = client.pipelines()
            if available is None:
                return {}
            found: dict[str, dict[str, LaneResult]] = {}
            for repo in concourse_repos:
                name = pipeline_name_for(repo)
                if name not in available:
                    continue
                jobs = client.pipeline_jobs(name)
                if jobs is not None:
                    found[repo] = latest_lane_by_capability(name, jobs)
            return found

        try:
            out.update(await asyncio.to_thread(read_concourse))
        except Exception as exc:  # noqa: BLE001 - the landing page must render
            logger.warning("portfolio lane read from Concourse failed: %s", scrub(str(exc)))

    actions = [
        (repo, installation_id)
        for repo, scanned_by, installation_id in targets
        if scanned_by == "github_actions" and installation_id is not None
    ]
    if actions:

        async def one(repo: str, installation_id: int) -> tuple[str, PipelineStatus]:
            return repo, await _ci_status(request, repo, "github_actions", installation_id)

        try:
            results = await asyncio.wait_for(
                asyncio.gather(*(one(r, i) for r, i in actions), return_exceptions=True),
                timeout=PORTFOLIO_LANES_TIMEOUT,
            )
        except TimeoutError:
            logger.warning("portfolio lane read from GitHub Actions timed out")
            results = []
        for result in results:
            if isinstance(result, BaseException):
                logger.warning(
                    "portfolio lane read from GitHub Actions failed: %s", scrub(str(result))
                )
                continue
            repo, ci_status = result
            if ci_status.unavailable is None:
                out[repo] = latest_lane_by_capability(ACTIONS, ci_status.jobs)
    return out


def _portfolio_reads(
    request: Request, include_removed: bool
) -> tuple[
    list[Any],
    PortfolioSummary,
    dict[str, DeployLagOut | None],
    list[tuple[str, str, int | None]],
]:
    """The portfolio's database and lake reads, on a worker thread."""
    with request.app.state.db.session() as session:
        rows, summary = _queries(request).portfolio(session, include_removed=include_removed)
        onboardings = session.scalars(select(RepoOnboarding)).all()
        lags = {
            str(onboarding.id): deploy_lag_out(unrecorded_lag(onboarding))
            for onboarding in onboardings
        }
        ci_targets = [
            (o.github_repo_full_name, o.scanned_by, o.github_installation_id)
            for o in onboardings
        ]
    return rows, summary, lags, ci_targets


@router.get("/portfolio", response_model=PortfolioOut)
async def portfolio(
    request: Request,
    principal: PrincipalDep,
    include_removed: Annotated[bool, Query()] = False,
) -> PortfolioOut:
    """The landing page (spec 10 §2.1)."""
    rows, summary, lags, ci_targets = await _in_a_read_slot(
        _portfolio_reads, request, include_removed
    )
    lanes = await _portfolio_lanes(request, ci_targets)
    for row in rows:
        with_lanes(row.capability_states, lanes.get(row.repo_full_name))

    # The browser's Concourse, not this process's (see ConcourseClient): a
    # link to http://concourse:8080 resolves nowhere from a laptop, and one
    # to localhost only on the host (TheHub #60924).
    settings = request.app.state.settings
    concourse = ci_browser_url(settings.concourse_external_url, settings.concourse_url)
    team = settings.concourse_team

    def pipeline_url(repo_full_name: str) -> str | None:
        if not concourse:
            return None
        return f"{concourse}/teams/{team}/pipelines/{pipeline_name_for(repo_full_name)}"

    estate = await _estate(request, {str(row.repo_full_name) for row in rows})

    return PortfolioOut(
        summary=summary,
        repos=[
            PortfolioRowOut(
                repo_id=row.repo_id,
                repo_full_name=row.repo_full_name,
                synthetic=row.synthetic,
                status=row.status,
                github_url=f"https://github.com/{row.repo_full_name}",
                pipeline_url=pipeline_url(row.repo_full_name),
                enabled_capabilities=row.enabled_capabilities,
                pending_capabilities=row.pending_capabilities,
                severity_counts=row.severity_counts,
                total_open=row.total_open,
                last_scan_at=row.last_scan_at,
                awaiting_first_scan=row.awaiting_first_scan,
                is_stale=row.is_stale,
                capability_states=[
                    CapabilityStateOut(**vars(state)) for state in row.capability_states
                ],
                risk_score=row.risk_score,
                recommendation=row.recommendation,
                raw_risk_score=row.raw_risk_score,
                risk_assessed_at=row.risk_assessed_at,
                deploy_lag=lags.get(str(row.repo_id)),
            )
            for row in rows
        ],
        estate=estate,
    )


@router.get("/pull-requests", response_model=PullRequestsPage)
async def pull_requests(request: Request, principal: PrincipalDep) -> PullRequestsPage:
    """Everything Mykronos has open across every repository (spec 10 §2).

    Read-only, and deliberately so. Each row links out to GitHub to review and
    merge; the platform offers no merge of its own. That is the same constraint
    spec 08 §3 makes structural for auto-remediation, applied to the view: a page that
    could merge a change to your code is a page that has to be trusted
    differently from one that can only show it to you.
    """
    with request.app.state.db.session() as session:
        result = await open_pull_requests(
            session, request.app.state.catalog, request.app.state.github_factory
        )

    return PullRequestsPage(
        pull_requests=[
            PullRequestOut(
                repo_full_name=row.repo_full_name,
                number=row.number,
                url=row.url,
                kind=row.kind,
                title=row.title,
                draft=row.draft,
                branch=row.branch,
                opened_at=row.opened_at,
                changed_files=row.changed_files,
                summary=row.summary,
                detail=row.detail,
                capabilities=row.capabilities,
                finding_id=row.finding_id,
                human_edited=row.human_edited,
                checks=(ChecksOut(**vars(row.checks)) if row.checks is not None else None),
            )
            for row in result.pull_requests
        ],
        unreachable=[
            UnreachableRepoOut(repo_full_name=name, reason=reason)
            for name, reason in result.unreachable
        ],
    )


class EstateToxicCombinationsOut(BaseModel):
    """Every toxic combination in the estate, and what could not be looked for."""

    count: int
    by_severity: dict[str, int]
    combinations: list[dict[str, Any]]
    coverage: dict[str, Any] = Field(
        description="Rules whose inputs never reach the lake cannot fire; an "
        "empty list from them is not evidence of safety."
    )


@router.get("/toxic-combinations", response_model=EstateToxicCombinationsOut)
@off_the_loop
def toxic_combinations(
    request: Request,
    principal: PrincipalDep,
    repo: Annotated[str | None, Query(max_length=255)] = None,
) -> EstateToxicCombinationsOut:
    """Toxic combinations across the estate (spec 08 §5), worst first.

    The same detection and severity the Oracle's risk decision uses
    (`mykronos.toxic`). A finding dispositioned `false_positive` does not
    count toward a combination. An `accepted_risk` member dissolves one only
    when the acceptance's frozen evidence named it; a combination formed
    after the acceptance is listed, with `unanticipated_acceptances` naming
    the acceptances whose premise it fails.
    """
    from mykronos import toxic
    from mykronos.oracle.policy import load_policy

    catalog = request.app.state.catalog
    try:
        policy = load_policy(request.app.state.settings.oracle_policy_path)
        steps = policy.toxic_combinations.escalate_steps
    except Exception:  # noqa: BLE001 - the listing must not depend on the policy parsing
        steps = 1
    with request.app.state.db.session() as session:
        combos = toxic.detect(catalog, repo=repo, session=session, escalate_steps=steps)
        # The chain rules need the threat model, which only a session reads.
        coverage = toxic.coverage(catalog, session=session)
    order = {s: i for i, s in enumerate(reversed(toxic.SEVERITIES))}
    combos.sort(key=lambda c: (order.get(c.severity, 9), c.repo_full_name, c.name))
    by_severity: dict[str, int] = {}
    for c in combos:
        by_severity[c.severity] = by_severity.get(c.severity, 0) + 1
    return EstateToxicCombinationsOut(
        count=len(combos),
        by_severity=by_severity,
        combinations=[c.to_dict() for c in combos],
        coverage=coverage,
    )


@router.get("/triage", response_model=TriageQueue)
@off_the_loop
def triage(
    request: Request,
    principal: PrincipalDep,
    severity: Annotated[Severity | None, Query()] = None,
    capability: Annotated[Capability | None, Query()] = None,
    rule_id: Annotated[str | None, Query(max_length=200)] = None,
    kev_only: Annotated[bool, Query()] = False,
    min_epss: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
    owner: Annotated[str | None, Query(max_length=255)] = None,
    order: Annotated[Literal["severity", "rank"], Query()] = "severity",
    include_snoozed: Annotated[bool, Query()] = False,
    claimed_by: Annotated[str | None, Query(max_length=255)] = None,
    triage: Annotated[
        Literal[
            "true_positive",
            "likely_false_positive",
            "needs_human_judgment",
            "toxic_combination",
        ]
        | None,
        Query(
            description=(
                "What the classifier concluded. The per-repository findings "
                "view has had this filter; the queue did not, so 'show me "
                "everything the machine could not judge' meant one request "
                "per repository (B-019). Every row carries `triage` whether "
                "or not this is set."
            )
        ),
    ] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> TriageQueue:
    """What to work on next, across the whole portfolio (spec 10 §2.1).

    The portfolio table answers "which repo is worst". This answers "what do I
    do next" — the question somebody actually has on a Monday morning, and one
    a per-repo view makes you visit forty pages to answer.

    `order=rank` applies spec 27 §1's weighted sum: severity describes the
    vulnerability class, and everything else on the row describes this
    instance of it. Severity ordering is kept and is still the default —
    "show me every critical" remains a legitimate question, and a queue that
    refuses to answer it is a worse queue.
    """
    with request.app.state.db.session() as session:
        items, counts = _queries(request).triage_queue(
            session,
            severity=severity.value if severity else None,
            capability=capability.value if capability else None,
            rule_id=rule_id,
            limit=limit,
            kev_only=kev_only,
            min_epss=min_epss,
            owner=owner,
            order=order,
            policy=request.app.state.oracle_policy,
            include_snoozed=include_snoozed,
            claimed_by=claimed_by,
            triage=triage,
            store=request.app.state.knowledge,
        )

    with request.app.state.db.session() as session:
        ranking = ranking_inputs(
            request.app.state.catalog, session, request.app.state.oracle_policy
        )

    return TriageQueue(
        items=[TriageItem(**item) for item in items],
        open_by_severity=counts,
        total_open=sum(counts.values()),
        truncated=len(items) >= limit,
        ranking=RankingInputs(**ranking),
    )


@router.get("/trends")
@off_the_loop
def trends(
    request: Request,
    principal: PrincipalDep,
    repo_id: Annotated[str | None, Query()] = None,
    days: Annotated[int, Query(ge=7, le=730)] = 90,
    points: Annotated[int, Query(ge=2, le=60)] = 12,
) -> dict[str, Any]:
    """Portfolio or per-repo series over time (spec 10 §2.3, §4).

    Reconstructed from the rows already held rather than read from a rollup
    table. Left live rather than materialized, on the same rule as the
    portfolio aggregate (D-016): materialization buys speed with a staleness
    window and a refresh job, which is a bad trade for a query inside budget.
    """
    repo_full_name = _resolve_repo(request, repo_id) if repo_id else None
    catalog = request.app.state.catalog

    # The seeded benchmark corpus is excluded from every portfolio aggregate
    # (spec 23 §1.2). Looked up here rather than inside `trend_series`:
    # which repositories are synthetic is a fact in the operational store, and
    # a lake query reaching into the database to find out would couple the two
    # in the one direction this codebase has kept clear.
    with request.app.state.db.session() as session:
        synthetic = [
            row.github_repo_full_name
            for row in session.query(RepoOnboarding).filter(
                RepoOnboarding.synthetic.is_(True)
            )
        ]

    series = trend_series(
        catalog, repo_full_name, days=days, points=points, exclude=synthetic
    )
    return {
        "scope": repo_full_name or "portfolio",
        "days": days,
        "mean_time_to_fix_days": mean_time_to_fix(catalog, repo_full_name),
        # Spec 31 §3's portfolio equivalent. Here rather than on a page of its
        # own because every other number on this page counts what is open, and
        # this is the one that counts what was learned — it is only legible
        # beside them.
        #
        # Not windowed by `days`, and deliberately: the other series are rates
        # over a period, while this is a standing property of everything ever
        # fixed. Clipping it to 90 days would make a repository's regression
        # tests expire from the number for having been written too long ago.
        "regression_coverage": regression.as_dict(
            regression.coverage(catalog, repo_full_name)
        ),
        "points": [
            {
                "at": point.at,
                "open_critical": point.open_critical,
                "open_high": point.open_high,
                "open_total": point.open_total,
                "risk_score": point.risk_score,
                # Null for a single repo, where there is nothing to aggregate
                # (spec 21 §2). Present for the portfolio, where the mean
                # alone can be dragged by one very bad repository.
                "risk_score_median": point.risk_score_median,
                "repos_scored": point.repos_scored,
                "trust_score": point.trust_score,
            }
            for point in series
        ],
        # Reader-facing copy, so no internal citation: a specification section
        # number is a fact about this repository, not about the reader's data,
        # and it lands in the interface as noise for anyone who cannot open the
        # document it names.
        "note": (
            "Every point is a query over first_seen_at and resolved_at, not a "
            "stored snapshot, so any of them can be recalculated from the "
            "findings themselves."
        ),
    }


@router.get("/maturity")
@off_the_loop
def maturity(
    request: Request,
    principal: PrincipalDep,
    repo_id: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
    """Maturity tier per repo, with the working shown (spec 10 §2.3).

    Criteria measure evidence rather than switch positions: nothing here can
    be satisfied by changing configuration alone, and in particular no tier
    rewards turning the risk-decision gate on. Spec 09 §6 makes that conditional on
    shadow-mode data, so the model asks whether the data exists instead.
    """
    model = request.app.state.maturity_model
    catalog = request.app.state.catalog
    store = request.app.state.knowledge

    if repo_id:
        targets = [_resolve_repo(request, repo_id)]
    else:
        with request.app.state.db.session() as session:
            targets = sorted(
                row.github_repo_full_name
                for row in session.execute(
                    select(RepoOnboarding).where(RepoOnboarding.status == "active")
                ).scalars()
            )

    assessments = [maturity_assess(catalog, repo, model, store=store) for repo in targets]

    return {
        "model_version": model.version,
        "tiers": [{"id": t.id, "name": t.name, "summary": t.summary} for t in model.tiers],
        "repos": [
            {
                "repo_full_name": a.repo_full_name,
                "tier_id": a.tier_id,
                "tier_name": a.tier_name,
                "tier_summary": a.tier_summary,
                "tier_index": a.tier_index,
                "total_tiers": a.total_tiers,
                "next_tier_name": a.next_tier_name,
                "criteria": [
                    {
                        "key": c.key,
                        "label": c.label,
                        "why": c.why,
                        "threshold": c.threshold,
                        "measured": c.measured,
                        "passed": c.passed,
                    }
                    for c in a.criteria
                ],
                "blocking": [
                    {
                        "key": c.key,
                        "label": c.label,
                        "measured": c.measured,
                        "threshold": c.threshold,
                        "why": c.why,
                    }
                    for c in a.blocking
                ],
            }
            for a in assessments
        ],
    }


def _finding_repo(request: Request, finding_id: str) -> str:
    record = DashboardQueries(request.app.state.catalog).finding(finding_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No finding {finding_id}."
        )
    return str(record.get("repo_full_name") or "")


def _require_writer(principal: Any, verb: str) -> None:
    if not principal.may_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"{verb} requires the 'admin' role; you have "
                f"'{principal.role.value}'."
            ),
        )


@router.get("/triage/throughput")
@off_the_loop
def triage_throughput(
    request: Request,
    principal: PrincipalDep,
    repo_id: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
    """What moved this week, against last (spec 27 §5).

    A queue with no memory of itself cannot tell a team clearing its backlog
    from one treading water: both look like a list of open findings. Every
    number is a query over `first_seen_at`, `resolved_at` and the verification
    outcomes — no rollup table, for the reason `trend_series` gives.

    Ordered before `/triage/{finding_id}/...` so the literal path is not
    shadowed by the parameterised one.
    """
    repo_full_name = _resolve_repo(request, repo_id) if repo_id else None
    return throughput(request.app.state.catalog, repo_full_name)


@router.post("/triage/{finding_id}/claim", response_model=TriageStateOut)
@off_the_loop(write=True)
def claim_finding(
    request: Request, finding_id: str, body: ClaimRequest, principal: PrincipalDep
) -> TriageStateOut:
    """Take a row (spec 27 §3.1).

    Distinct from `owner` (spec 24 §1): ownership says who is *answerable*,
    copied from CODEOWNERS; a claim says who is *doing it now*. Conflating
    them would mean either nobody can pick up a neighbouring team's work
    without rewriting ownership, or ownership drifts every time somebody
    helps out.

    First write wins. A silent overwrite here is two people fixing the same
    finding.
    """
    _require_writer(principal, "Claiming a finding")
    repo = _finding_repo(request, finding_id)
    with request.app.state.db.session() as session:
        try:
            state = worklist.claim(session, finding_id, repo, by=body.by.strip())
        except worklist.WorklistError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail=str(exc)
            ) from exc
    return TriageStateOut(**worklist.as_dict(state))


@router.delete("/triage/{finding_id}/claim", response_model=TriageStateOut)
@off_the_loop(write=True)
def release_finding(
    request: Request, finding_id: str, principal: PrincipalDep
) -> TriageStateOut:
    """Hand a row back. The snooze, if any, is a separate decision and stays."""
    _require_writer(principal, "Releasing a finding")
    with request.app.state.db.session() as session:
        state = worklist.release(session, finding_id)
    return TriageStateOut(**worklist.as_dict(state))


@router.post("/triage/{finding_id}/snooze", response_model=TriageStateOut)
@off_the_loop(write=True)
def snooze_finding(
    request: Request, finding_id: str, body: SnoozeRequest, principal: PrincipalDep
) -> TriageStateOut:
    """Put a row down until a date, deciding nothing about it (spec 27 §3.1).

    Deliberately not a `Finding.status`: a snoozed finding is still open,
    still scores in the risk decision, and still goes overdue if it goes
    overdue. That
    separation is what stops "not now" becoming "not ever".
    """
    _require_writer(principal, "Snoozing a finding")
    repo = _finding_repo(request, finding_id)
    with request.app.state.db.session() as session:
        try:
            state = worklist.snooze(
                session, finding_id, repo, until=body.until, reason=body.reason
            )
        except worklist.WorklistError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc
    return TriageStateOut(**worklist.as_dict(state))


@router.delete("/triage/{finding_id}/snooze", response_model=TriageStateOut)
@off_the_loop(write=True)
def wake_finding(
    request: Request, finding_id: str, principal: PrincipalDep
) -> TriageStateOut:
    """Bring a snoozed row back early. The claim, if any, stays."""
    _require_writer(principal, "Waking a finding")
    with request.app.state.db.session() as session:
        state = worklist.wake(session, finding_id)
    return TriageStateOut(**worklist.as_dict(state))


async def _batch_disposition(
    request: Request, body: BatchRequest, principal: PrincipalDep
) -> BatchResult:
    """One verdict, recorded against every finding it is about (#405).

    **Delegates to `set_finding_status` per finding rather than writing rows
    itself.** That path already does the update, the audit entry, the knowledge
    capture and the retro signal, and a second copy here would be a second
    thing to keep in step. This endpoint is a shorter route to the same
    decision, not a different one -- the same argument `review_classification`
    makes for itself.

    So this does **not** weaken "no machine may disposition on its own". It is
    one person's verdict applied to the set of findings that verdict is
    actually about, which is closer to what a reviewer means than twenty-five
    identical answers typed one at a time.

    The reason stays mandatory, for the reason the batch endpoint already gives
    about snooze: a bulk path that skipped it would be the obvious way to stop
    having any. It matters more here, not less -- one reason covering
    twenty-five findings is a better Knowledge Store entry than twenty-five
    copies, but only if it is required.
    """
    if body.status is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="`status` is required to disposition a batch.",
        )
    if not body.reason.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "Dispositioning a batch needs a reason. One reason covering the "
                "whole set is the point of this route; no reason at all is not."
            ),
        )

    applied: list[str] = []
    refused: dict[str, str] = {}
    change = StatusChange(
        status=body.status,
        reason=body.reason,
        accepted_until=body.accepted_until,
        indefinite=body.indefinite,
        accepted_reason_code=body.accepted_reason_code,
    )
    for finding_id in body.finding_ids:
        try:
            await set_finding_status(request, finding_id, change, principal)
            applied.append(finding_id)
        except HTTPException as exc:
            # Per row, like the worklist actions above: one finding somebody
            # else already dispositioned, or one id that does not exist, must
            # not discard the verdict on the other twenty-four.
            refused[finding_id] = str(exc.detail)
    return BatchResult(applied=applied, refused=refused)


@router.post("/triage/batch", response_model=BatchResult)
async def triage_batch(
    request: Request, body: BatchRequest, principal: PrincipalDep
) -> BatchResult:
    """One action over a selection (spec 27 §3.1).

    Reports per row rather than failing whole: one row somebody else claimed
    must not stop the other ninety-nine.

    Batching does not relax what a single action requires. A snooze still
    needs a reason and a future date — spec 11 §4's reasons are what make the
    Knowledge Store worth anything, and a bulk path that skipped them would be
    the obvious way to stop having any.

    `disposition` records a verdict rather than worklist state, and exists
    because the findings that most need one arrive in bulk: a scanner rule that
    is wrong is wrong for every finding it raised. Twenty-five open DAST
    findings on this platform are one ZAP rule against one query parameter on
    one page, and recording that took twenty-five identical requests — which is
    why `review_classification` can still truthfully say 43 false positives have
    ever been recorded and all of them are `sast` or `secrets` (#405).
    """
    _require_writer(principal, "Batch triage")

    if body.action == "disposition":
        # Its own path, not another branch in the loop below: the worklist
        # actions take a session and this one delegates to the disposition
        # endpoint, which opens its own. Threading one through would make the
        # batch route a second implementation of a decision that already has
        # one, which is the thing `review_classification` deliberately avoided.
        return await _batch_disposition(request, body, principal)

    applied: list[str] = []
    refused: dict[str, str] = {}
    # On the loop's thread, so in the write slot: a threaded claim reads the
    # holder and writes, and the two must not interleave (Fable D1). The
    # `disposition` action above takes the slot per finding instead.
    async with _the_write_slot():
        with request.app.state.db.session() as session:
            for finding_id in body.finding_ids:
                try:
                    if body.action == "claim":
                        if not (body.by or "").strip():
                            raise worklist.WorklistError("`by` is required to claim.")
                        repo = _finding_repo(request, finding_id)
                        worklist.claim(session, finding_id, repo, by=str(body.by).strip())
                    elif body.action == "release":
                        worklist.release(session, finding_id)
                    elif body.action == "snooze":
                        if body.until is None:
                            raise worklist.WorklistError("`until` is required to snooze.")
                        repo = _finding_repo(request, finding_id)
                        worklist.snooze(
                            session, finding_id, repo, until=body.until, reason=body.reason
                        )
                    else:
                        worklist.wake(session, finding_id)
                    applied.append(finding_id)
                except worklist.WorklistError as exc:
                    refused[finding_id] = str(exc)
                except HTTPException as exc:
                    refused[finding_id] = str(exc.detail)

    logger.info(
        "Batch %s over %d finding(s) by %s: %d applied, %d refused",
        body.action,
        len(body.finding_ids),
        scrub(principal.actor),
        len(applied),
        len(refused),
    )
    return BatchResult(applied=applied, refused=refused)


@router.get("/repos/{repo_id}/insider-risk", response_model=InsiderRiskPage)
@off_the_loop
def repo_insider_risk(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> InsiderRiskPage:
    """Insider-risk assessments for one repo (spec 06 §9).

    Detail is admin-only, withheld at the query layer rather than hidden in the
    UI. A viewer sees the verdict per pull request — the same thing anyone who
    can see the Check Run already sees — and not the author, the breakdown, or
    the baseline comparison.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    include_detail = principal.may_see_insider_risk

    with request.app.state.db.session() as session:
        aegis_config = capability_config_for(session, repo_full_name, "aegis")
    blocking = bool(aegis_config.get("blocking"))

    return InsiderRiskPage(
        repo_full_name=repo_full_name,
        detail_included=include_detail,
        blocking=blocking,
        signals=[
            InsiderRiskOut(**signal)
            for signal in _queries(request).insider_risk(
                repo_full_name, include_detail=include_detail, limit=limit
            )
        ],
        governance=(
            "These rows are a review prompt about a change, not a rating of a "
            "person. Nothing here aggregates or ranks contributors, and rows "
            "are deleted after this repository's retention period (spec 06 §9). "
            + (
                "This repository's insider-risk Check Run is BLOCKING: a score "
                "at or above the threshold fails the pull request."
                if blocking
                else "This repository's insider-risk Check Run is advisory — it "
                "never fails a pull request."
            )
        ),
    )


class CiFailureWhyOut(BaseModel):
    """Why one failing job failed, as its CI says (TheHub #60913)."""

    source: Literal["concourse", "github"]
    step: str | None = Field(
        default=None,
        description=(
            "The step that failed: a Concourse step name, or 'job: step' for a "
            "GitHub Actions run."
        ),
    )
    exit_code: int | None = Field(default=None, description="The step's exit code, if known.")
    messages: list[str] = Field(
        default_factory=list,
        description=(
            "Up to three error lines, trimmed and scrubbed: the GitHub check "
            "annotations the failed job raised, or Concourse's own error "
            "events. Never build log output."
        ),
    )
    url: str | None = Field(default=None, description="The failed build, job or run.")
    note: str | None = Field(
        default=None,
        description="A caveat about what is shown, e.g. that the step raised no error line.",
    )
    unavailable: str | None = Field(
        default=None,
        description=(
            "Why no reason could be read, when none could; shown as "
            "'reason unavailable: <this>'."
        ),
    )


class CiRecentRecordOut(BaseModel):
    """How many of a failing job's last finished builds failed (TheHub #60913)."""

    failed: int = Field(
        default=0, description="Builds among the counted ones that failed or errored."
    )
    of: int = Field(
        default=0,
        description=(
            "Finished builds counted, newest first: `window`, or fewer if "
            "the job has fewer."
        ),
    )
    window: int = Field(default=10, description="The most builds counted.")
    unavailable: str | None = Field(
        default=None,
        description=(
            "Why the build list could not be read, when it could not; shown as "
            "'recent record unavailable: <this>'."
        ),
    )


class CiJobOut(BaseModel):
    name: str
    status: str | None = Field(
        default=None,
        description=(
            "Concourse's own word: succeeded, failed, errored, aborted, "
            "pending. Null means the job has never finished a build, which is "
            "neither pass nor fail."
        ),
    )
    build_name: str | None = None
    build_url: str | None = None
    finished_at: datetime | None = None
    why: CiFailureWhyOut | None = Field(
        default=None,
        description=(
            "Why this job's last build failed, for a job whose status is "
            "failed; null for every other job (TheHub #60913)."
        ),
    )
    recent: CiRecentRecordOut | None = Field(
        default=None,
        description=(
            "For a failed job, how many of its last ten finished builds failed, "
            "read from the CI's build list; null for every other job (TheHub #60913)."
        ),
    )


class CiReportingOut(BaseModel):
    job: str
    capability: str
    built_at: datetime | None = None
    scanned_at: datetime | None = None
    state: str = Field(
        description=(
            "reporting: results arrived. silent: the job succeeded and its "
            "capability's newest scan run is older than that build, so "
            "something ran and did not report. never_reported: the job has "
            "succeeded and the lake has no successful run for it at all. "
            "failed: the lane ran and its last build did not succeed, so "
            "there is no successful build to measure the lake against - "
            "distinct from not_run, which used to absorb it and reads as "
            "'nobody has triggered this yet'. not_run: the job exists and "
            "has never run. unknown: the pipeline runs this job and nothing "
            "records what it produces, so no claim can be made about it - it "
            "is neither mapped to a capability nor written down as producing "
            "none, and until one of those is true nothing is watching it "
            "(B-59330). `capability` reads 'unknown' on these rows."
        )
    )


class StageCoverageOut(BaseModel):
    stage: str
    enabled: bool
    state: str = Field(
        description=(
            "not_enabled: nobody asked for this stage here. no_job: enabled, "
            "and nothing in the pipeline produces it - the gap hardest to see "
            "otherwise, because the repository believes it is covered and no "
            "job disagrees. reporting / silent / never_reported / failed / "
            "not_run carry their meaning from the cross-check."
        )
    )
    problem: bool


class RedGatingLaneOut(BaseModel):
    """A gating lane recorded red on main by the red-main poll (TheHub #60973)."""

    job: str
    status: str | None = Field(
        default=None, description="Concourse's word for the latest finished build."
    )
    build: str | None = None
    red_since: datetime | None = Field(
        default=None,
        description="When the first failing build of this red run finished (UTC).",
    )
    first_bad_build: str | None = None
    first_bad_sha: str | None = Field(
        default=None,
        description=(
            "The commit the first failing build ran. Null when Concourse's "
            "recent source versions did not include it: unknown, not absent."
        ),
    )
    last_green_sha: str | None = None
    slack_channel: str | None = Field(
        default=None,
        description=(
            "The Slack channel of this red run's message, with slack_ts "
            "(TheHub #61194). Null when no message was posted or the notifier "
            "named none."
        ),
    )
    slack_ts: str | None = Field(
        default=None,
        description=(
            "The Slack ts of this red run's message: a later message about the "
            "same red replies in its thread rather than posting top-level."
        ),
    )


class CiPage(BaseModel):
    """Where this repository is built and scanned (spec 10 §2.2, spec 15 §4a)."""

    repo_full_name: str
    github_url: str
    github_actions_url: str
    pipeline: str | None = None
    pipeline_url: str | None = None
    jobs: list[CiJobOut] = Field(default_factory=list)
    failing: list[str] = Field(default_factory=list)
    stages: list[StageCoverageOut] = Field(
        default_factory=list,
        description=(
            "Every stage the platform covers, against what this repository "
            "actually has (PIP-6). A stage nobody enabled and a stage that is "
            "enabled and not answering both look like an absence, and only "
            "one of them is a problem."
        ),
    )
    reporting: list[CiReportingOut] = Field(
        default_factory=list,
        description=(
            "Each scanning job against the newest scan run it should have "
            "produced. A green pipeline and a stale capability are two facts "
            "that used to sit on different pages without contradicting each "
            "other."
        ),
    )
    unavailable: str | None = Field(
        default=None,
        description=(
            "Why there is no pipeline state, when there is none. 'No pipeline "
            "for this repo' and 'Concourse did not answer' are different "
            "facts, and a panel that conflates them teaches people to ignore "
            "it."
        ),
    )
    red_gating_lanes: list[RedGatingLaneOut] = Field(
        default_factory=list,
        description=(
            "Each configured gating lane the red-main poll last recorded red "
            "on main, with when it went red and the first failing commit. "
            "Empty when none is red or none is configured for this repository."
        ),
    )


@router.get("/vulnerability-management")
@off_the_loop
def vulnerability_management(
    request: Request,
    principal: PrincipalDep,
    repo_id: Annotated[str | None, Query()] = None,
) -> dict[str, Any]:
    """What is outstanding, how old, and what was accepted (PIP-9).

    The platform could answer "what is open" from the beginning and never
    "how long has it been open, and what did we decide not to fix" — which
    are the two questions a vulnerability management programme is made of.

    Accepted risk is reported separately and never folded into a resolved
    count. It is a decision with an owner and a reason, and the reason is the
    part that decays: "no vendor fix" stops being true the day a vendor ships
    one, and this repository is currently carrying 243 acceptances that each
    said exactly that.
    """
    repo_full_name = _resolve_repo(request, repo_id) if repo_id else None
    with request.app.state.db.session() as session:
        return _queries(request).vulnerability_management(repo_full_name, session=session)


async def _ci_status(
    request: Request,
    repo_full_name: str,
    scanned_by: str,
    installation_id: int | None,
) -> PipelineStatus:
    """Where this repository is built, from whichever CI builds it.

    Concourse is read synchronously off the same host and is not cached — it
    was never expensive. Actions is a network round-trip against a shared
    installation rate limit, so it goes through `StatusCache` (spec 32 §7.1),
    which stores successes only.

    Neither branch raises. A repository with `scanned_by="none"` gets a
    `PipelineStatus` saying exactly that, rather than a Concourse lookup for
    a pipeline nobody claimed exists.
    """
    settings = request.app.state.settings

    if scanned_by == "github_actions":
        if installation_id is None:
            return PipelineStatus(
                repo_full_name=repo_full_name,
                pipeline=None,
                url=f"https://github.com/{repo_full_name}/actions",
                unavailable="This repository has no GitHub App installation to read.",
            )
        cache: StatusCache = request.app.state.ci_status_cache
        now = time.monotonic()
        cached = cache.get(repo_full_name, now=now)
        if cached is not None:
            return cached
        client = ActionsClient(
            request.app.state.github_factory.for_installation(installation_id),
            capability_by_workflow=capability_by_workflow(request.app.state.templates),
        )
        status = await client.status_for(repo_full_name)
        cache.put(repo_full_name, status, now=now)
        return status

    if scanned_by == "none":
        return PipelineStatus(
            repo_full_name=repo_full_name,
            pipeline=None,
            url=None,
            unavailable=(
                "This repository declares no scanner (scanned_by=none). Findings can "
                "still be uploaded by hand, and nothing runs on its own."
            ),
        )

    return ConcourseClient(
        settings.concourse_url,
        team=settings.concourse_team,
        external_url=settings.concourse_external_url,
        ca_cert=settings.concourse_ca_cert,
    ).status_for(repo_full_name)


@router.get("/repos/{repo_id}/ci", response_model=CiPage)
async def repo_ci(request: Request, repo_id: str, principal: PrincipalDep) -> CiPage:
    """Links out to where this repository is built (spec 15 §4a).

    Deliberately a link rather than a mirror: Concourse's own UI is the
    authority on its state, and restating a build outcome here would create a
    second version of it to disagree with. What this adds is knowing *which*
    pipeline, from a page that is already about this repository.
    """
    repo_full_name = _resolve_repo(request, repo_id)

    with request.app.state.db.session() as session:
        row = session.execute(
            select(RepoOnboarding).where(RepoOnboarding.github_repo_full_name == repo_full_name)
        ).scalar_one_or_none()
        enabled = set(row.enabled_capabilities or []) if row else set()
        scanned_by = row.scanned_by if row else "concourse"
        installation_id = row.github_installation_id if row else None
        red_lanes = [
            RedGatingLaneOut(
                job=lane.job,
                status=lane.status,
                build=lane.build,
                red_since=lane.red_since.replace(tzinfo=UTC) if lane.red_since else None,
                first_bad_build=lane.first_bad_build,
                first_bad_sha=lane.first_bad_sha,
                last_green_sha=lane.last_green_sha,
                slack_channel=lane.slack_channel,
                slack_ts=lane.slack_ts,
            )
            for lane in session.execute(
                select(GatingLaneState)
                .where(
                    GatingLaneState.repo_full_name == repo_full_name,
                    GatingLaneState.state == "red",
                )
                .order_by(GatingLaneState.job)
            ).scalars()
        ]

        if row and row.scanned_by != "github_actions":
            # `enabled_capabilities` is the installer's ledger: capabilities
            # whose workflow-install PR merged. A Concourse-scanned repo never
            # merges one, so that ledger stays empty forever while scans
            # arrive anyway - this page showed every lane as not_enabled
            # while eleven were reporting (2026-08-15). For anything not
            # scanned by Actions, what may write IS what is enabled: the
            # capability grants.
            enabled |= set(
                session.execute(
                    select(CapabilityGrant.capability).where(
                        CapabilityGrant.repo_full_name == repo_full_name
                    )
                ).scalars()
            )

    # Dispatch on `scanned_by`, the same split `scan_now` and fix
    # verification already use (spec 32 §7). Everything below this line is
    # unchanged and unaware of which CI answered: `reconcile` and `coverage`
    # are about job names, statuses and timestamps.
    status = await _ci_status(request, repo_full_name, scanned_by, installation_id)

    # Which pipeline these job names belong to, because a name means something
    # only within one (B-59988). Taken from `scanned_by` rather than from
    # `status.pipeline`, which is `None` whenever the CI could not be read -
    # and a reconcile against the wrong scope would report every job of an
    # unreachable pipeline as `unknown`, inventing 26 findings out of an
    # outage. `status.jobs` is empty in that case, so the value is unused.
    pipeline = ACTIONS if scanned_by == "github_actions" else pipeline_name_for(repo_full_name)

    reported = reconcile(
        pipeline, status.jobs, _queries(request).last_successful_scan_at(repo_full_name)
    )

    # Why each failing job failed (TheHub #60913). Bounded and cached by
    # build in `ci_why`; never raises, so a CI that will not explain itself
    # costs this page a "reason unavailable" line and nothing else.
    # Beside it, how many of the job's last ten builds failed: a first red
    # build and a tenth in a row call for different responses.
    settings = request.app.state.settings
    source = "github" if scanned_by == "github_actions" else "concourse"
    github = (
        request.app.state.github_factory.for_installation(installation_id)
        if scanned_by == "github_actions" and installation_id is not None
        else None
    )
    why_by_job, record_by_job = await asyncio.gather(
        explain_failures(
            repo_full_name,
            status.jobs,
            source=source,
            cache=request.app.state.ci_why_cache,
            concourse=(
                ConcourseWhyReader(settings.concourse_url, ca_cert=settings.concourse_ca_cert)
                if settings.concourse_url
                else None
            ),
            github=github,
        ),
        recent_records(
            repo_full_name,
            status.jobs,
            source=source,
            cache=request.app.state.ci_record_cache,
            pipeline=status.pipeline,
            concourse=(
                ConcourseClient(
                    settings.concourse_url,
                    team=settings.concourse_team,
                    ca_cert=settings.concourse_ca_cert,
                )
                if settings.concourse_url
                else None
            ),
            github=github,
        ),
    )

    return CiPage(
        repo_full_name=repo_full_name,
        github_url=f"https://github.com/{repo_full_name}",
        github_actions_url=f"https://github.com/{repo_full_name}/actions",
        pipeline=status.pipeline,
        pipeline_url=status.url,
        jobs=[
            CiJobOut(
                name=job.name,
                status=job.status,
                build_name=job.build_name,
                build_url=job.build_url,
                finished_at=job.finished_at,
                why=(
                    CiFailureWhyOut.model_validate(dataclasses.asdict(why_by_job[job.name]))
                    if job.name in why_by_job
                    else None
                ),
                recent=(
                    CiRecentRecordOut.model_validate(
                        dataclasses.asdict(record_by_job[job.name])
                    )
                    if job.name in record_by_job
                    else None
                ),
            )
            for job in status.jobs
        ],
        failing=status.failing,
        stages=[
            StageCoverageOut(stage=c.stage, enabled=c.enabled, state=c.state, problem=c.problem)
            # Every job, not only the ones that produce scan runs: a gate
            # capability is checked for a lane rather than for a run (B-061).
            for c in coverage(enabled, reported, frozenset(job.name for job in status.jobs))
        ],
        reporting=[
            CiReportingOut(
                job=r.job,
                capability=r.capability,
                built_at=r.built_at,
                scanned_at=r.scanned_at,
                state=r.state,
            )
            for r in reported
        ],
        unavailable=status.unavailable,
        red_gating_lanes=red_lanes,
    )


@router.get("/repos/{repo_id}/sscs", response_model=SscsPage)
@off_the_loop
def repo_sscs(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> SscsPage:
    """Supply-chain evidence and trust-score history for one repo (spec 10 §9)."""
    repo_full_name = _resolve_repo(request, repo_id)
    evidence = _queries(request).sscs_evidence(repo_full_name, limit=limit)
    return SscsPage(
        repo_full_name=repo_full_name,
        evidence=[SscsEvidenceOut(**row) for row in evidence],
        latest=SscsEvidenceOut(**evidence[0]) if evidence else None,
    )


@router.get("/repos/{repo_id}/sscs/sbom")
@off_the_loop
def repo_sbom(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    evidence_id: Annotated[
        str | None,
        Query(
            description=(
                "Omit for the most recent build that captured one — the "
                "'what is in production right now' question, which used to "
                "require knowing an id nothing in the interface told you."
            ),
        ),
    ] = None,
) -> FileResponse:
    """The archived SBOM itself, not just its trust-score summary (spec 18 §8.2).

    Admin-only — `may_see_raw_output`, the same gate every other archived
    tool output already sits behind (spec 12 §5): an SBOM is raw output too,
    just one atlas produced rather than a scanner.

    **`evidence_id` is optional (B-037).** Pinning an SBOM to a build is
    correct — one without a build is a guess about what shipped — but that
    made the common question unanswerable without a lookup nobody knew to do.
    Omitting it resolves the newest build that captured one, which is a lookup
    of a real artifact rather than a floating document.
    """
    if not principal.may_see_raw_output:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Downloading an SBOM requires the 'admin' role; you have "
                f"'{principal.role.value}'."
            ),
        )

    repo_full_name = _resolve_repo(request, repo_id)
    if evidence_id is None:
        row = _queries(request).latest_sscs_evidence(repo_full_name)
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    "No build of this repository has captured an SBOM yet. "
                    "An SBOM is recorded against a release, so there is "
                    "nothing to serve until one has been built."
                ),
            )
    else:
        row = _queries(request).sscs_evidence_row(repo_full_name, evidence_id)
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No supply-chain evidence {evidence_id} for this repository.",
            )
    sbom_ref = row.get("sbom_ref")
    if not sbom_ref:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="This evidence row names no SBOM — one was never captured for it.",
        )

    settings = request.app.state.settings
    # Resolved and re-checked against the lake root before serving, even
    # though `sbom_ref` is this backend's own write, not client input — the
    # same belt-and-suspenders `_identifier`/`_safe_segment` apply elsewhere
    # to paths this platform builds itself (spec 18 §8.2).
    path = (settings.datalake_dir / str(sbom_ref)).resolve()
    lake_root = settings.datalake_dir.resolve()
    if lake_root not in path.parents:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="SBOM reference is invalid."
        )
    if not path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                "This evidence row named an SBOM, but the file has since been "
                "pruned by retention (spec 05 §7) — the row itself is not lost, "
                "only the archived bytes."
            ),
        )

    return FileResponse(path, filename=path.name, media_type="application/json")


class RegressionLinkRequest(BaseModel):
    """Pin a test to a finding (spec 31 §2)."""

    model_config = ConfigDict(extra="forbid")

    test_identifier: str = Field(
        min_length=1,
        max_length=500,
        description="A JUnit `classname.name`, as the runner reports it.",
    )
    capability: Literal["unit", "functional", "qa"] = Field(
        default="unit", description="Which lane runs it."
    )


class RegressionLinkResult(BaseModel):
    link_id: str
    finding_id: str
    test_identifier: str
    evidence: str


@router.post(
    "/findings/{finding_id}/regression-test", response_model=RegressionLinkResult
)
@off_the_loop(write=True)
def link_regression_test(
    request: Request,
    finding_id: str,
    body: RegressionLinkRequest,
    principal: PrincipalDep,
) -> RegressionLinkResult:
    """Record the test that would fail if this came back (spec 31 §2).

    Its own endpoint rather than a field on the disposition form, and the
    reason is a rule this platform already holds: `fixed` is not a disposition
    a person may set -- it is an observation the scanners and the reconciler
    own (`HUMAN_DISPOSITIONS`). Spec 31 §2 assumed somebody marks a finding
    fixed by hand and is offered the field there; nobody can, so the moment
    the spec described does not exist. What does exist is a person who has
    just written the test, and this is where they say so.

    Recorded as `asserted`. `demonstrated` is earned by watching the test fail
    against the vulnerable code and pass against the fixed code, never claimed
    through this route: the whole point of the distinction is that one is
    somebody's word and the other is evidence.
    """
    _require_writer(principal, "Linking a regression test")
    found = DashboardQueries(request.app.state.catalog).finding(finding_id)
    if found is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No finding {finding_id}."
        )

    try:
        identifier = regression.record(
            request.app.state.buffer,
            repo_full_name=str(found.get("repo_full_name") or ""),
            finding_id=finding_id,
            test_identifier=body.test_identifier,
            capability=body.capability,
            linked_by=principal.actor,
        )
    except regression.RegressionError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc

    return RegressionLinkResult(
        link_id=identifier,
        finding_id=finding_id,
        test_identifier=body.test_identifier.strip(),
        evidence=regression.ASSERTED,
    )


@router.get("/repos/{repo_id}/regression-coverage")
@off_the_loop
def regression_coverage(
    request: Request, repo_id: str, principal: PrincipalDep
) -> dict[str, Any]:
    """Which fixed vulnerabilities would we notice coming back? (spec 31 §3)

    The first number in this platform that measures a repository getting
    structurally safer rather than temporarily cleaner. Everything else counts
    what is open; this counts what was learned.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    return {
        "repo_full_name": repo_full_name,
        **regression.as_dict(
            regression.coverage(request.app.state.catalog, repo_full_name)
        ),
    }


class UnreadLanguageOut(BaseModel):
    """One language no analyser here reads, with its size."""

    language: str
    bytes: int


class AnalyserCoverageOut(BaseModel):
    """How much of the application source the SAST analysers read (B-051)."""

    available: bool = Field(
        description=(
            "Whether the share was measured. False when GitHub's language "
            "breakdown could not be read or reports no source; `reason` says "
            "which. Never read an unavailable share as fully read."
        )
    )
    reason: str = ""
    tools: list[str] = Field(
        default_factory=list,
        description="The analysers that have reported SAST here, or the configured one.",
    )
    source_bytes: int = 0
    share_read: float | None = Field(default=None, description="0.0 to 1.0, or null.")
    share_unread: float | None = Field(default=None, description="0.0 to 1.0, or null.")
    unread_languages: list[UnreadLanguageOut] = Field(
        default_factory=list, description="Up to five languages nothing reads, largest first."
    )


class CoverageUnknownOut(BaseModel):
    """A source the coverage route could not read, and why."""

    source: Literal["analysers", "regression"]
    detail: str


class RepoCoverageOut(BaseModel):
    """What the scanners cannot read in one repository (TheHub #60795)."""

    repo_id: str
    repo_full_name: str
    analysers: AnalyserCoverageOut | None
    regression: dict[str, Any] | None = Field(
        description="Regression coverage (spec 31 §3); null when it could not be read."
    )
    unknown: list[CoverageUnknownOut] = Field(
        default_factory=list,
        description="Sources that could not be read. An entry here means could not ask, not none.",
    )


@router.get("/repos/{repo_id}/coverage", response_model=RepoCoverageOut)
async def repo_coverage(
    request: Request, repo_id: str, principal: PrincipalDep
) -> RepoCoverageOut:
    """What the scanners cannot read in one repository (TheHub #60795, #318).

    Two halves: the share of application source no SAST analyser implements
    (B-051), and how many fixed findings have a test pinned (spec 31 §3). A
    half that could not be read is listed in `unknown` with the reason.

    Any authenticated principal may read it; it is never public. It is a map
    of what is not looked at, so it is not registered as a public endpoint and
    no anonymous probe asks for it.
    """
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
            detail=(
                f"No repo {repo_id!r}. This takes the onboarding id from "
                "/api/dashboard/portfolio, not an owner/repo name."
            ),
        )
    repo_full_name, installation_id = found
    unknown: list[CoverageUnknownOut] = []

    try:
        measured = await _repo_read_coverage(request, repo_full_name, installation_id)
    except Exception:  # noqa: BLE001
        # The analysers half degrades to "unknown"; it never takes the route with it.
        logger.warning("Could not measure read coverage for %s", scrub(repo_full_name))
        measured = read_coverage.measure(repo_full_name, None, ())
    if not measured.available:
        unknown.append(CoverageUnknownOut(source="analysers", detail=measured.reason))
    analysers = AnalyserCoverageOut.model_validate(read_coverage.as_dict(measured))

    pinned: dict[str, Any] | None
    try:
        pinned = regression.as_dict(
            regression.coverage(request.app.state.catalog, repo_full_name)
        )
    except Exception:  # noqa: BLE001
        logger.warning("Could not read regression coverage for %s", scrub(repo_full_name))
        pinned = None
        unknown.append(
            CoverageUnknownOut(
                source="regression", detail="Regression coverage could not be read from the lake."
            )
        )

    return RepoCoverageOut(
        repo_id=repo_id,
        repo_full_name=repo_full_name,
        analysers=analysers,
        regression=pinned,
        unknown=unknown,
    )


class AffectedRepoOut(BaseModel):
    """One repository's exposure to one package (spec 29 §2)."""

    repo_full_name: str
    repo_id: str = Field(
        default="",
        description=(
            "The onboarding id, for linking to the repository page — which "
            "accepts only this, never `owner/repo`. Empty where the exposure "
            "outlived the onboarding, in which case there is nothing to link "
            "to and the caller should render the name as plain text."
        ),
    )
    versions: list[str] = Field(
        default_factory=list,
        description=(
            "Every version present, not one. 'We have three copies and one is "
            "patched' is the actual state, and a single version would hide the "
            "two that are not."
        ),
    )
    ecosystem: str = ""
    matched_by: str = Field(
        default="name",
        description=(
            "`purl` is exact; `name` is a guess that is usually right. A "
            "package renamed upstream matches by name and not by purl, and a "
            "view that did not say which would present a guess as an identity."
        ),
    )
    commit_sha: str = ""
    observed_at: datetime | None = None
    open_findings: int = Field(
        default=0,
        description=(
            "Exposure and a finding are different facts: a repository can "
            "contain a vulnerable package with no finding, because its last "
            "scan predates the advisory."
        ),
    )
    highest_severity: str = ""
    fixed_version: str = ""
    recommendation: str = ""
    risk_score: int | None = None


class IncidentOut(BaseModel):
    """Are we affected by this? (spec 29 §2)"""

    query: str
    kind: str = Field(description="`cve`, `purl`, or `package`.")
    in_kev: bool | None = Field(
        default=None,
        description=(
            "Null means the CVE has not been checked against KEV, which is "
            "not the same as not being listed."
        ),
    )
    epss_score: float | None = None
    affected: list[AffectedRepoOut] = Field(default_factory=list)
    clear: list[str] = Field(
        default_factory=list,
        description="Repositories with an SBOM and no match — genuinely checked.",
    )
    not_checked: list[str] = Field(
        default_factory=list,
        description=(
            "Repositories with no SBOM in the lake. **Never a clean result.** "
            "Folding these in with `clear` would convert an absence of data "
            "into a statement of safety, which is the worst thing this view "
            "could do and the thing it would do by default."
        ),
    )
    note: str = ""


class CisGapOut(BaseModel):
    """A CIS recommendation this read does not reach, and why."""

    recommendation: str
    needs: str


class ControlStateOut(BaseModel):
    """One change-governance control (spec 30 §2)."""

    key: str
    state: str = Field(
        description=(
            "`on`, `partial`, `off`, or `unknown`. Four rather than two: a "
            "single required approval is genuinely better than none and "
            "genuinely is not two, and `unknown` is a control the platform "
            "could not read — a permissions gap, never a red cross."
        )
    )
    detail: str = ""
    value: float | None = None
    prevents: list[str] = Field(
        default_factory=list,
        description=(
            "The insider-risk signals this control would have prevented. The link is "
            "the point of the panel: it turns a log of oddities into a "
            "diagnosis with a remedy the team can action themselves."
        ),
    )
    cis_supply_chain: list[str] = Field(
        default_factory=list,
        description=(
            "CIS Software Supply Chain Security Benchmark v1.0 §1.1 "
            "recommendations this control speaks to. A cross-reference on the "
            "same footing as an SSDF practice's `nist_800_53` families, and "
            "not a claim: whether a setting as configured satisfies a "
            "recommendation is an assessor's judgement. Deliberately not "
            "totalled into a benchmark score — fourteen settings reach "
            "fourteen of nineteen recommendations, and a percentage built "
            "from that would "
            "be a number nobody can check."
        ),
    )


class ControlDriftOut(BaseModel):
    """One control changing state, recorded when it happened."""

    control_key: str
    from_state: str
    to_state: str
    observed_at: datetime
    #: True when a control that was on came off. The one transition worth
    #: waking somebody for, and the reason this is a field rather than left to
    #: the reader to work out from two state strings.
    regression: bool


class GovernanceOut(BaseModel):
    """A repository's change-governance posture (spec 30)."""

    repo_full_name: str
    read_at: datetime | None = None
    readable: bool = True
    unreadable_reason: str = ""
    source: str = Field(
        default="none",
        description=(
            "`branch_protection`, `ruleset`, `both`, or `none`. A repository "
            "governed entirely by rulesets would read as unprotected if only "
            "the older model were consulted."
        ),
    )
    governance_score: int | None = Field(
        default=None,
        description=(
            "Null where too little could be read to say. Scored over the "
            "controls that *were* read, so an unreadable repository has no "
            "score rather than a bad one."
        ),
    )
    controls: list[ControlStateOut] = Field(default_factory=list)
    cis_not_covered: list[CisGapOut] = Field(
        default_factory=list,
        description=(
            "The §1.1 recommendations this read cannot answer, and what each "
            "would need. Carried rather than left to be inferred: an audit "
            "that lists only what it checked reads as a clean bill of health "
            "for everything it skipped, which is the same failure as a silent "
            "lane looking like a clean one."
        ),
    )
    drift: list[ControlDriftOut] = Field(
        default_factory=list,
        description=(
            "Controls that changed state since the platform last looked, newest "
            "first. Transitions that cross `unknown` in either direction are "
            "not here: a read that failed is not a control that was removed, "
            "and a read that recovered is not a control being switched on — a "
            "revoked permission and a security regression must never look the "
            "same (#264)."
        ),
    )
    merges: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Counts by repository over the window, never by author "
            "(spec 06 §9). Each is a statement about a control whose remedy "
            "is a settings change."
        ),
    )
    note: str = ""


@router.get("/repos/{repo_id}/governance", response_model=GovernanceOut)
async def repo_governance(
    request: Request, repo_id: str, principal: PrincipalDep
) -> GovernanceOut:
    """The controls that would catch a bad change (spec 30 §1, §2, §3).

    Read live rather than from a stored snapshot. Branch protection is
    configuration a person can change in the GitHub UI in ten seconds, and a
    panel that told somebody their repository still required two reviews after
    they had turned that off would be worse than no panel. The cost is one API
    call per view, which is the right trade for a read this small.

    Never raises on GitHub. An App without `administration: read` reports every
    control as unknown and names the permission — a permissions gap is not a
    security failure and is not scored as one.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    with request.app.state.db.session() as session:
        row = (
            session.query(RepoOnboarding)
            .filter(RepoOnboarding.github_repo_full_name == repo_full_name)
            .one_or_none()
        )
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{repo_full_name} is not onboarded.",
            )
        installation_id = row.github_installation_id
        default_branch = row.default_branch

    github = request.app.state.github_factory.for_installation(installation_id)
    posture = await governance.read(
        github,
        repo_full_name,
        default_branch,
        source_paths=_source_paths(request, repo_full_name),
    )
    # Stored on the way past, so Oracle can score it without an HTTP call of
    # its own (spec 30 §4). Only when the read succeeded: overwriting a good
    # reading with an unreadable one would let a permissions blip erase a
    # posture the platform had correctly established.
    drift: list[ControlDriftOut] = []
    if posture.readable:
        with request.app.state.db.session() as session:
            governance.remember(session, posture)
            session.commit()
            # Read after the write so a change this render just noticed is in
            # the list. The sweep is what makes detection continuous; this only
            # keeps the panel from being a render behind its own history.
            drift = [
                ControlDriftOut(
                    control_key=row.control_key,
                    from_state=row.from_state,
                    to_state=row.to_state,
                    observed_at=row.observed_at,
                    regression=row.from_state == "on" and row.to_state != "unknown",
                )
                for row in governance.recent_drift(session, repo_full_name, limit=20)
            ]

    body = governance.as_dict(posture)
    body["drift"] = drift
    body["merges"] = governance.merge_counts(request.app.state.catalog, repo_full_name)
    return GovernanceOut.model_validate(body)


def _source_paths(request: Request, repo_full_name: str) -> list[str]:
    """Distinct file paths this repository has findings on.

    A proxy for "source paths", and the honest one available: the platform does
    not hold a file listing, and fetching a git tree per panel render would be
    a second API call to answer a question this already answers approximately.
    Stated wherever the coverage number is shown, because a coverage figure
    computed over the files scanners happen to have touched is not the same as
    one computed over the repository.
    """
    catalog = request.app.state.catalog
    if not catalog.all_files("findings"):
        return []
    rows = catalog.query(
        """
        SELECT DISTINCT file_path FROM findings
        WHERE asset_id = ? AND file_path IS NOT NULL AND trim(file_path) <> ''
        LIMIT 2000
        """,
        [repo_full_name],
    )
    return [str(r[0]) for r in rows]


@router.get("/incident", response_model=IncidentOut)
@off_the_loop
def incident_lookup(
    request: Request,
    principal: PrincipalDep,
    q: Annotated[str, Query(min_length=1, max_length=300)],
) -> IncidentOut:
    """Are we affected by this? (spec 29 §2)

    A CVE, a package name, or a purl, answered across every onboarded
    repository. Nothing here is new information — the inventory, the findings,
    the risk verdicts and the KEV/EPSS matches are all already held. The only
    new thing is that they arrive together, joined by package name and ordered
    worst-first, which is the difference between answering this in ten seconds
    and answering it in twenty minutes across five tabs.

    A read, deliberately. The batch actions spec 29 §2.1 describes go through
    the existing story and auto-remediation paths and are triggered per repository by
    a person: the platform does not open forty pull requests because KEV
    published overnight.
    """
    with request.app.state.db.session() as session:
        view = incident.look_up(request.app.state.catalog, session, q)
    return IncidentOut.model_validate(incident.as_dict(view))


class JumpResultOut(BaseModel):
    """One place the jump box can go (TheHub #60976)."""

    kind: Literal["repo", "finding", "cve", "page"]
    title: str
    subtitle: str
    #: A dashboard path, never an absolute URL.
    href: str


class JumpSearchOut(BaseModel):
    query: str
    #: The limit served, after the cap.
    limit: int
    results: list[JumpResultOut]


@router.get("/search", response_model=JumpSearchOut)
@off_the_loop
def jump_search_route(
    request: Request,
    principal: PrincipalDep,
    q: Annotated[str, Query(max_length=jump_search.MAX_QUERY)],
    limit: Annotated[int, Query(ge=1)] = jump_search.DEFAULT_LIMIT,
) -> JumpSearchOut:
    """The Ctrl+K jump box: a repo, finding, CVE or page by typing (TheHub #60976).

    Repositories by name, findings by id prefix, an exact CVE id as one result
    per affected repository, and the dashboard's own pages. Fewer than two
    characters is a 400; `limit` is capped at 50. The text reaches the lake
    only as a bound parameter.
    """
    try:
        text = jump_search.clean(q)
    except jump_search.QueryError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    served = jump_search.clamp(limit)
    with request.app.state.db.session() as session:
        results = jump_search.search(request.app.state.catalog, session, text, served)
    return JumpSearchOut(
        query=text,
        limit=served,
        results=[JumpResultOut(**row) for row in jump_search.as_dicts(results)],
    )


class BriefingActionOut(BaseModel):
    label: str
    method: str
    path: str
    effect: str


class UnreadCodeOut(BaseModel):
    """Source no configured analyser implements (B-051)."""

    repo_full_name: str
    tool: str
    share_unread: float
    #: (language, bytes), largest first.
    unread: list[tuple[str, int]]
    #: The onboarding id the action's path is built from; empty when the
    #: repository has no onboarding row (#60805).
    repo_id: str = ""
    #: Why there is no action, empty when there is one.
    path_refusal: str = ""
    action: BriefingActionOut | None = None


class StaleLaneOut(BaseModel):
    """A lane that is reporting and not covering (B-046)."""

    repo_full_name: str
    capability: str
    #: "same_commit" or "wrong_branch". Both mean the lane is not watching
    #: what it is supposed to watch, and they need different fixes.
    reason: str
    commit_sha: str
    branch: str
    default_branch: str
    since: datetime | None
    runs: int
    open_findings: int
    #: The onboarding id the action's path is built from; empty when the
    #: repository has no onboarding row (#60805).
    repo_id: str = ""
    #: Why there is no action, empty when there is one.
    path_refusal: str = ""
    action: BriefingActionOut | None = None


class StalledLaneOut(BaseModel):
    repo_full_name: str
    capability: str
    #: "failing", "silent" or "blocked". All three freeze findings and they
    #: need different fixes, so the UI must not render them the same.
    reason: str
    #: The upstream capability holding a blocked lane; empty otherwise. For a
    #: GitHub `workflow_run` lane, the upstream workflow's name (#504).
    blocked_by: str = ""
    #: "lane" (a Concourse `passed:` capability), "workflow" (a GitHub
    #: workflow this lane runs after), or empty when not blocked (#504).
    blocked_by_kind: str = ""
    #: A workflow upstream's state: failed, errored, aborted, skipped,
    #: not_run or disabled. Empty otherwise.
    blocked_state: str = ""
    #: The workflow upstream's latest run, where its repair starts.
    blocked_upstream_url: str = ""
    consecutive_failures: int
    streak_capped: bool
    last_success: datetime | None
    detail: str
    open_findings: int
    days_since_run: float
    usual_gap_days: float
    #: The lane's most recent run, for `/scan-runs/{id}`; empty if unknown.
    last_scan_run_id: str = ""
    #: Why no dispatch is offered, empty when one is (#278). A UI renders the
    #: action below as a button; where this is set, that action is a read and
    #: this is the sentence to show instead of pretending otherwise.
    dispatch_refusal: str = ""
    #: The repository's onboarding id, which the action's path is built from;
    #: empty when it has no onboarding row (#60739).
    repo_id: str = ""
    #: The CI jobs held back behind this lane until it is green, by name
    #: (#330). Empty means nothing is gated on it -- the only case in which
    #: "nothing is stuck behind it" is true of a lane holding no findings.
    held_behind: list[str] = Field(default_factory=list)
    #: None when there is no route to name: the repository has no onboarding
    #: row, and `dispatch_refusal` says so.
    action: BriefingActionOut | None = None


class AwaitingClosureOut(BaseModel):
    repo_full_name: str
    capability: str
    findings: int
    #: 0 means the next `reconcile_absences` sweep closes them.
    scans_needed: int


class RuleGuidanceOut(BaseModel):
    capability: str
    rule_id: str
    title: str
    count: int
    fix: str
    #: "scanner" when the tool said it, "standing" when this repository did.
    #: Shown, because they do not deserve equal trust.
    source: str
    #: config | upgrade | judgement | rotate | no_fix
    effort: str


class CapabilityGuidanceOut(BaseModel):
    capability: str
    count: int
    actionable: int
    unactionable: int
    rules: list[RuleGuidanceOut]


class FixGroupOut(BaseModel):
    fix_id: str
    action: str
    capability: str
    findings: int
    #: More than one means this change closes several distinct scanner rules,
    #: which is the whole reason the type exists.
    rules: list[str]
    repos: list[str]
    effort: str
    #: Ordered. The last is always closure — a change nobody scans again
    #: closes nothing (D-098).
    steps: list[str]


class BriefingClassOut(BaseModel):
    capability: str
    open_findings: int
    route: str
    concentrated_in: list[tuple[str, int]]
    #: Null where no single request acts on the group. Render the absence
    #: rather than a disabled button (D-098).
    action: BriefingActionOut | None
    #: Open findings an open dependency-bot pull request would close (TheHub
    #: #60915): the fix is waiting for review.
    fix_waiting_for_review: int = 0
    #: Those pull requests, as `owner/repo#number`.
    waiting_pull_requests: list[str] = Field(default_factory=list)


class CiLaneOut(BaseModel):
    """A paused or failing CI job (#401, #306): `briefing.PausedLane` and
    `briefing.FailingLane`, which share a shape."""

    pipeline: str
    job: str
    last_status: str | None = None
    last_finished_at: datetime | None = None
    build_url: str | None = None


class BlockedLaneOut(CiLaneOut):
    """A job held back by a red or paused upstream (TheHub#349)."""

    blocked_by: str
    root: str
    root_state: str
    since: datetime | None = None
    #: Set for a GitHub `workflow_run` lane, whose pipeline is
    #: `github-actions` in every repository (#504). Empty for Concourse.
    repo_full_name: str = ""


class TokenDeliveryOut(BaseModel):
    """An ingestion token the rotation sweep deferred to a person (#263).

    `dependabot_unsynced` (TheHub #60855) is the token delivered to Actions
    secrets and refused by the repository's Dependabot secrets; `reason` says
    why, and the remedy is a permission on the App rather than a rotation.
    """

    repo_full_name: str
    #: "due" | "unverified" | "dependabot_unsynced"
    state: str
    issued_at: datetime
    rotate_after: datetime
    scanned_by: str = ""
    #: Why the Dependabot copy is missing; empty for the other states.
    reason: str = ""
    #: When that reason was first recorded (the as-of); None for the other states.
    recorded_at: datetime | None = None


class UnhealthyJobOut(BaseModel):
    """A scheduled job that is failing, late or has never run (#409):
    `platform_health.JobHealth`. Its own model rather than `JobHealthOut`,
    which is declared after the briefing's route."""

    name: str
    status: str
    detail: str
    last_succeeded_at: datetime | None = None
    consecutive_failures: int = 0


class BriefingUnknownOut(BaseModel):
    source: str
    detail: str


class UndeployedFixOut(BaseModel):
    """A finding whose fix is merged and not running (#452)."""

    finding_id: str
    rule_id: str
    severity: str
    title: str
    #: The finding's status in the lake: `open` (a merged fix not yet
    #: verified) or `fixed` (closed by scans of the branch).
    status: str
    #: fix_merged -- its Patchwork fix's merge commit is undeployed.
    #: last_seen_in_range -- the last scan that saw it was of the running
    #: revision or later, so whatever removed it is not running.
    basis: str
    commit: str = ""


class ProductionLagOut(BaseModel):
    """`PRODUCTION IS BEHIND` (#452): one repository with a deployment probe."""

    repo_full_name: str
    #: behind | at_head | diverged | unknown. Unknown is never "current".
    status: str
    branch: str = ""
    deployed_revision: str | None = None
    head_revision: str | None = None
    #: Commits on the branch production does not run (GitHub compare
    #: `ahead_by`). Null when unknown.
    behind_by: int | None = None
    #: Commits production runs that the branch does not contain.
    not_on_branch: int | None = None
    deployed_committed_at: datetime | None = None
    oldest_undeployed_at: datetime | None = None
    #: When the deployment-probe job asked GitHub; this is a cached answer.
    checked_at: datetime | None = None
    commits_truncated: bool = False
    #: Why `unknown`, in a sentence that names what to configure.
    detail: str = ""
    undeployed_fixes: list[UndeployedFixOut] = Field(default_factory=list)
    #: Closed on the branch since the running revision was committed and not
    #: tied to the undeployed range: their fix may or may not be running.
    closed_since_unmatched: int = 0


class BriefingOut(BaseModel):
    generated_at: datetime
    total_open: int
    #: Open findings that cannot close until a lane is repaired. This is the
    #: number the page exists for: on 2026-09-01 it was 431 of 475.
    blocked_findings: int
    #: Already fixed and absent from the newest successful scan. Needs no work
    #: — closure is arithmetic from here. Separating this from the open count
    #: is what stops a backlog looking larger than the work in it.
    closing_soon: int
    #: The part of `closing_soon` that `total_open` also counts. This is the
    #: only one a caller may subtract from `total_open`: that total is
    #: `status = 'open'` alone, while `closing_soon` has included
    #: `accepted_risk` since #437, so subtracting all of it removes findings
    #: the total never contained (#439).
    closing_soon_open: int
    auto_fixable: int
    stalled: list[StalledLaneOut]
    #: Lanes that ARE producing successful scans, of a tree that is not
    #: moving (B-046). Separate from `stalled` because the sentence, the
    #: number and the fix are all different: these are green everywhere else.
    stale: list[StaleLaneOut] = Field(default_factory=list)
    #: Repositories whose analyser cannot read part of them (B-051). Green in
    #: every other view, which is why it needs its own.
    unread: list[UnreadCodeOut] = Field(default_factory=list)
    classes: list[BriefingClassOut]
    awaiting: list[AwaitingClosureOut]
    #: What each scanner said to do, grouped by rule (B-026).
    guidance: list[CapabilityGuidanceOut]
    #: The same work grouped by the *change* rather than the rule (B-028).
    fixes: list[FixGroupOut]
    # The inputs from outside the lake (`briefing_sources.gather`), the same
    # ones `mykronos briefing` prints (#60808). An empty list means the source
    # was read and nothing is wrong; one that could not be read is named in
    # `unknown` instead, never shown as an empty list.
    toxic: list[dict[str, Any]] = Field(default_factory=list)
    toxic_coverage: dict[str, Any] | None = None
    exposure: list[dict[str, Any]] = Field(default_factory=list)
    paused: list[CiLaneOut] = Field(default_factory=list)
    failing: list[CiLaneOut] = Field(default_factory=list)
    blocked: list[BlockedLaneOut] = Field(default_factory=list)
    unhealthy_jobs: list[UnhealthyJobOut] = Field(default_factory=list)
    tokens: list[TokenDeliveryOut] = Field(default_factory=list)
    #: How far each probed deployment is behind its branch (#452). Empty
    #: means no repository has a probe; an unreadable record is in `unknown`.
    production_lag: list[ProductionLagOut] = Field(default_factory=list)
    unknown: list[BriefingUnknownOut] = Field(default_factory=list)
    #: What auto-triage closed by itself in the last 24 hours (TheHub #60888),
    #: scoped to the repository when one is asked for.
    auto_triage: AutoTriageDigestOut | None = None


@router.get("/briefing", response_model=BriefingOut)
async def post_deployment_briefing(
    request: Request,
    principal: PrincipalDep,
    repo_id: Annotated[
        str | None,
        Query(
            description=(
                "Narrow every section to one repository. Omit for the estate. "
                "The reasoning is identical either way — lanes that cannot "
                "close first, then cheapest work — applied to a different "
                "denominator."
            ),
        ),
    ] = None,
) -> BriefingOut:
    """What to do next about the open backlog (D-098).

    The same view `mykronos briefing` prints after every deploy, for the
    surfaces that want it rendered rather than in a terminal.

    Its first section is the one that earns it. A finding closes only after
    two consecutive *successful* scans observe its absence (spec 05 §5), so a
    lane that is failing — or that quietly stopped running — freezes its
    findings open however thoroughly the defect was fixed. Nothing else in the
    platform joins "this lane is broken" to "so these findings cannot close":
    the portfolio ranks repositories, the worklist ranks findings, the CI view
    shows job status, and all three were correct while 91% of the backlog sat
    unable to move.

    A read. The actions it names are existing routes, and a person triggers
    them.
    """
    asset_id = _resolve_repo(request, repo_id) if repo_id else None
    languages, sast_tools = await _languages(request)
    state = request.app.state
    operational = await asyncio.to_thread(
        briefing_sources.gather,
        state.settings,
        state.db,
        state.catalog,
        state.github_factory,
        state.templates,
    )
    report = briefing.build(
        request.app.state.catalog,
        asset_id=asset_id,
        default_branches=_default_branches(request),
        paused_jobs=operational.paused_jobs,
        failing_jobs=operational.failing_jobs,
        blocked_jobs=operational.blocked_jobs,
        workflow_blocked_jobs=operational.workflow_blocked_jobs,
        unhealthy_jobs=operational.unhealthy_jobs,
        tokens=operational.tokens,
        toxic_combinations=operational.toxic_combinations,
        toxic_coverage=operational.toxic_coverage,
        exposure=operational.exposure,
        production_lag=operational.production_lag,
        dependency_prs=operational.dependency_prs,
        languages=languages,
        sast_tools=sast_tools,
        scanned_by=_scanned_by(request),
        concourse_token=bool(request.app.state.settings.concourse_api_token),
        repo_ids=briefing_sources.repo_ids(request.app.state.db),
    )
    return BriefingOut(
        generated_at=report.generated_at,
        total_open=report.total_open,
        blocked_findings=report.blocked_findings,
        closing_soon=report.closing_soon,
        closing_soon_open=report.closing_soon_open,
        auto_fixable=report.auto_fixable,
        stalled=[
            StalledLaneOut.model_validate(dataclasses.asdict(lane)) for lane in report.stalled
        ],
        stale=[StaleLaneOut.model_validate(dataclasses.asdict(lane)) for lane in report.stale],
        unread=[
            UnreadCodeOut.model_validate(dataclasses.asdict(row)) for row in report.unread
        ],
        classes=[
            BriefingClassOut.model_validate(dataclasses.asdict(entry))
            for entry in report.classes
        ],
        awaiting=[
            AwaitingClosureOut.model_validate(dataclasses.asdict(a)) for a in report.awaiting
        ],
        guidance=[
            CapabilityGuidanceOut(
                capability=g.capability,
                count=g.count,
                # Properties, so `asdict` would drop them silently — the same
                # trap `StalledLane.action` fell into.
                actionable=g.actionable,
                unactionable=g.unactionable,
                rules=[RuleGuidanceOut.model_validate(dataclasses.asdict(r)) for r in g.rules],
            )
            # Scoped like every other section (#60820). Unscoped, a repository's
            # Remediate today tab listed the whole estate's fixes under its name.
            for g in guidance.by_rule(request.app.state.catalog, asset_id=asset_id)
        ],
        fixes=[
            FixGroupOut(
                fix_id=f.fix_id,
                action=f.action,
                capability=f.capability,
                findings=f.findings,
                rules=f.rules,
                repos=f.repos,
                effort=f.effort,
                steps=f.steps,
            )
            for f in guidance.fix_groups(request.app.state.catalog, asset_id=asset_id)
        ],
        toxic=report.toxic,
        toxic_coverage=report.toxic_coverage,
        exposure=report.exposure,
        paused=[CiLaneOut.model_validate(dataclasses.asdict(j)) for j in report.paused],
        failing=[CiLaneOut.model_validate(dataclasses.asdict(j)) for j in report.failing],
        blocked=[BlockedLaneOut.model_validate(dataclasses.asdict(j)) for j in report.blocked],
        unhealthy_jobs=[
            UnhealthyJobOut.model_validate(dataclasses.asdict(j)) for j in report.unhealthy_jobs
        ],
        tokens=[TokenDeliveryOut.model_validate(dataclasses.asdict(t)) for t in report.tokens],
        production_lag=[
            ProductionLagOut.model_validate(dataclasses.asdict(lag))
            for lag in report.production_lag
        ],
        unknown=[
            BriefingUnknownOut(source=source, detail=detail)
            for source, detail in report.unknown_sources()
        ],
        auto_triage=auto_triage_digest_out(request, hours=24, repo=asset_id),
    )


def auto_triage_digest_out(
    request: Request, *, hours: int, repo: str | None
) -> AutoTriageDigestOut:
    """The auto-triage digest (TheHub #60888), optionally for one repository."""
    from mykronos import auto_triage

    with request.app.state.db.session() as session:
        report = auto_triage.digest(session, hours=hours)
        actions = [
            a for a in report["actions"] if repo is None or a.repo_full_name == repo
        ]
        by_rule: dict[str, int] = {}
        for action in actions:
            by_rule[action.rule] = by_rule.get(action.rule, 0) + 1
        return AutoTriageDigestOut(
            since=report["since"],
            hours=hours,
            total=len(actions),
            undone=sum(1 for a in actions if a.undone_at is not None),
            by_rule=by_rule,
            actions=[AutoTriageActionOut.model_validate(a) for a in actions],
        )


class VulnerablePackageOut(BaseModel):
    package_name: str
    ecosystem: str
    installed_version: str
    advisories: int
    worst_severity: str
    #: Empty when no patched version has been published.
    fixed_version: str
    fixable: bool
    #: Null where the SBOM did not distinguish direct from transitive. Not
    #: false — those are different facts and the second is a claim this
    #: platform cannot make.
    direct: bool | None
    kev_count: int
    cves: list[str]


class SupplyChainPackagesOut(BaseModel):
    total: int
    advisories: int
    fixable: int
    kev_packages: int
    #: Advisories with nothing to upgrade to. The number that decides whether
    #: this is an afternoon of version bumps or a dispositioning pass, and the
    #: one the old severity counts hid entirely.
    unfixable_advisories: int
    packages: list[VulnerablePackageOut]


@router.get("/repos/{repo_id}/sscs/packages", response_model=SupplyChainPackagesOut)
@off_the_loop
def repo_vulnerable_packages(
    request: Request, repo_id: str, principal: PrincipalDep
) -> SupplyChainPackagesOut:
    """Which packages are vulnerable, and which you can act on (B-027).

    The Supply chain tab reported a trust score and advisory counts and never
    named a package. "You have 234 container advisories" is a fact nobody can
    act on; "setuptools has 2 and both are fixed in 78.1.1, libc6 has 18 and
    none of them have a published fix" is two different decisions.

    KEV is read from the operational store and passed in, so the lake query
    itself stays a pure read.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    catalog = request.app.state.catalog

    with request.app.state.db.session() as session:
        rows = catalog.query(
            """
            SELECT rule_id, title FROM findings
            WHERE status = 'open' AND asset_id = ?
              AND capability IN ('atlas', 'containers')
            """,
            [repo_full_name],
        ) if catalog.all_files("findings") else []
        kev = DashboardQueries._kev_cve_ids(
            session, [{"rule_id": r[0], "title": r[1]} for r in rows]
        )

    analysis = supply_chain.vulnerable_packages(catalog, repo_full_name, kev_cves=kev)
    return SupplyChainPackagesOut(
        total=analysis.total,
        advisories=analysis.advisories,
        fixable=analysis.fixable,
        kev_packages=analysis.kev_packages,
        unfixable_advisories=analysis.unfixable_advisories,
        packages=[
            VulnerablePackageOut(
                package_name=p.package_name,
                ecosystem=p.ecosystem,
                installed_version=p.installed_version,
                advisories=p.advisories,
                worst_severity=p.worst_severity,
                fixed_version=p.fixed_version,
                fixable=p.fixable,
                direct=p.direct,
                kev_count=p.kev_count,
                cves=p.cves,
            )
            for p in analysis.packages
        ],
    )


@router.get("/repos/{repo_id}/threat-model", response_model=ThreatModelOut)
@off_the_loop
def repo_threat_model(
    request: Request, repo_id: str, principal: PrincipalDep
) -> ThreatModelOut:
    """A STRIDE-categorized attack-surface inventory for one repo (spec 18 §6).

    Composed from `open_findings`' own building blocks — `_finding_rows` and
    `_group_findings` — not a second grouping implementation reading the same
    table differently.

    Now also carries what *stops* the things it lists (spec 28 §3, §4). A
    threat model is made of four things and this had one; the declared
    controls are read here rather than fetched separately because a category's
    state is a fact about its findings and its controls together, and two
    calls could disagree about it.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    with request.app.state.db.session() as session:
        declared = controls.for_repo(session, repo_full_name)
        page = _queries(request).threat_model(
            repo_full_name,
            controls=declared,
            surfaces=surface_rows(session, repo_full_name),
        )
    return ThreatModelOut.model_validate(page)


class SelectorsModel(BaseModel):
    """Where a surface is, so a finding can be placed in it (TheHub #60825).

    Each list is one way a capability locates its findings; see
    `surface_match` for which capability reads which.
    """

    model_config = ConfigDict(extra="forbid")

    paths: list[str] = Field(
        default_factory=list,
        description="Repository path globs (`backend/**`), for SAST, secrets, IaC and SCA.",
    )
    images: list[str] = Field(
        default_factory=list,
        description="Image repositories (`toddgbenson/mykronos-backend`), for containers.",
    )
    addresses: list[str] = Field(
        default_factory=list,
        description="`host:port` (`192.0.2.5:5433`, `*:22`), for network and DAST.",
    )
    hostnames: list[str] = Field(
        default_factory=list,
        description="DNS names (`app.example.net`, `*.example.net`), for DAST and network.",
    )


class SurfaceContradictionOut(BaseModel):
    """A fresh observation saying this surface's exposure claim is wrong
    (`surfaces.CONTRADICTED_BY`, TheHub #60826)."""

    #: `network` | `published_ingress` - the CONTRADICTED_BY source.
    source: str
    assertion: str
    subject: str
    vantage: str
    tool: str
    collector: str
    collected_at: datetime
    detail: str


class SurfaceOut(BaseModel):
    id: str
    kind: str
    name: str
    description: str
    exposure: str
    sensitivity: str
    evidence_ref: str
    declared_by: str
    declared_at: datetime
    selectors: SelectorsModel = Field(default_factory=SelectorsModel)
    cr: Literal["H", "M", "L"] | None = Field(
        default=None, description="Confidentiality Requirement override (assets only)."
    )
    ir: Literal["H", "M", "L"] | None = Field(
        default=None, description="Integrity Requirement override (assets only)."
    )
    ar: Literal["H", "M", "L"] | None = Field(
        default=None, description="Availability Requirement override (assets only)."
    )
    declared_via: Literal["api", "manifest"] = Field(
        default="api",
        description=(
            "`manifest` when `.sdlc/threat-model.yaml` declared it. Such a "
            "surface is read-only here: it changes by pull request."
        ),
    )
    read_only: bool = False
    manifest_key: str | None = None
    #: Observed facts contradicting `exposure`. Shown beside the claim, never
    #: resolved into it: the declaration stays what the person said.
    contradicted_by: list[SurfaceContradictionOut] = Field(default_factory=list)


class SurfacesOut(BaseModel):
    assets: list[SurfaceOut]
    entry_points: list[SurfaceOut]
    trust_boundaries: list[SurfaceOut]
    total: int
    internet_facing: int
    #: Declared rows still carrying an unanswered question. The number that
    #: says how much of this is a model rather than an inventory.
    unknowns: int
    #: All three parts present. Entry points without assets describe how
    #: somebody gets in and never what they reach.
    complete: bool


class SurfaceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(max_length=32, description="asset | entry_point | trust_boundary")
    name: str = Field(max_length=255)
    description: str = Field(default="", max_length=2_000)
    exposure: str = Field(
        default="unknown",
        max_length=32,
        description=(
            "internet | internal | local | unknown. `unknown` is the default "
            "and a real answer — guessing `internal` would understate risk by "
            "default, which is the wrong direction to be wrong in."
        ),
    )
    sensitivity: str = Field(
        default="unknown",
        max_length=32,
        description=(
            "pii | financial | credentials | source | public | unknown. Only "
            "meaningful for an asset; ignored for the other kinds rather than "
            "stored as a guess."
        ),
    )
    evidence_ref: str = Field(default="", max_length=512)
    selectors: SelectorsModel | None = Field(
        default=None,
        description=(
            "Where this surface is (TheHub #60825). Omitted or empty matches no "
            "finding, which is the honest default for a surface nobody located."
        ),
    )
    cr: Literal["H", "M", "L"] | None = Field(
        default=None,
        description=(
            "Confidentiality Requirement override, assets only. Omitted, the "
            "environmental resolver derives one from sensitivity."
        ),
    )
    ir: Literal["H", "M", "L"] | None = Field(
        default=None, description="Integrity Requirement override, assets only."
    )
    ar: Literal["H", "M", "L"] | None = Field(
        default=None, description="Availability Requirement override, assets only."
    )


def _surface_out(
    surface: Any, contradicted: list[control_observations.Contradiction] | None = None
) -> SurfaceOut:
    via = surfaces.declared_via(surface)
    return SurfaceOut(
        contradicted_by=[
            SurfaceContradictionOut(
                source=c.source,
                assertion=c.assertion,
                subject=c.subject,
                vantage=c.vantage,
                tool=c.tool,
                collector=c.collector,
                collected_at=c.collected_at,
                detail=c.detail,
            )
            for c in contradicted or []
        ],
        id=surface.id,
        kind=surface.kind,
        name=surface.name,
        description=surface.description,
        exposure=surface.exposure,
        sensitivity=surface.sensitivity,
        evidence_ref=surface.evidence_ref,
        declared_by=surface.declared_by,
        declared_at=surface.declared_at,
        selectors=SelectorsModel.model_validate(
            {k: list(v) for k, v in (surface.selectors or {}).items()}
        ),
        cr=surface.cr,
        ir=surface.ir,
        ar=surface.ar,
        declared_via=via,
        read_only=via == "manifest",
        manifest_key=surface.manifest_key,
    )


def _declared_in_manifest(exc: Exception) -> HTTPException:
    """409, not 403: the caller may write, and this row is simply owned by
    the file. The message says where to change it."""
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))


class RepoGuidanceOut(BaseModel):
    """What the scanners recommend for one repository, two ways.

    `fixes` is the actionable half — grouped by the change, so one entry can
    close several rules — and `by_rule` is the detail behind it.
    """

    fixes: list[FixGroupOut]
    by_rule: list[CapabilityGuidanceOut]
    #: Findings covered by a fix group whose effort is `config` or `upgrade` —
    #: the ones a person can act on today without a judgement call.
    actionable_findings: int


@router.get("/repos/{repo_id}/guidance", response_model=RepoGuidanceOut)
@off_the_loop
def repo_guidance(
    request: Request, repo_id: str, principal: PrincipalDep
) -> RepoGuidanceOut:
    """The scanners' own remediation for this repository (B-030).

    The Remediation tab said what Patchwork did and did not do, which is
    honest and incomplete: across the estate Patchwork declines almost
    everything, because four deterministic fixers cover four narrow classes.
    That left a tab whose truthful answer was "nothing", beside reports full
    of remediation advice nobody was reading.

    This is the other half. Same source as `/remediate` — ZAP's `solution`,
    Trivy's `Fixed Version` — scoped to one repository.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    catalog = request.app.state.catalog

    groups = guidance.fix_groups(catalog, asset_id=repo_full_name)
    return RepoGuidanceOut(
        fixes=[
            FixGroupOut(
                fix_id=f.fix_id,
                action=f.action,
                capability=f.capability,
                findings=f.findings,
                rules=f.rules,
                repos=f.repos,
                effort=f.effort,
                steps=f.steps,
            )
            for f in groups
        ],
        by_rule=[
            CapabilityGuidanceOut(
                capability=g.capability,
                count=g.count,
                actionable=g.actionable,
                unactionable=g.unactionable,
                rules=[RuleGuidanceOut.model_validate(dataclasses.asdict(r)) for r in g.rules],
            )
            for g in guidance.by_rule(catalog, asset_id=repo_full_name)
        ],
        actionable_findings=sum(
            f.findings for f in groups if f.effort in ("config", "upgrade")
        ),
    )


@router.get("/repos/{repo_id}/surfaces", response_model=SurfacesOut)
@off_the_loop
def repo_surfaces(
    request: Request, repo_id: str, principal: PrincipalDep
) -> SurfacesOut:
    """Assets, entry points and trust boundaries (B-029).

    The three quarters of a threat model the platform did not hold. Findings
    say what was found; these say what is at stake, and without them "twelve
    mediums in the payments service" and "twelve mediums in the internal
    changelog renderer" are the same row.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    with request.app.state.db.session() as session:
        summary = surfaces.for_repo(session, repo_full_name)
        # Observed facts that contradict a declared exposure (TheHub #60826).
        found = control_observations.contradictions_for_repo(
            session,
            repo_full_name,
            summary.assets + summary.entry_points + summary.trust_boundaries,
        )
        return SurfacesOut(
            assets=[_surface_out(s, found.get(s.id)) for s in summary.assets],
            entry_points=[_surface_out(s, found.get(s.id)) for s in summary.entry_points],
            trust_boundaries=[
                _surface_out(s, found.get(s.id)) for s in summary.trust_boundaries
            ],
            total=summary.total,
            internet_facing=summary.internet_facing,
            unknowns=summary.unknowns,
            complete=summary.complete,
        )


@router.post("/repos/{repo_id}/surfaces", response_model=SurfaceOut)
@off_the_loop(write=True)
def declare_surface(
    request: Request, repo_id: str, body: SurfaceRequest, principal: PrincipalDep
) -> SurfaceOut:
    """Declare one asset, entry point or trust boundary.

    Admin-authored, and the response never dresses that up as more. Nothing in
    this platform can confirm that a database holds customer records — a row
    here is a person asserting it, which is weaker and clearer than a machine
    implying it, and useful the day somebody types it.
    """
    _require_writer(principal, "Declaring a surface")
    repo_full_name = _resolve_repo(request, repo_id)
    database = request.app.state.db
    with database.session() as session:
        try:
            surface = surfaces.declare(
                session,
                repo_full_name,
                kind=body.kind,
                name=body.name,
                description=body.description,
                exposure=body.exposure,
                sensitivity=body.sensitivity,
                evidence_ref=body.evidence_ref,
                declared_by=principal.actor,
                selectors=body.selectors.model_dump() if body.selectors else None,
                cr=body.cr,
                ir=body.ir,
                ar=body.ar,
            )
        except surfaces.SurfaceError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc
        database.audit(
            session,
            actor=principal.actor,
            action="surface.declare",
            entity_type="repo_surface",
            entity_id=surface.id,
            repo_full_name=repo_full_name,
            kind=surface.kind,
            exposure=surface.exposure,
            selectors=surface.selectors,
            cr=surface.cr,
            ir=surface.ir,
            ar=surface.ar,
        )
        return _surface_out(surface)


@router.delete("/repos/{repo_id}/surfaces/{surface_id}", status_code=204)
@off_the_loop(write=True)
def remove_surface(
    request: Request, repo_id: str, surface_id: str, principal: PrincipalDep
) -> None:
    """Withdraw a declaration that turned out to be wrong.

    A correction, not a deletion of evidence: this register is a statement
    about the present, which is exactly why it is operational rather than in
    the append-only lake.
    """
    _require_writer(principal, "Removing a surface")
    repo_full_name = _resolve_repo(request, repo_id)
    database = request.app.state.db
    with database.session() as session:
        try:
            removed = surfaces.remove(session, repo_full_name, surface_id)
        except surfaces.DeclaredInManifestError as exc:
            raise _declared_in_manifest(exc) from exc
        if not removed:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No such surface on this repository.",
            )
        database.audit(
            session,
            actor=principal.actor,
            action="surface.remove",
            entity_type="repo_surface",
            entity_id=surface_id,
            repo_full_name=repo_full_name,
        )


class ControlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stride: str = Field(max_length=32)
    kind: str = Field(max_length=32)
    description: str = Field(default="", max_length=2_000)
    evidence_ref: str = Field(
        default="",
        max_length=512,
        description=(
            "A file path, a route, a policy document, a test id. Optional: a "
            "control without one is the weaker claim and is still worth "
            "having, because requiring it would mean the register only ever "
            "holds the controls somebody had time to document."
        ),
    )
    applies_to_surface_id: str | None = Field(
        default=None,
        max_length=36,
        description=(
            "A surface on this repository the control guards (TheHub #60825), "
            "e.g. the entry point a perimeter gate sits in front of. Omitted "
            "is repository scope."
        ),
    )


class ControlsOut(BaseModel):
    """Every declared control on one repository, API and manifest alike."""

    controls: list[ControlOut]
    kinds: list[str] = Field(description="`controls.CONTROL_KINDS`, in order.")


@router.get("/repos/{repo_id}/controls", response_model=ControlsOut)
@off_the_loop
def repo_controls(
    request: Request, repo_id: str, principal: PrincipalDep
) -> ControlsOut:
    """The controls register as a list (TheHub #60825).

    The Threat Model tab reads controls inside their STRIDE categories; an
    agent declaring one needs the flat list and the vocabulary.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    with request.app.state.db.session() as session:
        rows = controls.for_repo(session, repo_full_name)
        return ControlsOut(
            controls=[ControlOut.model_validate(controls.as_dict(c)) for c in rows],
            kinds=list(controls.CONTROL_KINDS),
        )


@router.post("/repos/{repo_id}/controls", response_model=ControlOut)
@off_the_loop(write=True)
def declare_control(
    request: Request, repo_id: str, body: ControlRequest, principal: PrincipalDep
) -> ControlOut:
    """Declare a mitigation (spec 28 §3).

    Admin-authored, and the response never dresses that up as more. A declared
    control says *a person asserted this*, which is a weaker and clearer claim
    than a machine implying it — and it is useful the day it ships, where a
    register waiting on spec 23 §2's entry-point inventory stays unbuilt for a
    year.

    `verified_by_capability` is derived from the kind rather than accepted
    here: it says which capability could *contradict* this control, which is a
    property of what the control is, not something a declarer may choose. A
    control naming a capability that cannot see it would look checked and be
    nothing of the kind.
    """
    _require_writer(principal, "Declaring a control")
    repo_full_name = _resolve_repo(request, repo_id)
    database = request.app.state.db
    with database.session() as session:
        try:
            control = controls.declare(
                session,
                repo_full_name=repo_full_name,
                stride=body.stride,
                kind=body.kind,
                description=body.description,
                evidence_ref=body.evidence_ref,
                declared_by=principal.actor,
                known_categories=STRIDE_CATEGORIES,
                applies_to_surface_id=body.applies_to_surface_id,
            )
        except controls.ControlError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc
        database.audit(
            session,
            actor=principal.actor,
            action="control.declare",
            entity_type="repo_control",
            entity_id=control.id,
            repo_full_name=repo_full_name,
            stride=control.stride,
            kind=control.kind,
            applies_to_surface_id=control.applies_to_surface_id,
        )
        return ControlOut.model_validate(controls.as_dict(control))


@router.post("/repos/{repo_id}/controls/{control_id}/confirm", response_model=ControlOut)
@off_the_loop(write=True)
def confirm_control(
    request: Request, repo_id: str, control_id: str, principal: PrincipalDep
) -> ControlOut:
    """Somebody re-read it and it is still true.

    Its own action rather than an edit, because the thing being recorded is
    that a person looked — a mitigation nobody has checked since last quarter
    is a belief, and the tab has to be able to say which of the two it is
    showing.
    """
    _require_writer(principal, "Confirming a control")
    repo_full_name = _resolve_repo(request, repo_id)
    database = request.app.state.db
    with database.session() as session:
        existing = session.get(RepoControl, control_id)
        if existing is None or existing.repo_full_name != repo_full_name:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No such control on this repository.",
            )
        try:
            control = controls.confirm(session, control_id)
        except surfaces.DeclaredInManifestError as exc:
            raise _declared_in_manifest(exc) from exc
        except controls.ControlError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
            ) from exc
        database.audit(
            session,
            actor=principal.actor,
            action="control.confirm",
            entity_type="repo_control",
            entity_id=control.id,
            repo_full_name=repo_full_name,
        )
        return ControlOut.model_validate(controls.as_dict(control))


@router.delete("/repos/{repo_id}/controls/{control_id}", status_code=204)
@off_the_loop(write=True)
def withdraw_control(
    request: Request, repo_id: str, control_id: str, principal: PrincipalDep
) -> None:
    """Remove a control that is no longer true.

    Deleted rather than flagged withdrawn, unlike almost everything else here.
    A control is a claim about the present; a withdrawn one is not evidence of
    anything, and nobody needs to know that somebody once believed
    authentication was enforced. The audit entry records who removed it, which
    is the part that matters.
    """
    _require_writer(principal, "Withdrawing a control")
    repo_full_name = _resolve_repo(request, repo_id)
    database = request.app.state.db
    with database.session() as session:
        existing = session.get(RepoControl, control_id)
        if existing is None or existing.repo_full_name != repo_full_name:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="No such control."
            )
        try:
            controls.withdraw(session, control_id)
        except surfaces.DeclaredInManifestError as exc:
            raise _declared_in_manifest(exc) from exc
        database.audit(
            session,
            actor=principal.actor,
            action="control.withdraw",
            entity_type="repo_control",
            entity_id=control_id,
            repo_full_name=repo_full_name,
        )


class SyncCountsOut(BaseModel):
    added: int
    updated: int
    removed: int
    unchanged: int


class ThreatModelSyncOut(BaseModel):
    """What re-reading `.sdlc/threat-model.yaml` did (TheHub #60825)."""

    repo_full_name: str
    path: str = Field(description="Always `.sdlc/threat-model.yaml`, on the default branch.")
    state: Literal["valid", "invalid", "absent", "unreadable"] = Field(
        description=(
            "`invalid` and `unreadable` change nothing: a typo must not delete "
            "a threat model, and a failed read is not evidence of absence. "
            "`absent` removes the manifest's rows; API-declared rows stay."
        )
    )
    error: str | None = None
    applied: bool
    surfaces: SyncCountsOut
    controls: SyncCountsOut


@router.post("/repos/{repo_id}/threat-model/sync", response_model=ThreatModelSyncOut)
async def sync_threat_model(
    request: Request, repo_id: str, principal: PrincipalDep
) -> ThreatModelSyncOut:
    """Re-read the repository's `.sdlc/threat-model.yaml` now, instead of
    waiting for the `threat-model-sync` job (spec 28 §8).

    Upserts the rows the manifest declares (`declared_by: manifest`) and
    removes the ones it no longer does. Never touches a row declared through
    this API. Audited as `threat_model.sync`.
    """
    _require_writer(principal, "Syncing the threat-model manifest")
    repo_full_name = _resolve_repo(request, repo_id)
    from mykronos import threat_model_manifest as tmm

    with request.app.state.db.session() as session:
        onboarding = session.get(RepoOnboarding, repo_id)
        branch = (onboarding.default_branch if onboarding else None) or "main"
        installation = onboarding.github_installation_id if onboarding else None
    factory = getattr(request.app.state, "github_factory", None)
    if factory is None or installation is None:
        report = tmm.SyncReport(
            repo_full_name, "unreadable", "No GitHub installation to read the manifest with."
        )
    else:
        report = await tmm.sync_repo(
            request.app.state.db,
            factory.for_installation(installation),
            repo_full_name,
            branch,
            actor=principal.actor,
        )
    return ThreatModelSyncOut(
        repo_full_name=repo_full_name,
        path=tmm.MANIFEST_PATH,
        state=report.state,
        error=report.error,
        applied=report.applied,
        surfaces=SyncCountsOut.model_validate(dataclasses.asdict(report.surfaces)),
        controls=SyncCountsOut.model_validate(dataclasses.asdict(report.controls)),
    )


class DraftEvidenceOut(BaseModel):
    source: str = Field(
        description=(
            "exposure | dast | compose | containers | sbom | iac | observation | finding."
        )
    )
    detail: str
    ref: str = Field(
        description="A path in the repository or an https URL; empty when not citable."
    )
    observed_at: datetime | None = None


class DraftElementOut(BaseModel):
    section: Literal["assets", "entry_points", "trust_boundaries", "controls"]
    id: str
    body: dict[str, Any] = Field(description="The element exactly as the file would hold it.")
    evidence: list[DraftEvidenceOut]


class DraftThreatOut(BaseModel):
    stride: list[str]
    resolution: Literal["cwe", "capability"]
    weakness: str
    title: str
    capability: str
    severity: str
    findings: int
    element_id: str | None
    ref: str


class DraftUncitedOut(BaseModel):
    label: str
    evidence: list[DraftEvidenceOut]


class ThreatModelDraftOut(BaseModel):
    """A threat model drafted from MyKronos's own evidence (TheHub #60899)."""

    repo_full_name: str
    path: str = Field(description="Always `.sdlc/threat-model.yaml`.")
    generated_at: datetime | None
    yaml: str = Field(
        description="The draft as file text; parses as a valid schema-v1 manifest."
    )
    elements: list[DraftElementOut]
    threats: list[DraftThreatOut]
    uncited: list[DraftUncitedOut] = Field(
        description="Seen, but not drafted: none of the evidence is citable."
    )
    unread: list[str] = Field(
        description="Sources that could not be read; absent here, not proven absent."
    )


def _draft_out(built: Any) -> ThreatModelDraftOut:
    def evidence(items: Any) -> list[DraftEvidenceOut]:
        return [DraftEvidenceOut.model_validate(dataclasses.asdict(e)) for e in items]

    return ThreatModelDraftOut(
        repo_full_name=built.repo_full_name,
        path=".sdlc/threat-model.yaml",
        generated_at=built.generated_at,
        yaml=built.render(),
        elements=[
            DraftElementOut(
                section=e.section, id=e.id, body=e.body, evidence=evidence(e.evidence)
            )
            for e in built.elements
        ],
        threats=[
            DraftThreatOut.model_validate({**dataclasses.asdict(t), "stride": list(t.stride)})
            for t in built.threats
        ],
        uncited=[
            DraftUncitedOut(label=label, evidence=evidence(items))
            for label, items in built.uncited
        ],
        unread=built.unread,
    )


def _repo_github(request: Request, repo_id: str) -> tuple[Any, str]:
    with request.app.state.db.session() as session:
        onboarding = session.get(RepoOnboarding, repo_id)
        branch = (onboarding.default_branch if onboarding else None) or "main"
        installation = onboarding.github_installation_id if onboarding else None
    factory = getattr(request.app.state, "github_factory", None)
    if factory is None or installation is None:
        return None, branch
    return factory.for_installation(installation), branch


@router.get("/repos/{repo_id}/threat-model/draft", response_model=ThreatModelDraftOut)
async def draft_threat_model(
    request: Request, repo_id: str, principal: PrincipalDep
) -> ThreatModelDraftOut:
    """Draft `.sdlc/threat-model.yaml` from what MyKronos already holds about
    this repository (TheHub #60899): entry points from public endpoints, DAST
    routes and hostnames; assets from images, the SBOM and infrastructure
    files; boundaries from exposure; controls from collector observations;
    open findings mapped CWE to STRIDE. Every element cites its evidence. A
    read: nothing is written anywhere.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    from mykronos import threat_model_draft as tmd

    github, branch = _repo_github(request, repo_id)
    if github is None:
        from mykronos.github import FakeGitHubClient

        github = FakeGitHubClient()
    state = request.app.state
    bundle = await tmd.gather(state.db, state.catalog, github, repo_full_name, branch)
    return _draft_out(tmd.draft(bundle, now=utcnow()))


class ThreatModelProposalOut(BaseModel):
    """What proposing the drafted threat model did (TheHub #60900)."""

    repo_full_name: str
    state: Literal[
        "opened",
        "updated",
        "unchanged",
        "kept",
        "no_drift",
        "invalid",
        "unreadable",
        "refused",
        "failed",
    ] = Field(
        description=(
            "`opened`/`updated`: a pull request carries the proposal. `unchanged`: "
            "the open one already does. `kept`: a person edited the open one's "
            "branch, and their edits stand. `no_drift`: the declared file covers "
            "everything drafted. `invalid`/`unreadable`: the declared file could "
            "not be used, so nothing was proposed. `refused`: the repository is "
            "not known to be private, so no threat-model detail is written to it."
        )
    )
    reason: str
    pull_request_url: str | None
    pull_request_number: int | None
    added: dict[str, int] = Field(description="Elements proposed, per section.")
    covered: int = Field(description="Drafted elements the declared file already covers.")


@router.post(
    "/repos/{repo_id}/threat-model/draft/pull-request",
    response_model=ThreatModelProposalOut,
)
async def propose_threat_model(
    request: Request, repo_id: str, principal: PrincipalDep
) -> ThreatModelProposalOut:
    """Propose the drafted threat model as a pull request now (TheHub #60900).

    With no `.sdlc/threat-model.yaml`, the whole draft is proposed. With a
    valid one, only drift is: drafted elements the file does not cover, added
    to its sections without changing a declared row. One open pull request per
    repository, updated in place unless a person has edited its branch.
    Written only to a repository GitHub reports as private; anything else is
    `refused` before a branch, file or description exists. Audited as
    `threat_model.propose`.
    """
    _require_writer(principal, "Proposing a threat-model pull request")
    repo_full_name = _resolve_repo(request, repo_id)
    from mykronos import threat_model_pr

    github, branch = _repo_github(request, repo_id)
    if github is None:
        return ThreatModelProposalOut(
            repo_full_name=repo_full_name,
            state="unreadable",
            reason="No GitHub installation to open a pull request with.",
            pull_request_url=None,
            pull_request_number=None,
            added={},
            covered=0,
        )
    state = request.app.state
    _, proposal = await threat_model_pr.propose_for_repo(
        state.db, state.catalog, github, repo_full_name, branch, actor=principal.actor
    )
    return ThreatModelProposalOut(
        repo_full_name=repo_full_name,
        state=proposal.state,
        reason=proposal.reason,
        pull_request_url=proposal.pull_request.url if proposal.pull_request else None,
        pull_request_number=proposal.pull_request.number if proposal.pull_request else None,
        added=proposal.added,
        covered=proposal.covered,
    )


@router.get("/repos/{repo_id}/findings", response_model=FindingsPage)
@off_the_loop
def repo_findings(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    capability: Annotated[Capability | None, Query()] = None,
    severity: Annotated[Severity | None, Query()] = None,
    finding_status: Annotated[FindingStatus | None, Query()] = None,
    rule_id: Annotated[str | None, Query(max_length=200)] = None,
    first_seen_after: Annotated[datetime | None, Query()] = None,
    first_seen_before: Annotated[datetime | None, Query()] = None,
    pr_number: Annotated[
        int | None,
        Query(
            ge=1,
            description=(
                "Findings this pull request introduced — matched on the scan run "
                "that first saw them, not the most recent one. Answers 'what did "
                "my change add?' rather than 'what does my branch also reproduce?'"
            ),
        ),
    ] = None,
    commit_sha: Annotated[
        str | None,
        Query(
            min_length=7,
            max_length=64,
            description="Findings first seen by a scan of this commit.",
        ),
    ] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FindingsPage:
    """Filterable finding list for one repo (spec 10 §2.2, spec 17 §3)."""
    repo_full_name = _resolve_repo(request, repo_id)

    findings, total = _queries(request).findings(
        repo_full_name,
        capability=capability.value if capability else None,
        severity=severity.value if severity else None,
        finding_status=finding_status.value if finding_status else None,
        rule_id=rule_id,
        first_seen_after=first_seen_after,
        first_seen_before=first_seen_before,
        pr_number=pr_number,
        commit_sha=commit_sha,
        limit=limit,
        offset=offset,
        include_raw=principal.may_see_raw_output,
    )
    return FindingsPage(
        total=total,
        limit=limit,
        offset=offset,
        findings=[FindingOut.model_validate(f) for f in findings],
        raw_output_included=principal.may_see_raw_output,
    )


@router.get(
    "/repos/{repo_id}/findings/export",
    response_class=Response,
    responses={
        200: {
            "content": {
                "text/csv": {},
                "application/sarif+json": {},
                "text/html": {},
            }
        }
    },
)
@off_the_loop
def repo_findings_export(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    export_format: Annotated[
        Literal["csv", "sarif", "html"], Query(alias="format")
    ] = "csv",
    capability: Annotated[Capability | None, Query()] = None,
    severity: Annotated[Severity | None, Query()] = None,
    finding_status: Annotated[FindingStatus | None, Query()] = None,
    rule_id: Annotated[str | None, Query(max_length=200)] = None,
    first_seen_after: Annotated[datetime | None, Query()] = None,
    first_seen_before: Annotated[datetime | None, Query()] = None,
    pr_number: Annotated[int | None, Query(ge=1)] = None,
    commit_sha: Annotated[str | None, Query(min_length=7, max_length=64)] = None,
) -> Response:
    """One repository's findings as CSV, SARIF 2.1.0 or a printable report
    (TheHub #60762).

    The filters are the findings list's, and mean the same. Worst first. At
    most 20,000 rows; a larger result says it is partial (`X-Mykronos-Truncated`,
    and in each format) rather than stopping silently.

    - `format=csv`: one row per finding, columns in this order, which is
      stable (new columns are only ever appended): finding_id, repo_full_name,
      capability, tool, rule_id, title, severity, status, cvss_score, cwe_ids
      (`;`-separated), file_path, line_start, line_end, symbol, package_name,
      package_version, owner, due_at, first_seen_at, last_seen_at,
      resolved_at, accepted_reason_code, accepted_until, disposition_reason,
      disposition_by, superseded_by. A cell a spreadsheet would read as a
      formula is prefixed with `'`.
    - `format=sarif`: SARIF 2.1.0, one run per tool, for GitHub code scanning
      or any SARIF viewer. A finding a person closed as a false positive,
      suppressed or accepted is a suppressed result whose justification is
      the reason recorded with that decision. Fixed findings are `kind: pass`;
      filter to `finding_status=open` for an upload of live alerts only.
    - `format=html`: a self-contained report to print to PDF, with the
      generation time, the latest scanned commit, the filters, and the
      repository's open findings by severity at the top.

    **No raw tool output in any export, for any role** (spec 12 §5): an
    export leaves the platform, so it carries the normalised finding only.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    rows, total = _queries(request).findings(
        repo_full_name,
        capability=capability.value if capability else None,
        severity=severity.value if severity else None,
        finding_status=finding_status.value if finding_status else None,
        rule_id=rule_id,
        first_seen_after=first_seen_after,
        first_seen_before=first_seen_before,
        pr_number=pr_number,
        commit_sha=commit_sha,
        limit=findings_export.EXPORT_LIMIT,
        include_raw=False,
    )
    with request.app.state.db.session() as session:
        export = findings_export.collect(
            rows,
            total,
            catalog=request.app.state.catalog,
            session=session,
            repo_full_name=repo_full_name,
            filters={
                "capability": capability.value if capability else None,
                "severity": severity.value if severity else None,
                "status": finding_status.value if finding_status else None,
                "rule_id": rule_id,
                "first_seen_after": first_seen_after,
                "first_seen_before": first_seen_before,
                "pr_number": pr_number,
                "commit_sha": commit_sha,
            },
            generated_at=utcnow(),
        )

    stem = f"{repo_full_name.replace('/', '-')}-findings-{export.generated_at:%Y%m%d}"
    headers = {"X-Mykronos-Truncated": "true" if export.truncated else "false"}
    if export_format == "csv":
        headers["Content-Disposition"] = f'attachment; filename="{stem}.csv"'
        return Response(
            findings_export.to_csv(export), media_type="text/csv", headers=headers
        )
    if export_format == "sarif":
        headers["Content-Disposition"] = f'attachment; filename="{stem}.sarif"'
        return Response(
            json.dumps(findings_export.to_sarif(export), default=str),
            media_type="application/sarif+json",
            headers=headers,
        )
    # Inline, so a browser opens it ready to print. Scanner text is escaped,
    # and the policy forbids every script and remote load besides.
    headers["Content-Security-Policy"] = findings_export.HTML_CSP
    return Response(findings_export.to_html(export), media_type="text/html", headers=headers)


@router.get("/repos/{repo_id}/open-findings", response_model=OpenFindingsPage)
@off_the_loop
def repo_open_findings(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    capability: Annotated[list[Capability] | None, CommaList, Query()] = None,
    severity: Annotated[list[Severity] | None, CommaList, Query()] = None,
    finding_status: Annotated[list[FindingStatus] | None, CommaList, Query()] = None,
    rule_id: Annotated[
        Annotated[str, Field(max_length=200)] | None, BlankIsUnset, Query()
    ] = None,
    kev_only: Annotated[bool | None, BlankIsUnset, Query()] = False,
    min_epss: Annotated[
        Annotated[float, Field(ge=0.0, le=1.0)] | None, BlankIsUnset, Query()
    ] = None,
    triage: Annotated[list[TriageFilter] | None, CommaList, Query()] = None,
    fixable: Annotated[bool | None, BlankIsUnset, Query()] = None,
    due: Annotated[list[DueFilter] | None, CommaList, Query()] = None,
    # The list bounds sit on the list, not on Query(): a blank value is
    # `None`, and a bound applied to `None` raised a 500 (TheHub #60964).
    owner: Annotated[
        Annotated[list[Annotated[str, Field(max_length=255)]], Field(max_length=20)]
        | None,
        CommaList,
        Query(),
    ] = None,
    effective: Annotated[list[Severity] | None, CommaList, Query()] = None,
    rescored: Annotated[list[RescoredFilter] | None, CommaList, Query()] = None,
    component: Annotated[
        Annotated[list[Annotated[str, Field(max_length=64)]], Field(max_length=50)]
        | None,
        CommaList,
        Query(
            description="`none` (no declared surface places the finding) or a "
            "surface id from `by_component`.",
        ),
    ] = None,
    exposure: Annotated[list[ExposureFilter] | None, CommaList, Query()] = None,
    path: Annotated[
        Annotated[str, Field(max_length=255)] | None,
        BlankIsUnset,
        Query(
            description="File path or package name: a glob when it has `*` or "
            "`?` (`web/**`, `*.tf`), otherwise a case-insensitive substring.",
        ),
    ] = None,
    older_than_days: Annotated[
        Annotated[int, Field(ge=0, le=3650)] | None,
        BlankIsUnset,
        Query(description="First seen at least N days ago."),
    ] = None,
    newer_than_days: Annotated[
        Annotated[int, Field(ge=0, le=3650)] | None,
        BlankIsUnset,
        Query(description="First seen within the last N days."),
    ] = None,
    limit: Annotated[
        Annotated[int, Field(ge=1, le=2000)] | None, BlankIsUnset, Query()
    ] = 400,
) -> OpenFindingsPage:
    """What is outstanding here, deduplicated, triaged and correlated.

    `findings` is the record — every row, every status, in the order the lake
    holds them. This is the view somebody works from, and it differs on three
    counts that all pull the same way: it shows open findings only, it collapses
    repeat reports of one problem into one row, and it names the toxic
    combinations, which are the findings that are dangerous precisely because
    each half looks unremarkable on its own.

    Raw tool output is not served here for anybody. The group is a decision to
    make; the bytes belong on the finding detail, behind the admin check that
    has always guarded them (spec 12 §5).

    Every category filter takes several values, comma-separated or repeated
    (`severity=critical,high`); one value means what it always did.

    A filter sent blank (`?min_epss=&severity=`) is the same as one left
    out. A value that is present and invalid is a 422 naming the field.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    with request.app.state.db.session() as session:
        page = _queries(request).open_findings(
            repo_full_name,
            store=request.app.state.knowledge,
            capability=[c.value for c in capability or []],
            severity=[s.value for s in severity or []],
            rule_id=rule_id,
            finding_status=[s.value for s in finding_status or []] or "open",
            limit=400 if limit is None else limit,
            session=session,
            kev_only=bool(kev_only),
            min_epss=min_epss,
            triage=triage,
            fixable=fixable,
            due=due,
            owner=owner,
            effective=[s.value for s in effective or []],
            rescored=rescored,
            component=component,
            exposure=exposure,
            path=path,
            older_than_days=older_than_days,
            newer_than_days=newer_than_days,
            # Always: the Exposure and Component counts are read on every
            # load, and they come from the placement.
            surfaces=surface_rows(session, repo_full_name),
        )
    return OpenFindingsPage.model_validate(page)


def _lane_branches(request: Request, repo_full_name: str) -> dict[str, str]:
    """The branch each capability's lane is expected on (B-056).

    The repository's default branch, per capability, unless that capability's
    config names another. The default is what makes this useful without
    anybody configuring anything: every repository in this estate collects
    scans from the `mykronos/enable-workflows-*` branches the installer
    opens, and none of those is the branch a lane is about.

    Empty when the repository has no default branch recorded — an unknown
    expected branch must not silently exclude every run, which would report a
    working lane as never having scanned.
    """
    with request.app.state.db.session() as session:
        row = (
            session.execute(
                select(RepoOnboarding).where(
                    RepoOnboarding.github_repo_full_name == repo_full_name
                )
            )
            .scalars()
            .first()
        )
        if row is None or not row.default_branch:
            return {}
        default = str(row.default_branch)
        out = {
            capability: str(
                capability_config_for(session, repo_full_name, capability).get(
                    "lane_branch"
                )
                or default
            )
            for capability in ALL_STAGES
        }
    return out


#: How long a repository's language mix is reused before GitHub is asked again.
LANGUAGES_TTL_SECONDS = 6 * 3600


async def _languages(
    request: Request,
) -> tuple[dict[str, dict[str, int]], dict[str, str | list[str]]]:
    """What each onboarded repository is made of, and what analyses it (B-051).

    Read live from GitHub rather than stored, for the reason the governance
    panel is: a language mix that is six months old would report a gap a
    repository closed, or miss one it opened. It is one call per repository on
    a page rendered rarely.

    A repository whose languages cannot be read is omitted entirely rather
    than recorded as empty — "we could not look" must not render as "nothing
    here is unread".
    """
    with request.app.state.db.session() as session:
        rows = [
            (row.github_repo_full_name, row.github_installation_id)
            for row in session.execute(
                select(RepoOnboarding).where(RepoOnboarding.status != "removed")
            )
            .scalars()
            .all()
        ]
    tools = _sast_tools(request, [name for name, _ in rows])

    async def one(name: str, installation_id: int | None) -> tuple[str, dict[str, int] | None]:
        return name, await _cached_languages(request, name, installation_id)

    languages: dict[str, dict[str, int]] = {}
    for name, counts in await asyncio.gather(*(one(n, i) for n, i in rows)):
        if counts is not None:
            languages[name] = counts
    return languages, tools


def _sast_tools(request: Request, names: list[str]) -> dict[str, str | list[str]]:
    """The analysers that read each repository's code (B-051).

    What has actually reported, not what is configured. A repository running
    a shell analyser beside CodeQL has two lanes on one capability, and the
    config field holds one name — so reading it would report `keel` as 70%
    unread on the day it stopped being. Evidence over intent, the same rule
    the SSDF view holds itself to. A repository nothing has reported for falls
    back to its configured tool.
    """
    with request.app.state.db.session() as session:
        configured = {
            name: str(
                capability_config_for(session, name, "sast").get("enabled_tool")
                or default_tool("sast")
            )
            for name in names
        }

    reported: dict[str, list[str]] = {}
    catalog = request.app.state.catalog
    if catalog.all_files("scan_runs"):
        for repo, tool in catalog.query(
            "SELECT DISTINCT repo_full_name, tool_name FROM scan_runs "
            "WHERE capability = 'sast' AND scan_status = 'success' "
            "AND tool_name IS NOT NULL AND tool_name <> ''"
        ):
            reported.setdefault(str(repo), []).append(str(tool))
    return {
        name: sorted(reported[name]) if name in reported else configured[name]
        for name in configured
    }


async def _cached_languages(
    request: Request, name: str, installation_id: int | None
) -> dict[str, int] | None:
    """One repository's language mix, or None when GitHub could not be read.

    Cached per repository for LANGUAGES_TTL (#730). One sequential GitHub call
    per repository - each minting its own installation token - made the
    briefing 11 s, and the Vulnerability Management page waits on it. A
    language mix moves on the scale of weeks; six hours old is still "live"
    for the question this answers. A failed read is never cached, so "could
    not look" is retried rather than remembered.
    """
    cache: dict[str, tuple[float, dict[str, int]]] = getattr(
        request.app.state, "languages_cache", None
    ) or {}
    request.app.state.languages_cache = cache
    now = time.monotonic()
    hit = cache.get(name)
    if hit is not None and now - hit[0] < LANGUAGES_TTL_SECONDS:
        return hit[1]
    try:
        # Migration DDL moves to `SCHEMA` here (D-138), before the cache,
        # so the SQL files are read once per TTL rather than per load.
        counts = await read_languages(
            request.app.state.github_factory.for_installation(installation_id), name
        )
    except Exception:  # noqa: BLE001
        logger.warning("Could not read languages for %s", scrub(name))
        return None
    if counts is not None:
        cache[name] = (now, counts)
    return counts


async def _repo_read_coverage(
    request: Request, name: str, installation_id: int | None
) -> ReadCoverage:
    """How much of one onboarded repository its analysers read (TheHub #60795).

    The per-repository form of what the briefing's unread-code section reads
    for the estate, from the same cache, so the two cannot disagree.

    The database and lake read runs on a worker in a read slot (TheHub
    #63285): the Risk page asks `/api/oracle/decisions/{repo_id}`, which reads
    this, once per repository at once. GitHub's read is awaited holding no slot.
    """
    tools = (await _in_a_read_slot(_sast_tools, request, [name]))[name]
    languages = await _cached_languages(request, name, installation_id)
    return read_coverage.measure(name, languages, tools)


def _default_branches(request: Request) -> dict[str, str]:
    """What each repository says its default branch is.

    Read from the onboarding ledger rather than from the lake, because the
    lake only knows what a lane happened to scan -- which is the very thing
    B-046 is checking. A lane on the wrong branch would otherwise define the
    branch it is wrong about as correct.
    """
    with request.app.state.db.session() as session:
        rows = session.execute(
            select(RepoOnboarding.github_repo_full_name, RepoOnboarding.default_branch)
        ).all()
    return {str(name): str(branch or "") for name, branch in rows}


def _scanned_by(request: Request) -> dict[str, str]:
    """How each repository's scans are dispatched, from the onboarding ledger.

    The briefing needs it to decide whether it may offer `POST .../scan` for a
    stalled lane (#278). Read here rather than in `briefing` for the same
    reason `_default_branches` is: that module builds from the lake and this
    lives in the operational database.
    """
    with request.app.state.db.session() as session:
        rows = session.execute(
            select(RepoOnboarding.github_repo_full_name, RepoOnboarding.scanned_by)
        ).all()
    return {str(name): str(how or "") for name, how in rows}


@router.get("/repos/{repo_id}/scan-health")
@off_the_loop
def scan_health(request: Request, repo_id: str, principal: PrincipalDep) -> dict[str, Any]:
    """Per-capability run history and freshness (spec 10 §2.2).

    Auditable from the lake alone, which is the point of writing a ScanRun for
    every run including the ones that found nothing (spec 04 §7).
    """
    repo_full_name = _resolve_repo(request, repo_id)
    # The same reading the briefing leads with, on the page somebody opens to
    # ask whether a lane is healthy (B-046). Freshness alone answers "did it
    # run"; this answers "did it look at anything new", and a lane can pass
    # the first and fail the second forever.
    stale = {
        lane.capability: {
            "reason": lane.reason,
            "commit_sha": lane.commit_sha,
            "branch": lane.branch,
            "default_branch": lane.default_branch,
            "since": lane.since,
            "runs": lane.runs,
        }
        for lane in briefing.stale_lanes(
            request.app.state.catalog, default_branches=_default_branches(request)
        )
        if lane.repo_full_name == repo_full_name
    }
    capabilities = _queries(request).scan_health(
        repo_full_name, lane_branches=_lane_branches(request, repo_full_name)
    )
    for row in capabilities:
        row["not_covering"] = stale.get(str(row.get("capability", "")))
    return {
        "repo_full_name": repo_full_name,
        "capabilities": capabilities,
    }


@router.get("/repos/{repo_id}/scan-runs/trend")
@off_the_loop
def scan_run_trend(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    capability: Annotated[str, Query()],
    days: Annotated[int, Query(ge=7, le=730)] = 90,
    points: Annotated[int, Query(ge=2, le=60)] = 12,
) -> dict[str, Any]:
    """One capability's pass rate over time (spec 19 §1.1) — the Harness
    tab's sparkline, same bucketed-not-reconstructed shape `/trends` uses
    for findings/risk, computed separately because a scan either ran in a
    window or it didn't; there is no open-ended state to replay.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    return {
        "repo_full_name": repo_full_name,
        "capability": capability,
        "points": _queries(request).scan_run_trend(
            repo_full_name, capability, days=days, points=points
        ),
    }


def _scan_run_report(request: Request) -> ScanRunReport:
    settings = request.app.state.settings
    return ScanRunReport(
        request.app.state.catalog, settings.raw_dir, settings.datalake_dir
    )


@router.get("/repos/{repo_id}/scan-runs")
@off_the_loop
def repo_scan_runs(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    capability: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    tool: Annotated[str | None, Query(max_length=100)] = None,
    job: Annotated[str | None, Query(max_length=200)] = None,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> dict[str, Any]:
    """A repository's recent scan runs, newest first (TheHub #60761).

    The list a run id is found in, and a check's run history (TheHub #60819):
    narrow by `capability`, then by `tool` or `job` where a capability has
    several. Each row links to `/api/dashboard/scan-runs/{scan_run_id}`.

    Paged by `limit` and `offset`; `has_more` says whether another page
    exists. With a `capability`, `lanes` lists the tools and jobs that report
    under it, so a page can offer to narrow by them - each with its `state`
    (current | stale | retired) and why (TheHub #60816), so a lane that
    stopped never reads as current beside one that did not.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    report = _scan_run_report(request)
    runs = report.lane_runs(
        repo_full_name, capability, limit=limit + 1, tool=tool, job=job, offset=offset
    )
    return {
        "repo_full_name": repo_full_name,
        "capability": capability,
        "tool": tool,
        "job": job,
        "limit": limit,
        "offset": offset,
        "has_more": len(runs) > limit,
        "runs": runs[:limit],
        "lanes": (
            annotate_lanes(
                request.app.state.db,
                repo_full_name,
                capability,
                report.lanes(repo_full_name, capability),
            )
            if capability
            else []
        ),
    }


@router.get("/scan-runs/{scan_run_id}")
@off_the_loop
def scan_run_detail(
    request: Request, scan_run_id: str, principal: PrincipalDep
) -> dict[str, Any]:
    """One scan run: what ran, what it found, and what it changed (TheHub #60761).

    The run's metadata (lane, tool and version, commit, start and finish,
    outcome, the count it reported), then `changes` against the previous run
    on the same lane (repository, capability, branch, tool):

    - `new`: findings first seen in this run. Always exact.
    - `still_reported`: findings this run is the latest sighting of, first
      seen earlier.
    - `not_reported`: findings the previous run was the latest sighting of,
      so this run did not report them; `closed` is how many have since been
      closed as fixed (spec 05 §5 waits for two missed scans). Null when the
      run did not complete (`observed` false), because a failed scan's
      silence is not evidence.

    The last two are exact while `exact` is true (this is the newest run on
    its lane) and lower bounds otherwise: a finding records only its first
    and latest run. Each is `{total, by_severity}`.

    `raw_files` lists what ingest archived for the run; download one from
    `/api/dashboard/scan-runs/{scan_run_id}/raw/{filename}` (not viewers).

    The full report (TheHub #60819) also carries `commit_url`, `findings`
    (the findings this run first or last saw, worst first, `{total, items,
    truncated}`) and `tests` (the archived JUnit reports read case by case,
    null when there are none). A failing case's `output` is the tool's own
    text and is sent only to roles that may see raw output.
    """
    report = _scan_run_report(request).report(
        scan_run_id, include_output=principal.may_see_raw_output
    )
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No scan run {scan_run_id}."
        )
    return report


@router.get("/scan-runs/{scan_run_id}/raw/{filename}")
@off_the_loop
def scan_run_raw_file(
    request: Request, scan_run_id: str, filename: str, principal: PrincipalDep
) -> FileResponse:
    """One raw tool output archived for a scan run, byte for byte (TheHub #60761).

    Withheld from viewers: `may_see_raw_output` (admin or agent), the gate
    the SBOM and every finding's raw JSON sit behind (spec 12 §5). Only a
    file the run's `raw_files` lists can be served, so the name cannot reach
    outside that run's archive.
    """
    if not principal.may_see_raw_output:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Raw tool output is withheld from the '{principal.role.value}' "
                "role (spec 12 §5): it can quote secrets. An admin or an agent "
                "can download it."
            ),
        )
    report = _scan_run_report(request)
    if not report.exists(scan_run_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No scan run {scan_run_id}."
        )
    path = report.raw_file(scan_run_id, filename)
    if path is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"Scan run {scan_run_id} has no archived file {filename!r}. Its "
                "`raw_files` lists what it has; a file missing from that list "
                "was never uploaded or has been pruned by retention (spec 05 §7)."
            ),
        )
    return FileResponse(path, filename=path.name, media_type="application/octet-stream")


def _source_observations(
    request: Request, session: Any, record: dict[str, Any]
) -> list[SourceObservationOut]:
    """What runs, beside a finding read out of a committed SBOM document
    (TheHub #60921). Empty for any other finding."""
    if record.get("source_kind") != "sbom_document":
        return []
    onboarding = (
        session.execute(
            select(RepoOnboarding).where(
                RepoOnboarding.github_repo_full_name == str(record.get("repo_full_name") or "")
            )
        )
        .scalars()
        .first()
    )
    return [
        SourceObservationOut.model_validate(o)
        for o in atlas_source.observations(request.app.state.catalog, onboarding, record)
    ]


@router.get("/findings/{finding_id}", response_model=FindingOut)
async def finding_detail(
    request: Request, finding_id: str, principal: PrincipalDep
) -> FindingOut:
    """One finding, by id.

    The dashboard groups repeat reports of a problem into one row, so the
    occurrence somebody clicks is routinely not in the first page of the flat
    list. Fetching it by id is the difference between a detail pane that always
    works and one that works for the first hundred findings.

    Raw output stays admin-only (spec 12 §5) — withheld at the query layer, so
    "not rendered" is never confused with "not sent".
    """
    record = DashboardQueries(request.app.state.catalog).finding(
        finding_id, include_raw=principal.may_see_raw_output
    )
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No finding {finding_id}."
        )
    out = FindingOut.model_validate(record)
    # An open bot PR that would close it (TheHub #60915).
    out.fix_pull_requests, out.fix_pull_requests_unread = await _fix_pull_requests(
        request, finding_id, str(record.get("repo_full_name") or "")
    )
    # What the platform did to it by itself, so the undo sits beside the
    # status it explains (TheHub #60888).
    with request.app.state.db.session() as session:
        out.source_observations = _source_observations(request, session, record)
        out.auto_triage = [
            AutoTriageActionOut.model_validate(action)
            for action in session.execute(
                select(AutoTriageAction)
                .where(AutoTriageAction.finding_id == finding_id)
                .order_by(AutoTriageAction.applied_at.desc())
            ).scalars()
        ]
    return out


@router.post(
    "/findings/{finding_id}/classification-review",
    response_model=ClassificationReviewResult,
)
async def review_classification(
    request: Request,
    finding_id: str,
    body: ClassificationReview,
    principal: PrincipalDep,
) -> ClassificationReviewResult:
    """Confirm or reject what the classifier concluded (B-020).

    The classifier labels findings `likely_false_positive` and
    `needs_human_judgment` and deliberately cannot act on either: a machine
    that could set `false_positive` would eventually dismiss a real finding,
    silently. So the label waits for a person — and until this existed, the
    only way to answer it was to open the right repository, find the row and
    disposition it by hand, which is why 43 false positives have ever been
    recorded and all of them are sast or secrets.

    **Both answers are recorded, and that is the point.** Agreeing already
    left a trace: the finding changes status and the rule earns a dismissal
    observation that feeds dampening. Disagreeing left none, so a classifier
    calling real findings false positives was indistinguishable from one
    nobody had reviewed yet. A verdict nothing ever contradicts is a verdict
    nobody is checking.

    Rejection does not dampen anything and does not change the finding: it is
    a fact about the classifier, not about the rule. Quietening a rule because
    somebody said its finding was real would invert the loop.
    """
    if not principal.may_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Reviewing a classification requires the 'admin' role; you "
                f"have '{principal.role.value}'."
            ),
        )

    record = _queries(request).finding(finding_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No finding {finding_id!r}.",
        )

    repo_full_name = str(record.get("repo_full_name") or "")
    rule_id = str(record.get("rule_id") or "")
    from mykronos.patchwork.triage import classify

    classification, _ = classify(
        {
            "rule_id": rule_id,
            "severity": record.get("severity"),
            "capability": record.get("capability"),
        },
        repo_full_name,
        store=request.app.state.knowledge,
    )

    if not body.agrees:
        safe_capture(
            capture_classification_rejected,
            request.app.state.knowledge,
            repo_full_name=repo_full_name,
            rule_id=rule_id,
            finding_id=finding_id,
            classification=classification,
            reason=body.reason,
            actor=principal.actor,
        )
        return ClassificationReviewResult(
            finding_id=finding_id,
            agreed=False,
            # Untouched, deliberately. The person said it is real.
            status=str(record.get("status") or "open"),
            recorded="classifier rejection",
        )

    if classification != "likely_false_positive":
        # Agreeing with `needs_human_judgment` would mean dismissing a finding
        # the machine explicitly declined to judge, which is the one thing
        # this endpoint must not become a shortcut for.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"This finding is classified {classification!r}, not "
                "'likely_false_positive'. Agreeing here would dismiss a "
                "finding the classifier did not call a false positive; use "
                "the disposition endpoint and say why."
            ),
        )

    if not body.reason.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Confirming a false positive needs a reason. A bare click is "
                "recorded as low-confidence and barred from promotion (spec 11 "
                "§4), and dampening reads the reason rather than the count."
            ),
        )

    # Delegated rather than reimplemented. The disposition path already does
    # the update, the audit entry, the knowledge capture and the retro signal,
    # and a second copy here is a second thing to keep in step -- this
    # endpoint's whole purpose is to be a shorter route to the same decision,
    # not a different one.
    await set_finding_status(
        request,
        finding_id,
        StatusChange(status=FindingStatus.FALSE_POSITIVE, reason=body.reason),
        principal,
    )
    return ClassificationReviewResult(
        finding_id=finding_id,
        agreed=True,
        status=FindingStatus.FALSE_POSITIVE.value,
        recorded="disposition and dismissal learning",
    )


#: Longest an acceptance may run, by severity (docs/acceptance-checklist.md).
#:
#: Roughly four times `remediation_targets` in the Oracle policy: long enough
#: that an acceptance is a decision rather than a deferral, short enough that a
#: critical cannot be parked until next year. An acceptance is a decision to
#: carry a risk *for a stated period*, and the period has to bear some relation
#: to how bad the thing is -- accepting a critical for eleven months is not a
#: decision with a premise, it is a way of not having the conversation.
MAX_ACCEPTANCE_DAYS: dict[str, int] = {
    "critical": 30,
    "high": 90,
    "medium": 180,
    "low": 365,
}

#: Severities where an acceptance must end, and must say why in words. An
#: acceptance with no end has no premise that can expire, so nothing can ever
#: bring it back -- reasonable for a low finding in a component nobody will
#: touch, not for a critical.
ACCEPTANCE_NEEDS_AN_END = frozenset({"critical", "high"})


def _check_acceptance_is_earned(
    existing: dict[str, Any], body: StatusChange, catalog: Any, finding_id: str
) -> None:
    """The checklist, for the items a machine can check.

    `docs/acceptance-checklist.md` is the whole list; most of it is judgement
    and lives in the reason field. These four are the ones the platform holds
    the evidence for, so leaving them to judgement would mean writing a
    register that is wrong on the day it is written.
    """
    severity = str(existing.get("severity") or "").strip().lower()

    # The reason text, required at the severities where a bare code is not a
    # decision anybody can review later. Below critical/high it is still
    # recorded, and still marked low-confidence when absent.
    if severity in ACCEPTANCE_NEEDS_AN_END and not body.reason.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"Accepting a {severity} finding requires a reason in words, not "
                "only a code. The code says which kind of claim you are making; "
                "the words say why it is true for this finding, and the review "
                "date exists so somebody will try to check them."
            ),
        )

    if body.indefinite and severity in ACCEPTANCE_NEEDS_AN_END:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"An indefinite acceptance is not available for a {severity} "
                "finding. An acceptance with no end has no premise that can "
                "expire, so nothing will ever bring it back. Set "
                "`accepted_until` instead — at most "
                f"{MAX_ACCEPTANCE_DAYS[severity]} days for {severity}."
            ),
        )

    limit = MAX_ACCEPTANCE_DAYS.get(severity)
    if limit is not None and body.accepted_until is not None:
        days = (body.accepted_until - utcnow().date()).days
        if days > limit:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    f"`accepted_until` is {days} days away; a {severity} finding "
                    f"may be accepted for at most {limit}. Carry it for a shorter "
                    "period and look again, or fix it — an acceptance far longer "
                    "than the remediation target is a deferral wearing a "
                    "decision's clothes."
                ),
            )

    code = str(body.accepted_reason_code or "")

    if code == "cost_exceeds_risk" and severity == "critical":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "`cost_exceeds_risk` is not available for a critical finding. A "
                "critical whose fix costs more than the risk is a conversation "
                "about the architecture, not a status change. If the risk is "
                "genuinely carried, say what makes it survivable — "
                "`compensating_control` or `not_exploitable_here` — and show the "
                "control."
            ),
        )

    # The one premise a scanner can contradict. `sweep_acceptances` already
    # re-opens a `no_vendor_fix` acceptance when a fix later appears; this is
    # the same rule applied at the front rather than six weeks later, because
    # the alternative is writing down a premise the platform can already see
    # is false.
    if code == "no_vendor_fix":
        try:
            rows = catalog.query(
                "SELECT coalesce("
                "json_extract_string(raw_finding_json, '$.fixed_version'), '') "
                "FROM findings WHERE finding_id = ? LIMIT 1",
                [finding_id],
            )
        except Exception:  # noqa: BLE001 — a lake that cannot answer must not
            rows = []      # block a disposition; the sweep still catches it.
        fixed_version = str(rows[0][0]).strip() if rows and rows[0] else ""
        if fixed_version:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"`no_vendor_fix` says no patch exists, and the scan for this "
                    f"finding names one: {fixed_version}. Accepting it would put a "
                    "premise in the register that is already false. Take the fix, "
                    "or accept it on grounds that are true — "
                    "`cost_exceeds_risk` if the upgrade is the problem."
                ),
            )


class DispositionRequestIn(BaseModel):
    """An agent asking for a critical or high finding to be closed (#713)."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["false_positive", "suppressed"]
    reason: str = Field(
        min_length=1,
        max_length=8000,
        description=(
            "What was checked and why the finding is not real here. Frozen into the "
            "evidence an approver reads, beside the finding and its raw scanner record."
        ),
    )


class DispositionRequestOut(BaseModel):
    approval_request_id: str
    tier: str
    state: str
    evidence_digest: str


@router.post(
    "/findings/{finding_id}/disposition-requests",
    response_model=DispositionRequestOut,
    status_code=status.HTTP_201_CREATED,
)
async def request_finding_disposition(
    request: Request, finding_id: str, body: DispositionRequestIn, principal: PrincipalDep
) -> DispositionRequestOut:
    """Ask for a finding to be closed as a false positive (#713, TheHub #61158).

    For an agent's critical, high, medium or low finding. The finding stays
    open. The platform freezes the finding row, its raw scanner record and the
    reason into an approval request under the `finding_disposition` duty,
    tiered by the finding's governing severity - its own, raised to that of any
    toxic combination it is a member of - and applies the disposition only when
    an approver the policy admits says yes. Low and medium may be approved by a
    delegate scoped to a credential purpose (the security champion), never by
    the requester.
    """
    if not principal.may_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requesting a disposition requires write access.",
        )
    settings = request.app.state.settings
    try:
        policy = cached_approval_policy(settings.approval_policy_path)
        created = await asyncio.to_thread(
            create_approval_request,
            request.app.state.db,
            policy,
            duty=finding_disposition.DUTY,
            subject_ref=finding_id,
            requested_by=principal,
            statement=body.reason,
            context={"status": body.status, "reason": body.reason},
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return DispositionRequestOut(
        approval_request_id=created.id,
        tier=created.tier,
        state=created.state,
        evidence_digest=created.evidence_digest,
    )


class ReopenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(
        min_length=1,
        max_length=2000,
        description="Why the disposition no longer stands, or why it needs a second signature.",
    )


class ReopenOut(BaseModel):
    finding_id: str
    previous_status: str
    status: str


#: What reopening may undo. `accepted_risk` is not here: an acceptance has its
#: own route out (revoking the risk acceptance record), which also handles the
#: record's other findings and its approval history.
REOPENABLE = (FindingStatus.FALSE_POSITIVE.value, FindingStatus.SUPPRESSED.value)


@router.post("/findings/{finding_id}/reopen", response_model=ReopenOut)
@off_the_loop(write=True)
def reopen_finding(
    request: Request, finding_id: str, body: ReopenIn, principal: PrincipalDep
) -> ReopenOut:
    """Put a dispositioned finding back to `open` (#713 follow-up).

    Until this there was no way back from `false_positive` or `suppressed`:
    the status route sets dispositions and refuses `open`, rightly, because
    `open` is the scanners' word. But a disposition somebody now doubts - or
    one an agent made before #713, that needs a second signature - had to
    stand or be edited in the lake by hand.

    Any writer may reopen, agents included: reopening only ever adds
    tracking, so it is the direction that needs no approval. Audited with the
    previous status and the reason.
    """
    if not principal.may_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reopening a finding requires write access.",
        )
    reason = body.reason.strip()
    if not reason:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Reopening needs a reason.",
        )
    catalog = request.app.state.catalog
    existing = DashboardQueries(catalog).finding(finding_id)
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No finding {finding_id}."
        )
    previous = str(existing.get("status") or "")
    if previous not in REOPENABLE:
        detail = (
            "An acceptance is ended by revoking its risk acceptance record."
            if previous == FindingStatus.ACCEPTED_RISK.value
            else "Only a false_positive or suppressed finding can be reopened."
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Finding {finding_id} is {previous}. {detail}",
        )
    outcome = update_findings(
        catalog,
        locate_findings(catalog, [finding_id]),
        "status = 'open', resolved_at = NULL, accepted_until = NULL, accepted_reason_code = NULL",
        [],
        only_if_status=previous,
    )
    if not outcome.count:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The finding could not be updated; its status may have just changed.",
        )
    with request.app.state.db.session() as session:
        request.app.state.db.audit(
            session,
            actor=principal.actor,
            action="finding.reopened",
            entity_type="finding",
            entity_id=finding_id,
            repo=existing.get("repo_full_name"),
            capability=existing.get("capability"),
            previous_status=previous,
            reason=reason,
        )
    return ReopenOut(finding_id=finding_id, previous_status=previous, status="open")


@router.patch("/findings/{finding_id}/status", response_model=StatusChangeResult)
async def set_finding_status(
    request: Request, finding_id: str, body: StatusChange, principal: PrincipalDep
) -> StatusChangeResult:
    """Record a human disposition (spec 10 §2.2).

    Admin-only: this changes what the risk-decision engine will decide, so it
    is a write, not a view. Viewers can read every finding and change none of
    them.
    """
    return await apply_finding_status(request, finding_id, body, principal)


async def apply_finding_status(
    request: Request,
    finding_id: str,
    body: StatusChange,
    principal: Any,
    *,
    audit_extra: dict[str, Any] | None = None,
) -> StatusChangeResult:
    """The status route's whole decision, callable from a route that covers
    several findings at once (a cluster, TheHub #60887).

    `audit_extra` lands in the per-finding audit entry beside the status and
    the reason, so a disposition made for a cluster says which cluster, on
    every member's own history.

    Still on the loop's thread (moving it off is TheHub #63367), so it holds
    the write slot from its read of the finding to its audit row: a threaded
    `reopen_finding` or `set_finding_owner` cannot write in between (Fable D1
    on #1339). The decision itself does not await.
    """
    async with _the_write_slot():
        return _apply_finding_status(
            request, finding_id, body, principal, audit_extra=audit_extra
        )


def _apply_finding_status(
    request: Request,
    finding_id: str,
    body: StatusChange,
    principal: Any,
    *,
    audit_extra: dict[str, Any] | None,
) -> StatusChangeResult:
    if not principal.may_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Changing a finding's status requires the 'admin' role; you "
                f"have '{principal.role.value}'."
            ),
        )

    if body.status not in HUMAN_DISPOSITIONS:
        allowed = ", ".join(sorted(s.value for s in HUMAN_DISPOSITIONS))
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"'{body.status.value}' is not a disposition a person may set. "
                f"Allowed: {allowed}. 'open' and 'fixed' are observations owned "
                "by the scanners and the reconciler — hand-setting 'fixed' would "
                "put a claim in the lake that no scan supports."
            ),
        )

    catalog = request.app.state.catalog
    existing = DashboardQueries(catalog).finding(finding_id)
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No finding {finding_id}."
        )

    # #713: an agent may not close a critical or high finding on its own word,
    # and since TheHub #61158 a low or medium one either (unless
    # agent_low_medium_dispositions_governed is off).
    # A false positive or a suppression goes through the governed duty; an
    # acceptance already has one. A person's direct call is unchanged. A
    # member of a high or critical toxic combination is governed at the
    # combination's severity: dispositioning it dissolves the combination
    # (review of #1018).
    if finding_disposition.governed_finding(principal, {**existing, "finding_id": finding_id}):
        governed_route = (
            "POST /api/risk-acceptances"
            if body.status is FindingStatus.ACCEPTED_RISK
            else f"POST /api/dashboard/findings/{finding_id}/disposition-requests"
        )
        own = str(existing.get("severity") or "").lower()
        what = (
            f"a {own} finding"
            if own in finding_disposition.GOVERNED_SEVERITIES
            else f"a {own} finding that is a member of a toxic combination that "
            "raises it (dispositioning it dissolves the combination)"
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"An agent may not set {what} to "
                f"'{body.status.value}' directly: an agent closing a finding is a "
                f"governed decision (#713, TheHub #61158). Use {governed_route}; "
                "someone independent "
                "approves it, and the finding stays open until they do."
            ),
        )

    accepting = body.status is FindingStatus.ACCEPTED_RISK
    if accepting:
        if body.accepted_reason_code is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    "Accepting a risk requires `accepted_reason_code`. The free "
                    "text is what a person reads; the code is what lets a later "
                    "scan contradict the premise — 'no vendor fix' stops being "
                    "true the day a vendor ships one."
                ),
            )
        if body.accepted_until is None and not body.indefinite:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    "Accepting a risk requires either `accepted_until` or an "
                    "explicit `indefinite: true`. An acceptance with no end is "
                    "a decision nobody revisits."
                ),
            )
        if body.accepted_until is not None and body.accepted_until <= utcnow().date():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    f"`accepted_until` is {body.accepted_until.isoformat()}, which "
                    "is not in the future. The next sweep would expire this "
                    "acceptance immediately."
                ),
            )
        _check_acceptance_is_earned(existing, body, catalog, finding_id)
    elif body.accepted_until is not None or body.accepted_reason_code is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "`accepted_until` and `accepted_reason_code` only apply to "
                f"`accepted_risk`, not to '{body.status.value}'."
            ),
        )

    outcome = update_findings(
        catalog,
        locate_findings(catalog, [finding_id]),
        "status = ?, resolved_at = ?, accepted_until = ?, accepted_reason_code = ?",
        [
            body.status.value,
            utcnow(),
            body.accepted_until if accepting else None,
            body.accepted_reason_code if accepting else None,
        ],
    )
    if not outcome.count:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The finding could not be updated; it may have just been compacted.",
        )

    # spec 12 §7: who changed a finding's disposition, and why.
    with request.app.state.db.session() as session:
        request.app.state.db.audit(
            session,
            actor=principal.actor,
            action="finding.status",
            entity_type="finding",
            entity_id=finding_id,
            repo=existing.get("repo_full_name"),
            capability=existing.get("capability"),
            new_status=body.status.value,
            reason=body.reason,
            **(audit_extra or {}),
        )

    # spec 11 §4. Wrapped, because the disposition has already succeeded by
    # the time we get here — the lake is written — and failing the request
    # because a JSONL file could not be opened would undo a real thing to
    # protect a derived one.
    captured = safe_capture(
        capture_dismissal,
        request.app.state.knowledge,
        repo_full_name=str(existing.get("repo_full_name") or ""),
        rule_id=str(existing.get("rule_id") or ""),
        finding_id=finding_id,
        status=body.status.value,
        reason=body.reason,
        capability=str(existing.get("capability") or ""),
        actor=principal.actor,
    )

    if captured is None and body.status is not FindingStatus.FALSE_POSITIVE:
        # Not a failure: only a false positive says anything about the rule.
        # `accepted_risk` means the finding is real and we are living with it,
        # which is a statement about appetite, not detection quality.
        signal = f"recorded; '{body.status.value}' teaches nothing about the rule"
    elif captured is None:
        signal = "recorded, but the learning could not be stored — see the logs"
    elif not body.reason.strip():
        signal = (
            "recorded without a reason — low-confidence and barred from "
            "promotion or dampening (spec 11 §4)"
        )
    elif captured.reconfirmed:
        signal = (
            f"reconfirmed a known learning about {existing.get('rule_id')} "
            f"({captured.entry.observations} observations, confidence "
            f"{captured.entry.confidence:.2f})"
        )
    else:
        signal = f"recorded a new learning about {existing.get('rule_id')}"

    logger.info(
        "Finding %s -> %s by %s (%s)",
        scrub(finding_id),
        body.status.value,
        scrub(principal.actor),
        scrub(signal),
    )

    return StatusChangeResult(
        finding_id=finding_id,
        status=body.status.value,
        reason_supplied=bool(body.reason.strip()),
        retro_signal=signal,
    )


@router.patch("/findings/{finding_id}/owner", response_model=OwnerChangeResult)
@off_the_loop(write=True)
def set_finding_owner(
    request: Request, finding_id: str, body: OwnerChange, principal: PrincipalDep
) -> OwnerChangeResult:
    """Reassign a finding (spec 24 §1.2).

    Admin-only, like the disposition endpoint next to it and for the same
    reason: it changes who is answerable for a piece of work, which is a write.

    A manual assignment survives re-scans — the compaction upsert refuses to
    overwrite `owner_source = 'manual'`. Clearing the owner is therefore not
    "nobody owns this" but "go back to asking CODEOWNERS", which is why the
    null case restores `unresolved` rather than writing a manual null that
    would freeze the finding out of resolution for ever.
    """
    if not principal.may_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Reassigning a finding requires the 'admin' role; you have "
                f"'{principal.role.value}'."
            ),
        )

    catalog = request.app.state.catalog
    existing = DashboardQueries(catalog).finding(finding_id)
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No finding {finding_id}."
        )

    owner = (body.owner or "").strip() or None
    source = "manual" if owner else "unresolved"

    outcome = update_findings(
        catalog,
        locate_findings(catalog, [finding_id]),
        "owner = ?, owner_source = ?",
        [owner, source],
    )
    if not outcome.count:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The finding could not be updated; it may have just been compacted.",
        )

    with request.app.state.db.session() as session:
        request.app.state.db.audit(
            session,
            actor=principal.actor,
            action="finding.owner",
            entity_type="finding",
            entity_id=finding_id,
            repo=existing.get("repo_full_name"),
            capability=existing.get("capability"),
            new_status=owner or "unassigned",
            reason="",
        )

    logger.info(
        "Finding %s owner -> %s by %s",
        scrub(finding_id),
        scrub(owner or "unassigned"),
        scrub(principal.actor),
    )

    return OwnerChangeResult(finding_id=finding_id, owner=owner, owner_source=source)


class ThreatIntelEntryOut(BaseModel):
    """One CVE, matched against every open finding that names it (spec 17 §4.4)."""

    cve_id: str
    in_kev: bool | None = Field(
        default=None,
        description="Null until the refresh has fetched this CVE (`fetched_at` "
        "null too): not checked, which is not the same as not listed.",
    )
    kev_added_at: date | None = None
    kev_due_date: date | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    fetched_at: datetime | None = None
    worst_severity: Severity
    repo_full_names: list[str]
    finding_count: int


@router.get("/threat-intel", response_model=list[ThreatIntelEntryOut])
@off_the_loop
def threat_intel(request: Request, principal: PrincipalDep) -> list[dict[str, Any]]:
    """Every CVE currently matched to an open finding somewhere in the
    portfolio, KEV first then EPSS descending (spec 17 §4.4).

    A CVE with no `ThreatIntelMatch` row yet (the refresh job has not run, or
    ran before this finding existed) is still returned — `in_kev` and both
    scores null — rather than omitted. "Not yet fetched" and "fetched,
    not exploited" must not look the same, and omitting the row is exactly
    how they would.
    """
    with request.app.state.db.session() as session:
        return _queries(request).threat_intel(session)


def surface_rows(session: Session, repo_full_name: str) -> list[RepoSurface]:
    """The repository's declared surfaces, for placing findings (#60828)."""
    return list(
        session.scalars(
            select(RepoSurface)
            .where(RepoSurface.repo_full_name == repo_full_name)
            .order_by(RepoSurface.id)
        )
    )


def _resolve_repo(request: Request, repo_id: str) -> str:
    """Map an onboarding id to its repo full name.

    Deliberately id-only. `owner/repo` contains a slash and cannot be a single
    path segment, and the alternatives — percent-encoding, which plenty of
    proxies normalise away, or a catch-all route — trade a real correctness
    risk for a convenience the callers do not need: every response that links
    here already carries `repo_id`.
    """
    from mykronos.db.models import RepoOnboarding

    with request.app.state.db.session() as session:
        row = session.get(RepoOnboarding, repo_id)
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"No repo {repo_id!r}. This takes the onboarding id from "
                    "/api/dashboard/portfolio, not an owner/repo name."
                ),
            )
        return str(row.github_repo_full_name)


class ReownOut(BaseModel):
    """What a re-derive changed, or would change."""

    model_config = ConfigDict(extra="forbid")

    scanned: int
    changed: int
    protected: int
    by_source: dict[str, int]
    dry_run: bool


@router.post("/repos/{repo_id}/reown", response_model=ReownOut)
async def reown_findings(
    request: Request,
    repo_id: str,
    principal: PrincipalDep,
    dry_run: Annotated[
        bool,
        Query(description="Report what would change and write nothing."),
    ] = True,
) -> ReownOut:
    """Re-derive ownership for a repository's open findings (B-034).

    Ownership resolves at ingest, so a finding written before that code existed
    — or before a repository grew a CODEOWNERS file — keeps whatever was true
    the day it was first seen. On this deployment that left 1001 findings with
    a null `owner_source`: not `unresolved`, which at least records that
    somebody asked, but nothing at all.

    Re-derived rather than migrated, because the answer is not a constant: it
    depends on the repository's CODEOWNERS file *now*, its risk profile *now*,
    and the finding's own path. So this asks the same function ingest asks and
    writes what it says. A SQL update would freeze today's answer as though it
    had always been the answer.

    **Defaults to a dry run.** It rewrites a column people route work by, and
    the safe default for that is to show somebody what would happen.

    A finding assigned by hand is never touched — compaction already treats
    `owner_source = 'manual'` as authoritative, and a backfill that ignored it
    would undo the one kind of ownership a person actually decided.
    """
    if not principal.may_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Writing requires admin."
        )
    repo_full_name = _resolve_repo(request, repo_id)
    catalog = request.app.state.catalog

    rules, readable = await request.app.state.ownership.lookup_for(
        installation_client_for_repo(request, repo_full_name), repo_full_name
    )
    changes, report = reown.plan(
        catalog,
        rules_by_repo={repo_full_name: (rules, readable)},
        profile_owner_by_repo={
            repo_full_name: profile_owner_for_repo(request, repo_full_name)
        },
        repo_full_name=repo_full_name,
    )

    if not dry_run and changes:
        # Grouped, because `update_findings` sets one expression for a batch and
        # a per-finding write would be one lake mutation per row.
        grouped: dict[tuple[str | None, str], list[str]] = {}
        for change in changes:
            key = (change["owner"], change["owner_source"])
            grouped.setdefault(key, []).append(change["finding_id"])
        # On the loop's thread, so in the write slot: a threaded owner change
        # or reopen must not write the lake at the same moment (Fable D1).
        async with _the_write_slot():
            for (owner, source), finding_ids in grouped.items():
                update_findings(
                    catalog,
                    locate_findings(catalog, finding_ids),
                    "owner = ?, owner_source = ?",
                    [owner, source],
                )

    return ReownOut(
        scanned=report.scanned,
        changed=report.changed,
        protected=report.protected,
        by_source=report.by_source,
        dry_run=dry_run,
    )


class RecordGap(BaseModel):
    input: str
    reason: str


class ClosureOut(BaseModel):
    """Whether this finding can close, and what is stopping it.

    Typed rather than a loose dict: this block is the reason the record page
    exists, and a `dict[str, Any]` generates `unknown` in the API types, which
    pushes casts into every consumer and loses the field names at the boundary.
    """

    can_close: bool
    lane: str
    reason: str
    required_absences: int
    #: `datetime` because scan health returns one; serialised as ISO-8601.
    last_run_at: datetime | None = None
    runs: int | None = None
    failure_rate: float | None = None


class FixOut(BaseModel):
    """The change that would close this finding, and what else it closes."""

    fix_id: str
    action: str
    effort: str
    steps: list[str]
    closes: int
    rules: list[str]


class PackageOut(BaseModel):
    """Supply-chain facts, joined rather than duplicated."""

    package_name: str
    ecosystem: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    fixable: bool
    direct: bool | None = None
    advisories: int | None = None


class EnvironmentalFactOut(BaseModel):
    """One statement about one CVSS metric and what became of it (#60827)."""

    metric: str
    value: str
    direction: str
    source_kind: str
    source_id: str
    tier: str
    asserted_by: str
    verified_at: datetime | None = None
    expires_at: datetime | None = None
    applied: bool
    not_applied_reason: str | None = None
    because: str = ""
    #: The surface the fact belongs to; null for the whole repository.
    scope: str | None = None
    #: The control observation that verified it, when one did (#60828).
    evidence_id: str | None = None
    #: fresh | expiring | lapsed | undated, read against now (TheHub #60889).
    freshness: Literal["fresh", "expiring", "lapsed", "undated"] = "undated"
    #: Days since it was verified or confirmed; null when undated.
    age_days: int | None = None
    #: Days until it stops counting; negative once lapsed, null when it never does.
    expires_in_days: int | None = None


class RescoreStepFactOut(BaseModel):
    """One fact on a rescore step: the metric it set, from what to what."""

    metric: str
    from_value: str
    to_value: str
    applied: bool
    direction: str
    because: str = ""
    not_applied_reason: str | None = None
    source_kind: str
    source_id: str
    tier: str
    freshness: Literal["fresh", "expiring", "lapsed", "undated"]
    age_days: int | None = None
    expires_in_days: int | None = None


class RescoreStepOut(BaseModel):
    """One step from the base score to the effective severity (TheHub #60889)."""

    key: Literal["base", "environmental", "effective"]
    label: str
    #: The CVSS score at this step; null for the effective step, which is a word.
    score: float | None = None
    severity: str | None = None
    detail: str
    facts: list[RescoreStepFactOut] = []
    notes: list[str] = []


class SeverityHereOut(BaseModel):
    """This vulnerability's CVSS score, re-read for this system.

    `environmental` equals `base` whenever nothing is known, by construction:
    every undefined modifier takes the base metric's value, so a repository
    with no confirmed risk profile is never quietly discounted. `stated` says
    which of those two situations produced an equal pair.
    """

    vector: str
    #: Null only for a v4.0 vector with no published score.
    base: float | None
    #: Null when not rescored (v4.0, D1): an equal pair would claim a
    #: calculation nobody did.
    environmental: float | None
    moved: bool
    #: Whether anything about this system was actually stated. False with an
    #: equal pair means "nobody has said", not "we checked and it matches".
    stated: bool
    because: list[str]
    #: Who stated the risk-profile facts `because` cites, and when: the
    #: profile's `updated_by` and `updated_at`. A lowered score is only as good
    #: as the statement behind it, so the reader sees whose statement and how
    #: old it is (#60823). Null when no profile exists; `stated_by` is also
    #: null for a profile row that never recorded an author.
    stated_by: str | None = None
    stated_at: datetime | None = None
    #: Where the vector came from: NVD, or the advisory the scanner matched
    #: (TheHub #60824). NVD 3.x > advisory 3.x > v4.0 > a rule vector a person
    #: confirmed (`analyst`, TheHub #60832).
    vector_source: Literal["nvd", "advisory", "analyst"]
    vector_version: str
    #: False for v4.0: shown, never fed to the v3 environmental formula.
    rescored: bool
    #: Every fact the environmental resolver considered, applied or not, each
    #: with its source, tier and reason (TheHub #60827). The arithmetic above
    #: rests only on the applied ones.
    facts: list[EnvironmentalFactOut] = []
    #: The scanner's severity shifted by as many bands as the environment
    #: moved the score, clamped to low..critical.
    effective_severity: str | None = None
    #: When the stored score was computed; null when it was computed on read
    #: because no rescore has reached this finding yet.
    computed_at: datetime | None = None
    #: The working, in order: base, environmental, effective, each with the
    #: facts it rested on and their freshness (TheHub #60889).
    steps: list[RescoreStepOut] = []
    #: Why the stored score was not shown and this was computed on read
    #: instead; null when the stored score is current.
    recomputed_because: str | None = None


class ExploitSourceOut(BaseModel):
    """One source behind an exploitability verdict, with where to check it."""

    source: str
    label: str
    detail: str
    url: str
    observed_at: datetime | None = None


class ExploitFixOut(BaseModel):
    state: Literal["fix_available", "no_fix_published", "not_a_package"]
    fixed_version: str | None = None
    detail: str


class ExploitabilityOut(BaseModel):
    """Can somebody exploit this today, and on whose word (TheHub #60890)."""

    cve_id: str | None = None
    verdict: ExploitVerdict
    summary: str
    #: Every source that spoke, whatever the verdict.
    sources: list[ExploitSourceOut] = []
    #: When the exploit catalogs last answered for this CVE; null if never.
    checked_at: datetime | None = None
    fix: ExploitFixOut


class ReachabilityVerdictOut(BaseModel):
    """Can request input reach this finding? (TheHub #60745)

    `basis` says which analysis answered. `taint` is a Semgrep taint run, for
    the rules named in `taint_reachability.TAINT_SPECS`; `import_floor` is the
    import graph (spec 19 §2.1), for every other rule and for an orphaned
    file. `unreachable` is only ever the floor's answer, and a failed or
    missing taint run is `unknown`. `trace` is cited when `reachable`.
    """

    verdict: Literal["reachable", "unreachable", "unknown"]
    basis: Literal["taint", "import_floor"]
    reason: str
    trace: dict[str, Any] | None = None


class DataflowStepOut(BaseModel):
    file_path: str = ""
    line: int | None = None
    label: str = ""


class DataflowEvidenceOut(BaseModel):
    """What CodeQL dataflow traced for this finding (TheHub #60891).

    Evidence shown beside `reachability`, never in place of it (the
    operator's decision: CodeQL sits beside taint).
    `FindingRecordOut.reachability` (TheHub #60745) stays the verdict; this
    block never changes it, and where the two disagree both are shown.

    `reachable` carries the path CodeQL traced from an entry point.
    `unreachable` means never imported, and carries the evidence that proves
    it. `unknown` says why neither could be shown.
    """

    verdict: Literal["reachable", "unreachable", "unknown"]
    reason: str
    path: list[DataflowStepOut] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    language: str
    analyser: str
    analyser_version: str = ""
    commit_sha: str = ""
    analysed_at: datetime | None = None


class FindingRecordOut(BaseModel):
    """One finding, with everything the platform knows about it (B-032).

    An assembly over services that already exist. The order of the blocks is
    the order somebody asks in: what is it, does it matter *here*, what do I
    do, what happened and can it end.
    """

    model_config = ConfigDict(extra="forbid")

    finding: FindingOut
    repo_full_name: str
    closure: ClosureOut
    fix: FixOut | None
    package: PackageOut | None
    #: Absent where neither NVD nor the scanner's advisory published a vector
    #: — a Semgrep pattern and a ZAP alert never will.
    #: Absent is the honest answer; a fabricated vector would produce a number
    #: that looks like a standard and is not one.
    severity_here: SeverityHereOut | None = None
    #: See PriorDispositionOut. Null when this finding re-asks nothing.
    prior_disposition: PriorDispositionOut | None = None
    missing_context: list[RecordGap]
    #: KEV, EPSS, public exploits and fix availability, with a verdict and
    #: its sources (TheHub #60890). Present on every finding: one with no CVE
    #: says so rather than leaving the block out.
    exploitability: ExploitabilityOut | None = None
    #: Present on every finding; `unknown` where nothing could answer.
    reachability: ReachabilityVerdictOut | None = None
    #: CodeQL dataflow paths and evidence for this finding (TheHub #60891),
    #: shown beside `reachability` and never folded into it. Null when no
    #: CodeQL verdict speaks for it, which is not "unreachable";
    #: `missing_context` says whether anything ran at all.
    dataflow_evidence: DataflowEvidenceOut | None = None
    #: Open dependency-bot pull requests that would close it (TheHub #60915).
    fix_pull_requests: list[FixPullRequestOut] = Field(default_factory=list)
    #: True when GitHub could not be asked, so an empty list means nothing.
    fix_pull_requests_unread: bool = False


def _severity_here(
    request: Request, row: dict[str, Any], profile: Any
) -> SeverityHereOut | None:
    """This finding's CVSS score re-read for this repository, where possible.

    `None` when no vector exists for it anywhere — the finding names no CVE
    and its scanner published no advisory vector (a Semgrep pattern or a ZAP
    alert never will), or NVD has none and the lookup found or reached
    nothing yet. A v4.0-only vector is returned shown and not rescored (D1).
    Inventing a vector from the severity word would produce a figure that
    looks like a published standard and is not one — which is the single
    worst thing this could do, because the number would be quoted.

    **The stored score first** (TheHub #60827): `environment.rescore` keeps
    one `EnvironmentalScore` per finding. Read it when it was computed on the
    vector the finding has now; otherwise resolve the same facts on read, so
    the page never waits for a rescore and never shows a different rule.
    """
    finding_id = str(row.get("finding_id") or "")
    finding = environment.finding_by_id(request.app.state.catalog, finding_id) or {
        **row,
        "asset_id": row.get("repo_full_name"),
    }

    cve_id = extract_cve(str(row.get("rule_id") or ""), str(row.get("title") or ""))
    with request.app.state.db.session() as session:
        # NVD 3.x > advisory 3.x > v4.0 shown only (TheHub #60824, D1), chosen
        # in one place for the record page and the stored scores alike.
        choice = environment.choose_vectors(session, [finding]).get(finding_id)
        stored = (
            session.get(EnvironmentalScore, finding_id)
            if choice is not None and choice.rescored
            else None
        )
        intel = session.get(ThreatIntelMatch, cve_id) if cve_id else None
        in_kev = bool(intel is not None and intel.in_kev)
    if choice is None:
        return None
    if not choice.rescored:
        return SeverityHereOut(
            vector=choice.vector,
            base=choice.base_score,
            environmental=None,
            moved=False,
            stated=False,
            because=[],
            vector_source=choice.source,
            vector_version=choice.version,
            rescored=False,
        )

    # The stored score only while it still describes the evidence (TheHub
    # #60889): a lapsed lowering fact, a changed scanner word or a pending
    # rescore after a fact was written all mean the store is behind, and the
    # page recomputes rather than showing yesterday's answer as today's.
    now = utcnow()
    stale = rescore_panel.stale_reason(
        stored,
        vector=choice.vector,
        scanner_severity=str(row.get("severity") or ""),
        repo_full_name=str(row.get("repo_full_name") or ""),
        onboarding_id=(
            str(profile.repo_onboarding_id)
            if profile is not None and getattr(profile, "repo_onboarding_id", None)
            else None
        ),
        pending=environment.pending(),
        now=now,
        monotonic_now=time.monotonic(),
    )
    if stored is not None and stale is None:
        facts = [environment.Fact.from_dict(raw) for raw in stored.facts_json or []]
        base, env_score = stored.base, stored.environmental
        effective, computed_at = stored.effective_severity, stored.computed_at
    else:
        on_read = environment.score_on_read(
            request.app.state.db, request.app.state.catalog, finding, now=now
        )
        if on_read is None:
            logger.warning("Stored vector for %s is unscoreable", scrub(finding_id[:12]))
            return None
        facts = list(on_read.facts)
        base, env_score = on_read.scored.base, on_read.scored.environmental
        effective, computed_at = on_read.effective_severity, None

    try:
        because = environment.score_vector(choice.vector, facts).because
    except cvss.VectorError:
        return None

    return SeverityHereOut(
        vector=choice.vector,
        base=base,
        environmental=env_score,
        moved=round(env_score, 1) != round(base, 1),
        # Somebody stated something, applied or not. False with an equal pair
        # is "nobody has said", which is a different sentence from "what was
        # said is not yet evidence".
        stated=bool(facts),
        because=list(because),
        stated_by=(profile.updated_by or None) if profile is not None else None,
        stated_at=profile.updated_at if profile is not None else None,
        vector_source=choice.source,
        vector_version=choice.version,
        rescored=True,
        facts=[
            EnvironmentalFactOut(
                metric=f.metric,
                value=f.value,
                direction=f.direction,
                source_kind=f.source_kind,
                source_id=f.source_id,
                tier=f.tier,
                asserted_by=f.asserted_by,
                verified_at=f.verified_at,
                expires_at=f.expires_at,
                applied=f.applied,
                not_applied_reason=f.not_applied_reason,
                because=f.because,
                scope=f.scope,
                evidence_id=f.evidence_id,
                **rescore_panel.freshness(f, now),
            )
            for f in facts
        ],
        effective_severity=effective or None,
        computed_at=computed_at,
        steps=[
            RescoreStepOut.model_validate(step)
            for step in rescore_panel.steps(
                vector=choice.vector,
                vector_source=choice.source,
                vector_version=choice.version,
                base=base,
                environmental=env_score,
                scanner_severity=str(row.get("severity") or ""),
                effective=effective or None,
                facts=facts,
                now=now,
                in_kev=in_kev,
            )
        ],
        recomputed_because=(
            rescore_panel.STALE_REASONS[stale] if stale is not None else None
        ),
    )


@router.get("/findings/{finding_id}/record", response_model=FindingRecordOut)
async def whole_finding_record(
    request: Request, finding_id: str, principal: PrincipalDep
) -> FindingRecordOut:
    """Everything about one finding, in one call (B-032).

    Eleven surfaces held pieces of this: the triage queue had the verdict, the
    findings tab the occurrences, supply chain the fixed version, remediate
    today the fix, scan health whether the lane could close it. Deciding what
    to do about a single finding meant visiting five pages, and three of the
    facts that would change the decision were not on the page where it got
    made.

    Assembled, never recomputed. Two implementations of "which findings does
    this fix close" would eventually disagree and both would look right.
    """
    catalog = request.app.state.catalog
    queries = DashboardQueries(catalog)
    row = queries.finding(finding_id, include_raw=principal.may_see_raw_output)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No finding {finding_id}."
        )

    repo_full_name = str(row.get("repo_full_name") or "")
    capability = str(row.get("capability") or "")

    lanes = {lane["capability"]: lane for lane in queries.scan_health(repo_full_name)}

    with request.app.state.db.session() as session:
        onboarding = (
            session.execute(
                select(RepoOnboarding).where(
                    RepoOnboarding.github_repo_full_name == repo_full_name
                )
            )
            .scalars()
            .first()
        )
        profile = (
            session.execute(
                select(RiskProfile).where(
                    RiskProfile.repo_onboarding_id == (onboarding.id if onboarding else None)
                )
            )
            .scalars()
            .first()
            if onboarding is not None
            else None
        )
        summary = surfaces.for_repo(session, repo_full_name) if onboarding else None
        declared = (
            len(summary.assets) + len(summary.entry_points) + len(summary.trust_boundaries)
            if summary is not None
            else 0
        )

    # Reachability is operational state in Postgres, not the lake: the import
    # graph (spec 19 §2.1) and CodeQL dataflow (TheHub #60891). This read a
    # lake table that never existed, so every record said no analysis had run.
    # Absent is the common case and is a fact worth reporting.
    reach_found: DataflowEvidenceOut | None = None
    analysed = False
    if onboarding is not None:
        with request.app.state.db.session() as session:
            dataflow_reports = list(
                session.execute(
                    select(DataflowReachabilityReport).where(
                        DataflowReachabilityReport.repo_onboarding_id == onboarding.id
                    )
                ).scalars()
            )
            import_graph = session.execute(
                select(ReachabilityReport.id).where(
                    ReachabilityReport.repo_onboarding_id == onboarding.id
                )
            ).first()
            analysed = bool(dataflow_reports) or import_graph is not None
            match = reachability_evidence.for_finding(
                reachability_evidence.index(dataflow_reports), row
            )
            if match is not None:
                reach_found = DataflowEvidenceOut.model_validate(
                    reachability_evidence.as_record(*match)
                )

    pkg_found = finding_record.package_for(
        catalog,
        repo_full_name=repo_full_name,
        package_name=row.get("package_name"),
    )
    cve_id = extract_cve(str(row.get("rule_id") or ""), str(row.get("title") or ""))
    with request.app.state.db.session() as session:
        intel = session.get(ThreatIntelMatch, cve_id) if cve_id else None
        exploit = exploitability.assess(
            cve_id,
            intel,
            package_name=row.get("package_name"),
            fixed_version=(pkg_found or {}).get("fixed_version"),
        )

    # Decided here from the stored report rather than stored per finding, so
    # the import floor and the taint matches always come from the same run.
    with request.app.state.db.session() as session:
        reach_report = (
            session.execute(
                select(ReachabilityReport).where(
                    ReachabilityReport.repo_onboarding_id == onboarding.id
                )
            )
            .scalars()
            .first()
            if onboarding is not None
            else None
        )
        reach_verdict = taint_reachability.verdict_for(
            str(row.get("rule_id") or ""),
            row.get("file_path"),
            row.get("line_start"),
            row.get("line_end"),
            orphaned=(
                set(reach_report.orphaned_paths or [])
                if reach_report is not None and not reach_report.files_unparseable
                else set()
            ),
            taint=taint_reachability.TaintRun.from_submission(
                reach_report.taint if reach_report is not None else None
            ),
        )

    finding_out = FindingOut.model_validate(row)
    with request.app.state.db.session() as session:
        finding_out.source_observations = _source_observations(request, session, row)
    fix_prs, fix_prs_unread = await _fix_pull_requests(request, finding_id, repo_full_name)
    return FindingRecordOut(
        fix_pull_requests=fix_prs,
        fix_pull_requests_unread=fix_prs_unread,
        finding=finding_out,
        repo_full_name=repo_full_name,
        severity_here=_severity_here(request, row, profile),
        # Evidence that this finding re-asks a decision already made, where a
        # provisional advisory id was replaced under it (#280). Never a status.
        prior_disposition=(
            PriorDispositionOut(**prior)
            if (
                prior := finding_record.prior_decision(
                    catalog, repo_full_name=repo_full_name, row=row
                )
            )
            else None
        ),
        closure=ClosureOut(
            **finding_record.closure(capability=capability, lane=lanes.get(capability))
        ),
        fix=(
            FixOut(**found)
            if (
                found := finding_record.fix_for(
                    catalog,
                    repo_full_name=repo_full_name,
                    rule_id=str(row.get("rule_id") or ""),
                )
            )
            else None
        ),
        package=PackageOut(**pkg_found) if pkg_found else None,
        exploitability=ExploitabilityOut.model_validate(exploit),
        reachability=ReachabilityVerdictOut(**reach_verdict.as_dict()),
        dataflow_evidence=reach_found,
        missing_context=[
            RecordGap(**gap)
            for gap in finding_record.missing_context(
                reachability_analysed=analysed,
                surfaces_declared=declared,
                has_risk_profile=profile is not None,
            )
        ],
    )


class ReindexOut(BaseModel):
    """What rebuilding the component inventory found."""

    model_config = ConfigDict(extra="forbid")

    sboms_found: int
    sboms_read: int
    already_indexed: int
    unreadable: int
    components: int
    repos: list[str]
    dry_run: bool


@router.post("/inventory/reindex", response_model=ReindexOut)
@off_the_loop(write=True)
def reindex_inventory(
    request: Request,
    principal: PrincipalDep,
    repo_id: Annotated[str | None, Query()] = None,
    dry_run: Annotated[bool, Query()] = True,
) -> ReindexOut:
    """Rebuild the component inventory from SBOMs already in the archive.

    The extractor runs on Atlas evidence submission, so the index only ever
    learns about a repository the next time it scans. That leaves three cases
    with an archived document and no rows: a repository whose newest SBOM
    predates the extractor, one whose extraction failed (every failure there
    is swallowed deliberately so a truncated SBOM cannot fail an ingest), and
    a lake restored from archive.

    A third read of a file the runner produced. No new scan, no new tool, no
    workflow change: the documents are on disk and this walks them.

    Reads the **newest** SBOM per repository, not every archived one. This
    estate has 177 of them going back months, and a table whose purpose is
    answering "what do we run now" is not improved by every version a library
    has ever been at — "which repositories contain lodash 4.17.20" would start
    returning builds that shipped and moved on.

    Skips anything already indexed, so it is safe to run repeatedly, and
    defaults to a dry run because it writes to a table other views read.
    """
    if not principal.may_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Writing requires admin."
        )

    catalog = request.app.state.catalog
    settings = request.app.state.settings
    scope = _resolve_repo(request, repo_id) if repo_id else None

    archived = inventory.archived_sboms(catalog, repo_full_name=scope)
    indexed = inventory.already_indexed(catalog)

    read = skipped = unreadable = components = 0
    touched: set[str] = set()

    for entry in archived:
        if entry["sbom_ref"] in indexed:
            skipped += 1
            continue
        # Same containment check the ingest path applies: the ref is this
        # platform's own write, and is still resolved and re-checked against
        # the lake root before being opened.
        try:
            source = (settings.datalake_dir / entry["sbom_ref"]).resolve()
            source.relative_to(settings.datalake_dir.resolve())
            document = json.loads(source.read_bytes())
        except (ValueError, OSError, json.JSONDecodeError):
            # Retention prunes archived bytes while the evidence row survives,
            # so a missing file is expected rather than exceptional.
            unreadable += 1
            continue

        rows = inventory.rows_from_sbom(
            document,
            repo_full_name=entry["repo_full_name"],
            commit_sha=entry["commit_sha"],
            scan_run_id=entry["sbom_ref"],
        )
        if not rows:
            unreadable += 1
            continue

        read += 1
        components += len(rows)
        touched.add(entry["repo_full_name"])
        if not dry_run:
            request.app.state.buffer.append("sbom_components", rows)
        indexed.add(entry["sbom_ref"])

    return ReindexOut(
        sboms_found=len(archived),
        sboms_read=read,
        already_indexed=skipped,
        unreadable=unreadable,
        components=components,
        repos=sorted(touched),
        dry_run=dry_run,
    )


class LibraryOut(BaseModel):
    """One library across the estate."""

    package_name: str
    ecosystem: str
    repos: list[str]
    versions: list[str]
    divergent: bool
    direct_anywhere: bool


class LibrariesOut(BaseModel):
    """The estate's dependency surface, for reducing it."""

    model_config = ConfigDict(extra="forbid")

    total_libraries: int
    total_components: int
    repos_covered: int
    shared: int
    divergent: int
    single_use: int
    libraries: list[LibraryOut]
    note: str


@router.get("/libraries", response_model=LibrariesOut)
@off_the_loop
def estate_libraries(
    request: Request,
    principal: PrincipalDep,
    ecosystem: Annotated[str | None, Query(max_length=40)] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 300,
) -> LibrariesOut:
    """Every library the estate carries, and where — the consolidation view.

    The per-repository views answer "what does this service depend on". This
    answers the question one level up, which no existing view could: *how many
    distinct libraries are we maintaining across everything, and which of them
    are we carrying at more than one version?*

    Two reasons to act, and the ordering reflects them. A library in every
    repository is a blast radius — one advisory against it is an estate-wide
    event rather than a ticket. A library at three versions is a
    standardisation target, and the oldest of those is where a CVE lands first
    while the newest gives everybody false comfort.

    Deliberately not filtered to vulnerable packages. The point is to reduce
    the number of distinct dependencies *before* one becomes a finding; a view
    that showed only the ones already causing pain would be the vulnerability
    list again under another name.
    """
    catalog = request.app.state.catalog
    libraries = inventory.estate_libraries(catalog, ecosystem=ecosystem, limit=limit)

    totals = catalog.query(
        "SELECT count(*), count(DISTINCT package_name), count(DISTINCT repo_full_name) "
        "FROM sbom_components"
    ) if catalog.all_files("sbom_components") else [(0, 0, 0)]
    components, distinct, repos = (int(totals[0][0]), int(totals[0][1]), int(totals[0][2]))

    return LibrariesOut(
        total_libraries=distinct,
        total_components=components,
        repos_covered=repos,
        shared=sum(1 for lib in libraries if len(lib.repos) > 1),
        divergent=sum(1 for lib in libraries if lib.divergent),
        single_use=sum(1 for lib in libraries if len(lib.repos) == 1),
        libraries=[LibraryOut(**vars(lib)) for lib in libraries],
        # Said on the response rather than in documentation, because the
        # honest limit of this view changes what somebody should conclude from
        # it: a library missing from an SBOM is missing from here too.
        note=(
            "Built from each repository's most recent SBOM. A repository that "
            "has never produced one is absent rather than clean, and a "
            "dependency the SBOM did not resolve — vendored code, or a library "
            "inside a base image — is outside this view. Container findings "
            "are where the second of those shows up."
        ),
    )


class ProposalOut(BaseModel):
    field: str
    value: Any | None
    confidence: str
    evidence: str
    what_would_settle_it: str | None = None


class ProfileProposalOut(BaseModel):
    """What the platform can and cannot say about a repository (B-041)."""

    model_config = ConfigDict(extra="forbid")

    repo_full_name: str
    already_confirmed: bool
    proposals: list[ProposalOut]
    note: str


@router.get("/repos/{repo_id}/risk-profile/proposal", response_model=ProfileProposalOut)
@off_the_loop
def risk_profile_proposal(
    request: Request, repo_id: str, principal: PrincipalDep
) -> ProfileProposalOut:
    """Propose a risk profile from evidence, for a person to confirm.

    0 of 4 repositories here have one, so `internet_facing`,
    `data_classification` and `business_criticality` are unset everywhere — and
    the triage queue now says out loud that it ranks by severity and threat
    intelligence rather than by risk, because the context it would weigh does
    not exist.

    Asking humans to fill in a form has failed everywhere it has been tried, so
    this proposes and a person confirms. The rule that keeps it honest is that
    an absent field stays absent: a builder that guessed "internal, low
    criticality" whenever it could not tell would be worse than the empty
    profile, because an empty profile is visibly empty and a guessed one looks
    like an answer.

    The most useful thing here is not the proposals. It is
    `what_would_settle_it` on the ones it refuses to guess — the empty form
    becomes a short list of evidence to go and get.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    catalog = request.app.state.catalog

    with request.app.state.db.session() as session:
        onboarding = (
            session.execute(
                select(RepoOnboarding).where(
                    RepoOnboarding.github_repo_full_name == repo_full_name
                )
            )
            .scalars()
            .first()
        )
        profile = (
            session.execute(
                select(RiskProfile).where(
                    RiskProfile.repo_onboarding_id == onboarding.id
                )
            )
            .scalars()
            .first()
            if onboarding is not None
            else None
        )
        summary = surfaces.for_repo(session, repo_full_name) if onboarding else None

    # Name and exposure, not a count: the exposure is the whole answer to
    # `internet_facing`, and it used to be discarded one line before the
    # builder needed it.
    declared = (
        [
            (row.name, row.exposure)
            for group in (
                summary.assets,
                summary.entry_points,
                summary.trust_boundaries,
            )
            for row in group
        ]
        if summary is not None
        else []
    )

    # The ownership ladder's own answer, rather than a second implementation of
    # it — the two disagreeing about who owns a repository would be worse than
    # either being wrong.
    owner_rows = (
        catalog.query(
            "SELECT owner, owner_source FROM findings WHERE asset_id = ? "
            "AND owner IS NOT NULL AND owner <> '' LIMIT 1",
            [repo_full_name],
        )
        if catalog.all_files("findings")
        else []
    )
    owner = str(owner_rows[0][0]) if owner_rows else None
    owner_source = str(owner_rows[0][1]) if owner_rows else None

    proposal = risk_profile_builder.propose(
        catalog,
        repo_full_name,
        declared_surfaces=declared,
        owner=owner,
        owner_source=owner_source,
        already_confirmed=profile is not None,
    )

    return ProfileProposalOut(
        repo_full_name=proposal.repo_full_name,
        already_confirmed=proposal.already_confirmed,
        proposals=[ProposalOut(**vars(item)) for item in proposal.proposals],
        note=(
            "Proposed, not applied. A field this cannot evidence stays unknown "
            "and the score assumes the worst, which is what CVSS's "
            "environmental metrics already do with an undefined modifier — a "
            "comfortable default here would look like an answer."
        ),
    )


class PracticeOut(BaseModel):
    practice_id: str
    group: str
    title: str
    status: str
    evidence: list[str]
    missing: list[str]
    how_to_evidence: str
    nist_800_53: list[str]
    #: Why this practice does not apply to this repository, when it does not.
    #: Separate from `evidence` because "observed something that meets this"
    #: and "observed that this cannot apply" are different claims (B-058).
    not_applicable_because: list[str] = Field(default_factory=list)


class SsdfOut(BaseModel):
    """SSDF adherence for one repository, evidenced rather than asserted."""

    model_config = ConfigDict(extra="forbid")

    repo_full_name: str
    counts: dict[str, int]
    practices: list[PracticeOut]
    note: str


async def _ssdf_assess(
    request: Request, repo_full_name: str, installation_id: Any, default_branch: str,
    *, reporting: set[str], enabled: set[str],
) -> list[ssdf.PracticeResult]:
    """The SSDF assessment, in one place because two surfaces report it.

    The Consult tab answers "what can we evidence to an assessor" and links to
    the Adherence tab. Those two numbers disagreeing would be worse than the
    Consult tab not answering at all — it is the whole basis of that surface
    that every sentence is checkable on the tab it cites. So there is one code
    path and not two similar ones, which is the same reasoning the briefing
    uses for its scoped and estate views.

    The governance read is the part that would have diverged: the first cut of
    Consult passed empty control sets, which agreed with the Adherence tab only
    for as long as the App lacked `administration: read` on every repository.
    """
    confirmed: set[str] = set()
    known: set[str] = set()
    try:
        posture = await governance.read(
            request.app.state.github_factory.for_installation(installation_id),
            repo_full_name,
            default_branch,
            source_paths=_source_paths(request, repo_full_name),
        )
        if posture.readable:
            for control in posture.controls:
                known.add(control.key)
                # `on`, not `pass`. governance.Control speaks on/off/partial/
                # unknown and has since it was written; "pass" is in no branch
                # of it, so this comparison never matched and `confirmed` was
                # always empty. Every readable control reported as "is not
                # enforced" -- including the ones that were on -- so PS.1, PS.2
                # and PW.7 could not reach `met` for any repository however
                # well it was configured.
                #
                # It stayed invisible because the App lacked `administration:
                # read` until 2026-09-04 (B-044): while nothing was readable
                # every control was "could not be read", which is a different
                # sentence and the honest one. Granting the permission is what
                # exposed this, and the Adherence tab disagreeing with the
                # Governance tab about the same three controls is exactly the
                # divergence this function's own docstring exists to prevent.
                #
                # `partial` is deliberately not confirmation. governance scores
                # it 0.5 (governance.py:478) because two approvals is a
                # different claim from one, and an SSDF practice is met or it
                # is not.
                if control.confirmed:
                    confirmed.add(control.key)
    except Exception:  # noqa: BLE001 — capability evidence still stands
        logger.warning(
            "Could not read governance for %s; SSDF practices that depend on "
            "repository controls will report them as unread rather than absent.",
            scrub(repo_full_name),
        )

    # Read from the repository's own file listing, so "this does not apply
    # here" is an observation rather than a checkbox somebody ticked (B-058).
    # A tree that cannot be read claims nothing: `composition.read(None)` is
    # unknown, and unknown yields no inapplicable capabilities at all, so a
    # failed listing understates adherence rather than inflating it.
    paths: list[str] | None = None
    try:
        paths = await request.app.state.github_factory.for_installation(
            installation_id
        ).list_tree(repo_full_name, default_branch)
    except Exception:  # noqa: BLE001
        logger.warning("Could not list %s for SSDF applicability", scrub(repo_full_name))

    return ssdf.assess(
        reporting_capabilities=reporting,
        enabled_capabilities=enabled,
        confirmed_controls=confirmed,
        known_controls=known,
        functions=_ssdf_functions(request, repo_full_name),
        inapplicable_capabilities=composition.inapplicable(composition.read(paths)),
    )


def _ssdf_functions(request: Request, repo_full_name: str) -> dict[str, ssdf.FunctionState]:
    """What the platform's own functions have on record for this repository.

    These are not scan lanes and produce no scan runs, so asking scan health
    about them returns "never reported" however much work they have done — the
    oracle had written 1,382 decisions for this repository while the first cut
    of this endpoint reported PO.4 as unevidenced. On a compliance view an
    understatement is not the safe direction to be wrong in: it gets a team
    told to build something it already has.

    A read that fails reports the function as unread rather than as having
    produced nothing, for the same reason an unreadable control is unknown
    rather than absent.
    """
    catalog = request.app.state.catalog

    def count(table: str, extra: str = "") -> int | None:
        try:
            rows = catalog.query(
                f"SELECT count(*) FROM {table} WHERE repo_full_name = ?{extra}",
                [repo_full_name],
            )
        except Exception:  # noqa: BLE001
            logger.warning("Could not count %s for SSDF: %s", table, scrub(repo_full_name))
            return None
        return int(rows[0][0]) if rows else 0

    states: dict[str, ssdf.FunctionState] = {}

    # The design register — surfaces and controls — is operational rather than
    # lake state, so it is counted here and not through `count()` above. Both
    # halves are required: surfaces alone say what is at stake and name nothing
    # that protects it, and controls alone claim mitigations for an attack
    # surface nobody wrote down. PW.1 asks for the pair, so the pair is what
    # evidences it.
    try:
        from mykronos.db.models import RepoControl, RepoSurface

        with request.app.state.db.session() as design_session:
            surfaces = int(
                design_session.query(RepoSurface)
                .filter(RepoSurface.repo_full_name == repo_full_name)
                .count()
            )
            controls = int(
                design_session.query(RepoControl)
                .filter(RepoControl.repo_full_name == repo_full_name)
                .count()
            )
    except Exception:  # noqa: BLE001 — unread, not empty, same as governance
        logger.warning(
            "Could not read the design register for %s; PW.1 will report it as "
            "unread rather than as absent.",
            scrub(repo_full_name),
        )
    else:
        if surfaces and controls:
            detail = (
                f"{surfaces} declared surface(s) and {controls} declared "
                "control(s) mitigating them"
            )
        elif surfaces:
            detail = (
                f"{surfaces} declared surface(s) and no controls recorded "
                "against them"
            )
        elif controls:
            detail = (
                f"{controls} declared control(s) and no attack surface "
                "recorded for them to mitigate"
            )
        else:
            detail = "no attack surface or controls have been declared"
        states["design_register"] = ssdf.FunctionState(
            evidenced=bool(surfaces and controls), detail=detail
        )

    decisions = count("risk_decisions")
    if decisions is not None:
        states["oracle"] = ssdf.FunctionState(
            evidenced=decisions > 0,
            detail=(
                f"the risk engine has recorded {decisions:,} decisions against a "
                "published policy"
                if decisions
                else "the risk engine has recorded no decisions for this repository"
            ),
        )

    events = count("remediation_events")
    if events is not None:
        states["patchwork"] = ssdf.FunctionState(
            evidenced=events > 0,
            detail=(
                f"auto-remediation has recorded {events:,} events"
                if events
                else "auto-remediation has recorded no events for this repository"
            ),
        )

    # Denominator from the lake, numerator from the Knowledge Store — the same
    # split `maturity._reasoned_ratio` uses, and for the same reason: counting
    # reasoned dismissals out of the store alone asks a population already
    # filtered on the property being measured.
    dismissed = count("findings", " AND status = 'false_positive'")
    reasoned = 0
    store = getattr(request.app.state, "knowledge", None)
    if store is not None:
        try:
            reasoned = sum(
                entry.observations
                for entry in store.list_entries()
                if entry.source_type == "finding_dismissal"
                and entry.repo_full_name == repo_full_name
                and entry.has_reason
            )
        except Exception:  # noqa: BLE001
            logger.warning("Could not read the Knowledge Store for SSDF: %s", scrub(repo_full_name))
    if dismissed is not None:
        states["reasoned_dismissals"] = ssdf.FunctionState(
            evidenced=reasoned > 0,
            detail=(
                f"{reasoned:,} of {dismissed:,} dismissals carry a written reason"
                if reasoned
                else (
                    f"none of {dismissed:,} dismissals carry a written reason"
                    if dismissed
                    else "nothing has been dismissed here, so no root cause has accumulated"
                )
            ),
        )

    return states


@router.get("/repos/{repo_id}/ssdf", response_model=SsdfOut)
async def repo_ssdf(request: Request, repo_id: str, principal: PrincipalDep) -> SsdfOut:
    """Which SSDF practices this repository can evidence (SP 800-218).

    **Evidence, never intent.** A practice is met only when the platform
    observed something that meets it — a lane that *reported*, a control GitHub
    confirmed. An enabled-but-silent capability evidences nothing, because
    otherwise a repository could claim coverage by flipping a toggle, which is
    the move the maturity model was written to refuse.

    **No percentage, deliberately.** "68% SSDF compliant" is the number
    everybody wants and it is not a real quantity: the practices are not
    equally weighted, not equally applicable, and a single number invites
    exactly the rounding this endpoint exists to prevent. Counts by status, and
    the reader does their own arithmetic knowing what it is made of.

    Practices this platform cannot assess are absent rather than reported unmet.
    PO.1 and PO.2 are organisational and no scanner observes them; listing them
    as failures would teach people to ignore the ones that mean something.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    queries = _queries(request)

    # Reporting, not enabled: a lane with successful runs behind it.
    # The same lane the CI page reports on (B-056). A capability whose only
    # successful runs are on a pull-request branch has not scanned the branch
    # this repository is assessed on, and counting it here would evidence a
    # practice from a tree nobody ships.
    reporting = {
        str(lane["capability"])
        for lane in queries.scan_health(
            repo_full_name, lane_branches=_lane_branches(request, repo_full_name)
        )
        if int(lane.get("runs") or 0) > int(lane.get("failed") or 0)
    }

    with request.app.state.db.session() as session:
        row = (
            session.execute(
                select(RepoOnboarding).where(
                    RepoOnboarding.github_repo_full_name == repo_full_name
                )
            )
            .scalars()
            .first()
        )
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{repo_full_name} is not onboarded.",
            )
        enabled = set(row.enabled_capabilities or [])
        installation_id = row.github_installation_id
        default_branch = row.default_branch

    # Read live, the same way the governance panel does. A stored reading
    # carries only a count of controls, and this needs their individual
    # states — and a stale posture is worse than none here, because a
    # compliance view built on a setting somebody changed last week is a
    # claim about a repository that no longer exists.
    results = await _ssdf_assess(
        request, repo_full_name, installation_id, default_branch,
        reporting=reporting, enabled=enabled,
    )

    return SsdfOut(
        repo_full_name=repo_full_name,
        counts=ssdf.summarise(results),
        practices=[PracticeOut(**vars(result)) for result in results],
        note=(
            "Evidenced, not asserted. A capability that is enabled and has never "
            "reported evidences nothing, and a control this platform could not "
            "read is unknown rather than absent. The 800-53 families named against "
            "each practice are cross-references, not claims — whether an SSDF "
            "practice satisfies a given control is an assessor's judgement."
        ),
    )


class TestKindOut(BaseModel):
    key: str
    name: str
    why: str
    presence: str
    evidence: list[str]
    how_to_evidence: str
    outcome: Literal["passing", "failing", "unknown"] | None = None


class TestLaneOut(BaseModel):
    capability: str
    enabled: bool
    runs: int
    succeeded: int
    failed: int
    last_run_at: str | None
    coverage_state: str
    line_coverage: float | None
    outcome: Literal["passing", "failing", "unknown"] = "unknown"
    outcome_branch: str | None = None
    latest_status: str | None = None
    latest_run_at: str | None = None
    last_passed_at: str | None = None
    window_days: int
    window_runs: int
    window_passed: int
    window_failed: int


class TestEstateOut(BaseModel):
    """What testing this repository has evidence of, and what kinds it lacks."""

    model_config = ConfigDict(extra="forbid")

    repo_full_name: str
    counts: dict[str, int]
    kinds: list[TestKindOut]
    lanes: list[TestLaneOut]
    note: str


@router.get("/repos/{repo_id}/tests", response_model=TestEstateOut)
@off_the_loop
def repo_tests(request: Request, repo_id: str, principal: PrincipalDep) -> TestEstateOut:
    """What testing exists here, and what kinds of it do not.

    The Harness tab answers "did the suite pass". This answers the question
    behind it — which *kinds* of testing this repository has evidence of — and
    names the kinds nothing here produces, with what would evidence each.

    **Absent is the answer, not a blank.** A view that shows only the testing
    that exists can never tell anybody what is missing, and what is missing is
    the entire question. Contract, end-to-end, performance, accessibility,
    resilience and post-deploy testing are listed by name whether or not this
    repository does any of them.

    **Coverage is a state, never a bare number.** `never_reported` is not 0%:
    on 2026-09-03 every test run in this estate was in that state — the adapter
    parses Cobertura and JaCoCo, the lake has the columns, and no pipeline was
    writing a coverage document — and rendering it as zero would have been a
    fabricated measurement of 227 real runs.

    **Running is not passing.** Each lane carries its latest outcome on its
    branch (normally the default branch) — `passing`, `failing` or `unknown` —
    with passes and failures over the last `window_days` and when it last
    passed. A kind stays `observed` while its suite is red, because a failing
    suite is still a suite, but its evidence sentence says the latest run
    failed rather than reading as healthy.

    No score. The kinds are not equally applicable — a library needs no
    post-deploy smoke test — so a single figure could only ever penalise a
    repository for correctly not doing something.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    queries = _queries(request)
    health = queries.scan_health(repo_full_name)

    reporting = {
        str(lane["capability"])
        for lane in health
        if int(lane.get("runs") or 0) > int(lane.get("failed") or 0)
    }

    with request.app.state.db.session() as session:
        row = (
            session.execute(
                select(RepoOnboarding).where(
                    RepoOnboarding.github_repo_full_name == repo_full_name
                )
            )
            .scalars()
            .first()
        )
        enabled = set(row.enabled_capabilities or []) if row else set()

    # Demonstrated only. An asserted link is somebody's claim that a test
    # covers a finding; this view is about what the platform watched happen.
    demonstrated = regression.coverage(request.app.state.catalog, repo_full_name).demonstrated

    # Presence says a lane is running; this says whether it is passing, on the
    # branch the lane is about (TheHub #60922). On 2026-10-21 every functional
    # run on main failed and this view still read as evidenced, full stop.
    outcomes = queries.test_lane_outcomes(
        repo_full_name,
        test_estate.TEST_LANES,
        _lane_branches(request, repo_full_name),
        window_days=test_estate.OUTCOME_WINDOW_DAYS,
    )
    lanes = test_estate.lane_health(health, enabled, outcomes)
    kinds = test_estate.assess(
        reporting_capabilities=reporting,
        demonstrated_regressions=demonstrated,
        lanes=lanes,
    )

    return TestEstateOut(
        repo_full_name=repo_full_name,
        counts=test_estate.summarise(kinds),
        kinds=[TestKindOut(**vars(kind)) for kind in kinds],
        lanes=[TestLaneOut(**vars(lane)) for lane in lanes],
        note=(
            "Evidenced, not asserted. A lane that is enabled and has never reported "
            "evidences no testing, and a lane with runs but no coverage document is "
            "reported as never having measured coverage rather than as zero percent. "
            "A lane that reports is evidenced even while it fails; its outcome is "
            "its latest run on the lane's branch, shown beside it."
        ),
    )


class ConsultAnswerOut(BaseModel):
    key: str
    question: str
    answer: str
    tab: str | None
    evidence: list[str]


class ConsultUnanswerableOut(BaseModel):
    question: str
    why: str


class ConsultOut(BaseModel):
    """What this platform knows about one repository, and what it does not."""

    model_config = ConfigDict(extra="forbid")

    repo_full_name: str
    answers: list[ConsultAnswerOut]
    cannot_answer: list[ConsultUnanswerableOut]
    note: str


@router.get("/repos/{repo_id}/consult", response_model=ConsultOut)
async def repo_consult(request: Request, repo_id: str, principal: PrincipalDep) -> ConsultOut:
    """Consult the Champion — ask this platform what it knows about a repository.

    Nine tabs is a filing system, not an answer. This is the answer: the
    questions somebody actually arrives with, each answered from records, each
    naming the tab where the reader can go and disagree with it.

    **Not a chatbot, deliberately.** No model, no free-text box. It answers a
    fixed set of questions and — the part that matters — names the questions it
    *cannot* answer, with the reason. The failure mode of an assistant is not
    saying "I do not know"; it is answering anyway.

    Two reasons for that shape. This repository holds no model API key and must
    not (spec 12 §2), so a chat window would be blocked on the operator exactly
    as the notifier is. And grounding is the hard half regardless: a model
    answering "what should I fix first" is only as good as the facts handed to
    it, and those facts are what this endpoint is. B-043 adds the phrasing
    layer over the same facts once a credential exists.

    **It cannot act.** Every answer is a read. No dispositions, no acceptances,
    no scans started, no pull requests opened.
    """
    repo_full_name = _resolve_repo(request, repo_id)
    queries = _queries(request)
    catalog = request.app.state.catalog

    facts = consult.Facts(repo_full_name=repo_full_name)

    # The briefing already reasons about lanes that cannot close findings, and
    # re-deriving it here would be a second answer to a question that has one.
    try:
        scoped = briefing.build(catalog, asset_id=repo_full_name)
        facts.open_findings = scoped.total_open
        facts.blocked_by_lane = scoped.blocked_findings
        facts.stalled_lanes = tuple(lane.capability for lane in scoped.stalled)
    except Exception:  # noqa: BLE001
        logger.warning("Could not brief %s for consult", scrub(repo_full_name))

    def scalar(sql: str, params: list[Any]) -> int:
        try:
            rows = catalog.query(sql, params)
        except Exception:  # noqa: BLE001
            logger.warning("Consult query failed for %s", scrub(repo_full_name))
            return 0
        return int(rows[0][0]) if rows and rows[0][0] is not None else 0

    facts.critical = scalar(
        "SELECT count(*) FROM findings WHERE asset_id = ? AND status = 'open' "
        "AND severity = 'critical'",
        [repo_full_name],
    )
    facts.high = scalar(
        "SELECT count(*) FROM findings WHERE asset_id = ? AND status = 'open' "
        "AND severity = 'high'",
        [repo_full_name],
    )
    facts.unowned = scalar(
        "SELECT count(*) FROM findings WHERE asset_id = ? AND status = 'open' "
        "AND (owner IS NULL OR owner = '')",
        [repo_full_name],
    )
    facts.accepted = scalar(
        "SELECT count(*) FROM findings WHERE asset_id = ? AND status = 'accepted_risk'",
        [repo_full_name],
    )
    # Unqualified means neither a review date nor a reason. Either alone still
    # leaves a decision somebody can revisit; neither leaves a shrug.
    facts.accepted_unqualified = scalar(
        "SELECT count(*) FROM findings WHERE asset_id = ? AND status = 'accepted_risk' "
        "AND accepted_until IS NULL "
        "AND (accepted_reason_code IS NULL OR accepted_reason_code = '')",
        [repo_full_name],
    )

    health = queries.scan_health(repo_full_name)
    reporting = {
        str(lane["capability"])
        for lane in health
        if int(lane.get("runs") or 0) > int(lane.get("failed") or 0)
    }
    kinds = test_estate.assess(
        reporting_capabilities=reporting,
        demonstrated_regressions=regression.coverage(catalog, repo_full_name).demonstrated,
    )
    facts.test_kinds_total = len(kinds)
    facts.test_kinds_observed = sum(1 for kind in kinds if kind.presence == "observed")
    facts.coverage_measured = any(
        lane.coverage_state == "reported"
        for lane in test_estate.lane_health(health, set())
    )

    with request.app.state.db.session() as session:
        row = (
            session.execute(
                select(RepoOnboarding).where(
                    RepoOnboarding.github_repo_full_name == repo_full_name
                )
            )
            .scalars()
            .first()
        )
        enabled = set(row.enabled_capabilities or []) if row else set()
        installation_id = row.github_installation_id if row else None
        default_branch = row.default_branch if row else ""
        # A separate table, and row-exists is the fact that matters: a profile
        # saying "we do not know yet" is an auditable answer, and no profile at
        # all is why every environmental input defaults to the worst case.
        facts.risk_profile_confirmed = bool(
            row
            and session.execute(
                select(RiskProfile.id).where(RiskProfile.repo_onboarding_id == row.id)
            )
            .scalars()
            .first()
        )

    # Only regressions. A control turned *on* is good news and does not
    # belong in an answer about weakening, and a control that could not be
    # read is a permissions problem wearing a security event's clothes.
    with request.app.state.db.session() as session:
        facts.controls_regressed = tuple(
            dict.fromkeys(
                row.control_key
                for row in governance.recent_drift(session, repo_full_name, limit=50)
                if row.from_state == "on" and row.to_state != "unknown"
            )
        )

    # The same call the Adherence tab makes, not a similar one. This answer
    # links to that tab, and two numbers that disagree would undo the only
    # thing that makes this surface trustworthy.
    ssdf_results = await _ssdf_assess(
        request, repo_full_name, installation_id, default_branch,
        reporting=reporting, enabled=enabled,
    )
    facts.ssdf_total = len(ssdf_results)
    facts.ssdf_met = sum(1 for r in ssdf_results if r.status == "met")

    return ConsultOut(
        repo_full_name=repo_full_name,
        answers=[ConsultAnswerOut(**vars(a)) for a in consult.build(facts)],
        cannot_answer=[ConsultUnanswerableOut(**vars(u)) for u in consult.UNANSWERABLE],
        note=(
            "Answered from this platform's own records. Every answer names the tab "
            "it came from, so you can check it. It cannot act, and the questions it "
            "cannot answer are listed rather than guessed at."
        ),
    )


class JobHealthOut(BaseModel):
    name: str
    status: str
    detail: str
    last_succeeded_at: datetime | None
    consecutive_failures: int


class DependencyHealthOut(BaseModel):
    name: str
    reachable: bool
    detail: str
    #: False when this deployment does not have the dependency at all. Not a
    #: failure, and it does not make the page `degraded` (B-014).
    configured: bool = True


class CiStallJobOut(BaseModel):
    """One lane whose latest finished build errored (`ci_stall.ErroredJob`)."""

    pipeline: str
    job: str
    build: str | None = None
    started_at: datetime
    #: A browser link, or null: never a loopback address (TheHub #60924).
    url: str | None = None


class CiStallOut(BaseModel):
    """Is Concourse stalled - many lanes erroring together (TheHub #60975)?"""

    #: red | green | unknown. Unknown is "could not ask", never green.
    status: str
    detail: str
    #: Red: the lanes in the window. Otherwise every unpaused errored lane.
    jobs: list[CiStallJobOut]
    #: The fixed order of repair, the same every time.
    checklist: list[str]
    threshold: int
    window_minutes: int
    jobs_inspected: int = 0
    #: When this stall's notice was delivered; null if it has not been.
    notified_at: datetime | None = None


class CredentialOut(BaseModel):
    """A credential a person may need to act on (TheHub #60974).

    State and dates only. This page is served on an internet-exposed
    dashboard, so no hash, hash prefix, token id or label is carried, and
    `extra="forbid"` keeps one from being added in passing.
    """

    model_config = ConfigDict(extra="forbid")

    #: "ingestion_token" | "agent_credential"
    kind: str
    repo_full_name: str | None = None
    actor: str | None = None
    #: "due" | "unverified" | "dependabot_unsynced" | "expiring". Only `due` is
    #: a reason to rotate; `dependabot_unsynced` asks for a permission on the
    #: App (TheHub #60855).
    state: str
    rotate_after: datetime | None = None
    expires_at: datetime | None = None
    #: Negative once the date has passed.
    days_until_due: float
    action: str
    #: Why a `dependabot_unsynced` token is missing its Dependabot copy, as the
    #: sweep recorded it (TheHub #60855). Empty for every other row.
    reason: str = ""
    #: When that reason was first recorded.
    recorded_at: datetime | None = None
    #: Who acts on it ("operator" or "hubops"); empty when not known.
    owner: str = ""


class PlatformHealthOut(BaseModel):
    """Whether this platform is itself working."""

    model_config = ConfigDict(extra="forbid")

    degraded: bool
    jobs: list[JobHealthOut]
    dependencies: list[DependencyHealthOut]
    ci_stall: CiStallOut
    #: Ingestion tokens left for a person and agent credentials expiring within
    #: 7 days. Not part of `degraded`: a token awaiting rotation is work to do,
    #: not the platform failing.
    credentials: list[CredentialOut] = Field(default_factory=list)
    note: str


async def _ci_stall_now(request: Request) -> CiStallOut:
    """The stall assessment, read live: a cached "is CI stalled" is worth
    nothing for the reason a cached Vault probe is not."""
    settings = request.app.state.settings
    if not settings.concourse_url:
        stall = ci_stall.unknown("No Concourse is configured for this deployment.")
    else:
        client = ConcourseClient(
            settings.concourse_url,
            team=settings.concourse_team,
            external_url=settings.concourse_external_url,
            ca_cert=settings.concourse_ca_cert,
        )
        payload = await asyncio.to_thread(client.all_jobs)
        stall = platform_health.assess_ci_stall(payload, link=client.build_url)
    notified_at = None
    if stall.red:
        with request.app.state.db.session() as session:
            episode = ci_stall.open_episode(session)
            notified_at = episode.notified_at if episode is not None else None
    return CiStallOut(
        status=stall.status,
        detail=stall.detail,
        jobs=[CiStallJobOut(**vars(job)) for job in stall.jobs],
        checklist=list(ci_stall.CHECKLIST),
        threshold=ci_stall.STALL_THRESHOLD,
        window_minutes=int(ci_stall.STALL_WINDOW.total_seconds() // 60),
        jobs_inspected=stall.jobs_inspected,
        notified_at=notified_at,
    )


def _annotate_nvd_backlog(
    db: Any, settings: Any, jobs: list[platform_health.JobHealth]
) -> None:
    """Say on the `nvd-vectors` row how many CVEs still wait, and for how long
    (TheHub #61034). Until a CVE has a vector its environmental score cannot
    be computed, and a job that is green while 3,603 wait is not saying so."""
    from mykronos import threat_intel

    for job in jobs:
        if job.name != threat_intel.NVD_JOB or job.status == "disabled":
            continue
        with db.session() as session:
            backlog = threat_intel.vector_backlog(session)
        budget = threat_intel.nvd_budget(threat_intel.nvd_api_key(settings.nvd_api_key))
        job.detail = (
            f"{job.detail} - "
            f"{backlog.detail(budget, settings.nvd_vector_interval_seconds)}"
        )


@router.get("/platform-health", response_model=PlatformHealthOut)
async def platform_health_page(request: Request, principal: PrincipalDep) -> PlatformHealthOut:
    """Is the platform itself working?

    It tells four repositories what is wrong with them and had no surface
    saying whether it was running. Everything needed already existed —
    `self_check` probes ingestion, Vault and Concourse, and every scheduled job
    passes through one runner — and all of it went to a log file nobody tails.

    **A caught failure is the quiet kind.** The job runner catches every
    exception, logs it, and retries on the next tick. That is correct, and it
    means a job which has thrown on every run for a fortnight is
    indistinguishable from outside from one that has never had a problem.

    The jobs whose silence matters most are the ones nothing else notices. If
    `absences` stops, findings never close and every count on every page drifts
    wrong in the reassuring direction — the CI failure this codebase keeps
    writing about, happening inside the platform instead.

    **Three states kept apart** because they need three different things done:
    a failing job has an error to read, a late job has a scheduler to check,
    and one that has never run is a deployment that came up without it.

    Dependencies are probed live. A cached answer to "is Vault sealed" is worth
    nothing — that is the question somebody asks precisely when they suspect
    the cache.
    """
    now = utcnow()
    started_at = getattr(request.app.state, "started_at", None)

    with request.app.state.db.session() as session:
        rows = list(session.execute(select(JobRun).order_by(JobRun.name)).scalars())
    jobs = [platform_health.assess_job(row, now=now, started_at=started_at) for row in rows]

    settings = request.app.state.settings
    try:
        await asyncio.to_thread(_annotate_nvd_backlog, request.app.state.db, settings, jobs)
    except Exception:  # noqa: BLE001 - job health still stands
        logger.warning("Could not count the NVD vector backlog")
    dependencies: list[platform_health.DependencyHealth] = []
    try:
        for name, result in await jobs_self_check(settings):
            if name == "ingestion":
                # Judged by what it serves, not by a probe this network cannot
                # make (TheHub #60905): the lake is read only when the probe
                # failed, so a healthy check costs nothing extra.
                hours = (
                    None
                    if result.reachable
                    else await asyncio.to_thread(
                        jobs_module.hours_since_an_actions_upload, settings.datalake_dir
                    )
                )
                dependency = platform_health.assess_ingestion(
                    result, hours_since_actions_upload=hours
                )
                dependency.detail = scrub(dependency.detail)
                dependencies.append(dependency)
                continue
            dependencies.append(
                platform_health.DependencyHealth(
                    name=name,
                    reachable=result.reachable,
                    detail=scrub(result.detail),
                    configured=result.configured,
                )
            )
    except Exception:  # noqa: BLE001 — job health still stands
        logger.warning("Self-check failed while rendering platform health")

    probe = await asyncio.to_thread(reviewer_key.current, request.app.state.db)
    stale = probe is not None and reviewer_key.is_stale(probe, request.app.state.settings)
    dependencies.append(platform_health.assess_reviewer_key(probe, stale=stale))

    stall = await _ci_stall_now(request)
    health = platform_health.PlatformHealth(
        jobs=jobs, dependencies=dependencies, ci_stalled=stall.status == "red"
    )
    credentials = await asyncio.to_thread(
        platform_health.credentials_needing_attention, request.app.state.db, now=now
    )

    return PlatformHealthOut(
        degraded=health.degraded,
        jobs=[JobHealthOut(**vars(job)) for job in jobs],
        dependencies=[DependencyHealthOut(**vars(dep)) for dep in dependencies],
        ci_stall=stall,
        credentials=[
            CredentialOut(
                kind=c.kind,
                repo_full_name=c.repo_full_name,
                actor=c.actor,
                state=c.state,
                rotate_after=c.rotate_after,
                expires_at=c.expires_at,
                days_until_due=c.days_until_due,
                action=c.action,
                reason=c.reason,
                recorded_at=c.recorded_at,
                owner=c.owner,
            )
            for c in credentials
        ],
        note=(
            "A job that fails is caught, logged and retried, which is right and is "
            "also what makes it invisible. These rows are the record that log line "
            "never was. A job with no successful run since this process started is "
            "reported as fine until twice its interval has passed."
        ),
    )


class DeploymentOut(BaseModel):
    """What one repository is running, next to what was scanned (#361)."""

    model_config = ConfigDict(extra="forbid")

    repo_full_name: str
    #: not_configured | ok | unreachable | unparsed
    status: str
    deployed_revision: str | None
    deployed_revision_at: datetime | None
    scanned_revision: str | None
    #: True, False, or null for "cannot say". Never a defaulted False: most
    #: repositories have no probe, and inventing a divergence for them would
    #: be the same class of wrong answer this endpoint exists to prevent.
    matches_scan: bool | None
    probe_url: str
    #: How far this deployment is behind its default branch (#452). Null
    #: when no probe is configured.
    lag: DeployLagOut | None = None
    #: Where the probe comes from: `configured` (a URL set on the
    #: repository), derived from MYKRONOS_HUB_API_URL, or this process's
    #: MYKRONOS_BUILD_SHA. Empty when there is none (TheHub #60918).
    probe_source: str = ""
    #: What stops the probe answering, by setting or route name. Never a value.
    missing: list[str] = Field(default_factory=list)


class DeploymentsOut(BaseModel):
    """The answer to "is what I am reporting on what you are running?"."""

    model_config = ConfigDict(extra="forbid")

    repos: list[DeploymentOut]
    #: Repositories running a revision other than the newest one scanned.
    #: The list the 2026-09-13 gap would have appeared in.
    diverged: int
    #: Active repositories with no probe, stored or derived. A coverage number, not an
    #: error — but it is the denominator that makes `diverged: 0` meaningful,
    #: and omitting it is how "nothing is wrong" and "nothing is measured"
    #: become indistinguishable.
    not_configured: int
    #: Repositories whose production is behind (or diverged from) its default
    #: branch, by the last sweep's GitHub compare (#452).
    behind: int = 0


@router.get("/deployments", response_model=DeploymentsOut)
@off_the_loop
def deployments_page(request: Request, principal: PrincipalDep) -> DeploymentsOut:
    """What each repository is actually running.

    Reads the revision recorded by the `deployment-probe` job rather than
    probing live. A live probe here would make the page slow and, worse, would
    make this endpoint the only place the answer exists — the value is in the
    job running on a timer whether or not anybody opens the page, because the
    failure being caught is one nobody was looking for.

    `scanned_revision` is the newest commit any capability scanned. When it
    differs from `deployed_revision`, every open and closed finding for that
    repository describes code that is not the code serving traffic.
    """
    from mykronos.db.models import RepoOnboarding

    scanned = latest_scanned_revisions(request.app.state.catalog)
    settings = request.app.state.settings
    rows: list[DeploymentOut] = []
    with request.app.state.db.session() as session:
        onboardings = session.scalars(
            select(RepoOnboarding).where(RepoOnboarding.status == "active")
        ).all()
        for row in onboardings:
            setup = probe_setup_for(row, settings)
            state = DeploymentState(
                repo_full_name=row.github_repo_full_name,
                status=row.deployment_probe_status or "not_configured",
                revision=row.deployed_revision,
                observed_at=row.deployed_revision_at,
                scanned_revision=scanned.get(row.github_repo_full_name),
            )
            rows.append(
                DeploymentOut(
                    repo_full_name=state.repo_full_name,
                    status=state.status,
                    deployed_revision=state.revision,
                    deployed_revision_at=state.observed_at,
                    scanned_revision=state.scanned_revision,
                    matches_scan=state.matches_scan,
                    probe_url=setup.url,
                    lag=deploy_lag_out(unrecorded_lag(row, probed=setup.configured)),
                    probe_source=setup.source,
                    missing=setup.missing,
                )
            )

    rows.sort(key=lambda r: r.repo_full_name)
    return DeploymentsOut(
        repos=rows,
        diverged=sum(1 for r in rows if r.matches_scan is False),
        not_configured=sum(1 for r in rows if not r.probe_source),
        behind=sum(
            1 for r in rows if r.lag is not None and r.lag.status in ("behind", "diverged")
        ),
    )
