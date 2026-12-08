"""The agent work queue: what needs doing, and what the platform does not know
(spec 36 §2–§3).

An agent operating this platform arrives with one question: *what needs doing,
and what don't you know?* Nine surfaces answer nine narrower questions, and
assembling the answer by hand is where `_unknown` flags get dropped and labels
get misread (#319). This module is that assembly, done once, from inputs the
platform already computes. It adds no analysis of its own: every item cites the
record it came from, the same rule `triage_story` and the Oracle's
`inputs_snapshot` follow.

Three things are decided here and nowhere else:

**The order.** Platform problems first, because a dead lane freezes every
finding in it and work on a frozen finding cannot be observed (D-098); findings
last. Within a band: severity, then size, then `item_id`, so the same state
gives the same order on every call.

**What could not be read.** A source that failed is listed in `unknown` and
contributes no items. It is never an empty list, which would claim the source
was asked and is clean.

**Which caveats apply.** Each is a fact the platform holds about a kind of
finding or record that an agent would otherwise have to remember (§3). Codes are
stable so an agent can branch on them; the sentences are for a person.

What it does not decide is anything an action does. `governed_by` is computed
with the same function the route uses, so the queue cannot promise a direct
write the route will refuse, but the route still makes the decision.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

from mykronos import finding_disposition
from mykronos.adminauth import Principal
from mykronos.approvals.delegation_notices import DelegationNotice
from mykronos.briefing import Briefing
from mykronos.dependabot_remedy import remedy_for
from mykronos.read_coverage import ReadCoverage
from mykronos.risk_acceptance import LIVE

#: Bands, in the order an agent works them (spec 36 §2.2).
BAND_PLATFORM = 1
BAND_COMPOSITE = 2
BAND_APPROVAL = 3
BAND_ACCEPTANCE = 4
BAND_TOKEN = 5
BAND_FINDING = 6
#: Below the findings (TheHub #60798). Source no analyser reads produces no
#: finding to work, and closing the gap is a tool choice for the repository,
#: so it never displaces a finding that can be fixed today.
BAND_ANALYSER_GAP = 7

#: Every kind of work item `build` can emit, in band order (spec 36 §2.2).
#:
#: The single source of the list. `agent-playbooks-v1.yaml` must hold exactly
#: one playbook per entry and `mykronos.playbooks` refuses a file that does
#: not; `WorkItem` refuses a kind not named here, so a new item kind cannot
#: reach an agent without a playbook being written for it first (spec 36 §5).
KINDS: tuple[str, ...] = (
    "lane_stalled",
    "ci_job_failing",
    "ci_job_paused",
    "platform_job_unhealthy",
    "toxic_combination",
    "public_exposure",
    "approval_needs_info",
    "delegation_attention",
    "pull_request_attention",
    "acceptance_attention",
    "token_delivery",
    "triage",
    "analyser_gap",
)

#: An acceptance this close to `expires_at` is surfaced before it lapses.
ACCEPTANCE_LEAD_DAYS = 14

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

#: Observations at these severities make an exposed endpoint a work item.
_EXPOSURE_SEVERITIES = ("critical", "high")


@dataclass
class Evidence:
    source: str
    ref: str
    detail: str = ""


@dataclass
class Precondition:
    description: str
    #: False when unmet, None when the platform cannot say.
    met: bool | None
    #: The `item_id` whose completion meets this, when it is in the queue.
    blocked_by: str | None = None


@dataclass
class ActionRef:
    label: str
    method: str
    path: str
    effect: str
    #: The approval duty this call is routed through for this principal, or
    #: None when the route writes directly.
    governed_by: str | None = None


@dataclass
class Caveat:
    code: str
    detail: str


@dataclass
class WorkItem:
    item_id: str
    kind: str
    band: int
    title: str
    summary: str
    done_when: str
    repo_full_name: str = ""
    severity: str | None = None
    #: How many findings this item holds open or covers; a tiebreak within a
    #: band, so the larger of two equal items comes first.
    weight: int = 0
    evidence: list[Evidence] = field(default_factory=list)
    preconditions: list[Precondition] = field(default_factory=list)
    actions: list[ActionRef] = field(default_factory=list)
    caveats: list[Caveat] = field(default_factory=list)
    #: `<kind>@<version>` of the playbook that says how to work this item
    #: (spec 36 §5), stamped by `build`. Read it from
    #: `GET /api/agent/playbooks/{kind}`.
    playbook: str = ""

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError(
                f"Work item kind {self.kind!r} is not in agent_work.KINDS; add it there "
                "and write its playbook in agent-playbooks-v1.yaml."
            )


@dataclass
class Waiting:
    """Something that needs no action, listed so it is not mistaken for work."""

    kind: str
    ref: str
    repo_full_name: str
    detail: str


@dataclass
class Unknown:
    source: str
    detail: str


@dataclass
class WorkQueue:
    generated_at: datetime
    actor: str
    actor_kind: str
    items: list[WorkItem] = field(default_factory=list)
    waiting: list[Waiting] = field(default_factory=list)
    unknown: list[Unknown] = field(default_factory=list)


def _sort_key(item: WorkItem) -> tuple[int, int, int, str]:
    return (
        item.band,
        _SEVERITY_ORDER.get(str(item.severity or ""), 5),
        -item.weight,
        item.item_id,
    )


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


# ---------------------------------------------------------------------------
# Band 1: the platform


def lane_id(repo: str, capability: str) -> str:
    return f"lane_stalled:{repo}:{capability}"


def _lane_items(briefing: Briefing) -> list[WorkItem]:
    items = []
    for lane in briefing.stalled:
        last = lane.last_success.isoformat() if lane.last_success else "never"
        # The briefing names the lane's routes by onboarding id, and names none
        # when the repository has no onboarding row (#60739), so its action is
        # passed through as it stands: no dead path is offered.
        actions = (
            []
            if lane.action is None
            else [
                ActionRef(
                    label=lane.action.label,
                    method=lane.action.method,
                    path=lane.action.path,
                    effect=lane.action.effect,
                )
            ]
        )
        summary = lane.detail or f"The {lane.capability} lane is {lane.reason}."
        if lane.reason == "blocked" and lane.blocked_by:
            summary += f" It waits on {lane.blocked_by}, which is the lane to repair."
        items.append(
            WorkItem(
                item_id=lane_id(lane.repo_full_name, lane.capability),
                kind="lane_stalled",
                band=BAND_PLATFORM,
                repo_full_name=lane.repo_full_name,
                weight=lane.open_findings,
                title=f"{lane.capability} for {lane.repo_full_name} is {lane.reason}",
                summary=summary,
                done_when=(
                    f"Two successful {lane.capability} runs. Until then none of its "
                    f"{lane.open_findings} open finding(s) can close, however well fixed."
                ),
                evidence=[
                    Evidence(
                        source="briefing.stalled",
                        ref=f"{lane.repo_full_name}/{lane.capability}",
                        detail=(
                            f"{lane.consecutive_failures}"
                            f"{'+' if lane.streak_capped else ''} consecutive failure(s); "
                            f"last success {last}"
                        ),
                    ),
                    *(
                        [
                            Evidence(
                                source="scan_run",
                                ref=f"/api/dashboard/scan-runs/{lane.last_scan_run_id}",
                                detail=(
                                    "the lane's most recent run: its outcome, what it "
                                    "changed, and the raw tool output it archived"
                                ),
                            )
                        ]
                        if lane.last_scan_run_id
                        else []
                    ),
                ],
                actions=actions,
            )
        )
    return items


def _held_behind(briefing: Briefing, pipeline: str, job: str) -> list[Evidence]:
    """The lanes this red or paused job is stopping (TheHub#349).

    Not an item of their own: the work is on the root, and an item per held
    lane would send an agent to re-run jobs that cannot run. Attached as
    evidence to the root's item instead, which is what its playbook asks to be
    handed to a person ("what depends on the job").
    """
    return [
        Evidence(
            source="concourse",
            ref=f"{held.pipeline}/{held.job}",
            detail=(
                f"did not run: behind {held.root} ({held.root_state})"
                + ("" if held.blocked_by == held.root else f" via {held.blocked_by}")
            ),
        )
        for held in sorted(briefing.blocked, key=lambda b: b.job)
        if held.pipeline == pipeline and held.root == job
    ]


def _ci_items(briefing: Briefing) -> list[WorkItem]:
    items = []
    for job in briefing.failing:
        items.append(
            WorkItem(
                item_id=f"ci_job_failing:{job.pipeline}/{job.job}",
                kind="ci_job_failing",
                band=BAND_PLATFORM,
                title=f"{job.pipeline}/{job.job} is failing",
                summary=(
                    "Failing on its trigger and not paused. Read the failed build's "
                    "output first; a re-run of a broken job fails again."
                ),
                done_when="The job's latest build succeeds.",
                evidence=[
                    Evidence(
                        source="concourse",
                        ref=job.build_url or f"{job.pipeline}/{job.job}",
                        detail=f"last status {job.last_status}",
                    ),
                    *_held_behind(briefing, job.pipeline, job.job),
                ],
            )
        )
    for paused in briefing.paused:
        items.append(
            WorkItem(
                item_id=f"ci_job_paused:{paused.pipeline}/{paused.job}",
                kind="ci_job_paused",
                band=BAND_PLATFORM,
                title=f"{paused.pipeline}/{paused.job} is paused",
                summary=(
                    "Somebody switched this job off. The build that was running when it "
                    "stopped is usually why; read it before unpausing."
                ),
                done_when="The job is unpaused and its next build succeeds.",
                evidence=[
                    Evidence(
                        source="concourse",
                        ref=paused.build_url or f"{paused.pipeline}/{paused.job}",
                        detail=f"last status {paused.last_status}",
                    ),
                    *_held_behind(briefing, paused.pipeline, paused.job),
                ],
            )
        )
    return items


def _job_items(briefing: Briefing) -> list[WorkItem]:
    items = []
    for job in briefing.unhealthy_jobs:
        name = str(getattr(job, "name", ""))
        status = str(getattr(job, "status", ""))
        items.append(
            WorkItem(
                item_id=f"platform_job_unhealthy:{name}",
                kind="platform_job_unhealthy",
                band=BAND_PLATFORM,
                weight=int(getattr(job, "consecutive_failures", 0) or 0),
                title=f"Scheduled job {name} is {status}",
                summary=str(getattr(job, "detail", "")),
                done_when="The job's next run succeeds.",
                evidence=[Evidence(source="job_runs", ref=name, detail=status)],
            )
        )
    return items


# ---------------------------------------------------------------------------
# Band 2: composite risk


def _toxic_items(briefing: Briefing) -> list[WorkItem]:
    dark = list((briefing.toxic_coverage or {}).get("cannot_fire") or [])
    items = []
    for combo in briefing.toxic:
        repo = str(combo.get("repo_full_name") or "")
        members = list(combo.get("members") or [])
        caveats = []
        if combo.get("partly_accepted"):
            caveats.append(
                Caveat(
                    "partly_accepted",
                    "A member is an accepted risk. The combination still counts: "
                    "accepting half of a toxic pair does not make the pair go away.",
                )
            )
        if dark:
            caveats.append(
                Caveat(
                    "rules_cannot_fire",
                    f"{len(dark)} combination rule(s) cannot fire on the data the lake "
                    "holds; no combination from them is not evidence of none.",
                )
            )
        combination_id = str(combo.get("combination_id") or "")
        # No action. The groom route answers 410 for every combination since
        # D-161, and offering it sent an agent to a call that cannot succeed
        # (#60756). The story is filed in TheHub; the playbook says how.
        items.append(
            WorkItem(
                item_id=f"toxic_combination:{repo}:{combination_id}",
                kind="toxic_combination",
                band=BAND_COMPOSITE,
                repo_full_name=repo,
                severity=str(combo.get("severity") or "") or None,
                weight=len(members),
                title=f"{combo.get('name')} in {repo}",
                summary=str(combo.get("rationale") or ""),
                done_when=(
                    "Any one member closes and the combination stops firing. Fixing one "
                    "half usually closes the finding without closing the risk; fix both."
                ),
                evidence=[
                    Evidence(
                        source="toxic.detect",
                        ref=str(m.get("finding_id") or ""),
                        detail=f"{m.get('severity')} {m.get('rule_id')}",
                    )
                    for m in members
                ],
                actions=[],
                caveats=caveats,
            )
        )
    return items


def _exposure_items(
    briefing: Briefing, *, now: datetime, probe_interval_seconds: int
) -> list[WorkItem]:
    items = []
    stale_after = timedelta(seconds=2 * max(probe_interval_seconds, 1))
    for endpoint in briefing.exposure:
        serious = [
            o
            for o in (endpoint.get("observations") or [])
            if str(o.get("severity") or "") in _EXPOSURE_SEVERITIES
        ]
        if not serious:
            continue
        worst = min(
            (str(o.get("severity")) for o in serious), key=lambda s: _SEVERITY_ORDER[s]
        )
        caveats = []
        probed = endpoint.get("last_probed_at")
        if probed:
            when = _aware(datetime.fromisoformat(str(probed)))
            if now - when > stale_after:
                caveats.append(
                    Caveat(
                        "probe_stale",
                        f"Last probed {when.isoformat()}, more than two probe intervals "
                        "ago. What an anonymous visitor gets today may differ.",
                    )
                )
        url = str(endpoint.get("url") or "")
        items.append(
            WorkItem(
                item_id=f"public_exposure:{endpoint.get('id')}",
                kind="public_exposure",
                band=BAND_COMPOSITE,
                repo_full_name=str(endpoint.get("repo_full_name") or ""),
                severity=worst,
                weight=len(serious),
                title=f"{url} gives an anonymous visitor something {worst}",
                summary="; ".join(str(o.get("title") or "") for o in serious),
                done_when=f"The next probe of {url} observes nothing high or critical.",
                evidence=[
                    Evidence(
                        source="exposure",
                        ref=url,
                        detail=f"{o.get('severity')} {o.get('kind')}: {o.get('detail')}",
                    )
                    for o in serious
                ],
                caveats=caveats,
            )
        )
    return items


# ---------------------------------------------------------------------------
# Band 3: the principal's own approval requests


def _approval_items(requests: list[dict[str, Any]]) -> tuple[list[WorkItem], list[Waiting]]:
    items: list[WorkItem] = []
    waiting: list[Waiting] = []
    for req in requests:
        if req.get("duty") == PULL_REQUEST_DUTY:
            # A pull request is `pull_request_attention`'s, from its own input,
            # so one request is never two items (TheHub #60797).
            continue
        if req.get("last_verdict") == "needs_info":
            items.append(
                WorkItem(
                    item_id=f"approval_needs_info:{req['id']}",
                    kind="approval_needs_info",
                    band=BAND_APPROVAL,
                    repo_full_name=str(req.get("repo_full_name") or ""),
                    title=f"Your {req['duty']} request on {req['subject_ref']} needs information",
                    summary=str(req.get("last_rationale") or ""),
                    done_when="The request is decided.",
                    evidence=[
                        Evidence(
                            source="approval_requests", ref=str(req["id"]), detail="needs_info"
                        )
                    ],
                    actions=[
                        ActionRef(
                            label="Read the request and its decisions",
                            method="GET",
                            path=f"/api/approvals/{req['id']}",
                            effect="A read. Answer by supplying what was asked for.",
                        )
                    ],
                )
            )
        else:
            waiting.append(
                Waiting(
                    kind="approval_pending",
                    ref=str(req["id"]),
                    repo_full_name=str(req.get("repo_full_name") or ""),
                    detail=(
                        f"{req['duty']} on {req['subject_ref']} is with an approver. "
                        "You cannot approve your own request."
                    ),
                )
            )
    return items, waiting


# ---------------------------------------------------------------------------
# Band 3: pull requests that need the principal (TheHub #60797, spec 36 §2.3)
#
# Two sources, both already recorded, and no GitHub call (the operator's
# option B): the principal's own `pull_request_merge` requests, and the draft
# pull requests Patchwork opened that nobody has asked to have reviewed.

PULL_REQUEST_DUTY = "pull_request_merge"

#: Patchwork pull requests still waiting for a person (`_open_draft_count`).
PATCHWORK_OPEN = ("draft_open", "human_edited")
#: Patchwork pull requests the webhook recorded as finished.
PATCHWORK_SETTLED = ("merged", "closed_unmerged")


def pull_request_key(subject_ref: str) -> str | None:
    """`owner/repo#number` from a request's `owner/repo#number@sha` subject."""
    head, _, _ = str(subject_ref or "").partition("@")
    repo, sep, number = head.rpartition("#")
    if not sep or not repo or not number.isdigit():
        return None
    return f"{repo}#{int(number)}"


def _created(req: dict[str, Any]) -> tuple[datetime, str]:
    value = req.get("created_at")
    when = value if isinstance(value, datetime) else datetime.min
    return (_aware(when), str(req.get("id") or ""))


def _pull_request_action(label: str, effect: str) -> ActionRef:
    return ActionRef(
        label=label,
        method="POST",
        path="/api/approvals/pull-requests",
        effect=effect,
        governed_by=PULL_REQUEST_DUTY,
    )


def _pull_request_items(
    requests: list[dict[str, Any]] | None,
    patchwork: list[dict[str, Any]] | None,
    principal: Principal,
) -> tuple[list[WorkItem], list[Waiting]]:
    """Items and waits for one principal's pull requests.

    A request is answered once a newer request names the same pull request
    (any requester, any state): that is the agent pushing a new head and
    asking again, and the old head's verdict no longer covers anything. A
    rejection is otherwise work until that happens, or until the webhook
    records the pull request merged or closed, which it does for Patchwork's
    pull requests only. A Patchwork draft is work only when no request names
    it at all; one with a request belongs to whoever asked. `None` for either
    input means it was not read, and nothing is inferred from its absence.
    """
    items: dict[str, WorkItem] = {}
    waiting: list[Waiting] = []
    ordered = sorted(requests or [], key=_created)
    latest: dict[str, dict[str, Any]] = {}
    for req in ordered:
        key = pull_request_key(str(req.get("subject_ref") or ""))
        if key is not None:
            latest[key] = req
    settled = {
        f"{row.get('repo_full_name')}#{int(row['fix_pr_number'])}": str(row.get("pr_status"))
        for row in patchwork or []
        if row.get("fix_pr_number") is not None and row.get("pr_status") in PATCHWORK_SETTLED
    }

    for req in ordered:
        key = pull_request_key(str(req.get("subject_ref") or ""))
        if key is None or req.get("requested_by") != principal.actor:
            continue
        if latest[key] is not req:
            continue
        repo = key.rpartition("#")[0]
        request_id = str(req["id"])
        state = str(req.get("state") or "")
        verdict = req.get("last_verdict")
        if state == "pending" and verdict != "needs_info":
            waiting.append(
                Waiting(
                    kind="approval_pending",
                    ref=request_id,
                    repo_full_name=repo,
                    detail=(
                        f"{PULL_REQUEST_DUTY} on {req.get('subject_ref')} is with an "
                        "approver. You cannot approve your own request."
                    ),
                )
            )
            continue
        if state == "pending":
            asked = "needs information"
        elif state == "rejected":
            if key in settled:
                continue
            asked = "was rejected"
        else:
            continue
        caveats = []
        if state == "rejected":
            caveats.append(
                Caveat(
                    "close_not_recorded",
                    "The platform records a pull request closing only for Patchwork's "
                    "own. If you closed this one, this item stays until a newer head "
                    "is requested; it is not evidence the pull request is open.",
                )
            )
        items[key] = WorkItem(
            item_id=f"pull_request_attention:{key}",
            kind="pull_request_attention",
            band=BAND_APPROVAL,
            repo_full_name=repo,
            weight=1,
            title=f"Your pull request {key} {asked}",
            summary=str(req.get("last_rationale") or "")
            or f"The {PULL_REQUEST_DUTY} request {request_id} {asked}, with no rationale.",
            done_when=(
                ("The request is decided, or " if state == "pending" else "")
                + "a request names a newer head of the pull request"
                + ("" if state == "pending" else ", or the webhook records it merged or closed")
                + "."
            ).capitalize(),
            evidence=[
                Evidence(
                    source="approval_requests",
                    ref=request_id,
                    detail=f"{state}; {req.get('subject_ref')}; last verdict {verdict}",
                )
            ],
            actions=[
                ActionRef(
                    label="Read the request and its decisions",
                    method="GET",
                    path=f"/api/approvals/{request_id}",
                    effect="A read. The approver's question or reason is in the decisions.",
                ),
                _pull_request_action(
                    "Request review of the new head",
                    "After you push what was asked for: a new request at the pull "
                    "request's current head, decided by someone independent.",
                ),
            ],
            caveats=caveats,
        )

    if requests is not None:
        rows = sorted(
            (r for r in patchwork or [] if r.get("fix_pr_number") is not None),
            key=lambda r: (str(r.get("repo_full_name")), int(r["fix_pr_number"])),
        )
        for row in rows:
            if row.get("pr_status") not in PATCHWORK_OPEN:
                continue
            repo = str(row.get("repo_full_name") or "")
            key = f"{repo}#{int(row['fix_pr_number'])}"
            if key in latest or key in items:
                continue
            caveats = []
            if row.get("pr_status") == "human_edited":
                caveats.append(
                    Caveat(
                        "human_edited",
                        "A person has pushed to this draft. Read their change before "
                        "asking for review; the fixer's rationale may no longer describe it.",
                    )
                )
            items[key] = WorkItem(
                item_id=f"pull_request_attention:{key}",
                kind="pull_request_attention",
                band=BAND_APPROVAL,
                repo_full_name=repo,
                weight=1,
                title=f"Patchwork's draft pull request {key} has no review request",
                summary=(
                    f"{row.get('fixer_name') or 'A fixer'} opened it for finding "
                    f"{row.get('finding_id')}. {row.get('rationale') or ''}"
                ).strip(),
                done_when=(
                    "A review request names it, or the webhook records it merged or closed."
                ),
                evidence=[
                    Evidence(
                        source="remediation_events",
                        ref=str(row.get("event_id") or ""),
                        detail=f"{row.get('pr_status')}; {row.get('fix_pr_url') or key}",
                    ),
                    Evidence(source="findings", ref=str(row.get("finding_id") or "")),
                ],
                actions=[
                    _pull_request_action(
                        "Request review of the draft",
                        "A request at its current head, decided by someone independent. "
                        "Nothing merges until it is approved.",
                    )
                ],
                caveats=caveats,
            )
    return list(items.values()), waiting


def _delegation_items(found: Sequence[DelegationNotice]) -> list[WorkItem]:
    """One item per delegation that cannot cover the platform reviewer's
    model, or expires within a week (TheHub #61547). The same notices, and
    the same words, as the daily briefing's "Needs you today"."""
    items = []
    for n in found:
        items.append(
            WorkItem(
                item_id=f"delegation_attention:{n.delegation_id}",
                kind="delegation_attention",
                band=BAND_APPROVAL,
                title=f"Delegation {n.short_id} needs a person",
                summary=f"{n.what} {n.so_what}",
                done_when=(
                    "A live delegation covers the reviewer's model for every tier this one "
                    "names, and nothing it grants lapses within a week unrenewed."
                ),
                evidence=[
                    Evidence(
                        source="delegations",
                        ref=n.delegation_id,
                        detail=(
                            f"families {list(n.families)}; expires {n.expires_at:%Y-%m-%d %H:%M}Z"
                            + (f"; reviewer runs {n.reviewer_model}" if n.reviewer_model else "")
                        ),
                    )
                ],
                actions=[
                    ActionRef(
                        label="Read it",
                        method="GET",
                        path=f"/api/approvals/delegations/{n.delegation_id}/stats",
                        effect="A read.",
                    )
                ],
            )
        )
    return items


# ---------------------------------------------------------------------------
# Band 4: acceptances


def _acceptance_items(acceptances: list[dict[str, Any]], *, today: date) -> list[WorkItem]:
    items = []
    for record in acceptances:
        status = str(record.get("status") or "")
        if status == "premise_failed":
            item = _premise_failed_item(record)
            if item is not None:
                items.append(item)
            continue
        reasons = []
        interim_by = record.get("interim_review_by")
        interim_owed = (
            bool(interim_by)
            and not record.get("interim_reviewed_at")
            and status in LIVE
            and date.fromisoformat(str(interim_by)) <= today
        )
        if status == "needs_review":
            # TheHub #60817: the interim review lapsed. Not expired - a decision.
            reasons.append(f"its interim review, due {interim_by}, lapsed unreviewed")
        elif interim_owed:
            reasons.append(f"its interim review was due {interim_by}")
        elif status == "review_due":
            reasons.append(f"review was due {record.get('review_by')}")
        if record.get("drift"):
            reasons.append(f"{record['drift']} open finding(s) match its scope and are not covered")
        expires = record.get("expires_at")
        if expires and status in LIVE:
            left = (date.fromisoformat(str(expires)) - today).days
            if left <= ACCEPTANCE_LEAD_DAYS:
                reasons.append(f"it expires in {left} day(s)")
        if not reasons:
            continue
        record_id = str(record["id"])
        actions = []
        if status in LIVE:
            # The renew route refuses any parent not in `LIVE`; offering it
            # from the same constant keeps the two from drifting (#60846).
            actions.append(
                ActionRef(
                    label="Renew it",
                    method="POST",
                    path=f"/api/risk-acceptances/{record_id}/renew",
                    effect="A new approval request. The record stays as it is until decided.",
                    governed_by="risk_acceptance",
                )
            )
        items.append(
            WorkItem(
                item_id=f"acceptance_attention:{record_id}",
                kind="acceptance_attention",
                band=BAND_ACCEPTANCE,
                repo_full_name=str(record.get("repo") or ""),
                severity=str(record.get("residual_severity") or "") or None,
                weight=int(record.get("findings") or 0),
                title=f"Acceptance {record_id[:8]} needs attention",
                summary="; ".join(reasons).capitalize() + ".",
                done_when=(
                    "A person records its interim review, or it is renewed or revoked."
                    if interim_owed or status == "needs_review"
                    else "Renewed, revoked or closed."
                ),
                evidence=[Evidence(source="risk_acceptances", ref=record_id, detail=status)],
                actions=actions,
            )
        )
    return items


def _premise_failed_item(record: dict[str, Any]) -> WorkItem | None:
    """An acceptance the premise monitor ended (spec 33 §1.4, §4.2).

    It is not live, so it cannot be renewed or revoked: both routes refuse it.
    The decision was wrong from the moment the premise failed, and its findings
    are already open again. What is left is to fix them, or to ask an approver
    for a *new* acceptance whose premises are true, which `POST
    /api/risk-acceptances` does. `outstanding` is how many covered findings are
    still open and held by no other pending or live record; at zero there is
    nothing left to do, and None (it could not be read) keeps the item.
    """
    outstanding = record.get("outstanding")
    if outstanding == 0:
        return None
    record_id = str(record["id"])
    failure = record.get("premise_failure") or {}
    failed = [f for f in failure.get("failed") or [] if isinstance(f, dict)]
    names = sorted({str(f.get("type") or "unnamed") for f in failed})
    if not names:
        # The audit entry could not be read; closed_reason names the types.
        reason = str(record.get("closed_reason") or "")
        names = [n.strip() for n in reason.removeprefix("premise failed:").split(",") if n.strip()]
    named = ", ".join(names) or "a premise"
    evidence = [Evidence(source="risk_acceptances", ref=record_id, detail="premise_failed")]
    lines = []
    for f in failed:
        observations = [str(o) for o in f.get("observation_ids") or []]
        lines.append(
            f"{f.get('type')}: {f.get('reason') or 'failed'}"
            + (f" (observation {', '.join(observations)})" if observations else "")
        )
        evidence += [
            Evidence(source="control_observations", ref=o, detail=str(f.get("type") or ""))
            for o in observations
        ]
        evidence += [
            Evidence(
                source="threat_intel",
                ref=str(e.get("cve") or ""),
                detail=f"epss {e.get('epss')} above {e.get('threshold')}",
            )
            for e in f.get("epss") or []
            if isinstance(e, dict)
        ]
    if not lines:
        lines.append(f"{named} no longer holds; the monitor's evidence could not be read")
    open_now = (
        f"{outstanding} covered finding(s) are open again"
        if isinstance(outstanding, int)
        else "its covered findings were reopened"
    )
    summary = (
        "; ".join(lines)
        + f". {open_now}. It cannot be renewed: fix the findings, or propose a new "
        "acceptance whose premises hold today."
    )
    if record.get("drift"):
        summary += f" {record['drift']} other open finding(s) match its scope."
    return WorkItem(
        item_id=f"acceptance_attention:{record_id}",
        kind="acceptance_attention",
        band=BAND_ACCEPTANCE,
        repo_full_name=str(record.get("repo") or ""),
        severity=str(record.get("residual_severity") or "") or None,
        weight=outstanding if isinstance(outstanding, int) else int(record.get("findings") or 0),
        title=f"Acceptance {record_id[:8]} rests on a failed premise: {named}",
        summary=summary,
        done_when=(
            "Every finding it covered is fixed, or held by a new acceptance with "
            "corrected premises."
        ),
        evidence=evidence,
        actions=[
            ActionRef(
                label="Read the record and each premise as the monitor reads it today",
                method="GET",
                path=f"/api/risk-acceptances/{record_id}",
                effect="A read.",
            ),
            ActionRef(
                label="Propose a new acceptance with corrected premises",
                method="POST",
                path="/api/risk-acceptances",
                effect=(
                    "A new record and its approval request, for the same scope with premises "
                    "that hold. Nothing changes until someone independent approves it."
                ),
                governed_by="risk_acceptance",
            ),
        ],
    )


# ---------------------------------------------------------------------------
# Band 5: tokens


def _token_items(briefing: Briefing) -> list[WorkItem]:
    items = []
    for token in briefing.tokens:
        if token.state == "dependabot_unsynced":
            # Actions delivery is fine; the Dependabot copy was refused
            # (TheHub #60855). Its own item id, because the same repository
            # can also be `due` or `unverified`, and its own wording, because
            # the remedy is a permission on the App rather than anything done
            # to the token.
            remedy = remedy_for(token.reason, token.rotate_after)
            # Owner and as-of travel in the summary: the reason alone does not
            # say who acts or how old the refusal is.
            facts = []
            if remedy.owner:
                facts.append(f"Owner: {remedy.owner}.")
            if token.recorded_at is not None:
                facts.append(f"Refusal recorded {token.recorded_at:%Y-%m-%d %H:%M} UTC.")
            if remedy.action:
                facts.append(f"Remedy: {remedy.action}.")
            items.append(
                WorkItem(
                    item_id=f"token_delivery:dependabot:{token.repo_full_name}",
                    kind="token_delivery",
                    band=BAND_TOKEN,
                    repo_full_name=token.repo_full_name,
                    title=(
                        f"Ingestion token for {token.repo_full_name} is not in its "
                        "Dependabot secrets"
                    ),
                    summary=(
                        "Every Dependabot-triggered run on this repository fails closed "
                        f"without it. {token.reason} {' '.join(facts)}".rstrip()
                    ),
                    done_when=remedy.done_when,
                    evidence=[Evidence(source="ingestion_tokens", ref=token.repo_full_name)],
                    caveats=[],
                )
            )
            continue
        caveats = []
        if token.state == "unverified":
            caveats.append(
                Caveat(
                    "do_not_rotate",
                    "Delivery of this token was never confirmed. Check that scans arrive; "
                    "rotating a token whose Vault copy works is how a repository goes "
                    "dark (D-097).",
                )
            )
        items.append(
            WorkItem(
                item_id=f"token_delivery:{token.repo_full_name}",
                kind="token_delivery",
                band=BAND_TOKEN,
                repo_full_name=token.repo_full_name,
                title=f"Ingestion token for {token.repo_full_name} is {token.state}",
                summary=(
                    f"{token.days_until_due:.0f} day(s) until rotation is due; scanned by "
                    f"{token.scanned_by or 'unknown'}, which this platform cannot deliver to."
                ),
                done_when=(
                    "A scan confirms the token arrives."
                    if token.state == "unverified"
                    else "Rotated by hand and a scan confirms the new token arrives."
                ),
                evidence=[Evidence(source="ingestion_tokens", ref=token.repo_full_name)],
                caveats=caveats,
            )
        )
    return items


# ---------------------------------------------------------------------------
# Band 6: findings


def _finding_caveats(row: dict[str, Any], *, lane_frozen: bool) -> list[Caveat]:
    caveats = []
    capability = str(row.get("capability") or "")
    if lane_frozen:
        caveats.append(
            Caveat(
                "lane_frozen",
                "This finding's lane is stalled. Nothing done to it will be observed "
                "until the lane runs successfully twice.",
            )
        )
    if capability == "dast":
        caveats.append(
            Caveat(
                "identity_is_the_route",
                "Since #440 a DAST finding's identity is its route: the query string "
                "is dropped and ephemeral ids are templated, so one disposition covers "
                "every URL on that route. The URL actually scanned is in "
                "raw_finding_json.instance.uri; read it before judging.",
            )
        )
    if capability == "containers":
        caveats.append(
            Caveat(
                "fix_is_a_package",
                "A fixed version names a patched package, not a patched image. Compare "
                "image digests before recommending a pull or a rebuild.",
            )
        )
    if row.get("source_note"):
        # A committed SBOM document's version is the version on the day it
        # was generated, not this commit's or production's (TheHub #60921).
        caveats.append(Caveat("sbom_document", str(row["source_note"])))
    if row.get("version_basis") in ("declared_floor", "declared_pin"):
        caveats.append(
            Caveat(
                "declared_version",
                f"The version is the {str(row['version_basis']).replace('_', ' ')}, not the "
                "resolved one. The version that actually runs may differ.",
            )
        )
    if row.get("triage") == "true_positive":
        caveats.append(
            Caveat(
                "severity_only_triage",
                "'true_positive' is derived from severity alone; nothing has read the code.",
            )
        )
    return caveats


def _serious_members(briefing: Briefing) -> dict[str, str]:
    """finding id -> the worst high or critical combination it is a member of."""
    out: dict[str, str] = {}
    for combo in briefing.toxic:
        severity = str(combo.get("severity") or "").lower()
        if severity not in finding_disposition.GOVERNED_SEVERITIES:
            continue
        for member in combo.get("members") or []:
            fid = str(member.get("finding_id") or "")
            out[fid] = finding_disposition.worse(out.get(fid), severity)
    return out


def _finding_actions(
    row: dict[str, Any],
    principal: Principal,
    *,
    serious_members: dict[str, str] | None = None,
) -> list[ActionRef]:
    finding_id = str(row["finding_id"])
    # Governed at the worst combination it belongs to (review of #1018).
    severity = finding_disposition.worse(
        str(row.get("severity") or ""), (serious_members or {}).get(finding_id)
    )
    actions = [
        ActionRef(
            label="Claim it",
            method="POST",
            path=f"/api/dashboard/triage/{finding_id}/claim",
            effect="Marks it as yours for a while, so another agent does not work it too.",
        )
    ]
    if finding_disposition.governed(principal, severity):
        actions.append(
            ActionRef(
                label="Request a false-positive disposition",
                method="POST",
                path=f"/api/dashboard/findings/{finding_id}/disposition-requests",
                effect=(
                    "Freezes the evidence and asks someone independent. "
                    "It stays open until decided."
                ),
                governed_by="finding_disposition",
            )
        )
    else:
        actions.append(
            ActionRef(
                label="Disposition it",
                method="PATCH",
                path=f"/api/dashboard/findings/{finding_id}/status",
                effect="Sets the status directly, with your reason, attributed to you.",
            )
        )
    actions.append(
        ActionRef(
            label="Propose a risk acceptance",
            method="POST",
            path="/api/risk-acceptances",
            effect="An acceptance with a review date, decided by an approver.",
            governed_by="risk_acceptance",
        )
    )
    if row.get("capability") == "atlas":
        actions.append(
            ActionRef(
                label="Generate a fix",
                method="POST",
                path=f"/api/patchwork/findings/{finding_id}/fix",
                effect="Opens a draft pull request if a deterministic fixer applies. Never merges.",
            )
        )
    return actions


def _kev(value: Any) -> str:
    """No threat-intel row is "not checked", never False (D-176)."""
    return "not checked" if value is None else str(bool(value))


def _finding_items(
    rows: list[dict[str, Any]], briefing: Briefing, principal: Principal
) -> list[WorkItem]:
    stalled = {(lane.repo_full_name, lane.capability) for lane in briefing.stalled}
    serious = _serious_members(briefing)
    items = []
    for row in rows:
        claimed_by = (row.get("state") or {}).get("claimed_by")
        if claimed_by and claimed_by != principal.actor:
            continue
        repo = str(row.get("repo_full_name") or "")
        capability = str(row.get("capability") or "")
        frozen = (repo, capability) in stalled
        preconditions = []
        if frozen:
            preconditions.append(
                Precondition(
                    description=f"The {capability} lane for {repo} runs successfully",
                    met=False,
                    blocked_by=lane_id(repo, capability),
                )
            )
        where = row.get("file_path") or row.get("package_name") or ""
        finding_id = str(row["finding_id"])
        items.append(
            WorkItem(
                item_id=f"triage:{finding_id}",
                kind="triage",
                band=BAND_FINDING,
                repo_full_name=repo,
                severity=str(row.get("severity") or "") or None,
                weight=1,
                title=f"{row.get('severity')} {capability} {row.get('rule_id')} in {repo}",
                summary=(
                    f"{row.get('title')}{f' ({where})' if where else ''}. "
                    f"Triage says {row.get('triage')}: {row.get('triage_rationale')}"
                ),
                done_when=(
                    "Dispositioned, or two successful scans observe it gone."
                ),
                evidence=[
                    Evidence(
                        source="findings",
                        ref=finding_id,
                        detail=(
                            f"rank {row.get('rank')}, first seen {row.get('first_seen_at')}, "
                            f"KEV {_kev(row.get('in_kev'))}, EPSS {row.get('epss_score')}"
                        ),
                    )
                ],
                preconditions=preconditions,
                actions=_finding_actions(row, principal, serious_members=serious),
                caveats=_finding_caveats(row, lane_frozen=frozen),
            )
        )
    return items


# ---------------------------------------------------------------------------
# Band 7: source no analyser reads (B-051, TheHub #60798)


def _kb(count: int) -> str:
    return f"{count / 1000:.0f} KB"


def _analyser_gap_items(
    coverage: list[ReadCoverage], repo_ids: dict[str, str]
) -> tuple[list[WorkItem], list[Unknown]]:
    """One item per repository with source no analyser here implements.

    The measurements are the shared `read_coverage.measure`, so the queue and
    `GET /api/dashboard/repos/{repo_id}/coverage` cannot disagree about a
    repository. One that could not be measured is named in `unknown` with the
    reason; it is never left out, which would read as fully analysed.
    """
    items: list[WorkItem] = []
    unknown: list[Unknown] = []
    for measured in coverage:
        repo = measured.repo_full_name
        if not measured.available or measured.share_unread is None:
            unknown.append(Unknown("analyser_coverage", f"{repo}: {measured.reason}"))
            continue
        if not measured.unread:
            continue
        share = measured.share_unread
        tools = " + ".join(measured.tools) if measured.tools else "nothing"
        languages = ", ".join(name for name, _ in measured.unread[:3])
        unread = ", ".join(f"{name} {_kb(count)}" for name, count in measured.unread[:5])
        repo_id = repo_ids.get(repo, "")
        items.append(
            WorkItem(
                item_id=f"analyser_gap:{repo}",
                kind="analyser_gap",
                band=BAND_ANALYSER_GAP,
                repo_full_name=repo,
                # The share in whole percent: the larger gap comes first.
                weight=round(share * 100),
                title=f"{share:.0%} of {repo} is read by no analyser",
                summary=(
                    f"{share:.0%} of this repository's application source is {languages}, "
                    f"which {tools} does not implement. Every SAST run over it reports "
                    "success and reads none of it; re-running the lane changes nothing."
                ),
                done_when=(
                    f"An analyser that reads {languages} reports a successful SAST run "
                    "here, and the share no analyser reads is zero."
                ),
                evidence=[
                    Evidence(
                        source="read_coverage",
                        ref=repo,
                        detail=(
                            f"{share:.0%} of {_kb(measured.source_bytes)} of application "
                            f"source no analyser reads ({unread}); analysers: {tools}. "
                            "From the briefing's cached language read."
                        ),
                    )
                ],
                actions=(
                    []
                    if not repo_id
                    else [
                        ActionRef(
                            label="Read what the scanners cannot read",
                            method="GET",
                            path=f"/api/dashboard/repos/{repo_id}/coverage",
                            effect=(
                                "Reads this repository's analyser gap beside its "
                                "regression coverage. Changes nothing."
                            ),
                        )
                    ]
                ),
            )
        )
    return items, unknown


# ---------------------------------------------------------------------------


def _briefing_unknowns(briefing: Briefing) -> list[Unknown]:
    return [Unknown(source, detail) for source, detail in briefing.unknown_sources()]


def build(
    briefing: Briefing,
    principal: Principal,
    *,
    triage_rows: list[dict[str, Any]] | None,
    acceptances: list[dict[str, Any]] | None,
    approval_requests: list[dict[str, Any]] | None,
    pull_request_requests: list[dict[str, Any]] | None,
    patchwork_prs: list[dict[str, Any]] | None,
    analyser_coverage: list[ReadCoverage] | None,
    now: datetime,
    probe_interval_seconds: int,
    playbook_version: str,
    repo_ids: dict[str, str] | None = None,
    delegations: Sequence[DelegationNotice] | None = (),
) -> WorkQueue:
    """The queue for one principal. `None` for any input means it was not read.

    `pull_request_requests` is every `pull_request_merge` request in the
    states that can still matter (pending, approved, rejected, and an
    approval retired since as `superseded`: TheHub #63129), whoever made
    it: another principal's request is what answers this one's, or claims a
    Patchwork draft. `patchwork_prs` is Patchwork's remediation events that
    reached a pull request, in every status.

    Paths come from the briefing, which names them by onboarding id (#60739).
    `analyser_coverage` is each onboarded repository measured from the
    briefing's cached language read (TheHub #60798, option A); the caller
    never asks GitHub for it. `repo_ids` names the analyser-gap routes, and a
    repository missing from it gets no path.
    `playbook_version` is the loaded `agent-playbooks-v1.yaml`'s version; every
    item names its playbook with it. `delegations` is
    `delegation_notices.notices`' answer (TheHub #61547); left out, none are
    listed, and None says they could not be read.
    """
    now = _aware(now)
    queue = WorkQueue(
        generated_at=now,
        actor=principal.actor,
        actor_kind=principal.kind.value,
        unknown=_briefing_unknowns(briefing),
    )
    items = [
        *_lane_items(briefing),
        *_ci_items(briefing),
        *_job_items(briefing),
        *_toxic_items(briefing),
        *_exposure_items(briefing, now=now, probe_interval_seconds=probe_interval_seconds),
        *_token_items(briefing),
    ]

    if approval_requests is None:
        queue.unknown.append(
            Unknown("approval_requests", "Your approval requests could not be read.")
        )
    else:
        approval_items, approval_waiting = _approval_items(approval_requests)
        items += approval_items
        queue.waiting += approval_waiting

    if delegations is None:
        queue.unknown.append(
            Unknown(
                "delegations",
                "Delegations could not be read, so neither one the reviewer's model falls "
                "outside nor one about to expire is listed.",
            )
        )
    else:
        items += _delegation_items(delegations)

    if pull_request_requests is None:
        queue.unknown.append(
            Unknown(
                "pull_request_requests",
                "Pull request approval requests could not be read, so neither your pull "
                "requests nor Patchwork's unrequested drafts are listed.",
            )
        )
    if patchwork_prs is None:
        queue.unknown.append(
            Unknown("patchwork", "Patchwork's draft pull requests could not be read.")
        )
    pr_items, pr_waiting = _pull_request_items(pull_request_requests, patchwork_prs, principal)
    items += pr_items
    queue.waiting += pr_waiting

    if acceptances is None:
        queue.unknown.append(Unknown("risk_acceptances", "Acceptances could not be read."))
    else:
        items += _acceptance_items(acceptances, today=now.date())

    if triage_rows is None:
        queue.unknown.append(Unknown("triage", "The triage queue could not be read."))
    else:
        items += _finding_items(triage_rows, briefing, principal)

    if analyser_coverage is None:
        queue.unknown.append(
            Unknown(
                "analyser_coverage",
                "What each repository's analysers can read could not be read.",
            )
        )
    else:
        gap_items, gap_unknown = _analyser_gap_items(analyser_coverage, repo_ids or {})
        items += gap_items
        queue.unknown += gap_unknown

    for awaiting in briefing.awaiting:
        queue.waiting.append(
            Waiting(
                kind="awaiting_closure",
                ref=f"{awaiting.repo_full_name}/{awaiting.capability}",
                repo_full_name=awaiting.repo_full_name,
                detail=(
                    f"{awaiting.findings} finding(s) already absent from the newest scan; "
                    f"{awaiting.scans_needed} more successful scan(s) close them. No work needed."
                ),
            )
        )

    for item in items:
        item.playbook = f"{item.kind}@{playbook_version}"
    queue.items = sorted(items, key=_sort_key)
    return queue


#: The Dependabot autopilot's listing on the queue (TheHub #61615).
DEPENDABOT_AUTOPILOT_WAITING = "dependabot_autopilot"


def add_dependabot_autopilot(
    queue: WorkQueue, run: Any, *, mode: str, repo: str | None = None
) -> None:
    """The autopilot's last run as `waiting` entries, one per Dependabot pull
    request, each with what the job did or would do and why.

    Waiting, not work: the job acts on its own and a skipped bump is a person's
    ordinary review. `run` is `jobs.AutopilotRun`, or None when the job has not
    run since the backend started (the listing is in memory); that is one
    row saying so, never an empty listing that reads as "nothing open".
    """
    if mode == "off":
        return
    if run is None:
        queue.waiting.append(
            Waiting(
                kind=DEPENDABOT_AUTOPILOT_WAITING,
                ref="dependabot-autopilot",
                repo_full_name="",
                detail=(
                    f"[{mode}] The Dependabot autopilot has not run since the backend "
                    "started; its first run is within ninety seconds of a start."
                ),
            )
        )
        return
    for name, why in run.unreadable:
        if repo is None or name == repo:
            queue.unknown.append(
                Unknown(DEPENDABOT_AUTOPILOT_WAITING, f"{name}: pull requests unreadable: {why}")
            )
    for item in run.items:
        if repo is not None and item.repo_full_name != repo:
            continue
        queue.waiting.append(
            Waiting(
                kind=DEPENDABOT_AUTOPILOT_WAITING,
                ref=f"{item.repo_full_name}#{item.number}@{item.head_sha[:12]}",
                repo_full_name=item.repo_full_name,
                detail=f"[{run.mode}] {item.outcome}: {item.reason} ({item.title})",
            )
        )
