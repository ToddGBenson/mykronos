"""Ingestion API — the single write path into the data lake (spec 05 §4).

Three properties this module is responsible for:

1. **A 200 is a durability guarantee.** Every write goes to the fsync'd
   write-ahead buffer before the response is returned, so a workflow that saw
   a 200 can be certain its findings survive a crash. Nothing is acknowledged
   from memory.

2. **Attribution comes from the token, not the payload.** `repo_full_name` is
   stamped from the authenticated token's scope and is not accepted as client
   input. A workflow cannot file findings against another repo because there
   is no field in which to say so.

3. **Capability is declared but verified.** Since D-009 a repo has one token
   spanning several capabilities, so the caller must say which one it is
   writing as — and the server rejects anything outside the current grant set.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter
from datetime import datetime, time
from pathlib import Path
from typing import Annotated, Any

import duckdb
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from mykronos import (
    control_observations,
    environment,
    inventory,
    netassess,
    premise_monitor,
    suppressions,
)
from mykronos.adminauth import ActorKind, Principal, Role, current_principal
from mykronos.aegis import AEGIS_CHECK_RUN_NAME, assess, render_check_run_summary
from mykronos.aegis import to_row as aegis_row
from mykronos.api.refusals import CapabilityRefusedError
from mykronos.atlas import evidence_id as atlas_evidence_id
from mykronos.atlas import score as trust_score
from mykronos.atlas import to_row as atlas_row
from mykronos.auth import Resolution, TokenRegistry
from mykronos.ci_check_run import CheckRunNotPostedError
from mykronos.ci_check_run import report as report_check_run
from mykronos.codeowners import Rule
from mykronos.db.models import (
    DataflowReachabilityReport,
    NetassessRun,
    ReachabilityReport,
    RepoOnboarding,
    RiskProfile,
    capability_config_for,
)
from mykronos.fingerprint import (
    alias_predecessor_ids,
    compute_finding_id,
    identity_rule_of,
    image_of,
    v2_predecessor_id,
)
from mykronos.github.client import GitHubError
from mykronos.lake.carry_forward import (
    HUMAN_DISPOSITIONS,
    INHERITED_ACTION,
    find_moved_decisions,
    inherit_decisions,
    inherit_moved_decisions,
    resolve_alias_predecessors,
)
from mykronos.logsafe import scrub
from mykronos.notify import Notification
from mykronos.ownership import owner_for_finding
from mykronos.reachability_evidence import downgrade as downgrade_unproven
from mykronos.schemas import (
    AegisAccepted,
    AtlasAccepted,
    Capability,
    CheckRunAccepted,
    CheckRunReport,
    ControlObservationAccepted,
    ControlObservationBatch,
    DataflowReachabilityAccepted,
    DataflowReachabilitySubmission,
    FindingBatch,
    FindingStatus,
    HealthResponse,
    IngestAccepted,
    InsiderRiskSubmission,
    LaneFailure,
    LaneFailureAccepted,
    NetassessAccepted,
    NetassessSubmission,
    RawAccepted,
    ReachabilityAccepted,
    ReachabilitySubmission,
    ScanRunSubmission,
    ScanStatus,
    SscsEvidenceSubmission,
    utcnow,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/ingest", tags=["ingestion"])

#: How long an ingest request may spend posting a GitHub Check Run before it
#: gives up and records the row anyway.
#:
#: The pipelines allow this POST 60 seconds end to end. The GitHub client's own
#: timeout is 30s per call and minting an installation token is a second call,
#: so without a bound here a slow api.github.com consumes the caller's entire
#: budget and the row is lost with it — which is what happened to
#: `mykronos/insider/77` on 2026-08-19.
CHECK_RUN_TIMEOUT = 15.0

_bearer = HTTPBearer(auto_error=False, description="Per-repo ingestion token.")

#: Advisory header set when a caller is still presenting a rotated-away token
#: inside its overlap window (spec 05 §4). Lets a repo that never picked up the
#: new secret be spotted from logs, rather than only when it starts failing.
ROTATED_HEADER = "X-Mykronos-Token-Rotated"

#: Scan outcomes worth waking somebody for (spec 16 §14).
#:
#: `no_applicable_targets` is deliberately absent. It is the third state from
#: L0001 — a scanner with nothing to scan — and it is a normal, correct result
#: for a repository that has no Dockerfiles or declares no dependencies.
#: Alerting on it would train people to ignore this channel, which is how the
#: two entries that *are* here stop being read.
_FAILED_SCANS = frozenset({ScanStatus.FAILURE.value, ScanStatus.PARTIAL_FAILURE.value})


async def require_token(
    request: Request,
    response: Response,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Resolution:
    """Resolve and rate-limit the presented ingestion token."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing ingestion token. Send 'Authorization: Bearer <token>'.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    with request.app.state.db.session() as session:
        registry = TokenRegistry(
            session, overlap_hours=request.app.state.settings.token_overlap_hours
        )
        resolution = registry.resolve(credentials.credentials)
        if resolution is not None and not resolution.superseded:
            # Delivery, observed rather than assumed (#263). Presenting the
            # active token is the only proof of delivery that exists for a
            # repository this platform cannot write a secret to, and it is
            # strictly better evidence than the secret write the flag used to
            # depend on: a write that GitHub accepted says the secret was
            # stored, while this says the scanner is actually using it.
            #
            # Inside the session already open for `resolve`, and a no-op once
            # the flag is set, so the steady state is one extra SELECT already
            # served from the row just fetched. Deliberately not gated on a
            # capability: any authenticated call proves possession, and
            # `/health` is what a workflow calls first.
            registry.confirm_delivery(resolution.token_sha256)

    if resolution is None:
        # Unknown, revoked and expired-superseded are deliberately
        # indistinguishable: a caller learns only that this token does not work
        # now, not whether it ever did.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Ingestion token is unknown, revoked, or expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    allowed, retry_after = request.app.state.limiter.check(resolution.token_sha256)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "Ingestion rate limit exceeded for this token. Back off and retry — "
                "do not drop findings."
            ),
            headers={"Retry-After": str(retry_after)},
        )

    if resolution.superseded:
        # The deadline, not just the fact. A rotation warning without a time
        # attached reads as optional; this one names the moment every request
        # from this token starts returning 401.
        response.headers[ROTATED_HEADER] = (
            resolution.superseded_expires_at.isoformat()
            if resolution.superseded_expires_at
            else "true"
        )

    # A repository's ingestion token is CI acting, not a person or an agent
    # (spec 34 §1): anything this request writes to the audit log says so.
    current_principal.set(
        Principal(
            actor=f"ingest:{resolution.repo_full_name}",
            role=Role.VIEWER,
            kind=ActorKind.AUTOMATION,
        )
    )
    return resolution


TokenDep = Annotated[Resolution, Depends(require_token)]


def _require_capability(token: Resolution, capability: str) -> None:
    # Raised rather than returned as a plain 403: the refusal is a security
    # event -- findings were produced and are about to be discarded -- and
    # `refusals.install` turns it into a notification as well as the same
    # 403 body this always sent (B-062).
    if not token.permits(capability):
        raise CapabilityRefusedError(token.repo_full_name, capability, token.granted_capabilities)


def _require_repo(token: Resolution, repo_full_name: str) -> None:
    if token.repo_full_name != repo_full_name:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"This token is scoped to {token.repo_full_name} and cannot write {repo_full_name}."
            ),
        )


def _require_own_scan_run(request: Request, token: Resolution, scan_run_id: str) -> None:
    """Refuse a `scan_run_id` that another repository already registered.

    The client chooses the id (D-002) and CI logs print it, so without this a
    token for A could re-post B's id: `/scan-run` upserts on the id alone and
    re-attributed B's run to A, and findings carrying it were counted in B's
    run report, which keys on the id alone. The repository comes from the
    token (spec 05 §4); this makes that true of the run a write lands in too.

    An id nobody has registered is allowed — an uploader may post findings
    before its ScanRun. The other repository is not named in the refusal.
    """
    owner = _scan_run_owner(request, scan_run_id)
    if owner is not None and owner != token.repo_full_name:
        logger.warning(
            "Refused a write from %s to scan run %s, which belongs to another repository.",
            scrub(token.repo_full_name),
            scrub(scan_run_id),
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"scan_run_id {scan_run_id!r} is registered to a different repository. "
                "Generate a fresh id for this run."
            ),
        )


def _scan_run_owner(request: Request, scan_run_id: str) -> str | None:
    """The repository that registered a scan run, compacted or still buffered."""
    try:
        rows = request.app.state.catalog.query(
            "SELECT repo_full_name FROM scan_runs WHERE scan_run_id = ? LIMIT 1",
            [scan_run_id],
        )
    except duckdb.Error:
        # Fails open: an unreadable lake must not stop ingestion, whose 200 is
        # the durability guarantee. The buffer is still checked below.
        logger.warning("Could not read scan_runs to check ownership", exc_info=True)
        rows = []
    if rows:
        return str(rows[0][0])

    buffer = request.app.state.buffer
    for segment in buffer.sealed_segments("scan_runs"):
        try:
            pending = buffer.read_segment(segment)
        except OSError:
            continue  # consumed by compaction since it was listed
        for row in pending:
            if row.get("scan_run_id") == scan_run_id:
                return str(row.get("repo_full_name") or "")
    return None


@router.get("/health", response_model=HealthResponse)
async def health(request: Request, token: TokenDep) -> HealthResponse:
    """Called by a workflow before scanning so it can fail fast (spec 05 §4).

    Reports whether the lake is actually writable rather than merely whether
    the process is up — an unwritable disk is the failure this exists to catch.
    """
    buffer = request.app.state.buffer
    try:
        buffer.root.mkdir(parents=True, exist_ok=True)
        probe = buffer.root / ".health"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        writable = True
        detail = ""
    except OSError as exc:
        writable = False
        detail = f"Data lake is not writable: {exc}"

    return HealthResponse(
        status="ok" if writable else "degraded",
        datalake_writable=writable,
        buffered_segments=buffer.count_sealed(),
        detail=detail,
        repo_full_name=token.repo_full_name,
        granted_capabilities=sorted(token.granted_capabilities),
    )


@router.post("/netassess", response_model=NetassessAccepted)
async def ingest_netassess(
    request: Request,
    background: BackgroundTasks,
    submission: NetassessSubmission,
    token: TokenDep,
) -> NetassessAccepted:
    """Judge a network-assessment run the host has just produced (spec 32 §4.4).

    The half Concourse was good at — deciding whether the run that arrived is
    worth believing, and saying what changed — with the half it was bad at
    left where it works. The scan itself stays on Windows: an nmap sweep from
    a container reported all 256 addresses of a /24 as up while the host's ARP
    table had 38, because MAC-keyed inventory needs L2 adjacency a container
    does not have.

    **The failure this exists to catch is the Scheduled Task degrading rather
    than dying**: still writing `network-status.md` every week with the checks
    inside it no longer running. So an `unknown` line fails the run rather than
    warning about it — a NAS that is switched off must not read the same as one
    confirmed closed.

    **A run that fails verification is still recorded.** "The last scan was bad"
    is precisely what the freshness check needs to know, and discarding it
    would make a degraded scanner indistinguishable from a silent one.

    Requires the `network` capability, unlike `/lane-failure`: this *is* a
    capability, it is the one spec 14 defines, and what may write it is what
    the grant says.
    """
    _require_capability(token, Capability.NETWORK.value)

    previous_inventory: str | None = None
    with request.app.state.db.session() as session:
        row = session.get(NetassessRun, token.repo_full_name)
        if row is not None:
            previous_inventory = row.inventory_csv or None

    verdict = netassess.verify(
        inventory_csv=submission.inventory_csv or None,
        network_status_md=submission.network_status_md or None,
        previous_inventory_csv=previous_inventory,
    )

    when = netassess.run_date(submission.run_key)
    with request.app.state.db.session() as session:
        row = session.get(NetassessRun, token.repo_full_name)
        if row is None:
            row = NetassessRun(repo_full_name=token.repo_full_name)
            session.add(row)
        row.run_key = submission.run_key
        row.run_date = datetime.combine(when, time.min) if when else None
        row.inventory_csv = submission.inventory_csv
        row.believable = verdict.believable
        session.commit()

    if not verdict.believable:
        background.add_task(
            request.app.state.notifier.send,
            Notification(
                title="Network scan is not believable",
                detail="\n".join(
                    [f"`{submission.run_key}` reported {verdict.host_count} host(s)."]
                    + [f"- {problem}" for problem in verdict.problems[:6]]
                ),
                repo_full_name=token.repo_full_name,
                level="critical",
            ),
        )
    elif verdict.diff.changed:
        background.add_task(
            request.app.state.notifier.send,
            Notification(
                title="Network inventory changed",
                detail="\n".join(
                    [f"`{submission.run_key}`"]
                    + [f"+ new  {host}" for host in verdict.diff.appeared[:10]]
                    + [f"- gone {host}" for host in verdict.diff.disappeared[:10]]
                ),
                repo_full_name=token.repo_full_name,
                level="warning",
            ),
        )

    return NetassessAccepted(
        believable=verdict.believable,
        problems=verdict.problems,
        host_count=verdict.host_count,
        hosts_appeared=[str(h) for h in verdict.diff.appeared],
        hosts_disappeared=[str(h) for h in verdict.diff.disappeared],
        detail=netassess.summarise(
            verdict,
            netassess.Freshness(
                newest_key=submission.run_key,
                newest_date=when,
                age_days=(netassess.utc_today() - when).days if when else None,
                max_age_days=0,
            ),
        ),
    )


@router.post("/control-observations", response_model=ControlObservationAccepted)
async def ingest_control_observations(
    request: Request,
    body: ControlObservationBatch,
    token: TokenDep,
    background: BackgroundTasks,
) -> ControlObservationAccepted:
    """Machine-collected evidence about controls (TheHub #60826).

    Authenticated exactly as `/netassess` and under the same `network` grant:
    an observation can lower a finding's environmental score (S5), so writing
    one is a capability somebody granted, not a side effect of holding any
    token for the repository. The repository comes from the token (spec 05
    §4); there is no field in which to name another.

    Two shapes, one batch: `observations` a collector has already judged (the
    LAN wrapper, `mykronos.lan_scan`), and/or a `host_document` the host
    collector read and this server judges (`control_observations.
    from_host_document`) - the split `host_controls` makes, so the judging is
    in Python under test. A document that resolves nothing still produces
    `unknown` rows, never a pass. The batch is validated whole and stored
    whole, with one audit entry.

    New evidence can contradict a risk acceptance's premise, so the premise
    monitor runs for this repository once the batch is stored (spec 33 §4.2,
    TheHub #60831) - after the response, and never failing the ingest.

    Registered before the `/{capability}` catch-all, which would otherwise
    answer this path with a 422.
    """
    _require_capability(token, Capability.NETWORK.value)

    batch = [
        control_observations.Observed(**item.model_dump()) for item in body.observations
    ]
    if body.host_document is not None:
        batch.extend(control_observations.from_host_document(body.host_document))
    if not batch:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "Nothing to record. A collector that resolved nothing posts `unknown` "
                "observations saying so; an empty batch is no run at all."
            ),
        )

    db = request.app.state.db
    with db.session() as session:
        try:
            rows = control_observations.record(
                session, token.repo_full_name, batch, collector=body.collector
            )
        except control_observations.ObservationError as exc:
            session.rollback()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from None
        counts = control_observations.by_state(rows)
        db.audit(
            session,
            actor=f"ingest:{token.repo_full_name}",
            action="control_observation.ingested",
            entity_type="control_observation_batch",
            entity_id=rows[0].id,
            collector=body.collector,
            accepted=len(rows),
            by_state=counts,
            assertions=sorted({r.assertion for r in rows}),
            vantages=sorted({r.vantage for r in rows}),
            run_context=body.run_context,
        )
        session.commit()

    background.add_task(
        premise_monitor.on_ingest,
        db,
        request.app.state.catalog,
        request.app.state.notifier,
        token.repo_full_name,
        int(request.app.state.settings.premise_fresh_days),
    )
    return ControlObservationAccepted(
        accepted=len(rows),
        by_state=counts,
        evidence=sum(counts.get(s, 0) for s in control_observations.EVIDENCE_STATES),
    )


@router.post("/lane-failure", response_model=LaneFailureAccepted)
async def ingest_lane_failure(
    request: Request,
    background: BackgroundTasks,
    submission: LaneFailure,
    token: TokenDep,
) -> LaneFailureAccepted:
    """A CI lane failed and has no ScanRun to say so with (spec 32 §11 q6).

    Concourse put `on_failure: *slack_alert` on every job. On Actions most
    lanes need no equivalent — `mykronos.upload` registers a ScanRun before it
    interprets anything and finalises in a `finally`, so a failed scan already
    reaches Slack through `/scan-run`. This covers the two cases it cannot: a
    lane with nothing to upload (`delivery.yml` builds and publishes and
    produces no findings by design), and a lane that died before its upload
    step ever ran.

    **Nothing is written to the lake.** A build failure is not a finding, has
    no severity, and must not reach a risk score — D-046's rule about test
    lanes, one step further out. This endpoint sends a message and returns.

    **The repository comes from the token, never from the body.** A token
    scoped to one repository cannot raise an alert that appears to be about
    another.

    **No capability grant is required**, because a lane failure is not a
    capability. Requiring one would mean a repository could not report that
    its build broke until somebody granted it something unrelated.
    """
    notifier = request.app.state.notifier
    background.add_task(
        notifier.send,
        Notification(
            title=f"{submission.lane} failed",
            detail="\n".join(
                part
                for part in (
                    submission.detail or "The lane failed and reported no detail.",
                    f"Commit `{submission.commit_sha}`." if submission.commit_sha else "",
                    submission.run_url,
                )
                if part
            ),
            repo_full_name=token.repo_full_name,
            level="warning",
        ),
    )
    return LaneFailureAccepted(
        notified=bool(getattr(notifier, "enabled", False)),
        detail=(
            f"Recorded a failure of {submission.lane!r} for "
            f"{token.repo_full_name}. Nothing was written to the lake."
        ),
    )


@router.post("/scan-run", response_model=IngestAccepted)
async def ingest_scan_run(
    request: Request,
    submission: ScanRunSubmission,
    token: TokenDep,
    background: BackgroundTasks,
) -> IngestAccepted:
    """Register or finalise a ScanRun.

    Posted once at workflow start and again at completion with
    `completed_at`/`scan_status`/`finding_count`; the second post upserts onto
    the first by `scan_run_id` (docs/DECISIONS.md D-002).

    Every run is registered — success, no-op and failure alike — so scan
    coverage and freshness are auditable from the lake alone (spec 04 §7).
    """
    _require_repo(token, submission.repo_full_name)
    _require_capability(token, submission.capability.value)
    _require_own_scan_run(request, token, submission.scan_run_id)

    row = submission.model_dump(mode="python")
    row["capability"] = submission.capability.value
    row["triggered_by"] = submission.triggered_by.value
    row["scan_status"] = submission.scan_status.value
    row["ingested_at"] = utcnow()

    request.app.state.buffer.append("scan_runs", [row])

    # Only on the finalising post. The same scan run is submitted twice
    # (D-002), and the first has no `completed_at` and no meaningful status --
    # alerting on it would fire on every scan that has merely started.
    #
    # This is the alert that matters most and reads as the dullest: a
    # capability whose scan failed reports no findings, which is
    # indistinguishable from a clean repository on every dashboard the platform
    # has. Spec 04 §6 is the requirement; this is how a person hears about it
    # the same day rather than during an audit.
    if submission.completed_at is not None and row["scan_status"] in _FAILED_SCANS:
        background.add_task(
            request.app.state.notifier.send,
            Notification(
                title=f"{row['capability']} scan {row['scan_status']}",
                detail=(
                    f"Scan run `{submission.scan_run_id}` on "
                    f"`{submission.commit_sha or 'unknown commit'}` did not complete "
                    "cleanly. It reported "
                    f"{submission.finding_count or 0} finding(s), and that count "
                    "is not evidence of a clean repository -- a failed scan and "
                    "a clean scan look identical on the dashboard."
                ),
                repo_full_name=token.repo_full_name,
                level="warning",
            ),
        )

    return IngestAccepted(accepted=1, scan_run_id=submission.scan_run_id)


#: Severity ordered loudest-last, so "at or above the configured floor" is a
#: comparison rather than a set membership test that has to be kept in sync.
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_SEVERITY_RANK = {name: rank for rank, name in enumerate(reversed(_SEVERITY_ORDER))}

#: How many new findings a post names before it says how many it left out.
_NEW_LISTED = 5

#: A finding title is cut to this in a post; its page has it whole.
_TITLE_CHARS = 200


def _first_sightings(
    request: Request, loud: list[dict[str, Any]], now: datetime, threshold: int
) -> list[dict[str, Any]]:
    """The rows in `loud` that no earlier scan has submitted at or above the
    alert floor (TheHub #61195).

    Known means the lake holds the `finding_id` at a severity at or above
    `threshold`, in any status, or a sealed buffer segment not yet compacted
    carries it so: compaction runs every five minutes, and a lane can post
    twice inside that window. A finding first seen below the floor and now
    above it was never announced, so it is new to the channel. A row that
    inherited an earlier first sighting from its re-keyed predecessor (D-139)
    is the same finding under a new id, so it is not new either. A finding
    that was fixed and comes back is not announced here; it is open again,
    and the briefing counts it.

    The buffer is read before the lake: compaction writes the lake before it
    consumes a segment, so a row moving between the two is seen in one of
    them. An unreadable lake fails toward posting, which is what this did
    before, rather than silencing a new critical.
    """
    candidates = {
        str(r["finding_id"]) for r in loud if r.get("first_seen_at") == now
    }
    if not candidates:
        return []
    known: set[str] = set()

    buffer = request.app.state.buffer
    for segment in buffer.sealed_segments("findings"):
        try:
            pending = buffer.read_segment(segment)
        except OSError:
            continue  # consumed by compaction since it was listed
        known.update(
            str(row.get("finding_id"))
            for row in pending
            if row.get("finding_id") in candidates
            and _SEVERITY_RANK.get(str(row.get("severity") or ""), 0) >= threshold
        )

    catalog = request.app.state.catalog
    wanted = sorted(candidates - known)
    floor = [name for name, rank in _SEVERITY_RANK.items() if rank >= threshold]
    if wanted and catalog.all_files("findings"):
        try:
            known.update(
                str(row[0])
                for row in catalog.query(
                    "SELECT DISTINCT finding_id FROM findings WHERE finding_id IN "
                    f"({', '.join('?' for _ in wanted)}) "
                    f"AND lower(severity) IN ({', '.join('?' for _ in floor)})",
                    [*wanted, *floor],
                )
            )
        except duckdb.Error:
            logger.warning("Could not read findings to tell new from known", exc_info=True)

    seen: set[str] = set()
    new: list[dict[str, Any]] = []
    for row in loud:
        finding_id = str(row["finding_id"])
        if finding_id in candidates and finding_id not in known and finding_id not in seen:
            seen.add(finding_id)
            new.append(row)
    return new


def _new_finding_line(row: dict[str, Any], base: str) -> str:
    """One line per new finding: the link before the title, so a long title
    cut at `notify.LINE_MAX` never loses it. The title is the scanner's text,
    so Slack's three markup characters are escaped."""
    title = str(row.get("title") or row.get("rule_id") or "")[:_TITLE_CHARS]
    title = title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    link = f"<{base}{row['finding_id']}|open> " if base else ""
    return f"- {row['severity']}: {link}{title}"


def _finding_link_base(request: Request, repo_full_name: str) -> str:
    """`<dashboard_url>/repos/<onboarding id>/findings/`, or "" when either is
    unknown: a post without a link still says what was found."""
    base = request.app.state.settings.dashboard_url.strip().rstrip("/")
    if not base:
        return ""
    try:
        with request.app.state.db.session() as session:
            repo_id = session.execute(
                select(RepoOnboarding.id).where(
                    RepoOnboarding.github_repo_full_name == repo_full_name
                )
            ).scalar()
    except Exception:  # noqa: BLE001 - a missing link must not lose the post
        logger.warning("Could not read the onboarding id for a finding link", exc_info=True)
        return ""
    return f"{base}/repos/{repo_id}/findings/" if repo_id else ""


@router.post("/findings", response_model=IngestAccepted)
async def ingest_findings(
    request: Request,
    batch: FindingBatch,
    token: TokenDep,
    background: BackgroundTasks,
) -> IngestAccepted:
    """Submit a batch of normalized findings for a scan run.

    An empty batch is valid and meaningful: it is how a scanner reports
    "I ran and found nothing," which the lake must be able to tell apart from
    "never ran" (spec 04 §6).
    """
    # The lake and database work runs on worker threads (TheHub #63360). The
    # loop watchdog caught this route holding the event loop in
    # `_ids_already_stored`'s lake query, and every scanner and TheHub's CI
    # post here; /healthz waited behind it. Only the CODEOWNERS lookup, which
    # awaits GitHub, and the notification stay on the loop. Each worker opens
    # and closes its own database sessions; what crosses back is plain rows.
    # (A comment, not the docstring: the docstring is the OpenAPI description.)
    capability = batch.capability.value
    _require_capability(token, capability)
    await asyncio.to_thread(_require_own_scan_run, request, token, batch.scan_run_id)

    # One CODEOWNERS read per batch, cached for fifteen minutes across batches
    # (spec 24 §1.2). Never per finding: a four-hundred-finding upload would
    # otherwise be four hundred GitHub requests for one answer.
    ownership = request.app.state.ownership
    github = await asyncio.to_thread(installation_client_for_repo, request, token.repo_full_name)
    rules, codeowners_readable = await ownership.lookup_for(github, token.repo_full_name)

    # One batch at a time, as when this ran on the loop: what is new to the
    # channel and what an earlier batch of the run stored are each read and
    # then written in one step, and two batches interleaving there would both
    # announce one finding. Awaited here, on the loop, so a waiting batch
    # holds no worker thread.
    async with _findings_lock(request.app.state):
        accepted, new, base = await asyncio.to_thread(
            _store_findings,
            request,
            batch,
            token.repo_full_name,
            rules,
            codeowners_readable,
        )

    # One summary per batch, never one per finding (spec 16 §14). A scan that
    # uploads four hundred criticals is one event a person needs to know about;
    # four hundred messages is a channel somebody mutes, which costs more than
    # the alert was ever worth.
    #
    # And only the findings this batch is first to see (TheHub #61195). The
    # post used to say "reported N" for everything in the batch, so every scan
    # re-announced the standing backlog: 318 posts in 14 days, 220 of them
    # verbatim repeats. A finding the lake or the buffer already holds is not
    # news; the backlog's totals are in the daily briefing DM instead.
    if new:
        counts = Counter(r["severity"] for r in new)
        summary = ", ".join(
            f"{counts[name]} new {name}" for name in _SEVERITY_ORDER if counts.get(name)
        )
        worst = max(_SEVERITY_RANK.get(r["severity"], 0) for r in new)
        background.add_task(
            request.app.state.notifier.send,
            Notification(
                title=f"{capability} found {summary}",
                detail="",
                repo_full_name=token.repo_full_name,
                level="critical" if worst >= _SEVERITY_RANK["critical"] else "warning",
                lines=(
                    f"Scan run `{batch.scan_run_id}`.",
                    *(_new_finding_line(r, base) for r in new[:_NEW_LISTED]),
                    *(
                        [f"...and {len(new) - _NEW_LISTED} more."]
                        if len(new) > _NEW_LISTED
                        else []
                    ),
                ),
            ),
        )

    return IngestAccepted(accepted=accepted, scan_run_id=batch.scan_run_id)


def _findings_lock(state: Any) -> asyncio.Lock:
    """The app's one-batch-at-a-time lock for `ingest_findings`, made on first
    use. Only ever awaited on the main loop, never in a worker."""
    lock = getattr(state, "ingest_findings_lock", None)
    if lock is None:
        lock = state.ingest_findings_lock = asyncio.Lock()
    return lock


def _store_findings(
    request: Request,
    batch: FindingBatch,
    repo_full_name: str,
    rules: list[Rule],
    codeowners_readable: bool,
) -> tuple[int, list[dict[str, Any]], str]:
    """Build a batch's rows, carry decisions onto them and buffer them; then
    `(accepted, first sightings, link base)` for the post (TheHub #63360).

    Synchronous and run on a worker thread: every lake read and database
    session here is opened and closed in that thread.
    """
    capability = batch.capability.value
    now = utcnow()
    rows: list[dict[str, Any]] = []
    profile_owner = profile_owner_for_repo(request, repo_full_name)
    targets = request.app.state.oracle_policy.remediation_targets
    #: Submitted id -> the id the same finding had under `v2-snippet` (D-139).
    predecessors: dict[str, str] = {}
    #: Submitted id -> its ids under the other members of its alias group
    #: (TheHub #63215).
    alias_candidates: dict[str, list[str]] = {}

    for finding in batch.findings:
        finding_id, fingerprint_version = compute_finding_id(
            repo_full_name=repo_full_name,
            capability=capability,
            rule_id=finding.rule_id,
            file_path=finding.file_path,
            symbol=finding.symbol,
            code_snippet=finding.code_snippet,
            line_start=finding.line_start,
            package_name=finding.package_name,
            address=finding.address,
            port=finding.port,
            title=finding.title,
            image=image_of(finding.raw_finding_json),
            identity_rule=identity_rule_of(finding.raw_finding_json),
        )
        predecessor = v2_predecessor_id(
            repo_full_name=repo_full_name,
            capability=capability,
            rule_id=finding.rule_id,
            file_path=finding.file_path,
            symbol=finding.symbol,
            code_snippet=finding.code_snippet,
            line_start=finding.line_start,
            raw_finding_json=finding.raw_finding_json,
        )
        if predecessor and predecessors.setdefault(finding_id, predecessor) != predecessor:
            # Two old findings became this one. Which decision applies is a
            # question for a person; an empty id matches no row, so neither
            # is inherited, and carry-forward reports what it cannot place.
            logger.warning(
                "Decision not inherited: two v2-snippet findings became %s", finding_id[:12]
            )
            predecessors[finding_id] = ""
        if not predecessor:
            # TheHub #63215: the same vulnerability in the same package, led
            # by another id of its alias group. Which candidate is live is
            # resolved against the lake once, after the loop.
            aliased = alias_predecessor_ids(
                repo_full_name=repo_full_name,
                capability=capability,
                rule_id=finding.rule_id,
                package_name=finding.package_name,
                image=image_of(finding.raw_finding_json),
                raw_finding_json=finding.raw_finding_json,
            )
            if aliased:
                alias_candidates.setdefault(finding_id, aliased)
        owner, owner_source = owner_for_finding(
            file_path=finding.file_path,
            rules=rules,
            profile_owner=profile_owner,
            # The account the repository belongs to — the last rung, and the
            # one that stops a repository with neither CODEOWNERS nor a risk
            # profile routing nothing at all.
            repo_owner=repo_full_name.split("/")[0] or None,
            codeowners_readable=codeowners_readable,
        )
        # From `now` because this is first sight; compaction keeps the stored
        # value for a finding that already exists, which is what makes the
        # date stable across re-scans (spec 24 §2.2). A KEV due date, when one
        # exists, replaces this on the next threat-intel refresh.
        due_at = targets.due_at(finding.severity.value, now)
        rows.append(
            {
                "finding_id": finding_id,
                "scan_run_id": batch.scan_run_id,
                # Every finding this endpoint accepts is filed against a
                # repository: the token is scoped to one (spec 02 §6). A
                # network finding is filed against the repository that scanned
                # for it, and `address`/`port` below say which host it is
                # about (TheHub #60813, D-171).
                "asset_type": "repo",
                "asset_id": repo_full_name,
                "repo_full_name": repo_full_name,
                "capability": capability,
                "rule_id": finding.rule_id,
                "title": finding.title,
                "description": finding.description,
                "severity": finding.severity.value,
                "cvss_score": finding.cvss_score,
                "file_path": finding.file_path,
                "line_start": finding.line_start,
                "line_end": finding.line_end,
                "symbol": finding.symbol,
                "code_snippet": finding.code_snippet,
                "fingerprint_version": fingerprint_version,
                "address": finding.address,
                "port": finding.port,
                "package_name": finding.package_name,
                "package_version": finding.package_version,
                "version_basis": finding.version_basis,
                # Provisional: compaction keeps the stored first_seen_* when
                # this finding_id turns out to already exist.
                "status": FindingStatus.OPEN.value,
                "first_seen_scan_run_id": batch.scan_run_id,
                "last_seen_scan_run_id": batch.scan_run_id,
                "first_seen_at": now,
                "last_seen_at": now,
                "resolved_at": None,
                # What the tool said this weakness is (spec 28 §1). JSON text
                # like the other list-shaped columns: read whole and mapped,
                # never filtered on in SQL. Null rather than "[]" when the
                # tool said nothing — absent is not "no CWE applies", and the
                # STRIDE mapping depends on the distinction.
                "cwe_ids_json": json.dumps(finding.cwe_ids) if finding.cwe_ids else None,
                "owner": owner,
                "owner_source": owner_source,
                "due_at": due_at,
                "due_source": "policy" if due_at else None,
                "raw_finding_json": json.dumps(finding.raw_finding_json, ensure_ascii=False),
            }
        )

    _warn_on_collapse(rows, capability, repo_full_name, batch.scan_run_id)
    # TheHub #63215: a dependency finding whose scanner now leads its alias
    # group with another id. Audited before it is applied, as a moved
    # decision is; one the audit could not record lands open.
    predecessors.update(
        _alias_predecessors(request, batch, rows, alias_candidates, repo_full_name)
    )
    # Before the buffer, so a finding re-keyed by B-067 is written already
    # carrying its decision and its first sighting rather than as a new open
    # finding a gate would count against this commit (D-139).
    inherit_decisions(request.app.state.catalog, rows, predecessors)
    # And a dispositioned finding whose own code changed, which no exact link
    # names (TheHub #61129). Also before the buffer, for the same reason.
    _inherit_moved_decisions(request, batch, rows, repo_full_name)

    settings = request.app.state.settings
    threshold = _SEVERITY_RANK.get(settings.slack_notify_min_severity, 3)
    loud = [r for r in rows if _SEVERITY_RANK.get(r["severity"], 0) >= threshold]
    # Before this batch is appended, or every finding in it would be "known".
    new = _first_sightings(request, loud, now, threshold)

    request.app.state.buffer.append("findings", rows)
    # Rescored after the next compaction puts these rows in the lake
    # (TheHub #60827); the flag is debounced, so a scan's many batches are
    # one rescore.
    environment.mark_dirty(repo_full_name, "finding ingest")

    base = _finding_link_base(request, repo_full_name) if new else ""
    return len(rows), new, base


def _scan_run_lane(request: Request, scan_run_id: str) -> tuple[str, str] | None:
    """`(branch, tool_name)` of a scan run, compacted or still buffered.

    The lane `carry_forward` partitions on, less the repository and
    capability the caller already has. None when the run is not registered
    yet: an uploader may post findings first, and a lane that is not known
    cannot be matched within.
    """
    try:
        rows = request.app.state.catalog.query(
            "SELECT coalesce(branch, ''), coalesce(tool_name, '') FROM scan_runs "
            "WHERE scan_run_id = ? LIMIT 1",
            [scan_run_id],
        )
    except duckdb.Error:
        logger.warning("Could not read scan_runs for a lane", exc_info=True)
        rows = []
    if rows:
        return str(rows[0][0]), str(rows[0][1])

    lane: tuple[str, str] | None = None
    buffer = request.app.state.buffer
    for segment in buffer.sealed_segments("scan_runs"):
        try:
            pending = buffer.read_segment(segment)
        except OSError:
            continue  # consumed by compaction since it was listed
        for row in pending:
            if row.get("scan_run_id") == scan_run_id:
                # The finalising post is written after the opening one; the
                # last segment that names the run has the run's last word.
                lane = (str(row.get("branch") or ""), str(row.get("tool_name") or ""))
    return lane


def _ids_already_stored(
    request: Request, rows: list[dict[str, Any]], scan_run_id: str
) -> tuple[set[str], set[str]]:
    """(known, seen_this_run) for `find_moved_decisions`.

    `known`: incoming ids an earlier scan already stored, in the lake or a
    buffered segment. `seen_this_run`: every id an earlier batch of this run
    reported. A segment of this run carrying an incoming id is a retried
    batch, not an earlier sighting: it was decided by the same rule against
    the same lake, and the later write wins compaction, so it is decided
    again here rather than skipped.
    """
    wanted = sorted({str(r["finding_id"]) for r in rows if r.get("file_path")})
    known: set[str] = set()
    seen: set[str] = set()

    buffer = request.app.state.buffer
    for segment in buffer.sealed_segments("findings"):
        try:
            pending = buffer.read_segment(segment)
        except OSError:
            continue  # consumed by compaction since it was listed
        for row in pending:
            finding_id = str(row.get("finding_id"))
            if row.get("scan_run_id") == scan_run_id:
                seen.add(finding_id)
            elif finding_id in wanted:
                known.add(finding_id)

    catalog = request.app.state.catalog
    if catalog.all_files("findings"):
        if wanted:
            known.update(
                str(row[0])
                for row in catalog.query(
                    "SELECT DISTINCT finding_id FROM findings WHERE finding_id IN "
                    f"({', '.join('?' for _ in wanted)})",
                    wanted,
                )
            )
        seen.update(
            str(row[0])
            for row in catalog.query(
                "SELECT DISTINCT finding_id FROM findings WHERE last_seen_scan_run_id = ?",
                [scan_run_id],
            )
        )
    return known, seen


def _inherit_moved_decisions(
    request: Request, batch: FindingBatch, rows: list[dict[str, Any]], repo_full_name: str
) -> None:
    """Carry a person's decision onto the finding its code became (#61129).

    `find_moved_decisions` says which; this decides whether it may be asked,
    records each carry in the audit log naming both ids, and only then
    writes it onto the rows.

    Not asked on a full batch. The uploader splits a run at
    `max_findings_per_request` and sends the remainder last, so a batch
    shorter than that is the run's last, and a full one may be followed by a
    batch that reports the very predecessor this one did not -- which would
    hand a copy of a dismissed call its dismissal while the original still
    stands. `carry_forward` decides those an hour later, after the run is
    whole.

    Never fails the ingest. An unreadable lake or an unwritable audit log
    leaves the rows `open`, which is what they were before this existed; a
    decision applied without its audit entry would be worse than one applied
    late.
    """
    settings = request.app.state.settings
    if len(batch.findings) >= settings.max_findings_per_request:
        return
    lane = _scan_run_lane(request, batch.scan_run_id)
    if lane is None:
        return
    try:
        known, seen = _ids_already_stored(request, rows, batch.scan_run_id)
        moved = find_moved_decisions(
            request.app.state.catalog,
            rows,
            scan_run_id=batch.scan_run_id,
            branch=lane[0],
            tool_name=lane[1],
            known_ids=known,
            seen_this_run=seen,
        )
    except duckdb.Error:
        logger.warning("Could not read the lake to carry moved decisions", exc_info=True)
        return
    if not moved:
        return

    db = request.app.state.db
    try:
        with db.session() as session:
            for item in moved:
                carried = item.carried
                db.audit(
                    session,
                    actor=f"ingest:{repo_full_name}",
                    action=INHERITED_ACTION,
                    entity_type="finding",
                    entity_id=carried.to_finding_id,
                    predecessor_finding_id=carried.from_finding_id,
                    successor_finding_id=carried.to_finding_id,
                    disposition=carried.disposition,
                    similarity=round(carried.similarity, 4),
                    runner_up=round(carried.runner_up, 4),
                    rule_id=carried.rule_id,
                    file_path=carried.file_path,
                    scan_run_id=batch.scan_run_id,
                )
            session.commit()
    except SQLAlchemyError:
        logger.warning(
            "Could not audit %d moved decision(s); the findings land open", len(moved),
            exc_info=True,
        )
        return

    inherit_moved_decisions(rows, moved)
    for item in moved:
        logger.info("Carried at ingest: %s", item.carried.describe())


def _alias_predecessors(
    request: Request,
    batch: FindingBatch,
    rows: list[dict[str, Any]],
    candidates: dict[str, list[str]],
    repo_full_name: str,
) -> dict[str, str]:
    """The live finding each incoming dependency finding was under another id
    of its alias group, for `inherit_decisions` (TheHub #63215).

    A link that carries a person's decision is audited first, naming both
    ids and the rule each was reported under. If the audit cannot be
    written, no link is returned and every finding lands open: a decision
    applied without its audit entry is worse than one a person re-applies.
    A predecessor two incoming findings claim is left to `inherit_decisions`,
    which refuses it, so it is not audited as carried either.

    Never fails the ingest: an unreadable lake carries nothing.
    """
    if not candidates:
        return {}
    try:
        resolved, _stranded = resolve_alias_predecessors(
            request.app.state.catalog,
            candidates,
            reported={str(r["finding_id"]) for r in rows},
        )
    except duckdb.Error:
        logger.warning("Could not read the lake to carry alias decisions", exc_info=True)
        return {}
    if not resolved:
        return {}

    claims = Counter(old for old, _disposition in resolved.values())
    by_id = {str(r["finding_id"]): r for r in rows}
    decided = {
        new_id: (old_id, disposition)
        for new_id, (old_id, disposition) in resolved.items()
        if disposition in HUMAN_DISPOSITIONS and claims[old_id] == 1
    }
    if decided:
        db = request.app.state.db
        try:
            with db.session() as session:
                for new_id, (old_id, disposition) in sorted(decided.items()):
                    db.audit(
                        session,
                        actor=f"ingest:{repo_full_name}",
                        action=INHERITED_ACTION,
                        entity_type="finding",
                        entity_id=new_id,
                        predecessor_finding_id=old_id,
                        successor_finding_id=new_id,
                        disposition=disposition,
                        link="alias",
                        rule_id=str(by_id[new_id]["rule_id"]),
                        package_name=by_id[new_id].get("package_name"),
                        scan_run_id=batch.scan_run_id,
                    )
                session.commit()
        except SQLAlchemyError:
            logger.warning(
                "Could not audit %d alias decision(s); the findings land open",
                len(decided),
                exc_info=True,
            )
            return {}
        for new_id, (old_id, disposition) in sorted(decided.items()):
            logger.info(
                "Carried at ingest across an alias group: %s %s -> %s",
                disposition,
                old_id[:12],
                new_id[:12],
            )
    return {new_id: old_id for new_id, (old_id, _disposition) in resolved.items()}


def _warn_on_collapse(
    rows: list[dict[str, Any]], capability: str, repo_full_name: str, scan_run_id: str
) -> None:
    """Say when two submissions in one payload became one finding (#397).

    Two things produce a repeated `finding_id` in a single batch, and the
    platform cannot tell them apart:

    - a tool reported the same thing twice, which is common and harmless;
    - two *different* findings share a fingerprint and one is about to be
      overwritten.

    It does not need to tell them apart. It needs to stop being silent about
    the category. **Distinct titles is the signal** -- across every adapter in
    this estate, only ZAP produced collapse groups whose titles differed
    (#395), and that one column separates the defect from the noise.

    Deliberately a warning and never a rejection. ZAP enumerates a site root as
    both `http://host` and `http://host/`; both normalise to `/` and merging
    them is correct. Refusing on collapse would fail honest scans. Counting
    them costs one log line in the common case and makes the pathological case
    impossible to miss.
    """
    seen: dict[str, list[str]] = {}
    for row in rows:
        seen.setdefault(str(row["finding_id"]), []).append(str(row.get("title") or ""))
    groups = {fid: titles for fid, titles in seen.items() if len(titles) > 1}
    if not groups:
        return

    lost = sum(len(titles) - 1 for titles in groups.values())
    differing = {fid: titles for fid, titles in groups.items() if len(set(titles)) > 1}

    # `scrub` because titles are scanner output crossing into a log line.
    detail = "; ".join(
        f"{len(set(titles))} distinct: " + " / ".join(sorted(set(titles))[:3])
        for titles in list(differing.values())[:3]
    )
    if differing:
        logger.warning(
            "%s/%s scan %s: %s submission(s) collapsed into %s finding(s), and %s "
            "group(s) merged DIFFERENT findings - %s",
            scrub(repo_full_name),
            scrub(capability),
            scrub(scan_run_id),
            len(rows),
            len(rows) - lost,
            len(differing),
            scrub(detail),
        )
    else:
        # Same title, same place, twice. The fingerprint doing its job.
        logger.info(
            "%s/%s scan %s: %s duplicate submission(s) merged; no titles differed.",
            scrub(repo_full_name),
            scrub(capability),
            scrub(scan_run_id),
            lost,
        )

@router.post("/raw", response_model=RawAccepted)
async def ingest_raw_output(
    request: Request,
    token: TokenDep,
    scan_run_id: str,
    capability: Capability,
    filename: str,
) -> RawAccepted:
    """Archive a scanner's original, unmodified output (spec 05 §7).

    Kept alongside the normalized findings so a disputed result can always be
    traced back to exactly what the tool said, rather than to our
    interpretation of it. Retention is bounded separately; normalized
    `Finding` rows outlive the raw files.
    """
    _require_capability(token, capability.value)

    settings = request.app.state.settings
    safe_name = Path(filename).name  # strip any directory component
    # A control character is never part of a tool's output name, and a NUL
    # reached `write_bytes` as a ValueError: a 500 for a malformed request.
    if not safe_name or safe_name.startswith(".") or any(ord(ch) < 32 for ch in safe_name):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="filename must be a plain file name.",
        )

    body = await request.body()
    if len(body) > settings.max_raw_output_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Raw output is {len(body)} bytes; the ceiling is "
                f"{settings.max_raw_output_bytes}. Normalized findings were still "
                "accepted — only the archive copy was rejected."
            ),
        )

    # Repo names contain a slash; keep it as a directory level rather than
    # flattening, so the archive mirrors the repo namespace.
    owner, _, name = token.repo_full_name.partition("/")
    destination = (
        settings.raw_dir
        / _safe_segment(owner)
        / _safe_segment(name)
        / _safe_segment(scan_run_id)
        / safe_name
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(body)
    _record_suppressions(request, token, scan_run_id, capability.value, safe_name, body)

    return RawAccepted(
        raw_output_ref=str(destination.relative_to(settings.datalake_dir).as_posix()),
        bytes_written=len(body),
    )


#: Archive names read for in-repo suppressions (TheHub #60963). Anything else
#: is archived and not parsed: a log or an SBOM has none to report.
_SARIF_SUFFIXES = (".sarif", ".json")


def _record_suppressions(
    request: Request,
    token: Resolution,
    scan_run_id: str,
    capability: str,
    filename: str,
    body: bytes,
) -> None:
    """Record what an archived SARIF says the repository silenced itself.

    Never fails the upload: the archive is already written, and a record that
    could not be kept is a gap in a list, not lost evidence.
    """
    if not filename.lower().endswith(_SARIF_SUFFIXES):
        return
    from mykronos.adapters.sarif import sarif_document, sarif_tools, suppressions_in

    document = sarif_document(body)
    if document is None:
        return
    try:
        database = request.app.state.db
        with database.session() as session:
            suppressions.record(
                session,
                repo_full_name=token.repo_full_name,
                capability=capability,
                scan_run_id=scan_run_id,
                tools=sarif_tools(document),
                records=suppressions_in(document),
                now=utcnow(),
            )
    except Exception as exc:  # noqa: BLE001 - the archive must stand regardless
        logger.warning(
            "Could not record suppressions for %s scan %s: %s",
            token.repo_full_name,
            scan_run_id,
            type(exc).__name__,
        )


def _safe_segment(value: str) -> str:
    """One path segment, with no way out of the archive directory."""
    cleaned = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in value)
    return cleaned.strip(".-") or "unknown"


@router.post("/aegis", response_model=AegisAccepted, summary="Ingest insider risk")
async def ingest_aegis(
    request: Request, body: InsiderRiskSubmission, token: TokenDep
) -> AegisAccepted:
    """Score a pull request for insider risk and record it (spec 06 §4).

    The workflow reports *observations* — which signals fired and why — and
    the platform combines them. Scoring here rather than on the runner is what
    makes the recommendation reproducible from the stored breakdown, and it is
    also what stops a repo silently running a forked scorer with its own
    thresholds.

    Read spec 06 §9 before extending this. The row is personal data.
    """
    _require_capability(token, Capability.AEGIS.value)

    with request.app.state.db.session() as session:
        config = capability_config_for(session, token.repo_full_name, "aegis")

    assessment = assess(
        body,
        token.repo_full_name,
        block_threshold=int(config.get("block_threshold", 80)),
        ai_disclosure_required=bool(config.get("ai_disclosure_required", True)),
        ai_classifier_configured=bool(config.get("ai_classifier_url")),
    )

    check_run_id: str | None = None
    check_run_error: str | None = None
    blocking = bool(config.get("blocking", False))
    github = installation_client_for_repo(request, token.repo_full_name)
    if github is not None:
        try:
            # Bounded, because this is the only thing between a caller and its
            # row and it is a call to somebody else's API.
            #
            # `mykronos/insider/77` timed out on 2026-08-19 after the full 60
            # seconds the pipeline allows this POST, and the request never
            # reached uvicorn's access log at all — uvicorn logs when a
            # response is sent, so a request the client abandoned mid-flight
            # leaves no trace. Every other ingest endpoint was logging
            # normally. The GitHub client's own timeout is 30s per call, and
            # minting an installation token is a second call, so a slow
            # api.github.com can consume the caller's whole budget here and
            # nowhere else.
            #
            # 15s, well inside the pipeline's 60. The `except` below already
            # says the row is the record and the Check Run is only how it is
            # displayed — that was true for a GitHubError and not for a hang,
            # because a hang took the row with it. Now both land here.
            check_run_id = await asyncio.wait_for(
                github.create_check_run(
                    token.repo_full_name,
                    name=AEGIS_CHECK_RUN_NAME,
                    head_sha=body.commit_sha,
                    # Advisory unless the repo opted in, same as every other
                    # capability (spec 04 §5). A red check on a heuristic about
                    # a person is the fastest way to make this capability
                    # hated.
                    conclusion=(
                        "failure"
                        if blocking and assessment.is_block
                        else "neutral"
                        if assessment.recommendation != "pass"
                        else "success"
                    ),
                    title=(
                        f"{assessment.recommendation.replace('_', ' ')} — "
                        f"{assessment.insider_risk_score}/100"
                    ),
                    summary=render_check_run_summary(assessment, body),
                ),
                timeout=CHECK_RUN_TIMEOUT,
            )
        except (GitHubError, TimeoutError) as exc:
            # Same rule as Oracle: the row is the record, the Check Run is how
            # it is displayed, and losing the display must not lose the row.
            check_run_error = str(exc) or type(exc).__name__
            logger.warning(
                "Could not post the Aegis check run for %s#%s: %s",
                scrub(token.repo_full_name),
                scrub(body.pr_number),
                scrub(check_run_error),
            )

    request.app.state.buffer.append(
        "insider_risk_signals",
        [aegis_row(assessment, body, token.repo_full_name, check_run_id=check_run_id)],
    )

    return AegisAccepted(
        accepted=1,
        signal_id=assessment.signal_id,
        insider_risk_score=assessment.insider_risk_score,
        recommendation=assessment.recommendation,
        blocking=blocking,
        check_run_id=check_run_id,
        check_run_error=check_run_error,
    )


@router.post(
    "/atlas", response_model=AtlasAccepted, summary="Ingest dependencies (SCA)"
)
async def ingest_atlas(
    request: Request, body: SscsEvidenceSubmission, token: TokenDep
) -> AtlasAccepted:
    """Record supply-chain evidence for a commit (spec 07 §4).

    The workflow reports dependency counts per ecosystem; the trust score is
    computed here, because spec 07 §7 makes reproducibility an acceptance
    criterion and a score the runner calculates drifts the moment two repos
    are on different versions of the action.

    Per-vulnerability detail goes in as ordinary `Finding` rows through
    `/api/ingest/findings` with `capability = atlas` (spec 07 §3), so
    dependency vulnerabilities appear in the same portfolio views as
    everything else. This endpoint writes only the aggregate.
    """
    _require_capability(token, Capability.ATLAS.value)

    assessment = trust_score(body.ecosystems, body.provenance_signals)

    with request.app.state.db.session() as session:
        config = capability_config_for(session, token.repo_full_name, "atlas")

    minimum = int(config.get("min_trust_score", 50))
    blocking = bool(config.get("blocking", False))

    request.app.state.buffer.append(
        "sscs_evidence", [atlas_row(body, assessment, token.repo_full_name)]
    )

    # The component inventory, from the SBOM this submission already points at
    # (spec 29 §1). A third read of a file the runner produced and this
    # platform already archived — no new upload, no template change, and a
    # repository whose SBOM was archived last month gets an inventory on its
    # next report rather than on its next workflow resync.
    components = _record_components(request, body, token.repo_full_name)

    return AtlasAccepted(
        accepted=1,
        components_recorded=components,
        evidence_id=atlas_evidence_id(token.repo_full_name, body.commit_sha),
        trust_score=assessment.trust_score,
        raw_trust_score=assessment.raw_trust_score,
        dependency_count=assessment.dependency_count,
        vulnerable_dependency_count=assessment.vulnerable_dependency_count,
        min_trust_score=minimum,
        blocking=blocking,
        # An unassessed scan is not below the floor: there is no score to
        # compare, and reporting it as below would block a release for a
        # measurement that never happened (spec 07 §5a).
        below_minimum=(assessment.trust_score is not None and assessment.trust_score < minimum),
    )


def _record_components(
    request: Request, body: SscsEvidenceSubmission, repo_full_name: str
) -> int:
    """Extract and store the resolved components. Never fails the submission.

    Every failure here is swallowed deliberately. The evidence row is the
    thing this endpoint exists to write and is already in the buffer; losing
    a trust score because an SBOM was truncated in transit would trade the
    number a release gate reads for a convenience index. The inventory is
    rebuilt on the next scan, and a warning says what went wrong.
    """
    if not body.sbom_ref:
        return 0

    settings = request.app.state.settings
    # The ref is produced by `/api/ingest/raw` as a path relative to the lake
    # directory. Resolved and then checked to be inside it: the value arrives
    # from a workflow, and a caller who can post evidence must not be able to
    # name a file outside the archive by sending `../../etc/passwd`.
    try:
        source = (settings.datalake_dir / body.sbom_ref).resolve()
        source.relative_to(settings.datalake_dir.resolve())
    except (ValueError, OSError):
        logger.warning(
            "SBOM ref %r for %s does not resolve inside the archive; no "
            "component inventory recorded.",
            body.sbom_ref,
            repo_full_name,
        )
        return 0

    try:
        document = json.loads(source.read_bytes())
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        logger.warning(
            "Could not read the archived SBOM for %s (%s); the supply-chain "
            "evidence was still recorded.",
            repo_full_name,
            exc,
        )
        return 0

    if not isinstance(document, dict):
        return 0

    return inventory.record(
        request.app.state.buffer,
        document,
        repo_full_name=repo_full_name,
        commit_sha=body.commit_sha,
        scan_run_id=body.sbom_ref,
    )


@router.post("/reachability", response_model=ReachabilityAccepted)
async def ingest_reachability(
    request: Request, body: ReachabilitySubmission, token: TokenDep
) -> ReachabilityAccepted:
    """Record which files nothing imports (spec 19 §2.1).

    Under the `sast` capability's token: reachability is a fact about source
    code, and `sast` is the capability whose findings it prioritises. A
    capability of its own would mean a separate grant for something that has
    no findings, no workflow of its own, and nothing to enable.

    One row per repository, replaced outright. This is current state, not
    evidence — the previous analysis is superseded by this one and nothing
    reads its history (see `ReachabilityReport`).
    """
    _require_capability(token, Capability.SAST.value)

    with request.app.state.db.session() as session:
        onboarding = (
            session.execute(
                select(RepoOnboarding).where(
                    RepoOnboarding.github_repo_full_name == token.repo_full_name
                )
            )
            .scalars()
            .first()
        )
        if onboarding is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{token.repo_full_name} is not onboarded.",
            )
        report = (
            session.execute(
                select(ReachabilityReport).where(
                    ReachabilityReport.repo_onboarding_id == onboarding.id
                )
            )
            .scalars()
            .first()
        )
        if report is None:
            report = ReachabilityReport(repo_onboarding_id=onboarding.id)
            session.add(report)
        report.language = body.language
        report.commit_sha = body.commit_sha
        report.orphaned_paths = list(body.orphaned_paths)
        report.files_analysed = body.files_analysed
        report.files_unparseable = body.files_unparseable
        # Replaced with the rest of the row: a run without a taint block
        # leaves none, rather than keeping an older run's matches beside a
        # newer graph (TheHub #60745).
        report.taint = body.taint.model_dump() if body.taint is not None else None

    return ReachabilityAccepted(
        accepted=1,
        orphaned=len(body.orphaned_paths),
        files_analysed=body.files_analysed,
    )


@router.post("/reachability/dataflow", response_model=DataflowReachabilityAccepted)
async def ingest_dataflow_reachability(
    request: Request, body: DataflowReachabilitySubmission, token: TokenDep
) -> DataflowReachabilityAccepted:
    """Record what CodeQL's dataflow said, for one language (TheHub #60891).

    Under the `sast` capability's token, like the import analysis: the
    verdicts come from the CodeQL database the `sast` lane builds.

    One row per repository and language, replaced outright. An `unreachable`
    whose evidence does not prove it is stored as `unknown` with the reason,
    and counted in `downgraded`; a `reachable` without its path is refused by
    the schema, because the path is the claim.
    """
    _require_capability(token, Capability.SAST.value)
    verdicts, downgraded = downgrade_unproven(
        v.model_dump(mode="json") for v in body.verdicts
    )

    with request.app.state.db.session() as session:
        onboarding = (
            session.execute(
                select(RepoOnboarding).where(
                    RepoOnboarding.github_repo_full_name == token.repo_full_name
                )
            )
            .scalars()
            .first()
        )
        if onboarding is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{token.repo_full_name} is not onboarded.",
            )
        report = (
            session.execute(
                select(DataflowReachabilityReport).where(
                    DataflowReachabilityReport.repo_onboarding_id == onboarding.id,
                    DataflowReachabilityReport.language == body.language,
                )
            )
            .scalars()
            .first()
        )
        if report is None:
            report = DataflowReachabilityReport(
                repo_onboarding_id=onboarding.id, language=body.language
            )
            session.add(report)
        report.analyser = body.analyser
        report.analyser_version = body.analyser_version
        report.commit_sha = body.commit_sha
        report.files_analysed = body.files_analysed
        report.dynamic_imports = body.dynamic_imports
        report.lockfiles = list(body.lockfiles)
        report.verdicts = verdicts
        report.updated_at = utcnow()

    def count(name: str) -> int:
        return sum(1 for v in verdicts if v["verdict"] == name)

    return DataflowReachabilityAccepted(
        accepted=len(verdicts),
        reachable=count("reachable"),
        unreachable=count("unreachable"),
        unknown=count("unknown"),
        downgraded=downgraded,
    )


@router.post("/check-runs", response_model=CheckRunAccepted)
async def ingest_check_run(
    request: Request, body: CheckRunReport, token: TokenDep
) -> JSONResponse:
    """A CI job's start or end, shown on GitHub as one check run (D-136).

    Concourse calls this because it cannot call GitHub: its only GitHub
    credential dies an hour after set-pipeline. The platform posts through the
    App with an installation token it mints itself, and keeps one check run per
    (repository, commit, name), so every later report updates the same run.

    **The repository must be the token's own.** No capability grant is needed:
    a build's verdict is not a capability, the same reasoning as
    `/lane-failure`.

    **A check run that could not be posted is an error, not a 200.** The
    pipeline sends this with `curl --fail-with-body`, so a 409 (no
    installation) or a 502 (GitHub refused or timed out) is a red step with a
    reason in the build log. Neither carries GitHub's own error text; that is
    in the platform log and the audit log.

    **A start can claim the commit (TheHub #62730).** With `claim`, the
    answer's `claim` is `granted` or `held`; a `held` start changes nothing,
    and `release` gives a claim up without touching GitHub.

    Registered before the `/{capability}` catch-all below, which would
    otherwise answer this path with a 422.
    """
    _require_repo(token, body.repo_full_name)
    app_state = request.app.state
    lock = getattr(app_state, "ci_check_run_lock", None)
    if lock is None:
        lock = app_state.ci_check_run_lock = asyncio.Lock()
    try:
        posted = await report_check_run(
            app_state.db,
            installation_client_for_repo(request, token.repo_full_name),
            lock,
            repo_full_name=token.repo_full_name,
            commit_sha=body.commit_sha,
            job=body.job,
            phase=body.phase,
            conclusion=body.conclusion,
            timeout=CHECK_RUN_TIMEOUT,
            detail=body.detail,
            claim=body.claim,
        )
    except CheckRunNotPostedError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    accepted = CheckRunAccepted(
        name=posted.name,
        check_run_id=posted.check_run_id,
        status=posted.status,
        conclusion=posted.conclusion,
        outcome=posted.outcome,
        claim=posted.claim,
    )
    # [TheHub #62730] No `claim` key when there is no claim to speak of, so a
    # client that never sends one gets exactly the body it always did.
    return JSONResponse(accepted.model_dump(exclude={"claim"} if posted.claim is None else None))


@router.post("/{capability}", response_model=IngestAccepted)
async def ingest_capability_payload(
    capability: Capability,
    token: TokenDep,
) -> IngestAccepted:
    """Capability-specific tables that do not have an endpoint yet.

    Declared here because spec 05 §4 defines the route. Insider risk and
    dependencies (SCA) have their own handlers above — registered first, so
    this catch-all cannot
    shadow them. Returning 501 rather than 404 keeps the contract visible
    instead of looking like a routing bug.
    """
    _require_capability(token, capability.value)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail=(
            f"Ingestion for '{capability.value}' is not implemented yet. "
            "Auto-remediation arrives in Phase 6 (specs/13-build-roadmap.md §3)."
        ),
    )


def profile_owner_for_repo(request: Request, repo_full_name: str) -> str | None:
    """The repository owner recorded on the risk profile (spec 21 §1).

    Used only for findings with no path — a dependency CVE names a package,
    not the file that declares it. Weaker than a CODEOWNERS answer and stored
    under its own `owner_source` so nobody mistakes it for one.
    """
    with request.app.state.db.session() as session:
        profile = (
            session.execute(
                select(RiskProfile)
                .join(RepoOnboarding, RepoOnboarding.id == RiskProfile.repo_onboarding_id)
                .where(RepoOnboarding.github_repo_full_name == repo_full_name)
            )
            .scalars()
            .first()
        )
    return profile.owner if profile is not None else None


def installation_client_for_repo(request: Request, repo_full_name: str) -> Any:
    with request.app.state.db.session() as session:
        onboarding = (
            session.execute(
                select(RepoOnboarding).where(RepoOnboarding.github_repo_full_name == repo_full_name)
            )
            .scalars()
            .first()
        )
    if onboarding is None:
        return None
    return request.app.state.github_factory.for_installation(onboarding.github_installation_id)
