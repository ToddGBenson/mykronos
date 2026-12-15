"""Onboarding API (spec 02 §7).

Where an admin turns an installed App into a scanned repo. Every mutating
endpoint writes an audit entry in the same transaction as the change
(spec 12 §7).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from datetime import datetime
from pathlib import PurePosixPath
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from mykronos import controls, worklist
from mykronos.adminauth import PrincipalDep, WriterDep
from mykronos.auth import TokenRegistry
from mykronos.capabilities import (
    CapabilityConfigError,
    config_schema,
    configurable_capabilities,
    validate_config,
)
from mykronos.ci import ConcourseClient, jobs_for_capability, pipeline_name_for
from mykronos.db.models import (
    CapabilityConfig,
    CapabilityGrant,
    DataflowReachabilityReport,
    ReachabilityReport,
    RepoOnboarding,
    RiskProfile,
    get_or_create_organization,
)
from mykronos.github.client import GitHubError
from mykronos.grants import (
    restore_stranded,
    restore_stranded_tool,
    strand_findings,
    strand_tool_findings,
)
from mykronos.installer import (
    InstallerError,
    PathCollisionError,
    TemplateError,
    WorkflowInstaller,
    capability_configs,
)
from mykronos.lake.catalog import Catalog
from mykronos.schemas import Capability

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/repos", tags=["onboarding"])

#: Which capabilities "scan now" (spec 17 §2.5) can actually dispatch — the
#: ones with a workflow template (spec 04) or a Concourse job, as opposed to
#: `aegis`/`oracle`/`patchwork`, which are event-driven (`ci.py`
#: NON_SCANNING) and have nothing for a dispatch to trigger.
#:
#: `unit`/`functional`/`qa` (spec 18, Test Harness tab) dispatch through the
#: exact same two paths as everything else here, and need no special case in
#: either. Both paths are now reachable: spec 31 §5 added the three workflow
#: templates, so an Actions-scanned repository can enable a test lane and
#: `scan_now` can dispatch it. This comment said the opposite until then, and
#: the reason it was true is worth keeping: an Actions repo's install PR is
#: generated *from* the templates of the capabilities being enabled, so with
#: no template the capabilities endpoint refused the enable with a 422 long
#: before a dispatch was attempted. A Concourse-scanned repo's attempt
#: resolves instead through `_JOBS_BY_CAPABILITY`, which reuses the
#: `unit`/`qa`/`qa-spec-links`/`functional` job names `ci.py`'s
#: `CAPABILITY_BY_JOB` already maps for stage-coverage cross-checking — the
#: same mapping, rather than a second one built for this.
#: Capabilities "scan now" can trigger. `network` is deliberately absent and
#: not an oversight (B-007): spec 14 §0 has no scanner behind it — no workflow
#: template, no pipeline job, no container — so there is nothing to dispatch.
#: Adding it here before one exists would put a button on the page that
#: reports success and starts nothing.
DISPATCHABLE_CAPABILITIES = frozenset(
    {"sast", "dast", "secrets", "containers", "iac", "cloud", "atlas", "unit", "functional", "qa"}
)


def _nothing_to_dispatch(
    repo_full_name: str,
    asked_for: Sequence[str] | None,
    available: Sequence[str],
) -> str:
    """Say which of the three reasons this was, rather than one wrong sentence.

    "No scanning capability is enabled for X" was returned for all of them,
    and on the platform's own repository it was simply false: eleven
    capabilities are enabled there. Asking it to run DAST — which is
    dispatchable, and which reports findings against that repo every twenty
    minutes — got back a claim that nothing at all was enabled, pointing at
    the repository's configuration when the real answer was that `dast` runs
    from a workflow this platform does not generate.

    A scan button that refuses is fine. A scan button that refuses while
    misdescribing why sends somebody to the wrong file.
    """
    if not asked_for:
        return f"No scanning capability is enabled for {repo_full_name}."

    asked = sorted(set(asked_for))
    named = ", ".join(asked)
    # Not in the dispatchable set at all: aegis, oracle, patchwork and the
    # rest are reporting lanes, and no amount of enabling makes them buttons.
    undispatchable = sorted(set(asked) - DISPATCHABLE_CAPABILITIES)
    if undispatchable == asked:
        return (
            f"{named} cannot be dispatched on demand — it reports on its own schedule "
            f"rather than being triggered. Dispatchable here: "
            f"{', '.join(available) if available else 'nothing'}."
        )
    if available:
        return (
            f"{named} is not enabled for {repo_full_name}, so there is no workflow to "
            f"trigger. Enabled and dispatchable here: {', '.join(available)}."
        )
    return f"No scanning capability is enabled for {repo_full_name}."

# ---------------------------------------------------------------------------
# Wire models
# ---------------------------------------------------------------------------


class OnboardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    github_repo_full_name: str = Field(pattern=r"^[^/\s]+/[^/\s]+$")
    github_installation_id: int
    default_branch: str = "main"
    org_login: str = ""
    synthetic: bool = Field(
        default=False,
        description=(
            "A deliberately-vulnerable benchmark corpus (spec 23 §1.2). "
            "Scanned by the real pipelines — a benchmark run through a "
            "different code path measures a different platform — and counted "
            "in no portfolio aggregate, because seeded vulnerabilities are "
            "not estate risk. Stated at onboarding and never inferred: "
            "guessing from a repository name is how a real repository "
            "silently stops being counted."
        ),
    )
    scanned_by: Literal["concourse", "github_actions", "none"] = Field(
        default="concourse",
        description=(
            "Which CI is supposed to scan this repository (spec 03 §3a). "
            "`concourse` and `none` install no workflows: enabling a "
            "capability grants ingestion and nothing else. Only "
            "`github_actions` opens an install pull request."
        ),
    )


class CapabilityUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capabilities: list[Capability]
    config: dict[str, dict[str, Any]] = Field(default_factory=dict)
    install_workflows: bool = Field(
        default=True,
        description=(
            "Whether to open a pull request installing this repo's GitHub "
            "Actions workflows. Leave true for a repository Mykronos onboards "
            "in the normal way.\n\n"
            "Set false for a repository scanned by a pipeline Mykronos does "
            "not install — TheHub's Concourse pipeline is the case this exists "
            "for (spec 16 §4). Until this flag existed, `enabled_capabilities` "
            "could only move when an install PR merged, so a Concourse-scanned "
            "repo reporting six capabilities showed however many its last "
            "Actions PR enabled, and the coverage column understated it "
            "permanently. The alternative was opening a PR that adds the very "
            "workflows spec 16 removes.\n\n"
            "It changes where the workflows come from, not what is enforced: "
            "ingestion grants, capability config validation and the audit "
            "entry are identical either way."
        ),
    )
    revoke_unlisted: bool = Field(
        default=False,
        description=(
            "Allow this call to revoke an ingestion grant that the dashboard "
            "never showed you.\n\n"
            "The grant table and the enabled-capabilities ledger can drift: "
            "`mykronos grant` writes one, a merged install PR the other. When "
            "they have, a PATCH built from the list the dashboard shows "
            "revokes whatever the ledger did not list -- five of TheHub's "
            "grants went that way on 2026-09-05, four lanes stayed green, and "
            "their findings were refused at the door (B-062). By default such "
            "a call is refused with a 409 naming the grants it would revoke. "
            "Set true to say you meant it."
        ),
    )


class RepoSummary(BaseModel):
    id: str
    github_repo_full_name: str
    status: str
    #: Which CI scans this repo (spec 03 3a). The UI needs it to know what
    #: "enabled" means: the installer's ledger for Actions, the grants for
    #: everything else.
    scanned_by: str = "concourse"
    #: A seeded benchmark corpus (spec 23 §1.2). Listed and opened like any
    #: other repository, and counted in no portfolio aggregate: deliberately
    #: vulnerable code is not estate risk.
    synthetic: bool = False
    enabled_capabilities: list[str]
    pending_capabilities: list[str] | None
    pending_pr_number: int | None
    default_branch: str
    onboarded_at: datetime
    last_synced_at: datetime | None


class RepoDetail(RepoSummary):
    github_installation_id: int
    onboarded_by: str
    granted_capabilities: list[str]
    capability_config: dict[str, dict[str, Any]]


class CapabilityUpdateResult(BaseModel):
    repo: RepoSummary
    added: list[str]
    removed: list[str]
    pull_request_url: str | None = None
    pull_request_number: int | None = None
    secret_provisioned: bool = False
    detail: str


#: The vocabularies Oracle's policy has weights for (spec 21 §1.4). Typed as
#: literals rather than free strings because a profile field Oracle scores has
#: to be one Oracle can look up — a typo'd "confidental" would silently
#: contribute zero and look like an honest "we said public".
DataClassification = Literal["public", "internal", "confidential", "regulated"]
BusinessCriticality = Literal["low", "medium", "high", "critical"]


class RiskProfileOut(BaseModel):
    """What this application is, as an asset (spec 21 §1).

    Every field independently nullable: a partially-filled profile is still
    useful. `exists` distinguishes the two states that matter to a risk
    decision — a
    profile recorded but not yet filled in is an auditable fact, no profile
    at all is `available: false`.
    """

    exists: bool
    internet_facing: bool | None = None
    data_classification: DataClassification | None = None
    business_criticality: BusinessCriticality | None = None
    compliance_scope: list[str] = Field(default_factory=list)
    owner: str | None = None
    notes: str | None = None
    updated_by: str = ""
    updated_at: datetime | None = None


class DataflowReportOut(BaseModel):
    """One language's CodeQL dataflow analysis, as counts (TheHub #60891).

    The verdicts themselves, with their paths, are on each finding's record.
    """

    language: str
    analyser: str
    analyser_version: str = ""
    commit_sha: str = ""
    files_analysed: int = 0
    dynamic_imports: int = 0
    lockfiles: list[str] = Field(default_factory=list)
    reachable: int = 0
    unreachable: int = 0
    unknown: int = 0
    updated_at: datetime | None = None


class ReachabilityOut(BaseModel):
    """Which files nothing in the repository imports (spec 19 §2.1).

    `analysed` is the field that carries the weight. False means the analysis
    has never run for this repository, which is not the same as it having run
    and found nothing — the second is a result, the first is a gap, and
    a risk decision reports them differently (`available: false` versus a real
    zero).
    """

    analysed: bool
    language: str = "python"
    commit_sha: str = ""
    files_analysed: int = 0
    files_unparseable: int = 0
    orphaned_paths: list[str] = Field(default_factory=list)
    taint_status: Literal["ok", "failed", "not_run"] = Field(
        default="not_run",
        description=(
            "The Semgrep taint run beside the import graph (TheHub #60745). "
            "Anything but ok leaves every taint-covered finding unknown."
        ),
    )
    taint_reason: str = ""
    taint_rules: list[str] = Field(default_factory=list)
    taint_matches: int = 0
    updated_at: datetime | None = None
    #: CodeQL dataflow reachability, one entry per analysed language (TheHub
    #: #60891). Empty when it has never run, which says nothing either way.
    dataflow: list[DataflowReportOut] = Field(default_factory=list)
    note: str = Field(
        default=(
            "Import reachability only, and Python only: whether anything in "
            "this repository imports the file — never whether the code runs. "
            "A file not listed here is not proven reachable, only not proven "
            "orphaned. A finding in an orphaned file is discounted, never "
            "dismissed (spec 19 §2.1)."
        ),
        description="Served with the data so a consumer cannot over-read it.",
    )


class RiskProfileUpdate(BaseModel):
    """A full replace, not a patch (spec 21 §1.3).

    A risk profile is a small, complete statement of fact about an asset;
    a field-by-field patch endpoint invites one that drifts a field at a
    time with nobody ever reading the whole thing.
    """

    model_config = ConfigDict(extra="forbid")

    internet_facing: bool | None = None
    data_classification: DataClassification | None = None
    business_criticality: BusinessCriticality | None = None
    compliance_scope: list[str] = Field(default_factory=list, max_length=20)
    owner: str | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=4000)


class ScanResult(BaseModel):
    """spec 17 §2.5. Fire-and-forget on both dispatch paths — GitHub's and
    Concourse's own APIs return no synchronous run id — so this reports what
    was *attempted*, not a result to poll. The new runs surface on the
    Harness tab like any other, once they complete."""

    dispatched: list[str]
    failed: list[str]
    detail: str


class WorkflowState(BaseModel):
    """One capability's workflow, as GitHub currently has it (spec 32 §6).

    `state` is GitHub's own vocabulary, passed through rather than reduced to
    a boolean, plus `not_installed` for a capability this repository has
    enabled and has no workflow file for. The distinction that matters:
    `disabled_manually` is somebody's decision, `disabled_inactivity` is
    GitHub switching a scheduled workflow off after sixty days without a
    push, and only the second is a coverage gap nobody chose.
    """

    capability: str
    workflow_file: str
    installed: bool
    enabled: bool
    state: str
    url: str = ""


class WorkflowsPage(BaseModel):
    """spec 32 §6.2. Never an error for a repository that simply has no
    workflows: a Concourse-scanned repo and an unreachable GitHub are
    different facts, and both render as an empty list unless the reason is
    carried alongside it."""

    repo: str
    scanned_by: str
    workflows: list[WorkflowState]
    #: Why there is nothing to show, when there is nothing to show. Rendered
    #: verbatim, the same contract `PipelineStatus.unavailable` has.
    unavailable: str | None = None


class WorkflowStateResult(BaseModel):
    repo: str
    capability: str
    workflow_file: str
    enabled: bool
    detail: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _summary(row: RepoOnboarding) -> RepoSummary:
    return RepoSummary(
        id=row.id,
        github_repo_full_name=row.github_repo_full_name,
        status=row.status,
        scanned_by=row.scanned_by,
        synthetic=bool(row.synthetic),
        enabled_capabilities=list(row.enabled_capabilities or []),
        pending_capabilities=(list(row.pending_capabilities) if row.pending_capabilities else None),
        pending_pr_number=row.pending_pr_number,
        default_branch=row.default_branch,
        onboarded_at=row.onboarded_at,
        last_synced_at=row.last_synced_at,
    )


def _get(session: Session, repo_id: str) -> RepoOnboarding:
    row = session.get(RepoOnboarding, repo_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"No onboarding {repo_id}."
        )
    return row


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/-/capabilities", tags=["onboarding"])
async def list_capability_schemas(actor: WriterDep) -> dict[str, Any]:
    """Config schema per capability, for the UI to render a form from.

    Under `/-/` so it cannot be mistaken for a repo id. The valid tool list in
    each schema comes from the adapter registry rather than being restated
    here, so the form can never offer a tool the platform cannot parse.
    """
    return {capability: config_schema(capability) for capability in configurable_capabilities()}


@router.post("", response_model=RepoSummary, status_code=status.HTTP_201_CREATED)
async def onboard_repo(request: Request, body: OnboardRequest, actor: WriterDep) -> RepoSummary:
    """Idempotently register a repo (spec 02 §7).

    Usually the `installation` webhook gets here first; this exists for the
    manual path and for re-registering after an offboard. Either way it
    upserts, so the two paths cannot produce duplicate rows.
    """
    owner = body.org_login or body.github_repo_full_name.split("/")[0]
    db = request.app.state.db

    with db.session() as session:
        org = get_or_create_organization(session, owner)

        row = (
            session.execute(
                select(RepoOnboarding)
                .where(RepoOnboarding.org_id == org.id)
                .where(RepoOnboarding.github_repo_full_name == body.github_repo_full_name)
            )
            .scalars()
            .first()
        )

        created = row is None
        if row is None:
            row = RepoOnboarding(
                org_id=org.id,
                github_repo_full_name=body.github_repo_full_name,
                github_installation_id=body.github_installation_id,
                status="pending_install",
                enabled_capabilities=[],
                default_branch=body.default_branch,
                scanned_by=body.scanned_by,
                synthetic=body.synthetic,
                onboarded_by=actor,
            )
            session.add(row)
            session.flush()
        else:
            row.github_installation_id = body.github_installation_id
            row.default_branch = body.default_branch
            row.synthetic = body.synthetic
            if row.status == "removed":
                row.status = "pending_install"

        db.audit(
            session,
            actor=actor,
            action="repo.onboard" if created else "repo.reonboard",
            entity_type="repo_onboarding",
            entity_id=row.id,
            repo=row.github_repo_full_name,
        )
        return _summary(row)


@router.get("", response_model=list[RepoSummary])
async def list_repos(
    request: Request,
    actor: WriterDep,
    include_removed: bool = Query(
        default=False,
        description=(
            "Offboarded repos are hidden by default but remain queryable for audit (spec 10 §7)."
        ),
    ),
) -> list[RepoSummary]:
    with request.app.state.db.session() as session:
        statement = select(RepoOnboarding).order_by(RepoOnboarding.github_repo_full_name)
        if not include_removed:
            statement = statement.where(RepoOnboarding.status != "removed")
        return [_summary(row) for row in session.execute(statement).scalars()]


@router.get("/{repo_id}", response_model=RepoDetail)
async def get_repo(request: Request, repo_id: str, actor: WriterDep) -> RepoDetail:
    with request.app.state.db.session() as session:
        row = _get(session, repo_id)
        registry = TokenRegistry(session)
        return RepoDetail(
            **_summary(row).model_dump(),
            github_installation_id=row.github_installation_id,
            onboarded_by=row.onboarded_by,
            granted_capabilities=sorted(registry.granted_capabilities(row.github_repo_full_name)),
            capability_config=capability_configs(session, row),
        )


class ScannerUpdate(BaseModel):
    """Which system scans this repository (spec 03 §3a, spec 32 §9.1)."""

    model_config = ConfigDict(extra="forbid")

    scanned_by: Literal["concourse", "github_actions", "none"]


@router.patch("/{repo_id}", response_model=RepoSummary)
async def set_scanner(
    request: Request, repo_id: str, body: ScannerUpdate, actor: WriterDep
) -> RepoSummary:
    """Record which system scans this repository.

    `scanned_by` was introduced by spec 03 §3a and could only ever be set at
    onboarding — a field describing which CI covers a repository, with no way
    to say that it changed, in a platform whose whole current project is
    changing exactly that. Migrating a repository meant editing the database
    by hand.

    **This records a fact; it does not perform a migration.** Nothing is
    installed, uninstalled, granted or revoked here. What moves is which
    source the dashboard reads for "enabled" (spec 03 §3a's ledger-versus-
    grants split), which CI `scan_now` and fix verification dispatch to, which
    reader answers for the CI panel, and whether the rotation job can deliver
    a new token (D-086, spec 32 §8). Every one of those follows the field
    rather than the other way round, which is why setting it wrongly is
    visible immediately and costs one call to correct.
    """
    db = request.app.state.db
    with db.session() as session:
        row = _get(session, repo_id)
        if row.status == "removed":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{row.github_repo_full_name} is offboarded.",
            )
        previous = row.scanned_by
        row.scanned_by = body.scanned_by
        db.audit(
            session,
            actor=actor,
            action="repo.scanned_by",
            entity_type="repo_onboarding",
            entity_id=row.id,
            repo=row.github_repo_full_name,
            previous=previous,
            scanned_by=body.scanned_by,
        )
        session.commit()
        return _summary(row)


class DeploymentProbeUpdate(BaseModel):
    """Where to ask this repository's deployment what it is running (#361)."""

    model_config = ConfigDict(extra="forbid")

    #: A GET returning JSON with a string at `build.sha`. mykronos's /healthz
    #: (D-157) and TheHub's /health (#60709) serve the sha only with their
    #: perimeter token, which the probe presents when
    #: MYKRONOS_DEPLOYMENT_PROBE_TOKENS names this URL's origin (#452);
    #: otherwise either reports `unparsed`. Empty clears the
    #: probe and returns the repository to `not_configured`, which is a real
    #: state and not a failure: most repositories have no deployment this
    #: platform can reach.
    probe_url: str = Field(default="", max_length=1024)


@router.put("/{repo_id}/deployment-probe", response_model=RepoSummary)
async def set_deployment_probe(
    request: Request, repo_id: str, body: DeploymentProbeUpdate, actor: WriterDep
) -> RepoSummary:
    """Set the URL the deployment probe asks (#361).

    #367 added the probe, the sweep, the comparison against the scanned
    revision and the endpoint that reports it, and no way to configure any of
    it. `deployment_probe_url` was read in three places and written in none,
    so every repository reported `not_configured` permanently and the job had
    nothing to sweep.

    That is the defect this platform keeps finding in other people's systems --
    a control that exists and cannot run -- shipped by the change that exists
    to catch it. Worth saying plainly rather than quietly adding a setter.

    No validation beyond a length bound and a scheme check. A probe that
    cannot be reached, or answers in the wrong shape, is reported as
    `unreachable` or `unparsed` by the sweep, which is more useful than a 422
    here: the interesting failures are the ones that appear later, when a
    deployment moves and the URL stops being right.
    """
    url = body.probe_url.strip()
    if url and not url.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="probe_url must be an http:// or https:// URL, or empty to clear it.",
        )

    db = request.app.state.db
    with db.session() as session:
        row = _get(session, repo_id)
        if row.status == "removed":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{row.github_repo_full_name} is offboarded.",
            )
        previous = row.deployment_probe_url or ""
        row.deployment_probe_url = url
        if not url:
            # Clearing the URL clears what was read through it. Leaving a
            # revision behind would leave the portfolio asserting what a
            # repository runs on the strength of a probe nobody is making.
            row.deployed_revision = None
            row.deployed_revision_at = None
            row.deployment_probe_status = "not_configured"
            row.deployment_lag = None
        db.audit(
            session,
            actor=actor,
            action="repo.deployment_probe",
            entity_type="repo_onboarding",
            entity_id=row.id,
            repo=row.github_repo_full_name,
            previous=previous,
            probe_url=url,
        )
        session.commit()
        return _summary(row)

def _strand_dropped_analysers(
    catalog: Catalog, repo_full_name: str, dropped: dict[str, set[str]]
) -> int:
    """Strand what each capability's removed analysers were the only reader of.

    Counted into the same total as capability-level stranding, because the
    reader of that sentence is being told the same thing either way: this many
    findings can no longer be closed by any scan. Which knob caused it is in
    the audit record, not in a number.
    """
    return sum(
        strand_tool_findings(catalog, repo_full_name, capability, tools)
        for capability, tools in dropped.items()
    )


def _restore_added_analysers(
    catalog: Catalog, repo_full_name: str, added: dict[str, set[str]]
) -> int:
    """The mirror. An analyser added back makes its findings decidable again."""
    return sum(
        restore_stranded_tool(catalog, repo_full_name, capability, tools)
        for capability, tools in added.items()
    )


def _stranding_note(stranded: int, restored: int) -> str:
    """Say what happened to the findings, or say nothing.

    Silence when both are zero: a sentence reporting "0 findings stranded" on
    every ordinary capability change is noise, and noise is what gets a
    message skipped on the day the number is not zero.
    """
    parts = []
    if stranded:
        parts.append(
            f"{stranded} open finding(s) can no longer be closed by a scan and are "
            "recorded as stranded"
        )
    if restored:
        parts.append(f"{restored} stranded finding(s) are open again and can close normally")
    return "; ".join(parts) + ". " if parts else ""


@router.patch("/{repo_id}/capabilities", response_model=CapabilityUpdateResult)
async def update_capabilities(
    request: Request, repo_id: str, body: CapabilityUpdate, actor: WriterDep
) -> CapabilityUpdateResult:
    """Set the enabled capability set and open the workflow-install PR.

    Capability *validation* happens here rather than at workflow run time
    (spec 04 §7): a bad tool name should fail the save, not surface three
    hours later as a red pipeline nobody connects to this action.
    """
    settings = request.app.state.settings
    db = request.app.state.db
    requested = {c.value for c in body.capabilities}

    with db.session() as session:
        row = _get(session, repo_id)

        if row.status == "removed":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"{row.github_repo_full_name} is offboarded. Re-onboard it "
                    "before changing capabilities."
                ),
            )

        registry = TokenRegistry(session, overlap_hours=settings.token_overlap_hours)

        # Refuse to narrow ingestion silently (B-062, D-119). The ledger plus
        # whatever is pending is everything a caller could have seen; a grant
        # outside that set is one the dashboard never showed them, and a
        # request that omits it is far more likely to be built from the
        # dashboard than to be a decision about the grant. Say what would go,
        # and go only when told to.
        known = set(row.enabled_capabilities or []) | set(row.pending_capabilities or [])
        unlisted = registry.granted_capabilities(row.github_repo_full_name) - known
        would_revoke = sorted(unlisted - requested)
        if would_revoke and not body.revoke_unlisted:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"This would revoke {', '.join(would_revoke)} for "
                    f"{row.github_repo_full_name}: granted and uploading, and not "
                    "in the enabled set this request was built from. Include "
                    "them in `capabilities` to keep them, or send "
                    "`revoke_unlisted: true` to revoke them deliberately. "
                    "`mykronos reconcile-grants` lists every repository where "
                    "the two disagree."
                ),
            )

        # An analyser dropped from `extra_analysers` is B-047 one level down.
        # The capability keeps running, so nothing here is revoked and the
        # grant does not move — but the findings only that tool could see have
        # lost the thing whose silence would close them (B-051). Collected
        # while both configs are in hand, applied once the transaction has
        # decided the rest.
        analysers_dropped: dict[str, set[str]] = {}
        analysers_added: dict[str, set[str]] = {}

        for capability, raw_config in body.config.items():
            if capability not in requested:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Config supplied for '{capability}', which is not enabled.",
                )
            # spec 04 §7: a bad tool name or malformed setting fails the save,
            # while the admin is looking at it — not three hours later as a red
            # pipeline nobody connects to this change.
            try:
                config = validate_config(capability, raw_config)
            except CapabilityConfigError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
                ) from exc
            existing = (
                session.execute(
                    select(CapabilityConfig)
                    .where(CapabilityConfig.repo_onboarding_id == row.id)
                    .where(CapabilityConfig.capability == capability)
                )
                .scalars()
                .first()
            )
            before = set(
                (existing.config_json or {}).get("extra_analysers") or []
                if existing is not None
                else []
            )
            after = set(config.get("extra_analysers") or [])
            if before - after:
                analysers_dropped[capability] = before - after
            if after - before:
                analysers_added[capability] = after - before

            if existing is None:
                session.add(
                    CapabilityConfig(
                        repo_onboarding_id=row.id,
                        capability=capability,
                        config_json=config,
                    )
                )
            else:
                existing.config_json = config
        session.flush()

        # No workflows to install, so no pull request to wait on: the enabled
        # set moves now. Grants are synced through the same TokenRegistry call
        # the installer makes, so what a capability may write is decided in one
        # place regardless of which path got here (spec 16 §15).
        # Spec 03 §3a: only an Actions-scanned repository has workflows to
        # install. For Concourse the pipeline decides what runs, so enabling
        # a capability grants ingestion and installs nothing - and asking for
        # an install here would open a pull request nobody wants against a
        # repository whose Actions were deliberately removed.
        installs_workflows = body.install_workflows and row.scanned_by == "github_actions"
        if not installs_workflows:
            previous = set(row.enabled_capabilities or [])
            grants_added, grants_removed = registry.sync_grants(
                row.github_repo_full_name, requested
            )
            # A capability that loses its grant can no longer upload, and a
            # finding closes only after two successful scans observe it gone
            # (spec 05 §5) -- so its open findings become uncloseable by any
            # path the platform offers. Recorded rather than left looking like
            # unfixed work, and restored the moment a scan can decide again
            # (B-047). Keyed on the grant rather than the ledger because the
            # grant is what ingestion enforces (D-119).
            catalog = request.app.state.catalog
            stranded = strand_findings(catalog, row.github_repo_full_name, grants_removed)
            restored = restore_stranded(catalog, row.github_repo_full_name, grants_added)
            stranded += _strand_dropped_analysers(
                catalog, row.github_repo_full_name, analysers_dropped
            )
            restored += _restore_added_analysers(
                catalog, row.github_repo_full_name, analysers_added
            )
            row.enabled_capabilities = sorted(requested)
            # Any PR left open by an earlier install is now describing a set
            # nobody is waiting for. Clearing the pointer is not the same as
            # closing the PR, which is a GitHub action a person should take.
            row.pending_capabilities = None
            row.pending_pr_number = None
            if row.status == "pending_install":
                row.status = "active"

            db.audit(
                session,
                actor=actor,
                action="repo.capabilities",
                entity_type="repo_onboarding",
                entity_id=row.id,
                repo=row.github_repo_full_name,
                requested=sorted(requested),
                # What `sync_grants` DID, not what the ledger diff implies it
                # would do. These are two different sets whenever the ledger
                # and the grant table have drifted, and on 2026-09-05 that
                # difference deleted five of TheHub's grants while recording
                # `removed: []` -- see B-062. `sync_grants` makes the grant
                # table exactly `requested`, so it is the only side that knows
                # what was actually revoked; it was already returning the
                # answer and the answer was being spent on a sentence.
                added=sorted(grants_added),
                removed=sorted(grants_removed),
                # Kept as well, because the two disagreeing IS the signal. A
                # reader who sees these differ is looking at ledger drift, and
                # that is worth being able to see in the record rather than
                # having to reproduce.
                ledger_added=sorted(requested - previous),
                ledger_removed=sorted(previous - requested),
                install_workflows=False,
                findings_stranded=stranded,
                findings_restored=restored,
            )
            session.commit()

            return CapabilityUpdateResult(
                repo=_summary(row),
                added=sorted(grants_added),
                removed=sorted(grants_removed),
                secret_provisioned=False,
                detail=(
                    "Enabled without installing workflows. Grants are live and "
                    f"{len(grants_added)} added / {len(grants_removed)} removed. "
                    + _stranding_note(stranded, restored)
                    + "Nothing will scan this repository unless a pipeline "
                    "Mykronos does not manage is already doing so."
                ),
            )

        installer = WorkflowInstaller(
            request.app.state.github_factory.for_installation(row.github_installation_id),
            request.app.state.templates,
            ingestion_api_url=settings.ingestion_api_url,
            upload_action_ref=settings.upload_action_ref,
            package_spec=settings.mykronos_package_spec,
            token_overlap_hours=settings.token_overlap_hours,
        )

        try:
            plan = await installer.plan(row, requested, configs=capability_configs(session, row))
            result = await installer.apply(session, row, plan, actor=actor, registry=registry)
            # `installer.apply` syncs the grants immediately, decoupled from
            # the pull request (spec 03 §5), so ingestion has already stopped
            # for anything it revoked. The findings follow the grant, not the
            # merge (B-047).
            catalog = request.app.state.catalog
            stranded = strand_findings(catalog, row.github_repo_full_name, result.grants_removed)
            restored = restore_stranded(catalog, row.github_repo_full_name, result.grants_added)
            stranded += _strand_dropped_analysers(
                catalog, row.github_repo_full_name, analysers_dropped
            )
            restored += _restore_added_analysers(
                catalog, row.github_repo_full_name, analysers_added
            )
        except PathCollisionError as exc:
            # spec 03 §8 — a human wrote a file where we would generate one.
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except InstallerError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc
        except GitHubError as exc:
            # 502: we failed talking to GitHub, which is not the caller's fault
            # and is usually a permission or availability problem.
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"GitHub rejected the change: {exc}",
            ) from exc

        db.audit(
            session,
            actor=actor,
            action="repo.capabilities",
            entity_type="repo_onboarding",
            entity_id=row.id,
            repo=row.github_repo_full_name,
            requested=sorted(requested),
            added=plan.added,
            removed=plan.removed,
            pr_number=result.pull_request.number if result.pull_request else None,
            findings_stranded=stranded,
            findings_restored=restored,
        )

        # Every branch carries the stranding note, and that is not
        # decoration. Dropping an analyser leaves the capability set alone, so
        # this lands on `is_noop` or `already_pending` while findings have
        # genuinely moved to `stranded` — and "No change" would be the
        # platform denying something it had just done. The sentence is scoped
        # to workflows for the same reason: that is the only thing that did
        # not change.
        if plan.already_pending:
            detail = (
                f"No workflow change; this is already requested and pull request "
                f"#{plan.pending_pr_number} is open. Merge it to activate. "
                + _stranding_note(stranded, restored)
            ).strip()
        elif plan.is_noop:
            detail = (
                "No workflow change; the requested set already matches what is "
                "enabled. " + _stranding_note(stranded, restored)
            ).strip()
        else:
            detail = (
                f"Opened/updated a pull request to {plan.describe()}. Capabilities "
                "become active when it merges; ingestion grants are already live. "
                + _stranding_note(stranded, restored)
            ).strip()
            if plan.pins_kept:
                # #376: say it here as well as in the pull request body. The
                # caller is the person who can bump the template.
                detail += (
                    f" Kept {len(plan.pins_kept)} action pin(s) at this "
                    "repository's newer release rather than downgrading to the "
                    "template's: "
                    + "; ".join(d.describe() for d in plan.pins_kept)
                    + "."
                )

        return CapabilityUpdateResult(
            repo=_summary(row),
            # Report nothing changed when nothing did, even though the diff
            # against the merged set is non-empty for an already-pending
            # request — the caller asked what *this call* did.
            added=[] if plan.is_noop else plan.added,
            removed=[] if plan.is_noop else plan.removed,
            pull_request_url=result.pull_request.url if result.pull_request else None,
            pull_request_number=(
                result.pull_request.number if result.pull_request else plan.pending_pr_number
            ),
            secret_provisioned=result.secret_provisioned,
            detail=detail,
        )


@router.delete("/{repo_id}", response_model=RepoSummary)
async def offboard_repo(request: Request, repo_id: str, actor: WriterDep) -> RepoSummary:
    """Offboard a repo (spec 02 §6).

    Stops all scheduled activity and revokes every ingestion token and grant,
    but **does not delete historical data lake rows** — those are the audit
    trail. Deleting them is a separate, explicitly-confirmed action.

    Two operational tables *are* purged, and the distinction is the one the
    lake/operational split rests on. A triage claim is a fact about who is
    working on something this week (spec 27 §3); a declared control is a claim
    about the present (spec 28 §3). Neither is evidence of anything once the
    repository is offboarded, and both would otherwise sit in the queue and on
    the tab of a repository nobody scans any more. The counts go in the audit
    entry, so the deletion is recorded even though the rows are not.
    """
    db = request.app.state.db
    with db.session() as session:
        row = _get(session, repo_id)
        registry = TokenRegistry(session)
        revoked = registry.revoke_repo(row.github_repo_full_name)
        row.status = "removed"
        claims_purged = worklist.purge_for_repo(session, row.github_repo_full_name)
        controls_purged = controls.purge_for_repo(session, row.github_repo_full_name)

        db.audit(
            session,
            actor=actor,
            action="repo.offboard",
            entity_type="repo_onboarding",
            entity_id=row.id,
            repo=row.github_repo_full_name,
            tokens_revoked=revoked,
            triage_rows_purged=claims_purged,
            controls_purged=controls_purged,
            note="historical findings retained for audit (spec 02 §6)",
        )
        return _summary(row)


@router.post("/{repo_id}/scan", response_model=ScanResult)
async def scan_now(
    request: Request,
    repo_id: str,
    actor: WriterDep,
    capabilities: Annotated[
        list[str] | None,
        Query(
            description="Scope the dispatch to these capabilities only "
            "(repeat the param). Omitted — the default — dispatches every "
            "enabled scanning capability, as before; the Test Harness tab "
            "passes unit/functional/qa specifically so its 'run tests' "
            "button does not also kick off a security scan."
        ),
    ] = None,
) -> ScanResult:
    """Dispatch enabled scanning capabilities now (spec 17 §2.5), rather
    than waiting for the next scheduled or push-triggered run.

    Dispatch mechanism follows `scanned_by`, same as everywhere else it
    matters (spec 15 §4a's coverage cross-check, this row's own read path):
    a real GitHub Actions `workflow_dispatch` for an Actions-scanned repo, a
    Concourse build trigger for a Concourse-scanned one. Neither call is
    synchronous — both report only what was *attempted*.
    """
    db = request.app.state.db
    with db.session() as session:
        row = _get(session, repo_id)
        if row.status == "removed":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{row.github_repo_full_name} is offboarded. Nothing to scan.",
            )

        enabled = set(row.enabled_capabilities or [])
        if row.scanned_by != "github_actions":
            # Same union the portfolio/CI views apply (spec 15 §4a): the
            # installer's ledger never moves for a Concourse-scanned repo, so
            # the grants are the truth for what may write, and therefore
            # what's worth dispatching.
            enabled |= {
                str(grant.capability)
                for grant in session.execute(
                    select(CapabilityGrant).where(
                        CapabilityGrant.repo_full_name == row.github_repo_full_name
                    )
                ).scalars()
            }
        dispatchable = DISPATCHABLE_CAPABILITIES
        if capabilities is not None:
            dispatchable = DISPATCHABLE_CAPABILITIES & set(capabilities)
        scanning = sorted(enabled & dispatchable)
        # `enabled_capabilities` and `pending_capabilities` are disjoint by
        # construction — a capability is one or the other, never both — so
        # this can never overlap `scanning`. It answers a different, more
        # useful question when `scanning` turns out empty: "nothing to
        # dispatch" and "nothing to dispatch *yet*, an install PR is still
        # open" are different facts, and only one of them is worth a 409.
        pending = sorted((set(row.pending_capabilities or [])) & dispatchable)

        repo_full_name = row.github_repo_full_name
        scanned_by = row.scanned_by
        default_branch = row.default_branch
        installation_id = row.github_installation_id
        available = sorted(enabled & DISPATCHABLE_CAPABILITIES)

    if not scanning:
        if pending:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Still awaiting an install pull request: {', '.join(pending)}. "
                    "Merge it, then dispatch a scan for them."
                ),
            )
        return ScanResult(
            dispatched=[],
            failed=[],
            detail=_nothing_to_dispatch(repo_full_name, capabilities, available),
        )

    dispatched: list[str] = []
    failed: list[str] = []

    if scanned_by == "github_actions":
        github = request.app.state.github_factory.for_installation(installation_id)
        templates = request.app.state.templates
        for capability in scanning:
            try:
                workflow_file = PurePosixPath(templates.target_path(capability)).name
            except TemplateError:
                failed.append(capability)
                continue
            try:
                await github.dispatch_workflow(repo_full_name, workflow_file, default_branch)
                dispatched.append(capability)
            except GitHubError as exc:
                logger.warning(
                    "Scan dispatch for %s/%s failed: %s", repo_full_name, capability, exc
                )
                failed.append(capability)
        detail = (
            f"Dispatched {len(dispatched)} of {len(scanning)} workflow(s) via GitHub Actions."
        )

    elif scanned_by == "concourse":
        settings = request.app.state.settings
        client = ConcourseClient(
            settings.concourse_url,
            team=settings.concourse_team,
            external_url=settings.concourse_external_url,
            ca_cert=settings.concourse_ca_cert,
        )
        if not client.configured or not settings.concourse_api_token:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "No Concourse API token is configured for this deployment "
                    "(spec 17 §2.5) — the pipeline-status panel still reads "
                    "anonymously, but triggering a build is a write and needs one."
                ),
            )
        pipeline = pipeline_name_for(repo_full_name)

        def trigger(candidates: list[str]) -> bool:
            return any(
                client.trigger_job(pipeline, job, token=settings.concourse_api_token)
                for job in candidates
            )

        for capability in scanning:
            # The client is synchronous: off the loop, or /healthz waits on
            # Concourse (TheHub #63285).
            if await asyncio.to_thread(trigger, jobs_for_capability(pipeline, capability)):
                dispatched.append(capability)
            else:
                failed.append(capability)
        detail = f"Dispatched {len(dispatched)} of {len(scanning)} job(s) on pipeline {pipeline!r}."

    else:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"{repo_full_name} has no configured scanner (scanned_by=none) — "
                "nothing dispatches its findings today, so there is nothing to trigger."
            ),
        )

    return ScanResult(dispatched=dispatched, failed=failed, detail=detail)


def _workflow_file_for(templates: Any, capability: str) -> str:
    """`sast` -> `mykronos-sast.yml`, via the template registry.

    The same lookup `scan_now` does, and deliberately the same source: the
    installer chose the filename, so asking the registry is asking the thing
    that decided. A second mapping here would be the "second place for the
    truth to live" spec 32 §6 refuses.
    """
    return PurePosixPath(templates.target_path(capability)).name


@router.get("/{repo_id}/workflows", response_model=WorkflowsPage)
async def list_workflows(request: Request, repo_id: str, actor: WriterDep) -> WorkflowsPage:
    """What runs in this repository, and whether it is switched on
    (spec 32 §6.2).

    **Derived, never stored.** GitHub is asked on every read, because a
    `workflow_enabled` column would be wrong the moment somebody clicks
    Disable in the GitHub UI, and nothing would ever correct it. This is the
    same rule spec 15 §4a applied to Concourse pipeline names, for the same
    reason.

    **Fails soft.** A repository page is about findings; GitHub being
    unreachable, rate-limited or 403 must not take it down. Every failure
    resolves to a reason string beside an empty list.
    """
    db = request.app.state.db
    templates = request.app.state.templates
    with db.session() as session:
        row = _get(session, repo_id)
        repo_full_name = row.github_repo_full_name
        scanned_by = row.scanned_by
        installation_id = row.github_installation_id
        enabled = sorted(set(row.enabled_capabilities or []))

    if scanned_by != "github_actions":
        return WorkflowsPage(
            repo=repo_full_name,
            scanned_by=scanned_by,
            workflows=[],
            unavailable=(
                f"{repo_full_name} is scanned by {scanned_by!r}, so Mykronos installs "
                "no workflows into it and has none to switch on or off (spec 03 §3a)."
            ),
        )

    github = request.app.state.github_factory.for_installation(installation_id)
    try:
        live = {ref.file_name: ref for ref in await github.list_workflows(repo_full_name)}
    except (GitHubError, OSError) as exc:
        logger.warning("Workflow read for %s failed: %s", repo_full_name, exc)
        return WorkflowsPage(
            repo=repo_full_name,
            scanned_by=scanned_by,
            workflows=[],
            unavailable=f"GitHub did not answer: {exc}",
        )

    out: list[WorkflowState] = []
    for capability in enabled:
        try:
            workflow_file = _workflow_file_for(templates, capability)
        except TemplateError:
            # A capability with no template installs no workflow — `aegis`
            # is webhook-fed, and a config-only capability has nothing to
            # switch. Absent from this list rather than reported as missing.
            continue
        ref = live.get(workflow_file)
        out.append(
            WorkflowState(
                capability=capability,
                workflow_file=workflow_file,
                installed=ref is not None,
                enabled=ref is not None and ref.enabled,
                # Enabled here and absent from GitHub means the install pull
                # request was merged and reverted, or the file was deleted by
                # hand. Distinct from `disabled_*`, which are files that exist
                # and are switched off.
                state=ref.state if ref is not None else "not_installed",
                url=ref.url if ref is not None else "",
            )
        )

    return WorkflowsPage(repo=repo_full_name, scanned_by=scanned_by, workflows=out)


async def _set_workflow_state(
    request: Request, repo_id: str, capability: str, actor: str, *, enabled: bool
) -> WorkflowStateResult:
    """Shared by the enable and disable routes, which differ in one boolean.

    Deliberately does **not** touch `enabled_capabilities` (spec 32 §6.2). A
    disabled workflow is an enabled capability whose lane is paused; folding
    the two together would make the capability grants — what may write to the
    lake — disagree with what the operator actually did, and the grants are
    what the coverage cross-check trusts for any repository whose installer
    ledger never moves (spec 03 §3a).
    """
    db = request.app.state.db
    templates = request.app.state.templates
    with db.session() as session:
        row = _get(session, repo_id)
        repo_full_name = row.github_repo_full_name
        if row.scanned_by != "github_actions":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"{repo_full_name} is scanned by {row.scanned_by!r}. Mykronos "
                    "installs no workflows into it, so there is none to switch. "
                    "Pause the Concourse lane instead (spec 15 §4a.1)."
                ),
            )
        if row.status == "removed":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{repo_full_name} is offboarded.",
            )
        installation_id = row.github_installation_id

    try:
        workflow_file = _workflow_file_for(templates, capability)
    except TemplateError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from exc

    github = request.app.state.github_factory.for_installation(installation_id)
    try:
        await github.set_workflow_state(repo_full_name, workflow_file, enabled=enabled)
    except GitHubError as exc:
        # 404 stays 404: "that workflow is not installed" is the caller's
        # mistake and is worth saying precisely, because the fix is an install
        # pull request rather than a retry.
        if exc.status == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"{repo_full_name} has no {workflow_file}. Install "
                    f"{capability!r} first — that is a pull request (spec 03 §3)."
                ),
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"GitHub refused the change: {exc}",
        ) from exc

    verb = "enabled" if enabled else "disabled"
    with db.session() as session:
        row = _get(session, repo_id)
        db.audit(
            session,
            actor=actor,
            action=f"workflow.{verb}",
            entity_type="repo_onboarding",
            entity_id=row.id,
            repo=repo_full_name,
            capability=capability,
            workflow_file=workflow_file,
        )
        session.commit()

    return WorkflowStateResult(
        repo=repo_full_name,
        capability=capability,
        workflow_file=workflow_file,
        enabled=enabled,
        detail=(
            f"{workflow_file} is {verb}. The capability itself is unchanged — its "
            "grant still permits writes, and no pull request was opened."
        ),
    )


@router.put("/{repo_id}/workflows/{capability}/enable", response_model=WorkflowStateResult)
async def enable_workflow(
    request: Request, repo_id: str, capability: str, actor: WriterDep
) -> WorkflowStateResult:
    """Switch one installed workflow back on, with no pull request
    (spec 32 §6)."""
    return await _set_workflow_state(request, repo_id, capability, actor, enabled=True)


@router.put("/{repo_id}/workflows/{capability}/disable", response_model=WorkflowStateResult)
async def disable_workflow(
    request: Request, repo_id: str, capability: str, actor: WriterDep
) -> WorkflowStateResult:
    """Stop one installed workflow now, with no pull request (spec 32 §6).

    The `fly pause` equivalent spec 15 §4a.1 calls "state only an operator
    remembers". The file stays, so it still says what the lane does when it
    comes back.
    """
    return await _set_workflow_state(request, repo_id, capability, actor, enabled=False)


def _profile_out(row: RiskProfile | None) -> RiskProfileOut:
    """A missing profile and an empty one are different answers (spec 21 §1).

    No row is `exists: False` — Oracle reports `available: false` for it and
    contributes nothing. A row whose every field is null is `exists: True`:
    somebody opened the form and recorded that they do not know yet, which is
    an auditable fact and not the same as never having been asked.
    """
    if row is None:
        return RiskProfileOut(exists=False)
    return RiskProfileOut(
        exists=True,
        internet_facing=row.internet_facing,
        data_classification=row.data_classification,  # type: ignore[arg-type]
        business_criticality=row.business_criticality,  # type: ignore[arg-type]
        compliance_scope=list(row.compliance_scope or []),
        owner=row.owner,
        notes=row.notes,
        updated_by=row.updated_by,
        updated_at=row.updated_at,
    )


@router.get("/{repo_id}/reachability", response_model=ReachabilityOut)
async def get_reachability(
    request: Request, repo_id: str, principal: PrincipalDep
) -> ReachabilityOut:
    """The stored import analysis for one repository (spec 19 §2.1).

    Readable by any authenticated principal, like the risk profile beside it
    and for the same reason: somebody reading a risk decision should be able
    to see the inputs that moved it, and this one *lowers* scores — a
    discount nobody can inspect is worse than one nobody applies.

    The absent case is a 200 with `analysed: false`, not a 404. No analysis
    having run is a real answer about the repository, and a 404 would make a
    caller guess between "this repo does not exist" and "nothing has looked".
    """
    with request.app.state.db.session() as session:
        row = _get(session, repo_id)
        report = (
            session.execute(
                select(ReachabilityReport).where(
                    ReachabilityReport.repo_onboarding_id == row.id
                )
            )
            .scalars()
            .first()
        )
        dataflow = [
            DataflowReportOut(
                language=d.language,
                analyser=d.analyser,
                analyser_version=d.analyser_version,
                commit_sha=d.commit_sha,
                files_analysed=d.files_analysed,
                dynamic_imports=d.dynamic_imports,
                lockfiles=list(d.lockfiles or []),
                updated_at=d.updated_at,
                **{
                    name: sum(1 for v in d.verdicts or [] if v.get("verdict") == name)
                    for name in ("reachable", "unreachable", "unknown")
                },
            )
            for d in session.execute(
                select(DataflowReachabilityReport)
                .where(DataflowReachabilityReport.repo_onboarding_id == row.id)
                .order_by(DataflowReachabilityReport.language)
            ).scalars()
        ]
        if report is None:
            return ReachabilityOut(analysed=False, dataflow=dataflow)
        return ReachabilityOut(
            analysed=True,
            dataflow=dataflow,
            language=report.language,
            commit_sha=report.commit_sha,
            files_analysed=report.files_analysed,
            files_unparseable=report.files_unparseable,
            orphaned_paths=list(report.orphaned_paths or []),
            taint_status=(report.taint or {}).get("status") or "not_run",
            taint_reason=str((report.taint or {}).get("reason") or ""),
            taint_rules=list((report.taint or {}).get("rules") or []),
            taint_matches=len((report.taint or {}).get("matches") or []),
            updated_at=report.updated_at,
        )


@router.get("/{repo_id}/risk-profile", response_model=RiskProfileOut)
async def get_risk_profile(
    request: Request, repo_id: str, principal: PrincipalDep
) -> RiskProfileOut:
    """What this application is, as an asset (spec 21 §1.3).

    Readable by any authenticated principal — nothing here is more sensitive
    than a capability config, and a viewer reading a risk decision should be
    able to see the asset facts that drove it.
    """
    with request.app.state.db.session() as session:
        row = _get(session, repo_id)
        profile = (
            session.execute(
                select(RiskProfile).where(RiskProfile.repo_onboarding_id == row.id)
            )
            .scalars()
            .first()
        )
        return _profile_out(profile)


@router.put("/{repo_id}/risk-profile", response_model=RiskProfileOut)
async def put_risk_profile(
    request: Request, repo_id: str, body: RiskProfileUpdate, actor: WriterDep
) -> RiskProfileOut:
    """Record or replace this repository's risk profile (spec 21 §1.3).

    Admin-only and audit-logged: this changes what the risk-decision engine
    will decide, so it
    is a write in the same sense a finding disposition is (spec 10 §2.2), not
    a preference. `updated_by` is stamped from the caller rather than accepted
    from the body — "who said this repository is internet-facing" is exactly
    the field nobody should be able to fill in on somebody else's behalf.
    """
    db = request.app.state.db
    with db.session() as session:
        row = _get(session, repo_id)
        profile = (
            session.execute(
                select(RiskProfile).where(RiskProfile.repo_onboarding_id == row.id)
            )
            .scalars()
            .first()
        )
        if profile is None:
            profile = RiskProfile(repo_onboarding_id=row.id)
            session.add(profile)

        profile.internet_facing = body.internet_facing
        profile.data_classification = body.data_classification
        profile.business_criticality = body.business_criticality
        profile.compliance_scope = list(body.compliance_scope)
        profile.owner = body.owner
        profile.notes = body.notes
        profile.updated_by = actor

        db.audit(
            session,
            actor=actor,
            action="repo.risk_profile.set",
            entity_type="risk_profile",
            entity_id=row.id,
            repo=row.github_repo_full_name,
            internet_facing=body.internet_facing,
            data_classification=body.data_classification,
            business_criticality=body.business_criticality,
            compliance_scope=list(body.compliance_scope),
        )
        session.flush()
        return _profile_out(profile)
