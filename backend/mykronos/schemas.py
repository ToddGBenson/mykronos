"""Wire and storage schemas for the data lake.

Split deliberately into *Submission* models (what a workflow POSTs) and
*Record* models (what lands in Parquet). The server derives everything a
client must not control: `finding_id`, `fingerprint_version`, `first_seen_*`,
`last_seen_*`, `status`, and all ingestion timestamps.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

#: The largest value the lake's INTEGER columns hold (`lake/tables.py`).
#:
#: A submitted integer above it used to be a 200 and then a NULL in Parquet:
#: compaction reads the buffer with `ignore_errors`, so the value was dropped
#: rather than the row. Spec 05 §4 says malformed data is a 422, not a partial
#: ingest, so every wire field bound for an INTEGER column carries this bound.
LAKE_INT_MAX = 2**31 - 1

# --------------------------------------------------------------------------
# Enums — spec 05 §3
# --------------------------------------------------------------------------


class Capability(StrEnum):
    SAST = "sast"
    DAST = "dast"
    SECRETS = "secrets"
    CONTAINERS = "containers"
    IAC = "iac"
    CLOUD = "cloud"
    AEGIS = "aegis"
    ATLAS = "atlas"
    PATCHWORK = "patchwork"
    ORACLE = "oracle"
    #: Spec 14. The first capability whose subject is not a repository, which
    #: is why findings carry an asset rather than a repo name (spec 14 §5).
    NETWORK = "network"

    #: Quality stages (D-046). These report a ScanRun and never a finding: a
    #: failing assertion is not a vulnerability, and giving it a severity
    #: would let a broken test raise a security risk score.
    UNIT = "unit"
    FUNCTIONAL = "functional"
    QA = "qa"

    #: Spec 04 §3, D-047. Prompt-injection surface, model provenance and
    #: evaluation coverage. Whether a *pull request* discloses AI authorship
    #: stays in Aegis: that is a question about a person.
    AI = "ai"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScanStatus(StrEnum):
    SUCCESS = "success"
    NO_APPLICABLE_TARGETS = "no_applicable_targets"
    PARTIAL_FAILURE = "partial_failure"
    FAILURE = "failure"


class TriggeredBy(StrEnum):
    PULL_REQUEST = "pull_request"
    PUSH = "push"
    SCHEDULE = "schedule"
    WORKFLOW_DISPATCH = "workflow_dispatch"
    MANUAL = "manual"


class FindingStatus(StrEnum):
    OPEN = "open"
    FIXED = "fixed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    SUPPRESSED = "suppressed"
    #: Withdrawn because this record no longer describes reality (spec 05 §5a).
    #: A statement about the record, not the vulnerability — which is very
    #: likely still open under a new id, named in `superseded_by`.
    #:
    #: Two machine setters, and no human: `reprocess` when the adapter that
    #: produced the record was wrong, and `carry_forward` when the code the
    #: record described changed and the decision moved to its successor
    #: (spec 05 §5b, D-122).
    #:
    #: Deliberately not `fixed`. That is the only input to mean-time-to-fix,
    #: so retiring mis-identified findings as fixed would report a mass
    #: remediation every time an adapter was corrected — and carrying a
    #: dismissal onto edited code would report one every time somebody
    #: touched a line near a finding.
    SUPERSEDED = "superseded"
    #: Open when its capability lost the grant that lets it report (B-047).
    #: Closure needs two consecutive successful scans that no longer observe
    #: the finding (spec 05 §5); a capability that cannot upload will never
    #: produce one, so absence can never be established and the finding is
    #: open forever — not because anything is unfixed, but because the only
    #: mechanism that could close it was removed.
    #:
    #: Platform-owned, so absent from `HUMAN_DISPOSITIONS`: it is a statement
    #: about the pipeline rather than a judgement about the risk, and the
    #: risk it describes may well still be live. Restoring the grant restores
    #: these to `open`, because then the scans can decide again.
    STRANDED = "stranded"


#: Statuses that mean the finding is no longer outstanding work. `superseded`
#: is here and `open` is not, but note that `superseded` is *also* excluded
#: from the resolved-work metrics — it is neither. `stranded` is the same
#: shape: nothing can act on it while the capability is off, and it is not a
#: resolution either.
TERMINAL_STATUSES = frozenset(
    {
        FindingStatus.FIXED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.SUPPRESSED,
        FindingStatus.SUPERSEDED,
        FindingStatus.STRANDED,
    }
)


def utcnow() -> datetime:
    """Naive UTC. All lake timestamps are UTC (spec 01 §6); stored naive so
    Parquet round-trips identically across readers."""
    return datetime.now(UTC).replace(tzinfo=None)


def _to_naive_utc(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def asset_label(address: Any, port: Any) -> str | None:
    """The host a network finding is about, as one string (TheHub #60813).

    `192.0.2.5:445`, `192.0.2.5`, `[fe80::1]:22`, `wifi:Guest`. None for a
    finding with no address - everything with a file or a package - so a
    surface that shows this beside the file path shows nothing extra for
    them.

    A network finding is filed against the repository that scanned for it
    (option A, decided 2026-10-21): personal-soc's lanes find the NAS, the
    WAN edge and the Wi-Fi, and none of those is a repository. `address` and
    `port` are what say which host; this is how every surface spells them.
    """
    host = str(address or "").strip()
    if not host:
        return None
    if port is None or port == "":
        return host
    if host.count(":") >= 2 and not host.startswith("["):  # an IPv6 literal
        host = f"[{host}]"
    return f"{host}:{int(port)}"


# --------------------------------------------------------------------------
# ScanRun — spec 05 §3
# --------------------------------------------------------------------------


class ScanRunSubmission(BaseModel):
    """POSTed at workflow start, and again at completion.

    The client owns `scan_run_id` (it generates a UUID before scanning so the
    findings batch can reference it). Re-POSTing the same id updates the row
    rather than creating a second one — see `docs/DECISIONS.md`, D-002.
    """

    model_config = ConfigDict(extra="forbid")

    scan_run_id: str = Field(min_length=1, max_length=64)
    repo_full_name: str = Field(min_length=3, max_length=255, pattern=r"^[^/\s]+/[^/\s]+$")
    capability: Capability
    tool_name: str = Field(min_length=1, max_length=100)
    tool_version: str = Field(default="", max_length=100)
    commit_sha: str = Field(min_length=1, max_length=64)
    branch: str = Field(min_length=1, max_length=255)
    pr_number: int | None = Field(default=None, le=LAKE_INT_MAX)
    triggered_by: TriggeredBy
    github_workflow_run_id: str = Field(default="", max_length=64)
    #: The CI job that produced this run (#449) -- `dast-demo` versus
    #: `dast-staging`, two lanes of one capability that were otherwise
    #: identical in the lake. Null when the uploader did not say: every
    #: payload from before this field existed, and any caller with no job to
    #: name. Recorded only; nothing keys staleness on it yet (#380).
    job: str | None = Field(default=None, max_length=200)
    started_at: datetime
    completed_at: datetime | None = None
    scan_status: ScanStatus = ScanStatus.SUCCESS
    finding_count: int = Field(default=0, ge=0, le=LAKE_INT_MAX)
    raw_output_ref: str | None = Field(default=None, max_length=512)
    #: A one-line summary an adapter had something specific to say (spec 19
    #: §1.2) — "3 of 10 test(s) failed", not a log dump. The full output is
    #: already archived via `raw_output_ref` for anyone who needs it. Null
    #: for the common case of nothing specific to add beyond `scan_status`.
    detail: str | None = Field(default=None, max_length=200)
    #: Coverage the runner reported, 0..1 (spec 31 §4). Null means the report
    #: did not carry it — a different fact from 0.0, which means the runner
    #: measured and found none, and the tab distinguishes them.
    line_coverage: float | None = Field(default=None, ge=0.0, le=1.0)
    branch_coverage: float | None = Field(default=None, ge=0.0, le=1.0)

    @field_validator("started_at", "completed_at")
    @classmethod
    def _naive_utc(cls, v: datetime | None) -> datetime | None:
        return None if v is None else _to_naive_utc(v)


# --------------------------------------------------------------------------
# Finding — spec 05 §3, §5
# --------------------------------------------------------------------------


class FindingSubmission(BaseModel):
    """One normalized finding as produced by an adapter (spec 04 §4).

    Note the absence of `finding_id`, `status`, and the `first_seen`/
    `last_seen` fields: those are the server's to assign. An adapter that
    could name its own finding_id could silently fork or merge identities.
    """

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=255)
    title: str = Field(min_length=1, max_length=1000)
    description: str = Field(default="", max_length=100_000)
    severity: Severity
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)

    file_path: str | None = Field(default=None, max_length=2000)
    line_start: int | None = Field(default=None, ge=0, le=LAKE_INT_MAX)
    line_end: int | None = Field(default=None, ge=0, le=LAKE_INT_MAX)

    symbol: str | None = Field(
        default=None,
        max_length=500,
        description="Enclosing function/class/resource. Part of the fingerprint.",
    )
    code_snippet: str | None = Field(
        default=None,
        max_length=20_000,
        description=(
            "Source at the finding location, captured while the repo is checked out. "
            "Normalized and hashed into finding_id (spec 05 §5). Supplying this is what "
            "keeps the finding stable across unrelated edits."
        ),
    )

    package_name: str | None = Field(default=None, max_length=500)
    package_version: str | None = Field(default=None, max_length=200)
    #: What `package_version` is a statement about (B-063).
    #:
    #: `resolved` -- read from a lockfile, so it is the version that gets
    #: installed. `declared_floor` -- read from a manifest whose requirement is
    #: open-bounded, so it is the oldest version the repository permits and
    #: very likely not the one running. `declared_pin` -- a manifest with an
    #: exact requirement, which is a resolved version by another route.
    #: `None` means nothing established it, and nothing should be inferred.
    #:
    #: The distinction exists because `--no-resolve` is deliberate and
    #: permanent here: transitive resolution calls deps.dev, which fails for
    #: any requirements.txt containing sqlalchemy, and an extractor error
    #: fails the whole lane. So the scanner assesses what the manifest
    #: declares. That is a real thing to assess -- a rebuild that resolves
    #: differently installs it -- but it is not a statement about running
    #: software, and the platform presented it as though it were: TheHub
    #: carried four HIGH advisories against `cryptography@42.0.0` while every
    #: container ran 50.0.1, which has none.
    version_basis: Literal["resolved", "declared_floor", "declared_pin"] | None = Field(
        default=None
    )

    #: Where a network finding is, since it has no file (spec 14 §5). Part of
    #: the fingerprint: address and port rather than hostname, which is often
    #: absent, and not the service banner, which changes on every patch and
    #: would churn identity on exactly the events that should resolve a
    #: finding instead.
    address: str | None = Field(default=None, max_length=100)
    port: int | None = Field(default=None, ge=0, le=65535)

    cwe_ids: list[str] = Field(
        default_factory=list,
        max_length=20,
        description=(
            "CWE identifiers the *tool* declared, normalised to `CWE-89` form "
            "(spec 28 §1). A list, not a field: a rule legitimately maps to "
            "several, and picking one would be the adapter inventing "
            "precision. Empty means the tool said nothing — which is absent, "
            "not 'no CWE applies', and the STRIDE mapping depends on that "
            "distinction."
        ),
    )

    raw_finding_json: dict[str, Any] = Field(
        default_factory=dict,
        description="Original tool record, preserved verbatim (spec 05 §3).",
    )


class FindingBatch(BaseModel):
    """A batch of findings for one scan run.

    `max_length` here is the spec 05 §6 backpressure ceiling; exceeding it is a
    422 from Pydantic rather than a partial ingest.

    Note what is and is not a field. `capability` must be declared, because one
    token now spans several capabilities (D-009) — the server checks it against
    the token's grant set. `repo_full_name` is *not* a field and never will be:
    it comes from the token, so there is nowhere to name another repo.
    """

    model_config = ConfigDict(extra="forbid")

    scan_run_id: str = Field(min_length=1, max_length=64)
    capability: Capability
    findings: list[FindingSubmission] = Field(default_factory=list, max_length=10_000)


# --------------------------------------------------------------------------
# Aegis — insider risk (spec 06)
# --------------------------------------------------------------------------


class SubSignal(BaseModel):
    """One contributing insider-risk signal, with the reason it fired.

    The rationale is required, not optional (spec 06 §6). A number with no
    reason attached is not something a person can dispute, and this score is
    about a person — see spec 06 §9.
    """

    model_config = ConfigDict(extra="forbid")

    key: str = Field(min_length=1, max_length=64)
    score: float = Field(ge=0.0, le=100.0)
    rationale: str = Field(
        min_length=1,
        max_length=2000,
        description="Plain-language statement of what was observed and why it scored.",
    )


class NotRunCheck(BaseModel):
    """An insider-risk check that applied and could not be answered (TheHub #60851).

    Distinct from a signal that did not fire. Without it the two read the
    same - absent - and "we could not read the reviews" became "nothing was
    wrong with the reviews".
    """

    model_config = ConfigDict(extra="forbid")

    key: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=2000)


class InsiderRiskSubmission(BaseModel):
    """What the insider-risk workflow posts (spec 06 §3, §4).

    No `repo_full_name` and no `signal_id`: the repo comes from the token and
    the id is derived server-side from repo + PR + commit, so a re-run on an
    unchanged head commit upserts instead of appending.
    """

    model_config = ConfigDict(extra="forbid")

    pr_number: int = Field(ge=1, le=LAKE_INT_MAX)
    commit_sha: str = Field(min_length=1, max_length=64)
    author_login: str = Field(
        min_length=1,
        max_length=255,
        description=(
            "The GitHub login whose pull request was scored. Required: a score "
            "you cannot attribute is one nobody can challenge and nobody can "
            "delete on request (spec 06 §9)."
        ),
    )
    signals: list[SubSignal] = Field(default_factory=list, max_length=50)
    ai_authorship_flag: bool | None = Field(
        default=None,
        description=(
            "True if AI authorship is likely and undisclosed, false if "
            "evaluated and human, null if not evaluated. Null is the default "
            "because the classifier is opt-in (spec 06 §5)."
        ),
    )
    not_run: list[NotRunCheck] = Field(
        default_factory=list,
        max_length=50,
        description=(
            "Checks that applied to this change and could not be answered, each "
            "with the reason - e.g. no GitHub token to read reviews with. "
            "Recorded as not run, never as clean (TheHub #60851)."
        ),
    )


# --------------------------------------------------------------------------
# Atlas — supply-chain evidence (spec 07)
# --------------------------------------------------------------------------


class EcosystemEvidence(BaseModel):
    """Per-ecosystem detail for one repo.

    A monorepo scans each ecosystem independently and sums into one evidence
    row (spec 07 §8); this is the detail the sum would otherwise destroy.
    """

    model_config = ConfigDict(extra="forbid")

    ecosystem: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(default="", max_length=128)
    dependency_count: int = Field(default=0, ge=0)
    critical_vulns: int = Field(default=0, ge=0)
    high_vulns: int = Field(default=0, ge=0)
    medium_vulns: int = Field(default=0, ge=0)
    low_vulns: int = Field(default=0, ge=0)
    floating_versions: int = Field(
        default=0, ge=0, description="Dependencies not pinned to an exact version."
    )
    stale_dependencies: int = Field(
        default=0, ge=0, description="No release in 2+ years."
    )
    maintenance_data_available_for: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Dependencies whose maintenance recency could actually be "
            "determined. Private-registry packages have none and are excluded "
            "from the stale ratio's denominator rather than counted as fresh "
            "or as stale (spec 07 §8). Null means the tool did not report it, "
            "in which case dependency_count is used."
        ),
    )
    licenses_seen: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "License identifier to component count, from the SBOM Syft "
            "already produces (spec 22 §1). Empty means the license pass did "
            "not run for this ecosystem — not that its components are "
            "unlicensed, which is what the `unknown` key means when the pass "
            "did run."
        ),
    )


class TaintMatchSubmission(BaseModel):
    """One source-to-sink flow a Semgrep taint rule found (TheHub #60745)."""

    model_config = ConfigDict(extra="forbid")

    taint_rule: str = Field(max_length=128)
    path: str = Field(max_length=1024)
    start_line: int = Field(ge=0)
    end_line: int = Field(ge=0)
    trace: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Source, intermediate variables and sink, each as a path, a line "
            "and the expression Semgrep matched (at most 200 characters) - "
            "the trace a reachable verdict cites. Never a file's contents."
        ),
    )


class TaintSubmission(BaseModel):
    """The taint run beside the import graph (TheHub #60745).

    `status` carries the weight: anything but `ok` makes every finding of a
    taint-covered rule `unknown`, never `unreachable`.
    """

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "failed", "not_run"]
    reason: str = Field(default="", max_length=1000)
    semgrep_version: str = Field(default="", max_length=64)
    rules: list[str] = Field(default_factory=list, max_length=200)
    matches: list[TaintMatchSubmission] = Field(default_factory=list, max_length=5000)
    failed_paths: list[str] = Field(default_factory=list, max_length=5000)


class ReachabilitySubmission(BaseModel):
    """What the reachability analysis posts (spec 19 §2.1).

    Conclusions only, like every other runner-side analysis: which files
    nothing imports, and how many were read. No source, no import graph — the
    graph is an intermediate the platform has no use for, and shipping it
    would be sending repository structure somewhere it does not need to go.
    """

    model_config = ConfigDict(extra="forbid")

    language: str = Field(default="python", max_length=32)
    commit_sha: str = Field(default="", max_length=64)
    orphaned_paths: list[str] = Field(
        default_factory=list,
        max_length=5000,
        description=(
            "Repo-relative paths nothing in the repository imports, and that "
            "are not entry points. An empty list is a real answer — analysed, "
            "everything is imported from somewhere — and is not the same as "
            "the analysis never having run."
        ),
    )
    files_analysed: int = Field(
        default=0,
        ge=0,
        description=(
            "The denominator. Three orphaned files means something different "
            "out of twelve than out of twelve hundred."
        ),
    )
    files_unparseable: int = Field(
        default=0,
        ge=0,
        description=(
            "Never counted as orphaned: a file whose imports could not be "
            "read leaves everything it might import unproven too."
        ),
    )
    taint: TaintSubmission | None = Field(
        default=None,
        description=(
            "The Semgrep taint run for the rules in "
            "taint_reachability.TAINT_SPECS. Absent means it was not run, "
            "which leaves those rules' findings unknown (TheHub #60745)."
        ),
    )


class DataflowPathStep(BaseModel):
    """One step of a recorded path: an entry point, a call, the sink."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(default="", max_length=1024)
    line: int | None = Field(default=None, ge=0)
    label: str = Field(default="", max_length=200)


class DataflowVerdict(BaseModel):
    """One package's or one result's reachability (TheHub #60891)."""

    model_config = ConfigDict(extra="forbid")

    target: Literal["package", "location"]
    package_name: str | None = Field(default=None, max_length=214)
    ecosystem: Literal["pypi", "npm"] | None = None
    rule_id: str | None = Field(default=None, max_length=512)
    file_path: str | None = Field(default=None, max_length=1024)
    line: int | None = Field(default=None, ge=0)
    verdict: Literal["reachable", "unreachable", "unknown"]
    reason: str = Field(default="", max_length=1000)
    path: list[DataflowPathStep] = Field(
        default_factory=list,
        max_length=65,
        description="From the entry point to the call or sink. Required for `reachable`.",
    )
    evidence: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "What an `unreachable` rests on. Ingest checks it, and stores any "
            "`unreachable` it does not prove as `unknown`."
        ),
    )

    @model_validator(mode="after")
    def _shape(self) -> DataflowVerdict:
        if self.target == "package" and not (self.package_name and self.ecosystem):
            raise ValueError("a package verdict names its package and ecosystem")
        if self.target == "location" and not (self.rule_id and self.file_path):
            raise ValueError("a location verdict names its rule and file")
        if self.verdict == "reachable" and not self.path:
            raise ValueError("a reachable verdict carries the path that reaches it")
        if self.target == "location" and self.verdict == "unreachable":
            raise ValueError("a location is never called unreachable from a missing flow")
        return self


class DataflowReachabilitySubmission(BaseModel):
    """What `python -m mykronos.reachability_dataflow report` posts.

    Conclusions and their paths, not the database: a path is a handful of
    file names and line numbers, which is what a triager needs to check the
    claim, and nothing more of the repository's structure travels.
    """

    model_config = ConfigDict(extra="forbid")

    language: Literal["python", "javascript"]
    analyser: Literal["codeql"] = "codeql"
    analyser_version: str = Field(default="", max_length=64)
    commit_sha: str = Field(default="", max_length=64)
    files_analysed: int = Field(default=0, ge=0)
    dynamic_imports: int = Field(default=0, ge=0)
    lockfiles: list[str] = Field(default_factory=list, max_length=200)
    #: CodeQL extracted only configured paths, so `files_analysed` covers
    #: those alone and no absence is proven; each verdict's evidence says so.
    scoped: bool = False
    verdicts: list[DataflowVerdict] = Field(default_factory=list, max_length=5000)


class ProvenanceSignals(BaseModel):
    """How this repository builds, as the runner observed it (spec 29 §3).

    Every existing trust-score term is a fact about *dependencies*. Nothing
    scored the integrity of the repository's own outputs — whether its commits
    are signed, whether its artefacts carry a provenance attestation, whether
    what it deploys is pinned by digest rather than by a tag somebody can move
    underneath it.

    **Every field is nullable and null means "not determined", never "no".** A
    repository whose default branch this platform cannot read has not failed
    the signed-commits check; it has not been checked. Scoring the two the
    same way is how a permissions problem becomes a supply-chain verdict.

    Observations, not a score — the same division spec 07 §7 makes an
    acceptance criterion. The runner reports what it saw; the weighting lives
    in the platform, so it can change without a resync across every onboarded
    repository.
    """

    model_config = ConfigDict(extra="forbid")

    signed_commits_ratio: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Verified signatures as a fraction of commits on the default "
            "branch in the last 90 days. Null where the branch could not be "
            "read."
        ),
    )
    signed_commits_sampled: int = Field(
        default=0,
        ge=0,
        description=(
            "How many commits the ratio is over. A ratio of 1.0 across two "
            "commits is not the same claim as 1.0 across two hundred, and the "
            "term reports the sample so the number can be judged."
        ),
    )
    attestation_present: bool | None = Field(
        default=None,
        description=(
            "Whether a build provenance attestation exists for the published "
            "artefact. Presence only: verifying contents is a larger piece of "
            "work, and the field is named for exactly that reason so a "
            "repository never reads as `attested` on an attestation that does "
            "not verify (spec 29 §5)."
        ),
    )
    digest_pinned_deployment: bool | None = Field(
        default=None,
        description=(
            "Whether the deployed image is pinned by digest rather than by a "
            "tag somebody can move underneath it."
        ),
    )


class SscsEvidenceSubmission(BaseModel):
    """What the dependency (SCA) workflow posts (spec 07 §3, §4).

    Counts rather than a trust score: the score is computed server-side from
    §5's formula so it is reproducible and cannot drift between the workflow's
    version of the arithmetic and the platform's.
    """

    model_config = ConfigDict(extra="forbid")

    commit_sha: str = Field(min_length=1, max_length=64)
    tag_or_release: str | None = Field(default=None, max_length=255)
    sbom_ref: str | None = Field(
        default=None,
        max_length=1000,
        description="Raw-output reference for the generated SBOM (spec 05 §7).",
    )
    ecosystems: list[EcosystemEvidence] = Field(default_factory=list, max_length=50)
    provenance: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Minimal SLSA-style statement: builder id, source repo and commit, "
            "workflow run id, timestamp. Straight from the runner's GITHUB_* "
            "environment."
        ),
    )
    provenance_signals: ProvenanceSignals = Field(
        default_factory=lambda: ProvenanceSignals(),
        description=(
            "How this repository builds (spec 29 §3). Distinct from "
            "`provenance` above, which records *this* build's identity: these "
            "are scored, and every one of them is absent by default so a "
            "repository that reports none scores exactly as it did before "
            "they existed."
        ),
    )


# --------------------------------------------------------------------------
# Responses
# --------------------------------------------------------------------------


class IngestAccepted(BaseModel):
    """A 200 from an ingestion endpoint is a durability guarantee (spec 05 §4)."""

    accepted: int
    scan_run_id: str | None = None
    buffered_at: datetime = Field(default_factory=utcnow)
    detail: str = "Written to the durability buffer."


class AegisAccepted(BaseModel):
    """The scored result, returned so the workflow can render it in its log.

    The recommendation is echoed rather than recomputed on the runner: one
    definition of the arithmetic, in the platform (spec 06 §4).
    """

    accepted: int
    signal_id: str
    insider_risk_score: int
    recommendation: str
    blocking: bool
    check_run_id: str | None = None
    check_run_error: str | None = None
    detail: str = "Written to the durability buffer."


class ReachabilityAccepted(BaseModel):
    accepted: int
    orphaned: int
    files_analysed: int
    note: str = (
        "Import reachability for Python only, and only 'does anything import "
        "this file' — not whether a function is called (spec 19 §2.1). A file "
        "not listed here is not proven reachable; it is simply not proven "
        "orphaned."
    )


class DataflowReachabilityAccepted(BaseModel):
    accepted: int
    reachable: int
    unreachable: int
    unknown: int
    #: `unreachable` verdicts whose evidence fell short, stored as `unknown`.
    downgraded: int
    note: str = (
        "Reachable means CodeQL traced a call path from an entry point, and the "
        "path is stored. Unreachable means never imported, with the evidence "
        "that proves it; no call path found is not proof and is stored as "
        "unknown."
    )


class AtlasAccepted(BaseModel):
    accepted: int
    evidence_id: str
    #: How many resolved components went into the inventory (spec 29 §1).
    #: Zero for a submission carrying no SBOM ref, and for one whose archived
    #: SBOM could not be read — the evidence row is written either way, and
    #: the workflow log says which happened.
    components_recorded: int = 0
    #: Null when the scan resolved no dependencies (spec 07 §5a). The workflow
    #: prints this, so a repository that pinned nothing sees "not assessed"
    #: rather than a score it did not earn.
    trust_score: int | None
    raw_trust_score: float | None
    dependency_count: int
    vulnerable_dependency_count: int
    min_trust_score: int
    blocking: bool
    below_minimum: bool = Field(
        description=(
            "Whether the score is under this repo's configured floor. Reported "
            "even when blocking is off, so the workflow log says what would "
            "have happened."
        )
    )
    detail: str = "Written to the durability buffer."


class RawAccepted(BaseModel):
    """Archived raw tool output (spec 05 §7)."""

    raw_output_ref: str
    bytes_written: int


class NetassessSubmission(BaseModel):
    """One network-assessment run, pushed by the host that produced it
    (spec 32 §4.4).

    **Push rather than pull, and that is the whole design decision.** The scan
    runs on Windows under a Scheduled Task — a container cannot see LAN MAC
    addresses, which is measured rather than assumed — and the publisher that
    archives it to MinIO already runs there. Having the backend poll an object
    store instead would mean an S3 client it does not otherwise need, MinIO
    credentials it does not otherwise hold, and a schedule to guess at when the
    arrival is already an event somebody could just report.

    **Files, not an archive.** Two text files are what the judgement reads; a
    zip would mean unpacking attacker-controlled entries inside the ingestion
    path for no gain. The archive still goes to MinIO, which remains the
    history — this platform stores what it needs to compare against next week.
    """

    model_config = ConfigDict(extra="forbid")

    run_key: str = Field(
        min_length=1,
        max_length=255,
        description="The publisher's object name, e.g. `netassess-2026.8.9.zip`.",
    )
    inventory_csv: str = Field(
        default="",
        max_length=1_000_000,
        description="`inventory.csv` verbatim. Empty means the run enumerated nothing.",
    )
    network_status_md: str = Field(
        default="",
        max_length=1_000_000,
        description="`network-status.md` verbatim. Empty means the scan did not finish.",
    )


ObservationAssertion = Literal[
    "port_published",
    "anonymous_401",
    "header_csp",
    "header_hsts",
    "bound_loopback",
    "firewall_scope",
    "ingress_published",
]
ObservationState = Literal["pass", "fail", "unknown", "not_evidence", "not_measured"]
ObservationVantage = Literal["internet", "lan", "host"]


class ControlObservationIn(BaseModel):
    """One machine-collected fact about a control (TheHub #60826).

    The vocabularies are `mykronos.control_observations`' and a test pins the
    two together. `state` uses host_controls' five states; only `pass` and
    `fail` are evidence, and `pass` means the assertion is TRUE - a
    `port_published` that passes is a published port.
    """

    model_config = ConfigDict(extra="forbid")

    subject: str = Field(
        min_length=1,
        max_length=255,
        description="`surface:<id>` | `control:<id>` | `host:port` | `hostname`.",
    )
    assertion: ObservationAssertion
    state: ObservationState
    vantage: ObservationVantage = Field(
        description="Where the collector stood: internet | lan | host."
    )
    tool: str = Field(min_length=1, max_length=64)
    tool_version: str = Field(default="", max_length=64)
    collected_at: datetime
    raw_ref: str = Field(
        default="", max_length=512, description="An `/api/ingest/raw` reference, if archived."
    )
    detail: str = Field(default="", max_length=4000)
    evidence: dict[str, Any] = Field(default_factory=dict)
    surface_id: str | None = Field(default=None, max_length=36)
    control_id: str | None = Field(default=None, max_length=36)


class ControlObservationBatch(BaseModel):
    """What a collector posts: observations it judged, and/or the host
    collector's raw document for the server to judge."""

    model_config = ConfigDict(extra="forbid")

    collector: str = Field(
        min_length=1,
        max_length=255,
        description="Who collected this, e.g. `Publish-ControlObservations.ps1@HOST`.",
    )
    observations: list[ControlObservationIn] = Field(default_factory=list, max_length=5000)
    host_document: dict[str, Any] | None = Field(
        default=None,
        description=(
            "`mykronos.host-observations/1` from deploy/concourse/"
            "Publish-ControlObservations.ps1, translated server-side."
        ),
    )
    run_context: dict[str, Any] = Field(
        default_factory=dict,
        description="Recorded in the audit entry, e.g. a LAN scan's authorization record.",
    )


class ControlObservationAccepted(BaseModel):
    accepted: int
    by_state: dict[str, int] = Field(default_factory=dict)
    #: How many of the accepted rows are evidence (pass or fail).
    evidence: int = 0


class NetassessAccepted(BaseModel):
    believable: bool
    problems: list[str] = Field(default_factory=list)
    host_count: int = 0
    hosts_appeared: list[str] = Field(default_factory=list)
    hosts_disappeared: list[str] = Field(default_factory=list)
    detail: str = ""


class LaneFailure(BaseModel):
    """A CI lane that failed without producing a ScanRun (spec 32 §11 q6).

    Every Concourse job carries `on_failure: *slack_alert`. On Actions most
    lanes need no equivalent, because `mykronos.upload` registers a ScanRun
    before it interprets anything and finalises in a `finally` — so a failed
    scan already reaches Slack through the ingestion path that records it.

    Two cases that path cannot cover, and this exists for both:

    *A lane with nothing to upload.* `delivery.yml` builds, publishes and
    promotes, and produces no findings by design — `ci.py` says its absence
    from the lake is not a fault. A failed build currently tells nobody.

    *A lane that died before its upload step.* A failed checkout or a failing
    fail-fast probe leaves no ScanRun, so the capability reads as never having
    run rather than as having broken.

    **This writes nothing to the lake.** It is a message, not evidence. A
    build failure is not a finding, has no severity, and must not reach a risk
    score — which is the same rule D-046 applies to test lanes, one step
    further out.
    """

    model_config = ConfigDict(extra="forbid")

    lane: str = Field(
        min_length=1,
        max_length=100,
        description="Which lane failed, as a person would name it: `publish`, `promote`.",
    )
    detail: str = Field(
        default="",
        max_length=1_000,
        description="What went wrong, in one or two lines. Rendered verbatim.",
    )
    commit_sha: str = Field(default="", max_length=100)
    run_url: str = Field(
        default="",
        max_length=500,
        description="Where to go and look. The whole point of the message.",
    )

    @field_validator("run_url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        if value and not value.startswith(("http://", "https://")):
            raise ValueError("run_url must be an http(s) URL.")
        return value


class LaneFailureAccepted(BaseModel):
    notified: bool
    detail: str


#: The most `CheckRunReport.detail` may carry, in UTF-8 bytes (TheHub #62721).
#: Bytes, not characters: "4 KB" is a size, and a character bound would let
#: 4096 four-byte characters through as 16 KB. Counted on the text as the
#: pipeline sent it, CRLF folded. Masking a credential afterwards can make the
#: stored text longer (`ci_check_run.report` says by how much).
CHECK_RUN_DETAIL_MAX_BYTES = 4096

#: The longest run of backticks `detail` may carry (the review of #1263). It
#: is shown in a fence one backtick longer than its longest run, and GitHub's
#: renderer, cmark-gfm, keeps a fence's length in one byte: an opener of more
#: than 255 backticks counts as 255, so a line of 255 in the text would close
#: it and everything after would render as markdown. 32 keeps the fence at 33
#: at most, far from that cap, and is far more than a test id carries.
CHECK_RUN_DETAIL_MAX_BACKTICK_RUN = 32

#: The only blank characters. A detail of nothing else is no detail; any
#: other character is text or is refused below, so a detail made only of
#: refused characters is a 422, never "no detail".
_DETAIL_BLANK = " \t\n"

#: What `detail` may not carry, by Unicode category, and what the 422 calls
#: it. Newline and tab are Cc too, but they are text: one failing test id per
#: line, and a tab before its reason.
#:
#: - Cc: C0, DEL and C1. NUL, the ANSI escape, and CR, which overwrites a line
#:   on a terminal and forges one in a log.
#: - Cf: format characters. The bidi embeddings, overrides and isolates
#:   (U+202A..U+202E, U+2066..U+2069) reorder the text around them, so a line
#:   reads as something it is not (CVE-2021-42574). The rest, such as U+200B,
#:   U+FEFF, U+00AD, U+061C and the tag block from U+E0000, draw nothing, so
#:   two ids that look the same differ, or a line carries text nobody sees.
#: - Cs: a lone surrogate, which JSON can spell and UTF-8 cannot encode.
#: - Co: private use, which each font draws differently or not at all.
#: - Cn: unassigned code points and noncharacters, which nothing draws.
#:   Unassigned as of the Unicode version of the server's Python.
#: - Zl, Zp: U+2028 and U+2029, line breaks the newline rule would never see.
_REFUSED_CATEGORIES = {
    "Cc": "a control character",
    "Cf": "a format character",
    "Cs": "a lone surrogate",
    "Co": "a private-use character",
    "Cn": "an unassigned code point or a noncharacter",
    "Zl": "a line separator",
    "Zp": "a paragraph separator",
}


def _refused_character(value: str) -> tuple[str, str] | None:
    """The first character `detail` may not carry, and what it is."""
    for char in value:
        if char in "\n\t":
            continue
        kind = _REFUSED_CATEGORIES.get(unicodedata.category(char))
        if kind is not None:
            return char, kind
    return None


_BACKTICK_RUN = re.compile(r"`+")


def longest_backtick_run(value: str) -> int:
    """The length of the longest run of backticks in `value`, 0 if none.

    The one definition: the schema bounds a `detail` with it and
    `ci_check_run.fenced` sizes its fence with it (TheHub #62782 N4).
    """
    return max((len(run) for run in _BACKTICK_RUN.findall(value)), default=0)


class CheckRunReport(BaseModel):
    """A CI job's start or end, to be shown as one check run per commit (D-136).

    Concourse sends this; the platform posts the check run, because Concourse
    holds no GitHub credential that outlives the hour after set-pipeline.
    `repo_full_name` must match the token's own repository.
    """

    model_config = ConfigDict(extra="forbid")

    repo_full_name: str = Field(min_length=3, max_length=255, pattern=r"^[^/\s]+/[^/\s]+$")
    #: The full sha. A short or symbolic ref could name a different commit
    #: tomorrow, and a check run on the wrong commit is worse than none.
    commit_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    job: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    #: TheHub #62730: `release` gives up this report's `claim` (below) and
    #: changes nothing on GitHub. pr-gates sends it when a build is aborted,
    #: so the head is not held until the lease runs out.
    phase: Literal["start", "end", "release"]
    #: `cancelled` is a lane that could not run to a verdict at all -- the
    #: uploader install failing during a GitHub outage (TheHub #61007) -- so
    #: the check says "nothing was judged" rather than "this commit failed".
    #: GitHub still treats it as not passing. `neutral` and `skipped` stay
    #: refused: GitHub counts both as passing a required check.
    conclusion: Literal["success", "failure", "cancelled"] | None = None
    #: TheHub #62721: what the pipeline has to say about its verdict, such as
    #: the failing test ids. A pull request controls this text, so it is
    #: bounded and checked here. `ci_check_run` masks credential shapes in it
    #: and shows it after the platform's own verdict, in a code fence GitHub
    #: cannot close: what is checked here is what makes that so.
    detail: str | None = Field(
        default=None,
        description=(
            "Plain text for the check's summary, such as the failing test ids, one "
            "per line, only with phase `end`. At most 4096 bytes of UTF-8 as sent, "
            "CRLF counted as one newline. Refused with a 422 that names the code "
            "point or the limit: control characters other than newline and tab, "
            "Unicode format characters (the bidi controls, zero-width space and "
            "joiners, the byte order mark, the soft hyphen and the rest of "
            "category Cf), lone surrogates, private-use and unassigned code points, "
            "U+2028 and U+2029, and a run of more than 32 backticks. Not every "
            "character that draws as blank is refused: letters and symbols that "
            "render empty, such as U+3164, and non-ASCII spaces are text and are "
            "accepted. Values shaped like "
            "credentials are masked before it is stored or shown. It is shown "
            "after the platform's verdict, in a code block that GitHub's renderer "
            "cannot close, so no heading, link, image, mention or HTML in it is "
            "rendered. Null, empty, or only spaces, tabs and newlines means no "
            "detail."
        ),
    )

    #: TheHub #62730: the run asking to judge this commit, so that two builds
    #: running at once never judge one commit twice.
    claim: str | None = Field(
        default=None,
        min_length=8,
        max_length=100,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:+-]*$",
        description=(
            "With phase `start`: the run asking to judge this commit, a name unique to "
            "that run. The answer's `claim` is `granted` when no other run holds the "
            "commit (or its hold is older than the lease) and `held` when another run "
            "does; a `held` start changes nothing. With phase `release`: give the claim "
            "up, if this run still holds it. Any `end` gives up whatever claim the "
            "commit has. Not accepted with `end`."
        ),
    )

    @field_validator("detail")
    @classmethod
    def _detail_is_bounded_plain_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        # A pipeline on Windows ends its lines with CRLF: one line break, not a
        # CR. A CR left after this, as in a lone CR, is refused below.
        value = value.replace("\r\n", "\n")
        # Not `str.strip()`: it would also drop CR, form feed, the file
        # separators, NEL and U+2028, and let a detail of only those through
        # as no detail rather than as the 422 each one gets.
        if not value.strip(_DETAIL_BLANK):
            return None
        # `surrogatepass` so a lone surrogate is counted here and refused by
        # name below, rather than raising out of the count.
        size = len(value.encode("utf-8", "surrogatepass"))
        if size > CHECK_RUN_DETAIL_MAX_BYTES:
            raise ValueError(
                f"detail is {size} bytes of UTF-8; at most "
                f"{CHECK_RUN_DETAIL_MAX_BYTES} are accepted."
            )
        refused = _refused_character(value)
        if refused is not None:
            char, kind = refused
            raise ValueError(
                f"detail carries U+{ord(char):04X}, {kind}; only visible characters, "
                "spaces, newline and tab are accepted."
            )
        longest = longest_backtick_run(value)
        if longest > CHECK_RUN_DETAIL_MAX_BACKTICK_RUN:
            raise ValueError(
                f"detail has a run of {longest} backticks; at most "
                f"{CHECK_RUN_DETAIL_MAX_BACKTICK_RUN} in a row are accepted, so that "
                "GitHub cannot close the code block it is shown in."
            )
        return value

    @model_validator(mode="after")
    def _conclusion_matches_phase(self) -> CheckRunReport:
        if self.phase == "start" and self.conclusion is not None:
            raise ValueError("a start has no conclusion yet")
        if self.phase == "end" and self.conclusion is None:
            raise ValueError("an end must say success, failure or cancelled")
        if self.phase != "end" and self.detail is not None:
            raise ValueError(
                "detail is accepted only with phase 'end': a start has no result to describe"
            )
        if self.phase == "release" and (self.claim is None or self.conclusion is not None):
            raise ValueError("a release names the claim it gives up, and has no conclusion")
        if self.phase == "end" and self.claim is not None:
            raise ValueError("an end gives up any claim on the commit; it names none")
        return self


class CheckRunAccepted(BaseModel):
    name: str
    check_run_id: str
    #: in_progress | completed
    status: str
    conclusion: str | None
    #: created | updated | unchanged
    outcome: str
    #: TheHub #62730: `granted` or `held`. The route leaves it out of the body
    #: when None, so a client that never sends `claim` gets exactly the body it
    #: always did.
    claim: str | None = None


class HealthResponse(BaseModel):
    status: str
    datalake_writable: bool
    buffered_segments: int
    detail: str = ""
    #: Echoed back so a workflow's pre-scan probe also confirms what this
    #: token is scoped to and currently allowed to write.
    repo_full_name: str = ""
    granted_capabilities: list[str] = Field(default_factory=list)
