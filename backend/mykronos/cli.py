"""Operator CLI.

    mykronos init-lake
    mykronos mint-token <owner/repo> [--grant sast ...]
    mykronos rotate-token <owner/repo>
    mykronos grant <owner/repo> <capability>
    mykronos revoke-grant <owner/repo> <capability>
    mykronos revoke-repo <owner/repo>
    mykronos list-tokens
    mykronos purge-tokens
    mykronos compact
    mykronos resync-templates [--capability sast ...] [--repo owner/repo ...]
    mykronos self-check
    mykronos host-controls <evidence.json> [--ports-baseline FILE] [--record-ports]
    mykronos briefing [--json]
    mykronos triage-packet --for-next-sprint [--budget N] [--json]
    mykronos parity <owner/repo>
    mykronos workflows <owner/repo>
    mykronos enable-workflow <owner/repo> <capability>
    mykronos disable-workflow <owner/repo> <capability>
    mykronos query "SELECT ..."
    mykronos oracle shadow-report [--days N] [--repo owner/repo] [--json]
    mykronos stats

The three `workflow` commands are the off switch of spec 32 §6, here as well
as in the API on purpose: the state an operator needs them for is the one
where the dashboard is the thing that is misbehaving.

`query` is the Phase 0 demo's second half (spec 13 §3): curl a finding in,
then read it back out of the lake with SQL.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import json
import logging
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path

from sqlalchemy import event, select
from sqlalchemy.orm import Session

from mykronos import briefing as briefing_report
from mykronos import briefing_sources, ci_repeat, grants, logsafe
from mykronos import host_controls as host_controls_module
from mykronos.analysers import read_languages
from mykronos.auth import TokenRegistry
from mykronos.backfill_superseded_source import backfill_superseded_source
from mykronos.ci import (
    ACTIONS,
    ActionsClient,
    ConcourseClient,
    _covers,
    capability_by_workflow,
    compare,
    coverage,
    pipeline_name_for,
    reconcile,
)
from mykronos.config import Settings, get_settings
from mykronos.dashboard import DashboardQueries
from mykronos.db import Database
from mykronos.db.models import CapabilityGrant, RepoOnboarding, capability_config_for
from mykronos.dependabot_remedy import remedy_for
from mykronos.installer import DEFAULT_SECRET_NAME, TemplateLibrary
from mykronos.installer.resync import resync_templates
from mykronos.jobs import (
    hand_rotation_instruction,
    purge_expired_insider_risk,
    reconcile_installations,
    rotate_ingestion_tokens,
    score_portfolio,
    self_check,
)
from mykronos.lake import (
    Catalog,
    WriteAheadBuffer,
    carry_forward,
    compact,
)
from mykronos.lake.maintenance import reconcile_after_linking
from mykronos.main import _build_github_factory as _github_factory
from mykronos.migrate_assets import migrate_assets
from mykronos.notify import SlackNotifier
from mykronos.oracle import load_policy
from mykronos.oracle.service import OracleService
from mykronos.rekey_containers import rekey_containers
from mykronos.repair_build_path_fixed import repair_build_path_fixed
from mykronos.reprocess import reprocess
from mykronos.rescore_sscs import rescore_sscs
from mykronos.schemas import Capability

CAPABILITIES = [c.value for c in Capability]


def _print_table(columns: Sequence[str], rows: Sequence[Sequence[object]]) -> None:
    if not rows:
        print("(no rows)")
        return
    rendered = [[("" if v is None else str(v)) for v in row] for row in rows]
    widths = [max(len(str(col)), *(len(r[i]) for r in rendered)) for i, col in enumerate(columns)]
    print("  ".join(str(c).ljust(w) for c, w in zip(columns, widths, strict=True)))
    print("  ".join("-" * w for w in widths))
    for row in rendered:
        print("  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True)))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mykronos", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-lake", help="Create the data lake and the operational database")

    mint = sub.add_parser("mint-token", help="Issue this repo's ingestion token")
    mint.add_argument("repo", help="owner/repo")
    mint.add_argument("--label", default="", help="Free-text note recorded with the token")
    mint.add_argument(
        "--grant",
        action="append",
        default=[],
        choices=CAPABILITIES,
        help="Capability to grant. Repeatable.",
    )

    rotate = sub.add_parser(
        "rotate-token", help="Rotate, keeping the previous token valid for the overlap window"
    )
    rotate.add_argument("repo")
    rotate.add_argument(
        "--immediate",
        action="store_true",
        help=(
            "Expire the previous token now instead of after the overlap "
            "window. For a leaked credential, where the graceful default "
            "leaves the disclosed value working for another 24 hours. "
            "Breaks any job still holding it, which is the point."
        ),
    )

    grant = sub.add_parser("grant", help="Allow a capability to write for this repo")
    grant.add_argument("repo")
    grant.add_argument("capability", choices=CAPABILITIES)

    ungrant = sub.add_parser("revoke-grant", help="Stop a capability writing, effective now")
    ungrant.add_argument("repo")
    ungrant.add_argument("capability", choices=CAPABILITIES)

    revoke = sub.add_parser("revoke-repo", help="Offboard: revoke every token and grant")
    revoke.add_argument("repo")

    sub.add_parser("list-tokens", help="List tokens and grants (hashes only, never plaintext)")

    creds = sub.add_parser("credentials", help="When each credential expires (TheHub #61104)")
    creds_sub = creds.add_subparsers(dest="credentials_command", required=True)
    creds_expiring = creds_sub.add_parser(
        "expiring", help="Credentials expired or expiring soon, with the renewal step"
    )
    creds_expiring.add_argument("--within-hours", type=float, default=48.0)
    creds_expiring.add_argument("--json", action="store_true", help="Machine-readable output.")

    reconcile_grants = sub.add_parser(
        "reconcile-grants",
        help="Where the enabled-capabilities ledger and the grant table disagree (B-062)",
    )
    reconcile_grants.add_argument(
        "--apply",
        action="store_true",
        help=(
            "Widen both sides to their union: grant what the ledger lists, list "
            "what is granted. Never revokes (D-119); that is a capabilities PATCH."
        ),
    )
    sub.add_parser("purge-tokens", help="Drop superseded tokens past their overlap window")
    sub.add_parser("compact", help="Fold the write-ahead buffer into Parquet now")
    sub.add_parser(
        "reconcile-absences",
        help="Close findings absent from two consecutive scans (spec 05 §5)",
    )
    carry = sub.add_parser(
        "carry-forward",
        help=(
            "Link a finding whose matched code changed to its replacement, "
            "carrying the operator's decision across (spec 05 §5b)"
        ),
    )
    carry.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would be carried and what could not be, and write nothing.",
    )
    sub.add_parser("rotate-due", help="Run the token rotation sweep now")
    sub.add_parser("sync-installations", help="Check each installation still exists on GitHub")
    sub.add_parser(
        "score-portfolio",
        help="Give every Oracle-enabled repo a fresh standing risk decision",
    )
    sub.add_parser(
        "purge-insider-risk",
        help="Delete insider-risk rows past their retention window (spec 06 §9)",
    )
    ghtoken = sub.add_parser(
        "github-token",
        help="Mint a short-lived GitHub App installation token (spec 02 §4)",
    )
    ghtoken.add_argument("repo", help="owner/repo the token should be scoped to.")

    sub.add_parser(
        "self-check",
        help="Ask the internet whether this platform is reachable (spec 32 §8)",
    )
    sub.add_parser(
        "notify-test",
        help="Post one test message through the configured Slack notifier (B-035)",
    )

    host_controls = sub.add_parser(
        "host-controls",
        help=(
            "Re-read the host firewall rule that scopes the deploy registry "
            "(#298). Reads the rule; does not probe the port, because a probe "
            "from this host passes whether the rule exists or not. "
            "Exits 0 verified, 1 not verified, 2 usage, 3 verified-but-something"
            "-was-never-measured (#60015)."
        ),
    )
    host_controls.add_argument(
        "evidence",
        help="JSON from deploy/concourse/Get-HostControlEvidence.ps1.",
    )
    host_controls.add_argument(
        "--ports-baseline",
        default=None,
        help=(
            "Recorded published-port set to compare against. Without one the "
            "port assertion can neither pass nor fail and says so."
        ),
    )
    host_controls.add_argument(
        "--record-ports",
        action="store_true",
        help="Write this run's published ports to --ports-baseline and exit.",
    )
    host_controls.add_argument("--json", action="store_true", help="Machine-readable output.")

    briefing = sub.add_parser(
        "briefing",
        help="What to do next about the open backlog. Run this after a deploy.",
    )
    briefing.add_argument(
        "--json",
        action="store_true",
        help="Emit the briefing as JSON, for a pipeline step rather than a person.",
    )

    triage = sub.add_parser(
        "triage-packet",
        help="The pre-sprint security triage packet the operator selects from.",
    )
    # Sprints are not measured in days (TheHub #61357): one starts when the
    # operator starts it and finishes when its work ships. So the packet is
    # for the next sprint, and there is no --sprint <date>.
    triage.add_argument(
        "--for-next-sprint",
        action="store_true",
        required=True,
        help="Build the packet for the next sprint (the only kind there is).",
    )
    triage.add_argument(
        "--budget",
        type=int,
        default=None,
        help="Security stories the next sprint can take; mandatory overflow is stated.",
    )
    triage.add_argument("--json", action="store_true", help="Machine-readable output.")

    parity = sub.add_parser(
        "parity",
        help="Compare what each CI reports for a repo, before retiring a pipeline",
    )
    parity.add_argument("repo")

    workflows = sub.add_parser(
        "workflows",
        help="List this repo's installed workflows and whether each is switched on",
    )
    workflows.add_argument("repo")

    wf_enable = sub.add_parser(
        "enable-workflow",
        help="Switch one installed workflow on, with no pull request (spec 32 §6)",
    )
    wf_enable.add_argument("repo")
    wf_enable.add_argument("capability", choices=CAPABILITIES)

    wf_disable = sub.add_parser(
        "disable-workflow",
        help="Stop one installed workflow now, with no pull request (spec 32 §6)",
    )
    wf_disable.add_argument("repo")
    wf_disable.add_argument("capability", choices=CAPABILITIES)

    reproc = sub.add_parser(
        "reprocess",
        help="Re-derive findings from archived tool output (spec 05 §5a)",
    )
    reproc.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Report what would change and write nothing. Do this first: a "
            "real run can retire hundreds of records."
        ),
    )
    reproc.add_argument("--repo", default=None, help="Limit to one repository.")
    reproc.add_argument(
        "--all-history",
        action="store_true",
        help=(
            "Re-derive every archived scan, not just the latest per repo and "
            "capability. Rarely what you want: older scans are history, and "
            "re-materialising them resurrects findings later scans resolved."
        ),
    )
    reproc.add_argument(
        "--capability",
        default=None,
        choices=CAPABILITIES,
        help="Limit to one capability — usually the one whose adapter changed.",
    )

    rekey = sub.add_parser(
        "rekey-containers",
        help="Key container findings on their image, carrying decisions (spec 05 §5a)",
    )
    rekey.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Report what would be carried, stranded and superseded, and write "
            "nothing. Do this first."
        ),
    )
    rekey.add_argument("--repo", default=None, help="Limit to one repository.")

    repair = sub.add_parser(
        "repair-build-path-fixed",
        help=(
            "Supersede `fixed` findings that only moved while stored under a "
            "Concourse build dir (TheHub #60734)"
        ),
    )
    repair.add_argument(
        "--dry-run",
        action="store_true",
        help="Report every group, its counts and its pairs, and write nothing. Do this first.",
    )
    repair.add_argument("--repo", default=None, help="Limit to one repository.")

    assets = sub.add_parser(
        "migrate-assets",
        help="Give findings an asset_type and asset_id (spec 14 §5)",
    )
    assets.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would change and write nothing.",
    )

    setter = sub.add_parser(
        "backfill-superseded-source",
        help="Name which machine withdrew each older finding (spec 05 §5a)",
    )
    setter.add_argument(
        "--dry-run",
        action="store_true",
        help="Report the attribution and write nothing. Do this first.",
    )

    rescore = sub.add_parser(
        "rescore-sscs",
        help="Re-score archived supply-chain evidence (spec 07 §5a)",
    )
    rescore.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would change and write nothing.",
    )
    rescore.add_argument("--repo", default=None, help="Limit to one repository.")

    resync = sub.add_parser(
        "resync-templates",
        help="Open update PRs where rendered workflows have drifted (spec 03 §6)",
    )
    resync.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would change without opening anything. Do this first.",
    )
    resync.add_argument(
        "--limit",
        type=int,
        default=10,
        help="Maximum pull requests to open in one run (default 10).",
    )
    resync.add_argument(
        "--capability",
        action="append",
        default=[],
        choices=CAPABILITIES,
        help="Limit the sweep to these capabilities. Repeatable.",
    )
    resync.add_argument(
        "--repo",
        action="append",
        default=None,
        dest="repos",
        help=(
            "Limit the sweep to these repositories. Repeatable. A workflow a "
            "repository deleted on purpose reads as drift, so an unfiltered "
            "sweep would open a pull request putting it back."
        ),
    )

    repeats = sub.add_parser(
        "ci-repeat-failures",
        help="Lanes that have failed several builds running on the same cause",
    )
    repeats.add_argument(
        "--threshold",
        type=int,
        default=ci_repeat.REPEAT_THRESHOLD,
        help=(
            "Consecutive same-cause failures before a lane is reported. The "
            f"default of {ci_repeat.REPEAT_THRESHOLD} is measured, not chosen "
            "— see mykronos.ci_repeat."
        ),
    )
    repeats.add_argument(
        "--history",
        type=int,
        default=10,
        help="Recent builds to read per lane. Must exceed --threshold.",
    )

    oracle = sub.add_parser("oracle", help="Risk-decision reports (spec 09)")
    oracle_sub = oracle.add_subparsers(dest="oracle_command", required=True)
    shadow_report = oracle_sub.add_parser(
        "shadow-report",
        help=(
            "Environmental-severity shadow verdicts against live ones, and "
            "against merge outcomes (TheHub #60830)"
        ),
    )
    shadow_report.add_argument(
        "--days", type=int, default=30, help="Decisions from the last N days (default 30)."
    )
    shadow_report.add_argument("--repo", default=None, help="Limit to one repository.")
    shadow_report.add_argument(
        "--limit", type=int, default=1000, help="At most this many decisions (default 1000)."
    )
    shadow_report.add_argument("--json", action="store_true", help="Emit JSON")

    sub.add_parser("stats", help="Row counts and buffer depth")

    query = sub.add_parser("query", help="Run read-only SQL against the lake")
    query.add_argument("sql")
    query.add_argument("--json", action="store_true", help="Emit JSON instead of a table")

    return parser


#: How recently a GitHub Actions upload must have landed for it to count as
#: evidence that the public ingestion URL works. Six hours rather than one:
#: Actions lanes here are push- and schedule-driven, so a quiet afternoon is
#: normal and must not be read as an outage.
_ACTIONS_UPLOAD_GRACE_HOURS = 6.0


def _shadow_report(
    args: argparse.Namespace,
    catalog: Catalog,
    buffer: WriteAheadBuffer,
    db: Database,
    settings: Settings,
) -> int:
    """`mykronos oracle shadow-report` (TheHub #60830): the same report as
    GET /api/oracle/environmental-shadow, for an operator at the host."""
    from datetime import timedelta

    from mykronos.schemas import utcnow

    since = utcnow() - timedelta(days=args.days)
    service = OracleService(
        catalog, buffer, load_policy(settings.oracle_policy_path), db=db
    )
    report = service.environmental_shadow_report(
        since=since, repo_full_name=args.repo, limit=args.limit
    )
    report = {"window_days": args.days, "since": since.isoformat(), **report}
    if args.json:
        print(json.dumps(report, indent=2, default=str))
        return 0

    print(
        f"Environmental shadow (policy {report['policy_version']}, mode "
        f"{report['mode']}), last {args.days} day(s)"
        + (f", {args.repo}" if args.repo else "")
    )
    print(
        f"Decisions {report['decisions']}: {report['shadowed']} shadowed, "
        f"{report['not_shadowed']} not; {report['agree']} agree, "
        f"{report['differ']} differ."
    )
    if report["transitions"]:
        print("")
        _print_table(
            ["live -> shadow", "decisions"], sorted(report["transitions"].items())
        )
    outcome = report["against_gate_outcome"]
    print(
        f"\nWith a recorded gate outcome: {outcome['decisions_with_a_known_outcome']}; "
        f"differing and merged {outcome['differing_and_merged']}; shadow no_go merged "
        f"{outcome['shadow_no_go_merged']}; live no_go merged {outcome['live_no_go_merged']}."
    )
    if report["differences"]:
        print("")
        _print_table(
            ["evaluated", "repo", "type", "pr", "live", "shadow", "outcome", "why"],
            [
                [
                    str(d["evaluated_at"])[:16],
                    d["repo_full_name"],
                    d["decision_type"],
                    d["pr_number"],
                    f"{d['live']} ({d['live_score']})",
                    f"{d['shadow']} ({d['shadow_score']})",
                    d["gate_outcome"],
                    (d["why"] or [""])[0],
                ]
                for d in report["differences"]
            ],
        )
        if report["differences_not_listed"]:
            print(f"...and {report['differences_not_listed']} more; use --json.")
    by_repo = report.get("by_repo") or {}
    if by_repo:
        # TheHub #60904: per repository, whether the comparison held.
        print(
            f"\nPer repository ({report.get('comparison_days')} day(s) of shadow "
            "needed; holding is necessary, not sufficient - read the differences):"
        )
        _print_table(
            [
                "repo", "shadowed", "days", "differ", "harsher", "milder",
                "holds", "live", "blockers",
            ],
            [
                [
                    repo,
                    r.get("shadowed", 0),
                    r.get("days_observed", 0),
                    r.get("differ", 0),
                    r.get("harsher", 0),
                    r.get("milder", 0),
                    "yes" if r.get("comparison_holds") else "no",
                    (r.get("live") or {}).get("switched_on") or "-",
                    "; ".join(r.get("blockers") or []) or "-",
                ]
                for repo, r in sorted(by_repo.items())
            ],
        )
    return 0


def ingestion_verdict(hours_since_actions_upload: float | None) -> list[str]:
    """What to say when the public ingestion URL is unreachable from here.

    "Findings are being lost now" is the most alarming sentence this command
    can print, and it was printed from the one vantage point that cannot
    establish it: a host inside this network reaches its own public hostname
    through hairpin NAT, which does not work here. The URL is unreachable
    from the backend container AND from the host, while GitHub Actions
    uploads keep arriving.

    Measured 2026-09-12: `self-check` said findings were being lost while
    Actions runs 34683969779 and 34683887120 had landed at 08:43 and 08:41
    that morning. Both carry a workflow run id, so both came from a
    GitHub-hosted runner, which cannot reach 192.0.2.14 — they went through
    the public URL.

    `None` means the lake could not be read, or has never seen an Actions
    upload. That is no evidence either way, and it keeps the stronger
    wording: an unreadable lake is not permission to reassure anybody.
    """
    if (
        hours_since_actions_upload is not None
        and hours_since_actions_upload <= _ACTIONS_UPLOAD_GRACE_HOURS
    ):
        return [
            "The URL is unreachable FROM HERE. Uploads are still arriving: a "
            f"GitHub Actions scan run landed {hours_since_actions_upload:.1f}h "
            "ago, and a GitHub runner cannot reach this LAN, so it went "
            "through this URL. Suspect hairpin NAT rather than an outage — "
            "and check from outside before acting.",
        ]
    lines = [
        "Scan uploads from GitHub Actions and from Concourse both go through "
        "the ingestion URL, so findings are being lost now.",
    ]
    if hours_since_actions_upload is not None:
        lines.append(
            f"No GitHub Actions upload for {hours_since_actions_upload:.1f}h, "
            "which is consistent with that."
        )
    return lines


def _hours_since_an_actions_upload(settings: object) -> float | None:
    """`jobs.hours_since_an_actions_upload` over this deployment's lake. One
    copy, shared with MyKronos Health (TheHub #60905)."""
    from mykronos import jobs as jobs_module

    return jobs_module.hours_since_an_actions_upload(
        settings.datalake_dir  # type: ignore[attr-defined]
    )


#: Commands that create the operational schema rather than read it. Everything
#: else expects a database that already exists.
SCHEMA_CREATING_COMMANDS = frozenset({"init-lake", "mint-token"})

#: Tables whose absence means "this is not a Mykronos database", not "this is
#: an old one". Every version since onboarding shipped has had both.
CORE_TABLES = ("repo_onboardings", "ingestion_tokens")


class DatabaseUnavailable(BaseException):  # noqa: N818 - it is a condition, not an error class hierarchy
    """The configured SQLite database is missing or has no schema (TheHub #60907).

    A `BaseException`, deliberately. Several commands degrade gracefully with
    `except Exception` around a database read ("the briefing still prints"),
    and against an empty database that degradation is the lie this exists to
    stop: the command would report an estate with nothing onboarded. It is
    caught once, in `main`, and becomes exit 2 with one sentence.
    """

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"{path}: {reason}")
        self.path = path
        self.reason = reason


def sqlite_database_problem(url: str) -> tuple[Path, str] | None:
    """Why the SQLite file `url` names is not a usable Mykronos database.

    None for anything that is not a SQLite file (Postgres, in-memory), and for
    a file that has the core tables. Reads the file read-only, so checking
    never creates it.
    """
    if not url.startswith("sqlite"):
        return None
    raw = url.split(":///", 1)[1] if ":///" in url else ""
    raw = raw.split("?", 1)[0]
    if not raw or raw == ":memory:" or raw.startswith("file::memory:"):
        return None
    path = Path(raw).resolve()
    if not path.is_file():
        return path, "the file does not exist"
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            names = {
                str(row[0])
                for row in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
        finally:
            con.close()
    except sqlite3.DatabaseError as exc:
        return path, f"it could not be read as SQLite ({exc})"
    missing = [table for table in CORE_TABLES if table not in names]
    if missing:
        return path, f"it has no Mykronos schema (no {missing[0]} table)"
    return None


def guard_database(db: Database, url: str) -> None:
    """Refuse the first connection to a missing or empty SQLite database.

    Checked at connect time rather than up front, so a command that never
    touches the database (`query`, `host-controls`, `notify-test`) is
    unaffected, and checked *before* SQLite opens the file, because opening it
    is what used to create an empty `mykronos.db` in whatever directory the
    CLI was run from.
    """
    if not url.startswith("sqlite"):
        return
    checked = False

    def before_connect(*_: object) -> None:
        nonlocal checked
        if checked:
            return
        problem = sqlite_database_problem(url)
        if problem is not None:
            raise DatabaseUnavailable(*problem)
        checked = True

    event.listen(db.engine, "do_connect", before_connect)


def database_unavailable_message(error: DatabaseUnavailable, command: str) -> str:
    return (
        f"mykronos: no usable database at {error.path}: {error.reason}.\n"
        "The platform CLI runs inside the container, against its database:\n"
        f"    docker exec mykronos-backend mykronos {command}\n"
        "To use another database, set MYKRONOS_DATABASE_URL "
        "(for example sqlite:///path/to/mykronos.db); `mykronos init-lake` "
        "creates an empty one."
    )


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    # One INFO line per HTTP request buried everything else `mykronos
    # briefing` printed after a deploy (TheHub #60908). DEBUG still has them.
    logsafe.demote_http_request_logs()
    settings = get_settings()

    parser = _build_parser()
    args = parser.parse_args(argv)

    catalog = Catalog(settings.datalake_dir)
    buffer = WriteAheadBuffer(settings.buffer_dir)
    db = Database(settings.database_url)
    if args.command not in SCHEMA_CREATING_COMMANDS:
        # Run from a checkout, the default `sqlite:///mykronos.db` names a
        # file that is not there, SQLite created it empty, and the first
        # query died 100 lines into a traceback (TheHub #60907).
        guard_database(db, settings.database_url)

    def registry(session: Session) -> TokenRegistry:
        return TokenRegistry(session, overlap_hours=settings.token_overlap_hours)

    try:
        if args.command == "init-lake":
            catalog.initialise()
            db.create_all()
            print(f"Data lake     {settings.datalake_dir.resolve()}")
            print(f"Operational   {settings.database_url}")
            return 0

        if args.command == "mint-token":
            db.create_all()
            with db.session() as session:
                reg = registry(session)
                plaintext = reg.issue(args.repo, label=args.label)
                for capability in args.grant:
                    reg.grant(args.repo, capability)
                granted = sorted(reg.granted_capabilities(args.repo))
            print(f"Repo      : {args.repo}")
            print(f"Grants    : {', '.join(granted) or '(none yet - use `mykronos grant`)'}")
            print(f"Token     : {plaintext}")
            print("")
            print("Store it now - only its SHA-256 is persisted; it cannot be shown again.")
            print("The Workflow Installer seals this into MYKRONOS_INGESTION_TOKEN for you.")
            return 0

        if args.command == "rotate-token":
            with db.session() as session:
                plaintext = registry(session).rotate(args.repo, immediate=args.immediate)
            print(f"Repo      : {args.repo}")
            print(f"New token : {plaintext}")
            print("")
            if args.immediate:
                print(
                    "The previous token was expired immediately. Anything still "
                    "holding it is now failing with 401, which is the point."
                )
            else:
                print(
                    f"The previous token stays valid for {settings.token_overlap_hours}h so "
                    "workflows already running finish cleanly."
                )
                print(
                    "That overlap is wrong for a leaked credential - it keeps the "
                    "disclosed value working. Use --immediate for that."
                )
            print("Update the repo secret now.")
            return 0

        if args.command == "grant":
            with db.session() as session:
                changed = registry(session).grant(args.repo, args.capability)
            verb = "Granted" if changed else "Already granted"
            print(f"{verb}: {args.capability} on {args.repo}")
            return 0

        if args.command == "revoke-grant":
            with db.session() as session:
                changed = registry(session).revoke_grant(args.repo, args.capability)
            verb = "Revoked" if changed else "No grant found"
            print(f"{verb}: {args.capability} on {args.repo}")
            return 0

        if args.command == "revoke-repo":
            with db.session() as session:
                count = registry(session).revoke_repo(args.repo)
            print(f"Offboarded {args.repo}: revoked {count} token(s) and every grant")
            return 0

        if args.command == "credentials":
            from mykronos import credential_expiry
            from mykronos.schemas import utcnow as clock

            now = clock()
            declared = credential_expiry.load_all(
                settings.credential_expiry_path, settings.credential_expiry_private_path
            )
            with db.session() as session:
                everything = credential_expiry.collect(session, declared, now)
            listed = credential_expiry.expiring(everything, now, args.within_hours)
            if args.json:
                print(json.dumps(listed, default=str, indent=2))
                return 0
            _print_table(
                ["name", "kind", "owner", "expires at", "hours left", "source", "renewal step"],
                [
                    [
                        r["name"],
                        r["kind"],
                        r["owner"],
                        r["expires_at"].isoformat(timespec="minutes"),
                        ("EXPIRED " if r["expired"] else "") + f"{r['hours_left']:.1f}",
                        r["source"],
                        r["renewal_step"],
                    ]
                    for r in listed
                ],
            )
            missing = credential_expiry.undated(everything)
            if missing:
                print(f"\nNo date declared for: {', '.join(missing)}")
            private = credential_expiry.load_declared(settings.credential_expiry_private_path)
            if private:
                # The count only: the overlay exists to keep its names and its
                # host path out of anything that might be shared.
                print(f"Private overlay: {len(private)} entries")
            return 0

        if args.command == "list-tokens":
            with db.session() as session:
                reg = registry(session)
                rows: list[Sequence[object]] = [
                    [
                        token.repo_full_name,
                        token.status,
                        ", ".join(sorted(reg.granted_capabilities(token.repo_full_name))) or "-",
                        token.issued_at.isoformat(timespec="seconds"),
                        token.rotate_after.isoformat(timespec="seconds"),
                        # The moment, not a bare yes (#263). A `True` with no
                        # date on it cannot be aged and cannot be told apart
                        # from a value written at onboarding, which is how a
                        # stuck flag went unread for days.
                        (
                            token.delivery_confirmed_at.isoformat(timespec="seconds")
                            if token.delivery_confirmed_at
                            else ("yes" if token.secret_synced else "never")
                        ),
                        token.token_sha256[:12] + "...",
                    ]
                    for token in reg.list_tokens()
                ]
            _print_table(
                ["repo", "status", "grants", "issued", "rotate after", "delivered", "sha256"],
                rows,
            )
            return 0

        if args.command == "purge-tokens":
            with db.session() as session:
                purged = registry(session).purge_expired()
            print(f"Purged {purged} superseded token(s) past their overlap window")
            return 0

        if args.command == "compact":
            result = compact(catalog, buffer, db=db)
            print(
                f"Consumed {result.segments_consumed} segment(s); "
                f"inserted {sum(result.inserted.values())}, "
                f"updated {sum(result.updated.values())}, "
                f"reopened {len(result.reopened)}; "
                f"wrote {result.partitions_written} partition file(s)."
            )
            return 0

        if args.command == "reconcile-grants":
            with db.session() as session:
                reg = registry(session)
                drift_rows: list[grants.GrantDrift] = (
                    grants.reconcile(session, reg) if args.apply else grants.drift(session, reg)
                )
                drifted_rows = [d for d in drift_rows if d.drifted]
                for d in drifted_rows:
                    grant_only = ", ".join(sorted(d.grant_only)) or "-"
                    ledger_only = ", ".join(sorted(d.ledger_only)) or "-"
                    print(f"{d.repo_full_name}")
                    print(f"  granted, not enabled : {grant_only}")
                    print(f"  enabled, not granted : {ledger_only}")
                if args.apply and drifted_rows:
                    for d in drifted_rows:
                        db.audit(
                            session,
                            actor="cli",
                            action="repo.grants_reconciled",
                            entity_type="repo_onboarding",
                            entity_id=d.repo_full_name,
                            repo=d.repo_full_name,
                            granted=sorted(d.ledger_only),
                            listed=sorted(d.grant_only),
                        )
                    session.commit()
            if not drifted_rows:
                print("0 repositories with drift.")
            elif args.apply:
                print(f"Reconciled {len(drifted_rows)} repositories: both sides now match.")
            else:
                print(
                    f"{len(drifted_rows)} repositories with drift. "
                    "Re-run with --apply to widen both sides; nothing is revoked."
                )
            return 1 if drifted_rows and not args.apply else 0

        if args.command == "reconcile-absences":
            # Links first, as the scheduled job does (TheHub #60734).
            linked = reconcile_after_linking(catalog)
            outcome = linked.closed
            if linked.carried.carried:
                print(f"Carried forward first: {linked.carried.summary()}")
            print(f"Closed {outcome.total_fixed} absent finding(s).")
            for repo, capability in outcome.insufficient_history:
                print(f"  skipped {repo}/{capability}: fewer than 2 qualifying scans")
            return 0

        if args.command == "carry-forward":
            carried = carry_forward(catalog, dry_run=args.dry_run)
            print(carried.summary() + (" (dry run, nothing written)" if args.dry_run else ""))
            for link in carried.carried:
                print(f"  {link.describe()}")
            # Loud, and last, because this is the half a person has to act on:
            # a decision nothing could carry is a decision somebody has to
            # make again, and it should not need a log to find out.
            for stuck in carried.stranded:
                print(f"  STRANDED {stuck.describe()}")
            return 0

        if args.command in {"rotate-due", "sync-installations"}:
            db.create_all()
            factory = _github_factory(settings)
            if args.command == "rotate-due":
                rotation = asyncio.run(
                    rotate_ingestion_tokens(
                        db,
                        factory,
                        overlap_hours=settings.token_overlap_hours,
                        # Same reader check the scheduled job makes (D-097):
                        # a hand-run rotation must not desynchronise Vault
                        # either.
                        concourse=ConcourseClient(
                            settings.concourse_url,
                            team=settings.concourse_team,
                            external_url=settings.concourse_external_url,
                            ca_cert=settings.concourse_ca_cert,
                        ),
                    )
                )
                print(f"Token rotation: {rotation.summary()}")
                for repo, reason in rotation.failed:
                    print(f"  FAILED {repo}: {reason}")
                # Two lists, two sentences, because they ask for opposite
                # actions (#263). Printed apart from `summary()` so that the
                # operator reading this terminal sees the distinction the log
                # line used to collapse -- "deferred" covering both is how a
                # token with 88 days left was announced as due for rotation.
                for repo in rotation.deferred:
                    print(f"  DUE {repo}: rotate by hand: {hand_rotation_instruction(repo)}")
                for repo in rotation.unverified:
                    print(
                        f"  UNVERIFIED {repo}: NOT due for rotation. Its active "
                        "token has never been presented to ingestion. Check "
                        "scans are arriving before touching the credential — "
                        "rotating one whose Vault copy works is what breaks it."
                    )
                # A third sentence for a third remedy (TheHub #60855): the
                # Actions secret is fine and the Dependabot copy was refused,
                # usually for a permission the App does not hold yet.
                for repo, reason in rotation.dependabot_blocked:
                    print(f"  NO DEPENDABOT SECRET {repo}: {reason}")
                    next_step = remedy_for(reason)
                    if next_step.action:
                        print(f"      -> {next_step.owner}: {next_step.action}")
            else:
                sync = asyncio.run(reconcile_installations(db, factory))
                print(
                    f"Checked {sync.checked}; removed {len(sync.removed)}, "
                    f"suspended {len(sync.suspended)}, unreachable {len(sync.unreachable)}"
                )
            return 0

        if args.command == "score-portfolio":
            db.create_all()
            run = asyncio.run(
                score_portfolio(
                    db,
                    OracleService(
                        catalog, buffer, load_policy(settings.oracle_policy_path), db=db
                    ),
                )
            )
            # Bound before the call: passing sorted() straight in makes mypy
            # infer its element type from _print_table's Sequence[object]
            # parameter, and the key function stops seeing an int.
            worst_first = sorted(run.scored, key=lambda row: -row[1])
            _print_table(["repo", "score", "recommendation"], worst_first)
            for repo, reason in run.failed:
                print(f"  FAILED {repo}: {reason}")
            print(
                "\nDecisions are in the write-ahead buffer; run `compact` to make them queryable."
            )
            return 0

        if args.command == "purge-insider-risk":
            db.create_all()
            purge = purge_expired_insider_risk(
                db,
                catalog,
                default_retention_days=settings.insider_risk_default_retention_days,
            )
            print(
                f"Deleted {purge.rows_deleted} insider-risk row(s) across "
                f"{purge.partitions_rewritten} partition(s)."
            )
            if purge.applied:
                _print_table(["repo", "retention days"], sorted(purge.applied.items()))
            return 0

        if args.command == "github-token":
            # Prints the token, deliberately. It is a one-hour credential for
            # a caller that is about to use it, and the alternative — writing
            # it somewhere — leaves a credential outliving the need for it.
            # Nothing here logs or persists it.
            db.create_all()
            with db.session() as session:
                onboarding = (
                    session.query(RepoOnboarding)
                    .filter(RepoOnboarding.github_repo_full_name == args.repo)
                    .one_or_none()
                )
                if onboarding is None:
                    print(f"{args.repo} is not onboarded.", file=sys.stderr)
                    return 1
                installation_id = onboarding.github_installation_id

            client = _github_factory(settings).for_installation(installation_id)
            minter = getattr(client, "_token", None)
            if minter is None:
                print(
                    "No GitHub App is configured, so there is no installation to mint a token for.",
                    file=sys.stderr,
                )
                return 1
            # The client's own minting path, cache included. Reimplementing it
            # here would be a second place for App credential handling to
            # drift from the one the platform actually uses.
            print(asyncio.run(minter()))
            return 0

        if args.command == "notify-test":
            # TheHub #60573 (B-035). The token and channel arrive from Vault
            # (D-137) and the log can show nothing was refused, but only a
            # person can see that a message landed. This posts one, through
            # the same notifier the server builds, and prints the transport
            # and the outcome -- never the token or the channel.
            from mykronos.notify import Notification
            from mykronos.schemas import utcnow

            test_notifier = SlackNotifier(
                settings.slack_webhook_url,
                bot_token=settings.slack_bot_token,
                channel=settings.slack_channel,
            )
            if not test_notifier.enabled:
                print(
                    "Slack notification is not configured, so nothing was sent. "
                    "Set MYKRONOS_SLACK_BOT_TOKEN and MYKRONOS_SLACK_CHANNEL "
                    "(D-137: from Vault at deploy), or MYKRONOS_SLACK_WEBHOOK_URL."
                )
                return 1
            sent_at = utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
            delivered = asyncio.run(
                test_notifier.send(
                    Notification(
                        title="MyKronos test notification",
                        detail="",
                        repo_full_name="",
                        level="info",
                        lines=(
                            f"Sent by `mykronos notify-test` at {sent_at}.",
                            "If this is visible, alerts from this platform reach "
                            "this channel (B-035).",
                        ),
                    )
                )
            )
            if not delivered:
                print(
                    f"Not delivered ({test_notifier.transport}). The warning above "
                    "names Slack's answer, e.g. channel_not_found or invalid_auth."
                )
                return 1
            print(
                f"Posted a test notification via {test_notifier.transport} at "
                f"{sent_at}. Confirm it in the channel and record the date on B-035."
            )
            return 0

        if args.command == "self-check":
            # The check a container healthcheck cannot make, because a
            # container healthcheck runs inside the thing it is checking. It
            # deliberately uses the *public* URL: on 2026-08-29 the backend
            # reported healthy for 22 hours while its host port was
            # unpublished, and a localhost probe would have passed every
            # minute of it.
            # Distinct name: `outcome` is bound above by another subcommand
            # and reusing it makes mypy infer the wrong type — the trap this
            # file's `reprocess` branch already documents.
            # Three dependencies, because one reboot took all three and
            # nothing noticed for a day (spec 32 §8.1). Each gets its own
            # line: "something is wrong" is not actionable, "Vault is sealed"
            # is.
            checks = asyncio.run(
                self_check(
                    settings,
                    notifier=SlackNotifier(
                        settings.slack_webhook_url,
                        bot_token=settings.slack_bot_token,
                        channel=settings.slack_channel,
                    ),
                )
            )
            _print_table(
                ["dependency", "status", "detail"],
                [
                    [
                        name,
                        (
                            "ok"
                            if result.reachable
                            # Three states, not two (B-014). A dependency this
                            # deployment does not have is not one that failed,
                            # and a command that is permanently red reports
                            # nothing at all -- every run of this said FAILED
                            # because `vault_url` was blank.
                            else "not configured"
                            if not result.configured
                            else "FAILED"
                        ),
                        result.detail or result.url,
                    ]
                    for name, result in checks
                ],
            )
            broken = [
                name
                for name, result in checks
                if not result.reachable and result.configured
            ]
            unconfigured = [
                name for name, result in checks if not result.configured
            ]
            if unconfigured:
                # Said out loud rather than left as a blank line. "Not
                # checked" is a fact about coverage, and the whole reason
                # this command exists is that a thing nobody was watching
                # broke for a day.
                print()
                print(
                    f"Not checked: {', '.join(unconfigured)} — "
                    "configured for nothing, so a failure there would not "
                    "appear here."
                )
            if not broken:
                print()
                print("All dependencies reachable.")
                return 0
            print()
            print(f"Not reachable: {', '.join(broken)}", file=sys.stderr)
            if "ingestion" in broken:
                for line in ingestion_verdict(
                    _hours_since_an_actions_upload(settings)
                ):
                    print(line, file=sys.stderr)
            return 1

        if args.command == "parity":
            # The check that authorises spec 32 §9 step 8. Retiring a pipeline
            # because its replacement looks green is how a lane goes quiet
            # without anybody noticing — spec 15 §4a.1's first day of
            # existence found a lane green on every build that had never
            # reported once.
            #
            # Reads both systems for the same repository and compares them
            # capability by capability. Comparing counts would be satisfied by
            # two systems covering different sets of eleven.
            db.create_all()
            with db.session() as session:
                onboarding = (
                    session.query(RepoOnboarding)
                    .filter(RepoOnboarding.github_repo_full_name == args.repo)
                    .one_or_none()
                )
                if onboarding is None:
                    print(f"{args.repo} is not onboarded.", file=sys.stderr)
                    return 1
                par_enabled = set(onboarding.enabled_capabilities or [])
                par_grants = {
                    str(grant.capability)
                    for grant in session.execute(
                        select(CapabilityGrant).where(
                            CapabilityGrant.repo_full_name == args.repo
                        )
                    ).scalars()
                }
                par_installation = onboarding.github_installation_id

            # The same union every other view applies (spec 03 §3a): the
            # installer's ledger never moves for a Concourse-scanned repo, so
            # the grants are what may write and therefore what is enabled.
            par_capabilities = par_enabled | par_grants
            last_scan = DashboardQueries(catalog).last_successful_scan_at(args.repo)

            concourse = ConcourseClient(
                settings.concourse_url,
                team=settings.concourse_team,
                external_url=settings.concourse_external_url,
                ca_cert=settings.concourse_ca_cert,
            ).status_for(args.repo)

            actions_client = ActionsClient(
                _github_factory(settings).for_installation(par_installation),
                capability_by_workflow=capability_by_workflow(
                    TemplateLibrary(settings.workflow_templates_dir)
                ),
            )
            actions = asyncio.run(actions_client.status_for(args.repo))

            # A side that could not be read is not a side with no coverage,
            # and the difference decides whether a pipeline gets destroyed.
            #
            # `status_for` fails soft by design — it returns `unavailable` and
            # no jobs rather than raising, because a dashboard must not 500
            # when a CI server restarts. Fed to `coverage()` that is
            # indistinguishable from a system running nothing, so every
            # capability reads `no_job` on the unreadable side and *every*
            # comparison against it reports "improved". The check then says
            # "no capability is worse" and exits 0, having compared real
            # coverage against a connection error.
            #
            # That is the exact failure this platform exists to catch, in the
            # check that authorises retiring the thing being compared. So it
            # refuses to reach a verdict rather than reaching a flattering
            # one.
            unreadable = [
                f"{label}: {status.unavailable}"
                for label, status in (("concourse", concourse), ("actions", actions))
                if status.unavailable
            ]
            if unreadable:
                print("Cannot compare — one side could not be read:", file=sys.stderr)
                for line in unreadable:
                    print(f"  {line}", file=sys.stderr)
                print(
                    "\nNo verdict. An unreadable system reports no coverage, which "
                    "compares favourably against everything and means nothing. Fix "
                    "the read, then re-run.",
                    file=sys.stderr,
                )
                return 2

            # Distinct name: `rows` is bound above by other subcommands and
            # reusing it makes mypy infer the wrong type — the same trap the
            # `reprocess` branch already documents.
            # Each side reconciles under its own scope: the Concourse jobs
            # against that repository's pipeline, the Actions ones against the
            # single generated-workflow identity (B-59988). Handing both sides
            # one scope is what `parity` exists to not do.
            # `args.repo`, not `repo`: the bare name is bound only by the
            # `rotate-token` loop above, so here it raised UnboundLocalError on
            # every run that got this far - mypy cannot see it, because the
            # name is assigned somewhere in the same function.
            par_pipeline = pipeline_name_for(args.repo)
            concourse_stages = coverage(
                par_capabilities, reconcile(par_pipeline, concourse.jobs, last_scan)
            )
            actions_stages = coverage(
                par_capabilities, reconcile(ACTIONS, actions.jobs, last_scan)
            )
            parity_rows = compare(concourse_stages, actions_stages)
            _print_table(
                ["capability", "concourse", "actions", "verdict"],
                [[r.capability, r.before, r.after, r.verdict] for r in parity_rows],
            )

            # A capability served by several jobs is one row in that table and
            # several lanes underneath it, and the row carries the weakest of
            # them (B-380). Naming the lanes is what stops the reader having to
            # trust the collapse: `keel`'s `sast` reads `failed` because
            # ShellCheck fails, while CodeQL beside it reports perfectly well,
            # and neither half of that is visible from the word `failed`.
            multi = [
                (label, stage)
                for label, stages in (("concourse", concourse_stages), ("actions", actions_stages))
                for stage in stages
                if len(stage.lanes) > 1
            ]
            if multi:
                print()
                print("Capabilities served by more than one lane:")
                for label, stage in multi:
                    lanes = ", ".join(f"{job}={state}" for job, state in stage.lanes)
                    print(f"  {label} {stage.stage}: {lanes} -> {stage.state}")

            regressed = [r.capability for r in parity_rows if r.regressed]
            if regressed:
                print()
                print(
                    "NOT SAFE to retire the pipeline. Worse under Actions: "
                    + ", ".join(regressed),
                    file=sys.stderr,
                )
                return 1

            # "No capability is worse" is a true sentence about two systems
            # that both cover nothing, and on its own it reads as permission
            # to delete a pipeline. keel produced exactly that on 2026-08-29:
            # every Actions lane at `not_run`, every Concourse lane `silent`,
            # nothing regressed, and no coverage anywhere. So say what is
            # actually covered before saying what is not worse.
            covered_before = [r.capability for r in parity_rows if _covers(r.before)]
            covered_after = [r.capability for r in parity_rows if _covers(r.after)]
            print()
            print(
                f"Covered: {len(covered_after)} under Actions, "
                f"{len(covered_before)} under Concourse."
            )

            if not covered_after:
                print(file=sys.stderr)
                print(
                    "NOT SAFE to retire the pipeline. No capability is worse "
                    "under Actions, but no capability is covered by it either — "
                    "nothing has reported. That is not parity, it is two systems "
                    "agreeing about silence.",
                    file=sys.stderr,
                )
                return 1

            # Said before the reassuring sentence, and it changes the answer
            # rather than decorating it. `parity` compares whether a
            # capability reports, never what it reaches: the Concourse `dast`
            # lane scans a deployment on this LAN and the Actions one an
            # ephemeral stack inside a hosted runner, which cannot reach an
            # RFC1918 address at all. Retiring Concourse on the strength of
            # "improved" would not consolidate a duplicate, it would remove
            # the only path to scanning an internal deployment (B-048).
            incomparable = [r for r in parity_rows if not r.comparable]
            if incomparable:
                print()
                print("Not comparable, and not a reason to retire anything:")
                for row in incomparable:
                    print(f"  {row.capability}: {row.why_not_comparable}")
                print(
                    "\nThese two lanes answer different questions. Whichever "
                    "reports more, the other is not redundant."
                )

            print()
            print("No capability is worse under Actions.")
            if incomparable:
                print(
                    "That is not permission to retire the pipeline: "
                    + ", ".join(r.capability for r in incomparable)
                    + " reach different targets under each system."
                )
            return 0

        if args.command in {"workflows", "enable-workflow", "disable-workflow"}:
            # The off switch that works when the dashboard is the thing that
            # is down (spec 32 §6.2). Same three operations as the API, and
            # deliberately the same shape: state comes from GitHub on every
            # read, and neither enable nor disable touches
            # `enabled_capabilities` or a grant.
            db.create_all()
            with db.session() as session:
                onboarding = (
                    session.query(RepoOnboarding)
                    .filter(RepoOnboarding.github_repo_full_name == args.repo)
                    .one_or_none()
                )
                if onboarding is None:
                    print(f"{args.repo} is not onboarded.", file=sys.stderr)
                    return 1
                if onboarding.scanned_by != "github_actions":
                    print(
                        f"{args.repo} is scanned by {onboarding.scanned_by!r}, so "
                        "Mykronos installs no workflows into it (spec 03 §3a).",
                        file=sys.stderr,
                    )
                    return 1
                wf_installation_id = onboarding.github_installation_id
                wf_enabled = sorted(set(onboarding.enabled_capabilities or []))

            templates = TemplateLibrary(settings.workflow_templates_dir)
            gh = _github_factory(settings).for_installation(wf_installation_id)

            if args.command == "workflows":
                live = {
                    ref.file_name: ref
                    for ref in asyncio.run(gh.list_workflows(args.repo))
                }
                wf_rows: list[Sequence[object]] = []
                for capability in wf_enabled:
                    if capability not in templates.available:
                        continue
                    name = templates.target_path(capability).rsplit("/", 1)[-1]
                    ref = live.get(name)
                    wf_rows.append(
                        [
                            capability,
                            name,
                            ref.state if ref is not None else "not_installed",
                        ]
                    )
                _print_table(["capability", "workflow", "state"], wf_rows)
                return 0

            if args.capability not in templates.available:
                print(
                    f"No workflow template for '{args.capability}', so there is "
                    "nothing installed to switch.",
                    file=sys.stderr,
                )
                return 1
            wf_file = templates.target_path(args.capability).rsplit("/", 1)[-1]
            wf_on = args.command == "enable-workflow"
            asyncio.run(gh.set_workflow_state(args.repo, wf_file, enabled=wf_on))
            print(f"{args.repo}: {wf_file} {'enabled' if wf_on else 'disabled'}.")
            print("The capability is unchanged — its grant still permits writes.")
            return 0

        if args.command == "reprocess":
            # Distinct names: `outcome` and `rows` are already bound above by
            # other subcommands, and reusing them made mypy infer the wrong
            # type rather than fail at runtime.
            rederived = reprocess(
                catalog,
                buffer,
                settings.raw_dir,
                repo_full_name=args.repo,
                capability=args.capability,
                dry_run=args.dry_run,
                all_history=args.all_history,
            )
            reprocess_rows = [
                (
                    scan.repo_full_name,
                    scan.capability,
                    scan.scan_run_id[:12],
                    scan.produced,
                    scan.unchanged,
                    scan.superseded,
                    scan.error[:40] or "",
                )
                for scan in rederived.scans
            ]
            _print_table(
                ["repo", "capability", "scan", "produced", "same", "superseded", "error"],
                reprocess_rows,
            )
            print()
            print(rederived.summary())
            if args.dry_run:
                print("Dry run - nothing was written.")
            else:
                print("Run `compact` to make the re-derived findings queryable.")
            return 0

        if args.command == "repair-build-path-fixed":
            repaired = repair_build_path_fixed(
                catalog, repo_full_name=args.repo, dry_run=args.dry_run
            )
            for group in repaired.groups:
                print(
                    f"{group.asset_id} {group.file_path} [{group.rule_id}] "
                    f"fixed={len(group.fixed)} before={group.before} "
                    f"after={group.after} moved={group.moved}"
                )
                print(f"   message: {group.title[:110]}")
                for old_id, new_id, old_line, new_line in group.pairs:
                    print(
                        f"   SUPERSEDE {old_id[:10]} (line {old_line}) -> "
                        f"{new_id[:10]} (old line {new_line})"
                    )
                if group.reason:
                    left = ", ".join(f[:10] for f in group.fixed)
                    print(f"   LEFT FIXED {left}: {group.reason}")
            print(repaired.summary())
            print("Dry run - nothing was written." if args.dry_run else "Written.")
            return 0

        if args.command == "rekey-containers":
            rekeyed = rekey_containers(
                catalog,
                buffer,
                settings.raw_dir,
                repo_full_name=args.repo,
                dry_run=args.dry_run,
            )
            _print_table(
                ["repo", "scan", "produced", "superseded", "carried", "fix exists",
                 "stranded", "dated", "error"],
                [
                    (
                        rk.repo_full_name,
                        rk.scan_run_id[:12],
                        rk.produced,
                        rk.superseded,
                        rk.carried,
                        len(rk.premise_false),
                        len(rk.stranded),
                        rk.dated,
                        rk.error[:40],
                    )
                    for rk in rekeyed.repos
                ],
            )
            print()
            print(rekeyed.summary())
            for rk in rekeyed.repos:
                for old_id in rk.stranded:
                    print(f"stranded  {rk.repo_full_name}  {old_id}")
                for old_id in rk.premise_false:
                    print(f"fix now   {rk.repo_full_name}  {old_id}")
            if args.dry_run:
                print("Dry run - nothing was written.")
            else:
                print("Run `compact` to make the re-keyed findings queryable.")
            return 0

        if args.command == "migrate-assets":
            migration = migrate_assets(catalog, dry_run=args.dry_run)
            print(migration.summary())
            if migration.unattributable:
                print(
                    f"{len(migration.unattributable)} finding(s) have neither an "
                    "asset nor a repository to derive one from and were left "
                    "alone. Re-derivation cannot invent a subject."
                )
            if args.dry_run:
                print("Dry run - nothing was written.")
            return 0

        if args.command == "backfill-superseded-source":
            setters = backfill_superseded_source(catalog, db, dry_run=args.dry_run)
            _print_table(
                ["finding", "setter", "rule"],
                [
                    (row.finding_id[:12], row.superseded_source, row.rule)
                    for row in setters.attributed
                ],
            )
            print()
            print(setters.summary())
            if setters.undetermined:
                print(
                    f"{len(setters.undetermined)} withdrawal(s) matched neither "
                    "setter's provenance and were left null rather than guessed "
                    "at: " + ", ".join(f[:12] for f in setters.undetermined)
                )
            if args.dry_run:
                print("Dry run - nothing was written.")
            else:
                print(
                    "Each attribution is in the audit log as "
                    "`finding.superseded_source_backfilled`, with the rule and "
                    "the provenance it read."
                )
            return 0

        if args.command == "rescore-sscs":
            rescored = rescore_sscs(catalog, buffer, repo_full_name=args.repo, dry_run=args.dry_run)
            _print_table(
                ["repo", "commit", "deps", "was", "now"],
                [
                    (
                        row.repo_full_name,
                        row.commit_sha[:12],
                        row.dependency_count,
                        "null" if row.was is None else row.was,
                        "null" if row.now is None else row.now,
                    )
                    for row in rescored.changed
                ],
            )
            print()
            print(
                f"{rescored.examined} rows examined, {rescored.wrote} corrected, "
                f"{len(rescored.unscoreable)} without usable counts."
            )
            if rescored.unscoreable:
                print(
                    "Rows without per-ecosystem counts keep their stored score. "
                    "Re-running the scan is the only honest way to fix those."
                )
            if args.dry_run:
                print("Dry run - nothing was written.")
            else:
                print("Run `compact` to fold the corrections into Parquet.")
            return 0

        if args.command == "resync-templates":
            db.create_all()
            sweep = asyncio.run(
                resync_templates(
                    db,
                    TemplateLibrary(settings.workflow_templates_dir),
                    _github_factory(settings),
                    ingestion_api_url=settings.ingestion_api_url,
                    upload_action_ref=settings.upload_action_ref,
                    package_spec=settings.mykronos_package_spec,
                    secret_name=DEFAULT_SECRET_NAME,
                    capabilities=set(args.capability) or None,
                    repos=set(args.repos) if args.repos else None,
                    max_pull_requests=args.limit,
                    dry_run=args.dry_run,
                )
            )
            print(f"Template resync: {sweep.summary()}")
            drifted: list[Sequence[object]] = [
                [
                    r.repo_full_name,
                    ", ".join(r.drifted) or "-",
                    f"#{r.pull_request_number}" if r.pull_request_number else "-",
                    "; ".join(
                        part for part in (r.error or r.skipped_reason, r.note()) if part
                    ),
                ]
                for r in sweep.repos
            ]
            if drifted:
                _print_table(["repo", "drifted", "pr", "note"], drifted)
            if args.dry_run:
                print("\nDry run — nothing was opened.")
            return 0

        if args.command == "oracle" and args.oracle_command == "shadow-report":
            return _shadow_report(args, catalog, buffer, db, settings)

        if args.command == "stats":
            _print_table(
                ["metric", "value"],
                [
                    ["scan_runs", catalog.count("scan_runs")],
                    ["findings", catalog.count("findings")],
                    ["buffered segments", buffer.count_sealed()],
                ],
            )
            return 0

        if args.command == "ci-repeat-failures":
            # `ci_client` and `repeat_sweep`, not `client` and `result`: this
            # function is one long chain of `if args.command == ...` branches
            # sharing a scope, so mypy binds each name to the type of its FIRST
            # assignment -- `client` to GitHubClient at the installation branch,
            # `result` to CompactionResult at `compact`. Reusing them here was
            # six errors and a red `lint-and-types` lane, none of them a real
            # type confusion. Branch-specific names are the fix that does not
            # need an ignore comment.
            ci_client = ConcourseClient(
                settings.concourse_url,
                team=settings.concourse_team,
                external_url=settings.concourse_external_url,
                ca_cert=settings.concourse_ca_cert,
            )
            if not ci_client.configured:
                print(
                    "No Concourse configured, so no lane was checked. "
                    "This is not a clean estate, it is an unasked question."
                )
                return 1
            repeat_sweep = ci_repeat.sweep(
                ci_client, threshold=args.threshold, history=args.history
            )
            print(ci_repeat.render(repeat_sweep))
            # Unreachable Concourse and a sweep that inspected nothing both
            # exit non-zero: a caller that only reads the exit code must not
            # be told "clean" by a check that never ran.
            if repeat_sweep is None or repeat_sweep.lanes_inspected == 0:
                return 1
            return 1 if repeat_sweep.incidents else 0

        if args.command == "triage-packet":
            # Runs like the briefing: the same operational inputs, so a lane
            # the briefing calls stalled is an operator item here too.
            from mykronos import delivery_sources, triage_packet
            from mykronos.product_owner import HubClient
            from mykronos.schemas import utcnow as triage_clock

            try:
                triage_github = _github_factory(settings)
            except Exception:  # noqa: BLE001 - the packet still prints
                triage_github = None
            triage_inputs = briefing_sources.gather(
                settings,
                db,
                catalog,
                triage_github,
                TemplateLibrary(settings.workflow_templates_dir),
            )
            triage_branches, triage_scanned_by = briefing_sources.onboarding_maps(db)
            triage_report = briefing_report.build(
                catalog,
                default_branches=triage_branches,
                scanned_by=triage_scanned_by,
                concourse_token=bool(settings.concourse_api_token),
                repo_ids=briefing_sources.repo_ids(db),
                paused_jobs=triage_inputs.paused_jobs,
                failing_jobs=triage_inputs.failing_jobs,
                blocked_jobs=triage_inputs.blocked_jobs,
                workflow_blocked_jobs=triage_inputs.workflow_blocked_jobs,
                unhealthy_jobs=triage_inputs.unhealthy_jobs,
                tokens=triage_inputs.tokens,
                toxic_combinations=triage_inputs.toxic_combinations,
                toxic_coverage=triage_inputs.toxic_coverage,
                exposure=triage_inputs.exposure,
                production_lag=triage_inputs.production_lag,
            )
            triage_board = None
            hub = HubClient.from_settings(settings)
            if hub is not None:
                triage_board, _why = asyncio.run(delivery_sources.board(hub))
            packet = triage_packet.build(
                catalog,
                db,
                now=triage_clock(),
                report=triage_report,
                board=triage_board,
                budget=args.budget,
            )
            if args.json:
                print(json.dumps(packet.to_dict(), indent=2))
            else:
                print(triage_packet.render(packet))
            return 0

        if args.command == "briefing":
            # Run after every deploy. The first section is the point of it:
            # a finding closes only after two consecutive *successful* scans
            # observe its absence, so a failing lane freezes its findings
            # open however well the defect was fixed — and nothing else in
            # the platform says so. On 2026-09-01 that was 115 DAST findings
            # against headers that had already shipped and were being served.
            # Both from the onboarding ledger, not the lake (#278, B-046).
            default_branches, scanned_by = briefing_sources.onboarding_maps(db)
            # Languages are read from GitHub, so the terminal briefing needs a
            # client to report B-051's gap. Without one it reports nothing
            # there, which is the honest degradation: not knowing what a
            # repository is made of is different from knowing it is analysed.
            languages: dict[str, dict[str, int]] = {}
            sast_tools: dict[str, str | list[str]] = {}
            try:
                factory = _github_factory(settings)
                with db.session() as session:
                    installs = [
                        (row.github_repo_full_name, row.github_installation_id)
                        for row in session.execute(
                            select(RepoOnboarding).where(RepoOnboarding.status != "removed")
                        )
                        .scalars()
                        .all()
                    ]
                    sast_tools = {
                        name: str(
                            capability_config_for(session, name, "sast").get("enabled_tool")
                            or "codeql"
                        )
                        for name, _ in installs
                    }
                # Union the configured analyser with the ones that have
                # actually reported (#415).
                #
                # `readability` takes several tools and says why -- "a shell
                # analyser beside CodeQL is two lanes on one capability rather
                # than a replacement" -- but this only ever handed it the one
                # name in `enabled_tool`, so a second analyser that is running
                # and uploading did not count.
                #
                # keel is the case: `shellcheck` reported twice on 2026-09-15,
                # both clean, and the briefing still said "69% unread (Shell),
                # analyser codeql". Telling somebody about a blind spot that
                # has been closed is how a page stops being read.
                observed: dict[str, set[str]] = {}
                try:
                    for repo_name, tool in catalog.query(
                        "SELECT DISTINCT repo_full_name, tool_name FROM scan_runs "
                        "WHERE lower(capability) = 'sast' AND tool_name IS NOT NULL "
                        "AND scan_status = 'success'"
                    ):
                        observed.setdefault(str(repo_name), set()).add(str(tool))
                except Exception:  # noqa: BLE001 - configuration alone still works
                    logging.getLogger(__name__).debug("Could not read reporting SAST tools")
                for repo_name, seen in observed.items():
                    configured = sast_tools.get(repo_name)
                    names = {str(configured)} if isinstance(configured, str) else set()
                    sast_tools[repo_name] = sorted(names | seen)
                for name, installation_id in installs:
                    counts = asyncio.run(
                        read_languages(factory.for_installation(installation_id), name)
                    )
                    if counts is not None:
                        languages[name] = counts
            except Exception:  # noqa: BLE001
                logging.getLogger(__name__).debug(
                    "No GitHub client for the briefing language read"
                )

            # Everything else outside the lake: CI, job health, tokens, toxic
            # combinations and exposure. Each is `None` when it could not be
            # read, which renders as "could not ask" rather than "nothing".
            # The App's client, for the GitHub `workflow_run` read (#504).
            # Without one that input is `None`, never an empty list.
            try:
                briefing_github = _github_factory(settings)
            except Exception:  # noqa: BLE001 - the briefing still prints
                briefing_github = None
            operational = briefing_sources.gather(
                settings,
                db,
                catalog,
                briefing_github,
                TemplateLibrary(settings.workflow_templates_dir),
            )

            report = briefing_report.build(
                catalog,
                default_branches=default_branches,
                scanned_by=scanned_by,
                concourse_token=bool(settings.concourse_api_token),
                repo_ids=briefing_sources.repo_ids(db),
                languages=languages,
                sast_tools=sast_tools,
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
            )
            if args.json:
                print(json.dumps(dataclasses.asdict(report), default=str, indent=2))
            else:
                print(briefing_report.render(report))
            return 0

        if args.command == "host-controls":
            # The one control in this estate that does not live in a
            # repository: `mykronos-registry` runs with no `auth:` block at
            # all, and an inbound Block rule in Windows Defender Firewall is
            # the only thing between a LAN device and a write to a tag this
            # host then runs. It was applied once and nothing re-read it.
            #
            # This reads the rule. It deliberately does not probe the port:
            # Windows does not filter host-to-self traffic, so
            # `curl http://192.0.2.14:5000/v2/_catalog` from here returns
            # the catalog whether the rule is in force, narrowed, disabled or
            # deleted — a check that cannot fail, which is the whole of #298.
            document = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
            evidence = host_controls_module.parse_evidence(document)

            if args.record_ports:
                if not args.ports_baseline:
                    print("--record-ports needs --ports-baseline", file=sys.stderr)
                    return host_controls_module.EXIT_USAGE
                Path(args.ports_baseline).write_text(
                    json.dumps(sorted(evidence.published_ports), indent=2),
                    encoding="utf-8",
                )
                print(
                    f"Recorded {len(evidence.published_ports)} binding(s) to "
                    f"{args.ports_baseline}"
                )
                return 0

            baseline: list[str] | None = None
            if args.ports_baseline and Path(args.ports_baseline).exists():
                baseline = list(json.loads(Path(args.ports_baseline).read_text(encoding="utf-8")))

            # Distinct name: `report` is bound by the `briefing` branch and
            # reusing it makes mypy infer the wrong type -- the trap this
            # file's `self-check` and `reprocess` branches already document.
            host_report = host_controls_module.assess(evidence, ports_baseline=baseline)
            if args.json:
                print(
                    json.dumps(
                        {
                            "ok": host_report.ok,
                            # [#60015] `ok` alone let a run with an unestablished
                            # check read as a clean one. A consumer of this JSON
                            # needs both halves for the same reason the exit code
                            # does.
                            "complete": host_report.complete,
                            "unmeasured": [a.key for a in host_report.unmeasured],
                            "missing_assertions": host_report.missing_assertions,
                            "assertions": [
                                dataclasses.asdict(a) for a in host_report.assertions
                            ],
                        },
                        indent=2,
                    )
                )
            else:
                _print_table(
                    ["assertion", "state", "detail"],
                    [[a.key, a.state, a.detail] for a in host_report.assertions],
                )
                print()
                print(host_controls_module.verdict(host_report))
            # Three numbers, because this control has three answers [#60015].
            #
            # 1 — something failed, or nothing was verified. The second half is
            #     the point: a document carrying only the local probe has no
            #     failures and still must not read as a pass.
            # 3 — everything read holds, and something the control is defined to
            #     establish was never established. Until today this returned 0,
            #     which is how `ports.baseline` sat at "22 bindings observed and
            #     compared to nothing" through a green run: the sentence was in
            #     the table and the exit code said VERIFIED. A caller reading
            #     only the number could not tell this from a clean run, and a
            #     caller is what schedules this.
            # 0 — everything was established and everything holds.
            if not host_report.ok:
                return host_controls_module.EXIT_FAILED
            if not host_report.complete:
                return host_controls_module.EXIT_NOT_MEASURED
            return host_controls_module.EXIT_OK

        if args.command == "query":
            with catalog.connect_readonly() as con:
                cursor = con.execute(args.sql)
                columns = [d[0] for d in cursor.description or []]
                results: list[Sequence[object]] = list(cursor.fetchall())
            if args.json:
                records = [dict(zip(columns, r, strict=True)) for r in results]
                print(json.dumps(records, default=str, indent=2))
            else:
                _print_table(columns, results)
            return 0

        parser.error(f"Unhandled command {args.command!r}")  # exits non-zero
    except DatabaseUnavailable as error:
        print(database_unavailable_message(error, args.command), file=sys.stderr)
        return 2
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
