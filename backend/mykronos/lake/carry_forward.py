"""Carrying a finding forward when its content changes (spec 05 §5b).

`finding_id` is a hash of the code the tool matched (§5). That is what makes
a finding survive reindentation and code motion, and it has an edge: when the
matched code *itself* changes, the hash changes, the old row is orphaned and
the same defect arrives as a new finding with a new `first_seen_at` — and,
if somebody had dispositioned it, without their decision.

**Observed 2026-09-09.** TheHub's Oracle gate blocked with "Introduced by
bd9e3c6b: 0 critical, 3 high". Two of the three were new code. The third was
a `text()` call in `backend/services/devops/lifecycle.py` that had been
dismissed as a false positive four days earlier; an unrelated change added two
lines *inside* its SQL string, the snippet hash moved, and the call came back
as a new open high. The gate named a line the commit had not written, and an
operator decision was discarded without anybody being told.

**Why the fix is not a coarser hash.** The obvious repair is to hash less —
the first line of the match, or only the enclosing symbol. Every version of
that trades this failure for a worse one: two distinct findings in one
function collapse into one row, and the platform stops reporting a real
defect. Under-reporting is the direction this codebase refuses (spec 04 §6),
so identity stays exact and the *link between two identities* becomes an
explicit, recorded fact instead.

**What this does.** After each compaction, for every finding whose own lane —
`(repo, capability, branch, tool)`, the same lane `reconcile.py` closes on —
has run again without reporting it, look for a finding that appeared in that
same run, under the same rule, in the same file, whose snippet is
substantially the one that went missing. Where exactly one such pair exists
and it is unambiguous, the old row is withdrawn as `superseded` naming its
replacement, and the replacement inherits what belonged to the finding rather
than to the sighting: when it was first seen, and any disposition a person had
recorded.

**What it refuses.** No match above the floor, or two candidates too close to
separate, and nothing happens — the decision is reported as stranded, with the
reason, rather than applied to a finding that did not earn it. A finding
carrying no stored snippet cannot be matched at all and is named as such.
Absence of evidence is not a reason to guess.

**An exact link comes first (D-139).** A `v3-snippet` finding whose adapter
recorded what its `v2-snippet` identity was (`fingerprint.v2_predecessor_id`)
is paired with that predecessor directly — no floor, no margin, because
nothing is being inferred. It is the only way across the B-067 re-key for a
one-line finding: its old snippet carried four lines of context the new one
does not, and one line in common out of five is a Jaccard of 0.2, which the
similarity matcher must refuse. `inherit_decisions` applies the same link at
ingestion, so a re-keyed finding lands already carrying its decision and is
never counted by a gate as introduced; this module then withdraws the
predecessor once its lane has scanned without it.

**A lane that was renamed (D-155).** TheHub's three DAST lanes moved from one
tool, `zap`, to one tool each (`fingerprint.LANE_SUCCESSORS`). The old lane
never scans again, so "its lane has scanned without it" can never become true
for a finding left in it, and its successors sit in other lanes, which the
matcher above never looks across. So a finding in a renamed lane is withdrawn
once *every* successor lane on its branch has completed a run after it was
last seen -- each of those runs has had its chance to claim it, and claiming
it at ingestion is what moved the decision -- and it is paired with every
claimant, one per successor lane. One route that demo, staging and production
all served was one finding, and the decision about it was about all three, so
it goes to all three; `superseded_by` names the first. Two claimants in one
lane would be two findings the old identity collapsed, and are refused as
above.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from mykronos.fingerprint import LANE_SUCCESSORS, snippet_similarity, v2_predecessor_id
from mykronos.lake.catalog import Catalog
from mykronos.lake.mutate import locate_findings, update_findings
from mykronos.lake.reconcile import CONFIRMING_STATUSES
from mykronos.schemas import utcnow

logger = logging.getLogger(__name__)

#: Statuses a person set, which must never be lost. `open` is here too: a
#: finding that only moved was not introduced by the commit that moved it, and
#: carrying `first_seen_*` across is what stops a gate saying otherwise.
CARRIED_STATUSES = ("open", "false_positive", "accepted_risk", "suppressed")

#: Decisions, as opposed to observations. Only these are copied onto the
#: successor as a status; an `open` predecessor carries its dates and nothing
#: else.
HUMAN_DISPOSITIONS = ("false_positive", "accepted_risk", "suppressed")

#: The share of normalized lines two snippets must have in common before one
#: is treated as the other having changed rather than as a different finding.
#:
#: Measured, not chosen. The dismissed `lifecycle.py` snippet scores 0.75
#: against the edited version of itself and 0.35 and 0.26 against the two
#: genuinely new calls beside it. 0.6 sits in that gap with room on both
#: sides.
MIN_SIMILARITY = 0.6

#: How far ahead of the runner-up the best match must be. Without it, a call
#: copied into two places would hand its dismissal to whichever copy sorted
#: first. 0.75 against 0.35 clears this comfortably; two near-identical copies
#: do not, and are refused.
MIN_MARGIN = 0.2

_COLLAPSED = (
    "{} findings were one finding under v2-snippet and each claims it "
    "— refusing to choose"
)


@dataclass(frozen=True)
class _Finding:
    finding_id: str
    dt: str
    asset_id: str
    capability: str
    rule_id: str
    file_path: str
    branch: str
    tool_name: str
    status: str
    code_snippet: str
    first_seen_at: datetime | None
    first_seen_scan_run_id: str
    last_seen_at: datetime | None
    resolved_at: datetime | None
    accepted_until: Any
    accepted_reason_code: str | None
    #: The id this finding had under `v2-snippet`, when its adapter said so
    #: and it differs (D-139). Only ever set on a `v3-snippet` row.
    predecessor_id: str | None = None

    @property
    def group(self) -> tuple[str, ...]:
        return (
            self.asset_id,
            self.capability,
            self.rule_id,
            self.file_path,
            self.branch,
            self.tool_name,
        )

    @property
    def lane(self) -> tuple[str, ...]:
        """`group` without the file: where an exact link may reach (D-160)."""
        return (self.asset_id, self.capability, self.rule_id, self.branch, self.tool_name)


@dataclass(frozen=True)
class Carried:
    """One finding withdrawn in favour of another, and why."""

    from_finding_id: str
    to_finding_id: str
    similarity: float
    runner_up: float
    asset_id: str
    capability: str
    rule_id: str
    file_path: str
    #: The disposition that moved, or None when the predecessor was merely
    #: `open` and only its dates travelled.
    disposition: str | None
    #: True when the link is the adapter's own record of the old identity
    #: rather than a similarity judgement (D-139).
    exact: bool = False

    def describe(self) -> str:
        moved = self.disposition or "first seen"
        basis = (
            "same finding, re-keyed (exact link)"
            if self.exact
            else f"similarity {self.similarity:.2f}, next best {self.runner_up:.2f}"
        )
        return (
            f"{self.file_path} [{self.rule_id}]: {moved} carried "
            f"{self.from_finding_id[:12]} -> {self.to_finding_id[:12]} ({basis})"
        )


@dataclass(frozen=True)
class Stranded:
    """A disposition that could not be carried, named rather than dropped."""

    finding_id: str
    asset_id: str
    capability: str
    rule_id: str
    file_path: str
    status: str
    reason: str

    def describe(self) -> str:
        return (
            f"{self.file_path} [{self.rule_id}]: {self.status} on "
            f"{self.finding_id[:12]} — {self.reason}"
        )


@dataclass
class CarryForwardResult:
    carried: list[Carried] = field(default_factory=list)
    stranded: list[Stranded] = field(default_factory=list)
    partitions_written: int = 0

    def summary(self) -> str:
        return (
            f"{len(self.carried)} finding(s) carried forward, "
            f"{len(self.stranded)} decision(s) stranded"
        )


def _rows(catalog: Catalog) -> list[Any]:
    """Every finding in a lane that has scanned again, with its lane attached.

    The lane is `(repo, capability, branch, tool)` — the same four columns
    `reconcile.py` partitions on, and for the same reason: a scanner that
    cannot read a language has said nothing about findings written in it, and
    a branch's silence is not evidence about another branch.

    Deliberately *not* "findings whose `last_seen_at` is older than the newest
    row in the estate". That test was tried on 2026-09-09 and reported 161
    stale dispositions, essentially all of them false: no capability rescans
    every file on every run, so an ordinary row that was simply not matched
    again looks orphaned. Only the scan run that a lane actually completed can
    say whether a finding was reported.
    """
    statuses = ", ".join(f"'{s}'" for s in CONFIRMING_STATUSES)
    carried = ", ".join(f"'{s}'" for s in CARRIED_STATUSES)
    return catalog.query(
        f"""
        WITH newest AS (
            SELECT repo_full_name, capability, branch, tool_name, scan_run_id
            FROM (
                SELECT repo_full_name, capability,
                       coalesce(branch, '') AS branch,
                       coalesce(tool_name, '') AS tool_name,
                       scan_run_id,
                       row_number() OVER (
                           PARTITION BY repo_full_name, capability,
                                        coalesce(branch, ''),
                                        coalesce(tool_name, '')
                           ORDER BY coalesce(completed_at, started_at) DESC
                       ) AS rn
                FROM scan_runs
                WHERE scan_status IN ({statuses})
            ) WHERE rn = 1
        )
        SELECT f.finding_id, f.dt, f.asset_id, f.capability, f.rule_id,
               f.file_path, n.branch, n.tool_name, f.status,
               coalesce(f.code_snippet, '') AS code_snippet,
               f.first_seen_at, f.first_seen_scan_run_id, f.last_seen_at,
               f.resolved_at, f.accepted_until, f.accepted_reason_code,
               f.last_seen_scan_run_id = n.scan_run_id AS reported_now,
               f.repo_full_name, f.symbol, f.line_start,
               -- Only a re-keyed row can name a predecessor; reading the
               -- raw record of every other row would be wasted I/O. A
               -- `v1-line` row names one only when its path was re-keyed
               -- out of a Concourse build directory (TheHub #60734).
               CASE WHEN f.fingerprint_version IN ('v3-snippet', 'v3-route-env')
                      OR (f.fingerprint_version = 'v1-line'
                          AND contains(f.raw_finding_json, '"v2_file_path"'))
                    THEN f.raw_finding_json END AS raw_finding_json
        FROM findings f
        JOIN scan_runs s ON s.scan_run_id = f.last_seen_scan_run_id
        JOIN newest n
          ON n.repo_full_name = f.asset_id
         AND n.capability = f.capability
         AND n.branch = coalesce(s.branch, '')
         AND n.tool_name = coalesce(s.tool_name, '')
        WHERE f.file_path IS NOT NULL
          AND f.status IN ({carried})
          -- Code findings only. A dependency finding is keyed on the package
          -- and a network finding on address and port (§5), so neither can
          -- churn when a file is edited — there is no snippet in either
          -- identity to move. Including them was tried and produced 133 rows
          -- about container CVEs that had simply been patched, which is the
          -- noise this mechanism exists to avoid generating.
          AND f.package_name IS NULL
          AND f.address IS NULL
          AND coalesce(f.fingerprint_version, '')
              IN ('v3-snippet', 'v3-route-env', 'v2-snippet', 'v1-line')
        """
    )


def _newest_runs(catalog: Catalog) -> dict[tuple[str, str, str, str], Any]:
    """When each lane last completed a qualifying run, keyed as `_rows` keys a
    lane: (repo, capability, branch, tool)."""
    statuses = ", ".join(f"'{s}'" for s in CONFIRMING_STATUSES)
    return {
        (str(repo), str(capability), str(branch), str(tool)): newest
        for repo, capability, branch, tool, newest in catalog.query(
            f"""
            SELECT repo_full_name, capability, coalesce(branch, ''),
                   coalesce(tool_name, ''), max(coalesce(completed_at, started_at))
            FROM scan_runs
            WHERE scan_status IN ({statuses})
            GROUP BY 1, 2, 3, 4
            """
        )
    }


def _succession(
    findings: list[_Finding], newest: dict[tuple[str, str, str, str], Any]
) -> tuple[
    list[tuple[_Finding, _Finding, float, float]], list[tuple[_Finding, str]], set[str]
]:
    """Pair findings left in a renamed lane with their claimants (D-155).

    Returns the pairs, the refusals, and every id either decided, so the
    ordinary matcher does not see them again.
    """
    pairs: list[tuple[_Finding, _Finding, float, float]] = []
    refusals: list[tuple[_Finding, str]] = []
    handled: set[str] = set()

    claims: dict[str, list[_Finding]] = {}
    for finding in findings:
        if finding.predecessor_id:
            claims.setdefault(finding.predecessor_id, []).append(finding)

    for predecessor in sorted(findings, key=lambda f: f.finding_id):
        successors = LANE_SUCCESSORS.get(predecessor.tool_name)
        if not successors or predecessor.last_seen_at is None:
            continue
        lane = (predecessor.asset_id, predecessor.capability, predecessor.branch)
        if not all(
            newest.get((*lane, tool)) is not None
            and newest[(*lane, tool)] > predecessor.last_seen_at
            for tool in successors
        ):
            # A successor lane that has not scanned since may still claim
            # it, and it can only inherit from a predecessor that is live.
            continue
        claimants = sorted(
            (
                claimant
                for claimant in claims.get(predecessor.finding_id, [])
                if claimant.tool_name in successors
                and (claimant.asset_id, claimant.capability, claimant.branch) == lane
            ),
            key=lambda f: (f.tool_name, f.finding_id),
        )
        if not claimants:
            continue
        handled.add(predecessor.finding_id)
        if len({c.tool_name for c in claimants}) != len(claimants):
            if predecessor.status in HUMAN_DISPOSITIONS:
                refusals.append((predecessor, _COLLAPSED.format(len(claimants))))
            continue
        for claimant in claimants:
            pairs.append((predecessor, claimant, 1.0, 0.0))
            handled.add(claimant.finding_id)

    return pairs, refusals, handled


def _split(rows: list[Any]) -> tuple[list[_Finding], list[_Finding]]:
    """(gone, present) — findings the lane stopped reporting, and the rest."""
    gone: list[_Finding] = []
    present: list[_Finding] = []
    for row in rows:
        reported_now = bool(row[16])
        finding = _Finding(
            finding_id=str(row[0]),
            dt=str(row[1]),
            asset_id=str(row[2]),
            capability=str(row[3]),
            rule_id=str(row[4]),
            file_path=str(row[5]),
            branch=str(row[6]),
            tool_name=str(row[7]),
            status=str(row[8]),
            code_snippet=str(row[9] or ""),
            first_seen_at=row[10],
            first_seen_scan_run_id=str(row[11] or ""),
            last_seen_at=row[12],
            resolved_at=row[13],
            accepted_until=row[14],
            accepted_reason_code=None if row[15] is None else str(row[15]),
            predecessor_id=_predecessor(row),
        )
        (present if reported_now else gone).append(finding)
    return gone, present


def _predecessor(row: Any) -> str | None:
    raw = row[20]
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return v2_predecessor_id(
        repo_full_name=str(row[17]),
        capability=str(row[3]),
        rule_id=str(row[4]),
        file_path=str(row[5]),
        symbol=None if row[18] is None else str(row[18]),
        code_snippet=str(row[9]) or None,
        line_start=row[19],
        raw_finding_json=parsed,
    )


def _eligible(predecessor: _Finding, successor: _Finding) -> bool:
    """A successor must have appeared no earlier than its predecessor's last
    sighting. Without this a pre-existing finding in the same file could be
    handed the history of one that has only just gone.

    Except the one that already holds it. A successor ingestion paired with
    this predecessor (`find_moved_decisions`, TheHub #61129) landed carrying
    its first sighting and its decision, so by date it predates the row it
    replaced; it is the only row that can carry that exact first sighting and
    resolution together, and this pass is what withdraws the predecessor.
    """
    if _inherited_from(predecessor, successor):
        return True
    if predecessor.last_seen_at and successor.first_seen_at:
        return successor.first_seen_at >= predecessor.last_seen_at
    return True


def _inherited_from(predecessor: _Finding, successor: _Finding) -> bool:
    """Whether `successor` carries `predecessor`'s decision as ingestion
    copied it: the same disposition, resolved at the same instant, and first
    seen by the same scan at the same instant."""
    return (
        predecessor.status in HUMAN_DISPOSITIONS
        and successor.status == predecessor.status
        and bool(predecessor.first_seen_scan_run_id)
        and successor.first_seen_scan_run_id == predecessor.first_seen_scan_run_id
        and successor.first_seen_at is not None
        and successor.first_seen_at == predecessor.first_seen_at
        and successor.resolved_at is not None
        and successor.resolved_at == predecessor.resolved_at
    )


def match(
    gone: list[_Finding], present: list[_Finding]
) -> tuple[list[tuple[_Finding, _Finding, float, float]], list[tuple[_Finding, str]]]:
    """Pair each vanished finding with its replacement, or say why not.

    A pair is taken only when it is the best available match for *both* sides
    and clears both the floor and the margin. Everything is evaluated against
    the partners still free, so the result does not depend on the order rows
    came out of DuckDB.
    """
    pairs: list[tuple[_Finding, _Finding, float, float]] = []
    refusals: list[tuple[_Finding, str]] = []

    # Exact links first (D-139): the successor's adapter recorded this
    # predecessor's id. One claimant is the same finding, re-keyed. Two are
    # findings the old rule had collapsed into one row, and the decision about
    # that row cannot be placed on either without someone looking — the
    # narrow rule `rekey_containers` follows too.
    #
    # Across the whole lane, not within one file: a finding re-keyed out of a
    # Concourse build directory (TheHub #60734, D-160) changed its path, and
    # the path is what `group` adds to the lane. The link is still exact —
    # the predecessor's id is hashed from the inputs the adapter recorded —
    # so nothing about it is a similarity judgement across files.
    claims: dict[str, list[_Finding]] = {}
    for successor in sorted(present, key=lambda f: f.finding_id):
        if successor.predecessor_id:
            claims.setdefault(successor.predecessor_id, []).append(successor)
    linked: set[str] = set()
    for predecessor in sorted(gone, key=lambda f: f.finding_id):
        claimants = [
            c for c in claims.get(predecessor.finding_id, []) if c.lane == predecessor.lane
        ]
        if len(claimants) == 1:
            pairs.append((predecessor, claimants[0], 1.0, 0.0))
            linked |= {predecessor.finding_id, claimants[0].finding_id}
        elif claimants:
            linked.add(predecessor.finding_id)
            if predecessor.status in HUMAN_DISPOSITIONS:
                refusals.append((predecessor, _COLLAPSED.format(len(claimants))))

    by_group: dict[tuple[str, ...], list[_Finding]] = {}
    for finding in present:
        if finding.finding_id not in linked:
            by_group.setdefault(finding.group, []).append(finding)

    grouped_gone: dict[tuple[str, ...], list[_Finding]] = {}
    for finding in gone:
        if finding.finding_id not in linked:
            grouped_gone.setdefault(finding.group, []).append(finding)

    for group, missing in sorted(grouped_gone.items()):
        free = sorted(by_group.get(group, []), key=lambda f: f.finding_id)
        outstanding = sorted(missing, key=lambda f: f.finding_id)

        scores: dict[tuple[str, str], float] = {}
        for predecessor in outstanding:
            for successor in free:
                if not _eligible(predecessor, successor):
                    continue
                scores[(predecessor.finding_id, successor.finding_id)] = (
                    snippet_similarity(predecessor.code_snippet, successor.code_snippet)
                )

        taken_from: set[str] = set()
        taken_to: set[str] = set()

        # Highest first, ties broken on the ids so two identical scores
        # resolve the same way on every run.
        ordered = sorted(
            scores.items(), key=lambda item: (-item[1], item[0][0], item[0][1])
        )
        for (from_id, to_id), score in ordered:
            if from_id in taken_from or to_id in taken_to:
                continue
            if score < MIN_SIMILARITY:
                continue

            row = [
                value
                for (f, t), value in scores.items()
                if f == from_id and t != to_id and t not in taken_to
            ]
            column = [
                value
                for (f, t), value in scores.items()
                if t == to_id and f != from_id and f not in taken_from
            ]
            runner_up = max([*row, *column, 0.0])
            if score - runner_up < MIN_MARGIN:
                continue

            predecessor = next(f for f in outstanding if f.finding_id == from_id)
            successor = next(f for f in free if f.finding_id == to_id)
            pairs.append((predecessor, successor, score, runner_up))
            taken_from.add(from_id)
            taken_to.add(to_id)

        for predecessor in outstanding:
            if predecessor.finding_id in taken_from:
                continue
            if predecessor.status not in HUMAN_DISPOSITIONS:
                # An `open` finding that simply went away is the absence
                # reconciler's business, not this one's. Reporting it here
                # would bury the decisions this result exists to surface.
                continue
            if not free:
                # Nothing appeared under this rule in this file. The dismissed
                # code was deleted, or the rule stopped firing — either way
                # there was no decision to make and no decision was lost.
                # Reporting it would say "178 stranded decisions" about an
                # estate holding one, which is the shape of the wrong number
                # this defect was first measured with.
                continue
            refusals.append((predecessor, _refusal(predecessor, scores)))

    return pairs, refusals


def _refusal(predecessor: _Finding, scores: dict[tuple[str, str], float]) -> str:
    """Why this decision was not carried, for a person to act on.

    Only ever reached when something *did* appear under the same rule in the
    same file: this is a refusal to choose, not a report that a finding went
    away.
    """
    if not predecessor.code_snippet.strip():
        return "no code snippet was stored, so there is nothing to match it against"

    mine = sorted(
        (
            (value, to_id)
            for (from_id, to_id), value in scores.items()
            if from_id == predecessor.finding_id
        ),
        reverse=True,
    )
    if not mine:
        return "everything under this rule in this file predates it"

    best, best_id = mine[0]
    if best < MIN_SIMILARITY:
        return (
            f"the closest thing in the file scored {best:.2f}, below the "
            f"{MIN_SIMILARITY:.2f} floor — it is a different finding"
        )
    second = mine[1][0] if len(mine) > 1 else 0.0
    return (
        f"{best_id[:12]} scored {best:.2f} and the next scored {second:.2f}, "
        f"closer than the {MIN_MARGIN:.2f} margin — refusing to guess"
    )


def carry_forward(catalog: Catalog, *, dry_run: bool = False) -> CarryForwardResult:
    """Link findings across a change of content. Safe to run repeatedly.

    Idempotent by construction: a predecessor becomes `superseded`, which is
    not in `CARRIED_STATUSES`, so a second pass sees nothing left to do.
    """
    result = CarryForwardResult()
    if not catalog.all_files("findings"):
        return result

    gone, present = _split(_rows(catalog))
    renamed, renamed_refusals, handled = _succession(
        [*gone, *present], _newest_runs(catalog)
    )
    gone = [f for f in gone if f.finding_id not in handled]
    present = [f for f in present if f.finding_id not in handled]
    if not gone and not renamed and not renamed_refusals:
        return result

    pairs, refusals = match(gone, present)
    pairs = [*renamed, *pairs]
    refusals = [*renamed_refusals, *refusals]

    for predecessor, reason in refusals:
        result.stranded.append(
            Stranded(
                finding_id=predecessor.finding_id,
                asset_id=predecessor.asset_id,
                capability=predecessor.capability,
                rule_id=predecessor.rule_id,
                file_path=predecessor.file_path,
                status=predecessor.status,
                reason=reason,
            )
        )

    for predecessor, successor, score, runner_up in pairs:
        disposition = (
            predecessor.status if predecessor.status in HUMAN_DISPOSITIONS else None
        )
        result.carried.append(
            Carried(
                exact=successor.predecessor_id == predecessor.finding_id,
                from_finding_id=predecessor.finding_id,
                to_finding_id=successor.finding_id,
                similarity=score,
                runner_up=runner_up,
                asset_id=predecessor.asset_id,
                capability=predecessor.capability,
                rule_id=predecessor.rule_id,
                file_path=predecessor.file_path,
                disposition=disposition,
            )
        )

    # Above the early return, deliberately. A refusal is a finished fact the
    # moment `match` returns it: it does not wait on a carry existing, and
    # `dry_run` does not make it provisional. Below the return — where these
    # two lines used to sit — the estate's own steady state, no carries and
    # four refusals every hour, computed all four and emitted none of them,
    # so a run that discarded four operator decisions was indistinguishable
    # from one that had nothing to do (#60273). The scheduled caller reads
    # the log, not this object, and `summary()` gives it a count with no
    # finding, no file and no reason in it.
    for stranded in result.stranded:
        logger.warning("Decision stranded: %s", stranded.describe())

    if dry_run or not pairs:
        return result

    result.partitions_written = _apply(catalog, pairs)
    # Below `_apply`, equally deliberately: this line asserts that a link was
    # written, so a run that wrote nothing must not emit it.
    for carried in result.carried:
        logger.info("Carried forward: %s", carried.describe())
    return result


def _apply(
    catalog: Catalog, pairs: list[tuple[_Finding, _Finding, float, float]]
) -> int:
    """Write both halves of each link.

    The successor is updated before the predecessor is withdrawn. If the
    process dies between the two, the worst outcome is a decision recorded
    twice, which a person can see and resolve; the other order would lose it.
    """
    written = 0
    now = utcnow()

    for predecessor, successor, _score, _runner_up in pairs:
        # What belongs to the finding rather than to the sighting. A
        # disposition only moves if there was one: an `open` predecessor
        # carries its dates and stays open, because nobody decided anything
        # about it.
        sets = [
            "first_seen_at = ?",
            "first_seen_scan_run_id = ?",
        ]
        params: list[Any] = [predecessor.first_seen_at, predecessor.first_seen_scan_run_id]
        if predecessor.status in HUMAN_DISPOSITIONS:
            sets += [
                "status = ?",
                "resolved_at = ?",
                "accepted_until = ?",
                "accepted_reason_code = ?",
            ]
            params += [
                predecessor.status,
                predecessor.resolved_at,
                predecessor.accepted_until,
                predecessor.accepted_reason_code,
            ]

        outcome = update_findings(
            catalog,
            locate_findings(catalog, [successor.finding_id]),
            ", ".join(sets),
            params,
            # A person who dispositioned the successor in the meantime has
            # said something more recent than this; leave it alone.
            only_if_status=successor.status,
        )
        written += outcome.partitions_written
        if not outcome.count:
            continue

        # `superseded`, not `fixed` (spec 05 §5a). The defect is very likely
        # still there under the new id, and `fixed` is the sole input to mean
        # time to fix — retiring these as fixed would report a remediation
        # that never happened, which is the exact lie that status exists to
        # prevent, arriving from one more direction.
        outcome = update_findings(
            catalog,
            locate_findings(catalog, [predecessor.finding_id]),
            # `superseded_source` names this function, so the row says which
            # of the status's two machine setters acted. Without it the only
            # thing separating a carry-forward from a reprocess withdrawal is
            # that reprocessing has so far left `superseded_by` null, which
            # §5a does not require it to (D-124).
            "status = 'superseded', superseded_by = ?, resolved_at = ?, "
            "superseded_source = 'carry_forward'",
            [successor.finding_id, now],
            only_if_status=predecessor.status,
        )
        written += outcome.partitions_written

    return written


def inherit_decisions(
    catalog: Catalog,
    rows: list[dict[str, Any]],
    predecessors: dict[str, str],
) -> list[Stranded]:
    """Give each re-keyed finding what was decided about its old id, before
    it is written (D-139).

    `predecessors` maps a submitted `finding_id` to the id the same finding
    had under `v2-snippet` (`fingerprint.v2_predecessor_id`). Where that id is
    a live row in the lake, the incoming rows inherit its first sighting and,
    if a person decided something, the decision. Doing it here rather than
    waiting for `carry_forward` is the point: a re-keyed false positive that
    landed `open` and dated today would be counted by the Oracle gate as
    introduced by this commit until the next hourly pass — the 2026-09-09
    block, for every re-keyed finding in the repository at once.

    Only sets what compaction keeps for a *new* id; for an id the lake already
    holds, compaction's rule (stored values win) applies and this changes
    nothing. The predecessor row is left for `carry_forward` to withdraw once
    its lane has scanned without it.

    Returns the decisions that could not be placed — a predecessor claimed by
    two different findings — after logging each one.
    """
    if not predecessors or not catalog.all_files("findings"):
        return []
    wanted = sorted(set(predecessors.values()))
    found = {
        str(row[0]): row
        for row in catalog.query(
            "SELECT finding_id, status, first_seen_at, first_seen_scan_run_id, "
            "       resolved_at, accepted_until, accepted_reason_code, asset_id, "
            "       capability, rule_id, coalesce(file_path, '') "
            f"FROM findings WHERE finding_id IN ({', '.join('?' for _ in wanted)}) "
            f"  AND status IN ({', '.join('?' for _ in CARRIED_STATUSES)})",
            [*wanted, *CARRIED_STATUSES],
        )
    }
    claimants: dict[str, set[str]] = {}
    for new_id, old_id in predecessors.items():
        claimants.setdefault(old_id, set()).add(new_id)

    stranded = [
        Stranded(
            finding_id=old_id,
            asset_id=str(found[old_id][7]),
            capability=str(found[old_id][8]),
            rule_id=str(found[old_id][9]),
            file_path=str(found[old_id][10]),
            status=str(found[old_id][1]),
            reason=_COLLAPSED.format(len(new_ids)),
        )
        for old_id, new_ids in sorted(claimants.items())
        if old_id in found
        and len(new_ids) > 1
        and found[old_id][1] in HUMAN_DISPOSITIONS
    ]

    for row in rows:
        predecessor = predecessors.get(row["finding_id"])
        if predecessor not in found or len(claimants[predecessor]) != 1:
            continue
        old = found[predecessor]
        row["first_seen_at"] = old[2]
        row["first_seen_scan_run_id"] = old[3]
        if old[1] in HUMAN_DISPOSITIONS:
            row["status"] = old[1]
            row["resolved_at"] = old[4]
            # A `date`, which the write-ahead buffer cannot serialise;
            # compaction casts the ISO string back (as in rekey_containers).
            row["accepted_until"] = (
                old[5].isoformat() if hasattr(old[5], "isoformat") else old[5]
            )
            row["accepted_reason_code"] = old[6]

    for item in stranded:
        logger.warning("Decision stranded: %s", item.describe())
    return stranded


_ALIASED = (
    "{} live findings are one alias group of one package "
    "-- refusing to choose which decision applies"
)


def resolve_alias_predecessors(
    catalog: Catalog,
    candidates: dict[str, list[str]],
    reported: set[str],
) -> tuple[dict[str, tuple[str, str]], list[Stranded]]:
    """Which one live finding each incoming dependency finding was, before its
    scanner led its alias group with another id (TheHub #63215).

    `candidates` maps a submitted `finding_id` to the ids it has under the
    other members of its alias group (`fingerprint.alias_predecessor_ids`).
    A candidate counts only if the lake holds it in a status worth carrying
    (`CARRIED_STATUSES`) and this upload does not report it: one still
    reported has gone nowhere. An incoming id the lake already holds is
    skipped too -- compaction keeps its stored values, so nothing would move.

    Exactly one live candidate is the same finding, re-keyed. More than one
    is two findings the group now joins, and which decision applies is a
    person's question: nothing is inherited, and each dispositioned one is
    returned as stranded rather than guessed at. Returns incoming id ->
    (predecessor id, the predecessor's status) for `inherit_decisions`,
    which also refuses one predecessor claimed twice.
    """
    wanted_new = sorted(candidates)
    wanted_old = sorted({old for olds in candidates.values() for old in olds} - reported)
    if not wanted_new or not wanted_old or not catalog.all_files("findings"):
        return {}, []
    held = {
        str(row[0])
        for row in catalog.query(
            "SELECT DISTINCT finding_id FROM findings "
            f"WHERE finding_id IN ({', '.join('?' for _ in wanted_new)})",
            wanted_new,
        )
    }
    live = {
        str(row[0]): row
        for row in catalog.query(
            "SELECT finding_id, status, asset_id, capability, rule_id, "
            "       coalesce(file_path, '') "
            f"FROM findings WHERE finding_id IN ({', '.join('?' for _ in wanted_old)}) "
            f"  AND status IN ({', '.join('?' for _ in CARRIED_STATUSES)})",
            [*wanted_old, *CARRIED_STATUSES],
        )
    }
    resolved: dict[str, tuple[str, str]] = {}
    stranded: list[Stranded] = []
    for new_id in wanted_new:
        if new_id in held:
            continue
        found = [old for old in candidates[new_id] if old in live]
        if len(found) == 1:
            resolved[new_id] = (found[0], str(live[found[0]][1]))
        elif found:
            stranded.extend(
                Stranded(
                    finding_id=old,
                    asset_id=str(live[old][2]),
                    capability=str(live[old][3]),
                    rule_id=str(live[old][4]),
                    file_path=str(live[old][5]),
                    status=str(live[old][1]),
                    reason=_ALIASED.format(len(found)),
                )
                for old in sorted(found)
                if live[old][1] in HUMAN_DISPOSITIONS
            )
    for item in stranded:
        logger.warning("Decision stranded: %s", item.describe())
    return resolved, stranded


#: The audit action an ingest-time carry records (TheHub #61129).
INHERITED_ACTION = "finding.disposition_inherited"


@dataclass(frozen=True)
class Moved:
    """A decision an incoming finding takes from the row it replaced."""

    carried: Carried
    predecessor: _Finding


def find_moved_decisions(
    catalog: Catalog,
    rows: list[dict[str, Any]],
    *,
    scan_run_id: str,
    branch: str,
    tool_name: str,
    known_ids: set[str],
    seen_this_run: set[str],
) -> list[Moved]:
    """Which incoming findings are a dispositioned finding that moved (#61129).

    **Observed 2026-11-01.** A commit inserted 165 lines into one file and
    edited five `text()` calls below the insert, each of them dismissed as a
    false positive weeks earlier. All five re-keyed and landed `open`, first
    seen by that commit, and the commit gate refused it on "introduced 7
    high". `carry_forward` linked all five correctly -- 37
    minutes later, on its next pass. The gate had asked in between, and a
    gate that is right an hour late is wrong when it is asked.

    So the same judgement is made here, before the rows are written: the
    same floor, the same margin, the same `match`, over the same two sides.
    One side is the incoming rows that are new identities; the other is the
    dispositioned rows in this lane, rule and file that this run has not
    reported. Nothing is inferred that `carry_forward` would not infer an
    hour later; it is only inferred in time.

    Only a *person's* decision moves here. An `open` predecessor's dates are
    still `carry_forward`'s to carry, because nothing about it was decided.

    `known_ids` are the ids an earlier scan already stored, in the lake or the
    buffer: those are not new, and compaction would keep their stored values
    regardless, so they are never offered as successors. `seen_this_run` are
    the ids an earlier batch of this same run reported, which are therefore
    not gone.

    The caller must only ask when no later batch of this run can follow: a
    predecessor this batch does not report may yet be reported by the next,
    and then it never went anywhere.
    """
    incoming = [
        row
        for row in rows
        if row.get("file_path")
        and row.get("package_name") is None
        and row.get("address") is None
        and str(row.get("code_snippet") or "").strip()
        and row.get("status") == "open"
        # A row that already inherited through the exact link (D-139) has
        # its predecessor's first sighting; this is for what that did not.
        and row.get("first_seen_scan_run_id") == scan_run_id
        and str(row["finding_id"]) not in known_ids
    ]
    if not incoming or not catalog.all_files("findings"):
        return []

    rules = sorted({str(r["rule_id"]) for r in incoming})
    files = sorted({str(r["file_path"]) for r in incoming})
    repo = str(incoming[0]["asset_id"])
    capability = str(incoming[0]["capability"])
    reported = {str(r["finding_id"]) for r in rows} | seen_this_run

    found = catalog.query(
        f"""
        SELECT DISTINCT f.finding_id, f.dt, f.asset_id, f.capability, f.rule_id,
               f.file_path, f.status, coalesce(f.code_snippet, ''),
               f.first_seen_at, f.first_seen_scan_run_id, f.last_seen_at,
               f.resolved_at, f.accepted_until, f.accepted_reason_code
        FROM findings f
        JOIN scan_runs s ON s.scan_run_id = f.last_seen_scan_run_id
        WHERE f.asset_id = ? AND f.capability = ?
          AND f.status IN ({", ".join("?" for _ in HUMAN_DISPOSITIONS)})
          AND f.package_name IS NULL AND f.address IS NULL
          AND f.rule_id IN ({", ".join("?" for _ in rules)})
          AND f.file_path IN ({", ".join("?" for _ in files)})
          AND coalesce(s.branch, '') = ? AND coalesce(s.tool_name, '') = ?
          AND f.last_seen_scan_run_id <> ?
        """,
        [
            repo,
            capability,
            *HUMAN_DISPOSITIONS,
            *rules,
            *files,
            branch,
            tool_name,
            scan_run_id,
        ],
    )
    gone: dict[str, _Finding] = {}
    for row in found:
        if str(row[0]) in reported:
            continue
        gone.setdefault(
            str(row[0]),
            _Finding(
                finding_id=str(row[0]),
                dt=str(row[1]),
                asset_id=str(row[2]),
                capability=str(row[3]),
                rule_id=str(row[4]),
                file_path=str(row[5]),
                branch=branch,
                tool_name=tool_name,
                status=str(row[6]),
                code_snippet=str(row[7] or ""),
                first_seen_at=row[8],
                first_seen_scan_run_id=str(row[9] or ""),
                last_seen_at=row[10],
                resolved_at=row[11],
                accepted_until=row[12],
                accepted_reason_code=None if row[13] is None else str(row[13]),
            ),
        )
    if not gone:
        return []

    present = [
        _Finding(
            finding_id=finding_id,
            dt="",
            asset_id=str(row["asset_id"]),
            capability=str(row["capability"]),
            rule_id=str(row["rule_id"]),
            file_path=str(row["file_path"]),
            branch=branch,
            tool_name=tool_name,
            status="open",
            code_snippet=str(row.get("code_snippet") or ""),
            # Unset on purpose: every incoming row is seen now, which is
            # after any predecessor's last sighting, so `_eligible` passes.
            first_seen_at=None,
            first_seen_scan_run_id=scan_run_id,
            last_seen_at=None,
            resolved_at=None,
            accepted_until=None,
            accepted_reason_code=None,
        )
        for finding_id, row in {str(r["finding_id"]): r for r in incoming}.items()
    ]

    pairs, _refusals = match(list(gone.values()), present)
    # Refusals are not logged here: `carry_forward` reports every one of them
    # on its next pass, with the same reason, and saying it twice an hour
    # apart would read as two decisions stranded rather than one.
    return [
        Moved(
            carried=Carried(
                from_finding_id=predecessor.finding_id,
                to_finding_id=successor.finding_id,
                similarity=score,
                runner_up=runner_up,
                asset_id=predecessor.asset_id,
                capability=predecessor.capability,
                rule_id=predecessor.rule_id,
                file_path=predecessor.file_path,
                disposition=predecessor.status,
            ),
            predecessor=predecessor,
        )
        for predecessor, successor, score, runner_up in pairs
    ]


def inherit_moved_decisions(rows: list[dict[str, Any]], moved: list[Moved]) -> None:
    """Write what `find_moved_decisions` found onto the incoming rows.

    The same fields `inherit_decisions` sets, for the same reason: compaction
    keeps them for a new id, so the finding lands carrying its decision and
    the scan that first saw it, and `introduced_by` -- which counts `open`
    rows first seen by this commit -- does not count it. The predecessor is
    left for `carry_forward` to withdraw as `superseded`; `_eligible` lets it,
    because the successor now carries that predecessor's own first sighting.
    """
    by_successor = {m.carried.to_finding_id: m.predecessor for m in moved}
    for row in rows:
        old = by_successor.get(str(row["finding_id"]))
        if old is None:
            continue
        row["first_seen_at"] = old.first_seen_at
        row["first_seen_scan_run_id"] = old.first_seen_scan_run_id
        row["status"] = old.status
        row["resolved_at"] = old.resolved_at
        # A `date`, which the write-ahead buffer cannot serialise; compaction
        # casts the ISO string back (as in `inherit_decisions`).
        row["accepted_until"] = (
            old.accepted_until.isoformat()
            if hasattr(old.accepted_until, "isoformat")
            else old.accepted_until
        )
        row["accepted_reason_code"] = old.accepted_reason_code
