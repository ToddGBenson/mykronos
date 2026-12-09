"""The approval engine: requests, independent decisions, delegations (spec 34 §2-§5).

One mechanism for every governed action. A *duty* (risk acceptance, a PR merge,
an incident action) registers an adapter that turns a subject into a tier and
an evidence bundle; everything else - who may approve, whether they are
independent of the requester, how an approval is bound to what was approved,
and the tamper-evident history - lives here, once.

Three properties everything else rests on:

- **The requester is never an approver.** The one exception is the documented
  single-operator deviation (spec 33 §2.3): one *person* on both sides of a
  human tier, after that tier's cooling-off, re-stating the premise, flagged on
  the decision. It never extends to an agent.
- **An approval is of a digest.** The evidence bundle is frozen and hashed at
  creation; a decision records the digest it evaluated, and a decision against
  any other digest is refused.
- **The tier is computed, not claimed.** The adapter derives it from the
  subject; a requester cannot describe its change as routine.
"""

from __future__ import annotations

import hashlib
import json
import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, exists, select
from sqlalchemy.orm import Session

from mykronos.adminauth import ActorKind, Principal
from mykronos.approvals.policy import ApprovalPolicy, Independence, Tier
from mykronos.db.models import ApprovalDecision, ApprovalEvent, ApprovalRequest, Delegation
from mykronos.schemas import utcnow


class ApprovalError(ValueError):
    """A request or decision the rules refuse. The message names the rule."""


@dataclass(frozen=True)
class Subject:
    """What a duty adapter returns: the tier and the frozen evidence."""

    tier: str
    evidence: dict[str, Any]


#: duty -> adapter(subject_ref, context) -> Subject. Registered by the modules
#: that own each duty; a duty with no adapter refuses requests rather than
#: trusting a tier the requester asserts.
Adapter = Callable[[str, dict[str, Any]], Subject]
_ADAPTERS: dict[str, Adapter] = {}


def register_adapter(duty: str, adapter: Adapter) -> None:
    _ADAPTERS[duty] = adapter


#: duty -> what to do, in the approving transaction, once a request of that
#: duty is approved (a delegation goes live; an acceptance becomes active).
OnApproved = Callable[[Session, ApprovalRequest], None]
_ON_APPROVED: dict[str, OnApproved] = {}


def register_on_approved(duty: str, handler: OnApproved) -> None:
    _ON_APPROVED[duty] = handler


#: duty -> the route that builds its evidence. The adapter for such a duty
#: trusts the context it is handed, because the platform built that context;
#: the generic `POST /api/approvals` must therefore refuse it, or a requester
#: could hand-build the evidence and with it the tier.
_DEDICATED_ROUTES: dict[str, str] = {}


def register_dedicated_route(duty: str, route: str) -> None:
    _DEDICATED_ROUTES[duty] = route


def dedicated_route(duty: str) -> str | None:
    return _DEDICATED_ROUTES.get(duty)


#: duty -> why an agent's approval of this request does not count, or None.
#: Asked in `decide` after the independence rules, for an agent's `approve`
#: only: a rejection by any agent stands. `pull_request_merge` registers
#: the reviewer rule here (D-184, TheHub #62418).
AgentApprovalCheck = Callable[[ApprovalRequest, Principal], str | None]
_AGENT_APPROVAL_CHECKS: dict[str, AgentApprovalCheck] = {}


def register_agent_approval_check(duty: str, check: AgentApprovalCheck) -> None:
    _AGENT_APPROVAL_CHECKS[duty] = check


#: A rationale is what an audit reads to learn why something was allowed.
#: `...` was recorded as the reason for a governance approval on 2026-09-27.
MIN_RATIONALE_CHARS = 20
_PLACEHOLDERS = frozenset(
    {
        "", "ok", "okay", "k", "yes", "y", "no", "n", "na", "n a", "none", "nil",
        "lgtm", "looks good", "looks good to me", "fine", "good", "approve",
        "approved", "reject", "rejected", "done", "ack", "tbd", "todo", "see above",
        "see pr", "as discussed", "reviewed", "checked", "same", "x", "test",
    }
)


def rationale_problem(rationale: str) -> str | None:
    """Why a rationale can't stand as the record of a decision, or `None`.

    NEITHER MESSAGE CITES A SPEC, and that is deliberate. Both used to end
    "(spec 34 §4.3)". That section is titled "How an agent approver runs"; it
    says only that a rationale "is required and stored" and that "'Approve'
    without a rationale is refused". It sets NO minimum length, lists NO
    placeholders, and is scoped to AGENT approvers — while these messages are
    served to people too. `grep -i "min.*char\\|20 char\\|placeholder"` over
    `specs/34*.md` and `docs/DECISIONS.md` returns nothing.

    A governance threshold invented in code and attributed to a spec that does
    not contain it is worse than an uncited one: a reader who checks finds the
    section says something else, and a reader who does not check believes a rule
    was agreed that never was. In a repository that keeps decision records to
    D-129, the honest options were to amend the spec or drop the citation. This
    drops it; the threshold still wants a D- record of its own.
    """
    text = " ".join(rationale.split())
    normalised = " ".join("".join(c if c.isalnum() else " " for c in text.lower()).split())
    if normalised in _PLACEHOLDERS:
        return (
            f"The rationale {text!r} is a placeholder, not a reason. Say what you checked "
            "and why it holds: an approver that can say yes without saying why is not a "
            "check."
        )
    if len(text) < MIN_RATIONALE_CHARS:
        return (
            f"The rationale is {len(text)} characters; a decision's rationale needs at "
            f"least {MIN_RATIONALE_CHARS}. Name what you checked - the audit reads this as "
            "the reason the action was allowed."
        )
    return None


def canonical_digest(evidence: dict[str, Any]) -> str:
    """SHA-256 of the bundle in canonical form: sorted keys, no whitespace."""
    blob = json.dumps(evidence, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _snapshot(principal: Principal) -> dict[str, Any]:
    return {
        k: (v.isoformat() if isinstance(v, datetime) else v)
        for k, v in principal.provenance.items()
    }


# -- Independence (spec 34 §2) ------------------------------------------------

#: Model-name prefixes and the lineage they belong to. `different_family` exists
#: so a reviewer does not share the requester's blind spots, and two versions of
#: one vendor's model share most of them: it compared the recorded strings, so
#: `claude-opus-5` reviewing `claude-opus-5.5` passed as a different family.
_LINEAGE_PREFIXES: tuple[tuple[str, str], ...] = (
    ("claude", "anthropic"),
    ("gpt", "openai"),
    ("chatgpt", "openai"),
    ("o1", "openai"),
    ("o3", "openai"),
    ("o4", "openai"),
    ("gemini", "google"),
    ("gemma", "google"),
    ("llama", "meta"),
    ("mistral", "mistral"),
    ("mixtral", "mistral"),
    ("codestral", "mistral"),
)


def model_lineage(model: str | None) -> str:
    """The lineage a model id belongs to: its vendor family, not its version.

    An unrecognised id falls back to its first dash-separated word, which still
    treats `foo-1` and `foo-2` as one lineage - the conservative direction for
    a rule whose failure is letting a model review its own kind.
    """
    name = (model or "").strip().lower()
    for prefix, lineage in _LINEAGE_PREFIXES:
        if name == prefix or name.startswith(prefix + "-"):
            return lineage
    return name.split("-", 1)[0]



def independence_violations(
    *,
    requester_actor: str,
    requester_kind: str,
    requester_provenance: dict[str, Any],
    approver: Principal,
    rules: frozenset[Independence],
    single_operator_same_person_allowed: bool,
) -> list[str]:
    """Every rule the approver fails, each as a sentence naming the rule."""
    failed: list[str] = []
    r_instance = requester_provenance.get("instance")
    r_lineage = set(requester_provenance.get("lineage") or [])
    a_instance = approver.provenance.get("instance")
    a_lineage = set(approver.provenance.get("lineage") or [])

    same_actor = approver.actor == requester_actor
    if Independence.DISTINCT_PRINCIPAL in rules and same_actor:
        both_human = requester_kind == ActorKind.HUMAN.value and approver.is_human
        if not (both_human and single_operator_same_person_allowed):
            failed.append("distinct_principal: the approver is the requester.")

    if Independence.DISTINCT_INSTANCE in rules and r_instance and r_instance == a_instance:
        failed.append("distinct_instance: the same agent run cannot approve its own request.")

    if Independence.OUTSIDE_LINEAGE in rules and approver.is_agent and requester_kind == "agent":
        related = (
            (r_instance and r_instance in a_lineage)
            or (a_instance and a_instance in r_lineage)
            or bool(r_lineage & a_lineage)
        )
        if related:
            failed.append(
                "outside_lineage: the approver shares a lineage with the requester - "
                "a sub-agent, parent or sibling reviewing its own family's work."
            )

    if (
        Independence.FRESH_CONTEXT in rules
        and approver.is_agent
        and not approver.provenance.get("platform_started")
    ):
        failed.append(
                "fresh_context: only a reviewer run the platform started can attest it "
                "saw nothing but the evidence bundle (spec 34 §4.3)."
            )

    if (
        Independence.DIFFERENT_FAMILY in rules
        and approver.is_agent
        and requester_kind == "agent"
        and model_lineage(approver.provenance.get("family"))
        == model_lineage(requester_provenance.get("family"))
    ):
        failed.append(
            "different_family: the approver runs the requester's model family "
            f"({model_lineage(approver.provenance.get('family'))})."
        )

    if Independence.HUMAN in rules and not approver.is_human:
        failed.append("human: this tier must be approved by a person.")

    return failed


# -- The hash chain ----------------------------------------------------------


def _append_event(
    session: Session, request_id: str, event: str, actor: str, payload: dict[str, Any]
) -> ApprovalEvent:
    last = session.execute(
        select(ApprovalEvent)
        .where(ApprovalEvent.request_id == request_id)
        .order_by(ApprovalEvent.seq.desc())
        .limit(1)
    ).scalar_one_or_none()
    seq = (last.seq + 1) if last else 0
    prev = last.hash if last else ""
    created = utcnow()
    body = json.dumps(
        {
            "request_id": request_id,
            "seq": seq,
            "event": event,
            "actor": actor,
            "payload": payload,
            "prev_hash": prev,
            "created_at": created.isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    row = ApprovalEvent(
        request_id=request_id,
        seq=seq,
        event=event,
        actor=actor,
        payload=payload,
        prev_hash=prev,
        hash=hashlib.sha256(body.encode("utf-8")).hexdigest(),
        created_at=created,
    )
    session.add(row)
    session.flush()
    return row


def verify_chain(session: Session, request_id: str) -> tuple[bool, str]:
    """Recompute every hash for a request's history. (ok, reason)."""
    rows = list(
        session.execute(
            select(ApprovalEvent)
            .where(ApprovalEvent.request_id == request_id)
            .order_by(ApprovalEvent.seq)
        ).scalars()
    )
    prev = ""
    for expected_seq, row in enumerate(rows):
        if row.seq != expected_seq:
            return False, f"event {expected_seq} is missing"
        if row.prev_hash != prev:
            return False, f"event {row.seq} does not follow event {row.seq - 1}"
        body = json.dumps(
            {
                "request_id": row.request_id,
                "seq": row.seq,
                "event": row.event,
                "actor": row.actor,
                "payload": row.payload,
                "prev_hash": row.prev_hash,
                "created_at": row.created_at.isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        if hashlib.sha256(body.encode("utf-8")).hexdigest() != row.hash:
            return False, f"event {row.seq} was altered"
        prev = row.hash
    return True, f"{len(rows)} event(s) verified"


# -- Requests ----------------------------------------------------------------


def create_request(
    db: Any,
    policy: ApprovalPolicy,
    *,
    duty: str,
    subject_ref: str,
    requested_by: Principal,
    statement: str = "",
    context: dict[str, Any] | None = None,
) -> ApprovalRequest:
    duty_policy = policy.duty(duty)
    if requested_by.kind.value not in duty_policy.requesters:
        raise ApprovalError(
            f"A {requested_by.kind.value} may not request '{duty}'; this duty accepts "
            f"requests from: {', '.join(sorted(duty_policy.requesters))}."
        )
    adapter = _ADAPTERS.get(duty)
    if adapter is None:
        raise ApprovalError(
            f"No adapter computes the tier for '{duty}' yet, and a tier the requester "
            "asserts is not accepted (spec 34 §3.2)."
        )
    subject = adapter(subject_ref, context or {})
    tier = duty_policy.tiers.get(subject.tier)
    if tier is None:
        raise ApprovalError(f"Duty '{duty}' has no tier '{subject.tier}'.")

    now = utcnow()
    with db.session() as session:
        if not _satisfiable(session, tier, duty, now):
            raise ApprovalError(
                f"No approver can satisfy '{duty}' tier '{tier.name}': it admits only "
                "agents under a delegation, and no active delegation covers it. Refused "
                "now rather than left pending forever (spec 34 §3.1)."
            )
        request = ApprovalRequest(
            duty=duty,
            tier=tier.name,
            subject_ref=subject_ref,
            evidence=subject.evidence,
            evidence_digest=canonical_digest(subject.evidence),
            requester_statement=statement,
            requested_by=requested_by.actor,
            requester_kind=requested_by.kind.value,
            requester_provenance=_snapshot(requested_by),
            state="pending",
            policy_version=policy.version,
            created_at=now,
            expires_at=now + timedelta(hours=policy.request_ttl_hours),
        )
        session.add(request)
        session.flush()
        _append_event(
            session,
            request.id,
            "requested",
            requested_by.actor,
            {
                "duty": duty,
                "tier": tier.name,
                "subject_ref": subject_ref,
                "evidence_digest": request.evidence_digest,
                "requester_kind": request.requester_kind,
            },
        )
        db.audit(
            session,
            actor=requested_by.actor,
            action="approval.requested",
            entity_type="approval_request",
            entity_id=request.id,
            duty=duty,
            tier=tier.name,
            subject_ref=subject_ref,
        )
        session.expunge(request)
        return request


def _satisfiable(session: Session, tier: Tier, duty: str, now: datetime) -> bool:
    if tier.admits("human"):
        return True
    return _active_delegation(session, duty, tier.name, None, now) is not None


def approver_purposes(delegation: Delegation) -> list[str]:
    """The credential purposes a delegation is scoped to; empty means any
    agent of its families (TheHub #61158)."""
    raw = (delegation.constraints or {}).get("approver_purposes") or []
    return [str(p) for p in raw] if isinstance(raw, list) else []


def _purpose_refusal(delegation: Delegation, approver: Principal) -> str | None:
    """Why `approver` is not one of the purposes `delegation` names, or `None`.

    A purpose is free text chosen at mint, and an agent may mint a child with
    any purpose it likes. So the purpose counts only on a credential a person
    minted: a root credential (no lineage) that the platform did not start.
    """
    purposes = approver_purposes(delegation)
    if not purposes:
        return None
    purpose = str(approver.provenance.get("purpose") or "")
    if purpose not in purposes:
        return (
            f"delegation {delegation.id} admits only approver_purposes "
            f"{purposes}; this credential's purpose is {purpose or 'unset'!r}."
        )
    if approver.provenance.get("lineage") or approver.provenance.get("platform_started"):
        return (
            f"delegation {delegation.id} trusts the purpose {purpose!r} only on a "
            "credential minted by a person; this one was minted by an agent or the "
            "platform, which may name any purpose it likes."
        )
    return None


def delegation_live(delegation: Delegation, now: datetime) -> bool:
    """Neither revoked, suspended nor expired at `now`."""
    return not (
        delegation.revoked_at or delegation.suspended_at or delegation.expires_at <= now
    )


def delegation_covers(delegation: Delegation, tier: str, family: str | None, now: datetime) -> bool:
    """Whether `delegation` lets an agent of `family` approve `tier` at `now`.

    The one family rule: `_active_delegation` (the reviewer's preflight and
    `decide`) and the delegation notices (TheHub #61547) both read it, so a
    notice can never say a delegation covers a model the 409 refuses. A
    family matches only exactly: a delegation naming `claude-opus-5` does not
    cover a reviewer running `claude-opus-5-5`.
    """
    if not delegation_live(delegation, now):
        return False
    if tier not in (delegation.tiers or []):
        return False
    return family is None or family in (delegation.approver_families or [])


def _active_delegation(
    session: Session,
    duty: str,
    tier: str,
    family: str | None,
    now: datetime,
    approver: Principal | None = None,
    refusals: list[str] | None = None,
) -> Delegation | None:
    """The first live delegation covering `duty`/`tier` for this approver.

    With `approver`, a delegation that names `approver_purposes` matches only
    a person-minted credential of one of those purposes (TheHub #61158); why
    each otherwise-matching delegation refused it goes into `refusals`.
    """
    rows = session.execute(select(Delegation).where(Delegation.duty == duty)).scalars()
    for d in rows:
        if not delegation_covers(d, tier, family, now):
            continue
        if approver is not None:
            refusal = _purpose_refusal(d, approver)
            if refusal is not None:
                if refusals is not None:
                    refusals.append(refusal)
                continue
        return d
    return None


# -- Decisions ---------------------------------------------------------------

#: The chain event `decide` appends when a request reaches its quorum. The
#: request's state can move on from `approved` (`retired_after_approval`);
#: this event stays on its chain.
APPROVED_EVENT = "approved"


@dataclass(frozen=True)
class DecisionOutcome:
    request_id: str
    state: str
    decision_id: str
    same_person: bool
    sampled: bool


def decide(
    db: Any,
    policy: ApprovalPolicy,
    *,
    request_id: str,
    approver: Principal,
    verdict: str,
    rationale: str,
    evidence_digest: str,
    on_approved: Callable[[Session, ApprovalRequest], None] | None = None,
    rng: random.Random | None = None,
) -> DecisionOutcome:
    if verdict not in ("approve", "reject", "needs_info"):
        raise ApprovalError("verdict must be approve, reject or needs_info.")
    problem = rationale_problem(rationale)
    if problem:
        raise ApprovalError(problem)
    now = utcnow()
    # A late decision is refused, and the request is marked expired on its
    # chain in a transaction of its own. Marking it inside the decision's
    # transaction and then raising rolled the mark back: the request stayed
    # `pending` in every inbox, and its chain never said it had ended.
    with db.session() as session:
        late = session.get(ApprovalRequest, request_id)
        expired_at: datetime | None = None
        if late is not None and late.state == "pending" and late.expires_at <= now:
            late.state = "expired"
            _append_event(session, late.id, "expired", "platform", {})
            expired_at = late.expires_at
    if expired_at is not None:
        raise ApprovalError(f"Request {request_id} expired at {expired_at}.")

    with db.session() as session:
        request = session.get(ApprovalRequest, request_id)
        if request is None:
            raise ApprovalError(f"No approval request {request_id}.")
        if request.state != "pending":
            raise ApprovalError(f"Request {request_id} is {request.state}, not pending.")
        if request.expires_at <= now:
            # Unreachable unless the expiry moved between the two sessions.
            raise ApprovalError(f"Request {request_id} expired at {request.expires_at}.")
        if evidence_digest != request.evidence_digest:
            raise ApprovalError(
                "The decision names a different evidence digest from the request's. An "
                "approval is of exactly what was frozen, and this is not it."
            )

        # The one rule no policy can relax, checked first so the refusal names
        # it: an agent never approves its own request, whatever delegations or
        # tiers exist (spec 34 §3.1). The single-operator exception is for one
        # *person*, handled with the other independence rules below.
        if approver.actor == request.requested_by and not approver.is_human:
            raise ApprovalError(
                "Not independent of the requester: distinct_principal: the approver "
                "is the requester."
            )

        duty_policy = policy.duty(request.duty)
        tier = duty_policy.tiers[request.tier]
        approver_class = tier.admits(approver.kind.value)
        if approver_class is None:
            raise ApprovalError(
                f"'{request.duty}' tier '{tier.name}' does not admit a "
                f"{approver.kind.value} approver."
            )

        delegation: Delegation | None = None
        rules = tier.independence
        if approver.is_agent:
            refusals: list[str] = []
            delegation = _active_delegation(
                session,
                request.duty,
                tier.name,
                approver.provenance.get("family"),
                now,
                approver=approver,
                refusals=refusals,
            )
            if delegation is None:
                raise ApprovalError(
                    f"No active delegation lets a {approver.provenance.get('family')} agent "
                    f"approve '{request.duty}' tier '{tier.name}' (spec 34 §5)."
                    + (" " + " ".join(refusals) if refusals else "")
                )
            # A tier may leave out fresh_context so a named credential can
            # approve on its own (TheHub #61158). Only a delegation that names
            # the purpose earns that: one by model family alone would trust
            # every agent of the family, so it keeps fresh_context.
            if not approver_purposes(delegation):
                rules = rules | {Independence.FRESH_CONTEXT}

        same_person = approver.actor == request.requested_by
        allowed_same = (
            policy.single_operator
            and same_person
            and approver.is_human
            and request.requester_kind == ActorKind.HUMAN.value
        )
        violations = independence_violations(
            requester_actor=request.requested_by,
            requester_kind=request.requester_kind,
            requester_provenance=request.requester_provenance or {},
            approver=approver,
            rules=rules,
            single_operator_same_person_allowed=allowed_same,
        )
        if violations:
            raise ApprovalError("Not independent of the requester: " + " ".join(violations))
        check = _AGENT_APPROVAL_CHECKS.get(request.duty)
        if check is not None and approver.is_agent and verdict == "approve":
            refused = check(request, approver)
            if refused:
                raise ApprovalError("Not independent of the builder: " + refused)
        if allowed_same and verdict == "approve":
            ready_at = request.created_at + timedelta(hours=tier.cooling_off_hours)
            if now < ready_at:
                raise ApprovalError(
                    f"Same-person approval under single_operator must wait for the "
                    f"'{tier.name}' cooling-off: not before {ready_at.isoformat()}."
                )

        sampled = bool(
            approver.is_agent
            and delegation is not None
            and (rng or random).random() < float(delegation.sampling or 0)
        )
        decision = ApprovalDecision(
            request_id=request.id,
            approver=approver.actor,
            approver_kind=approver.kind.value,
            approver_provenance=_snapshot(approver),
            verdict=verdict,
            rationale=rationale.strip(),
            evidence_digest=evidence_digest,
            delegation_id=delegation.id if delegation else None,
            same_person=bool(allowed_same),
            sampled=sampled,
            created_at=now,
        )
        session.add(decision)
        session.flush()
        _append_event(
            session,
            request.id,
            f"decision.{verdict}",
            approver.actor,
            {
                "decision_id": decision.id,
                "approver_kind": approver.kind.value,
                "delegation_id": decision.delegation_id,
                "same_person": decision.same_person,
                "evidence_digest": evidence_digest,
            },
        )

        if verdict == "reject":
            request.state = "rejected"
            request.decided_at = now
        elif verdict == "approve":
            approvals = session.execute(
                select(ApprovalDecision).where(
                    ApprovalDecision.request_id == request.id,
                    ApprovalDecision.verdict == "approve",
                )
            ).scalars()
            if len({d.approver for d in approvals}) >= tier.quorum:
                request.state = "approved"
                request.decided_at = now
                _append_event(session, request.id, APPROVED_EVENT, "platform", {})
                handler = on_approved or _ON_APPROVED.get(request.duty)
                if handler is not None:
                    handler(session, request)

        db.audit(
            session,
            actor=approver.actor,
            action=f"approval.{verdict}",
            entity_type="approval_request",
            entity_id=request.id,
            duty=request.duty,
            tier=request.tier,
            same_person=decision.same_person,
            delegation_id=decision.delegation_id,
        )
        return DecisionOutcome(
            request_id=request.id,
            state=request.state,
            decision_id=decision.id,
            same_person=decision.same_person,
            sampled=sampled,
        )


def retired_after_approval() -> ColumnElement[bool]:
    """A clause on `ApprovalRequest`: approved, then retired (TheHub #63129).

    A pull request's approval is retired, `superseded`, once its pull
    request merges, closes or moves to another head, or its base changes
    (`approvals/pull_requests.py`: `_retire`, `_void`). A request retired
    before anyone decided it is `superseded` too, so the state cannot tell
    the two apart. The chain can: `decide` appended `APPROVED_EVENT` to the
    first, and nothing removes an event. A reader asking whether a request
    was approved, not whether its approval is still live, reads
    `state == "approved"` or this.
    """
    return and_(
        ApprovalRequest.state == "superseded",
        exists().where(
            ApprovalEvent.request_id == ApprovalRequest.id,
            ApprovalEvent.event == APPROVED_EVENT,
        ),
    )


# -- Delegations (spec 34 §5) -------------------------------------------------


def delegation_grant_adapter(subject_ref: str, context: dict[str, Any]) -> Subject:
    """The grant itself is the evidence: what would be trusted, for how long."""
    proposal = context.get("proposal") or {}
    required = ("duty", "tiers", "approver_families", "expires_at")
    missing = [k for k in required if not proposal.get(k)]
    if missing:
        raise ApprovalError(f"A delegation proposal needs: {', '.join(missing)}.")
    return Subject(tier="any", evidence={"proposal": proposal})





def propose_delegation(
    db: Any,
    policy: ApprovalPolicy,
    *,
    requested_by: Principal,
    duty: str,
    tiers: list[str],
    approver_families: list[str],
    expires_at: datetime,
    sampling: float | None = None,
    constraints: dict[str, Any] | None = None,
    statement: str = "",
) -> ApprovalRequest:
    duty_policy = policy.duty(duty)
    for t in tiers:
        tier = duty_policy.tiers.get(t)
        if tier is None:
            raise ApprovalError(f"Duty '{duty}' has no tier '{t}'.")
        admits = tier.admits("agent")
        if admits is None or not admits.delegation_required:
            raise ApprovalError(
                f"'{duty}' tier '{t}' does not admit delegated agents; the policy file "
                "says who may approve it, and a delegation cannot widen that."
            )
    if not approver_families:
        raise ApprovalError("Name at least one model family the delegation trusts.")
    constraints = dict(constraints or {})
    if "approver_purposes" in constraints:
        purposes = constraints["approver_purposes"]
        if (
            not isinstance(purposes, list)
            or not purposes
            or not all(isinstance(p, str) and p.strip() for p in purposes)
        ):
            raise ApprovalError(
                "constraints.approver_purposes must be a non-empty list of credential "
                "purposes, e.g. ['security-champion'] (TheHub #61158)."
            )
        constraints["approver_purposes"] = sorted({p.strip() for p in purposes})
    limit = utcnow() + timedelta(days=policy.delegations.max_days)
    if expires_at > limit:
        raise ApprovalError(
            f"A delegation may run at most {policy.delegations.max_days} days; trust that "
            "is never re-granted is trust nobody is checking."
        )
    proposal = {
        "duty": duty,
        "tiers": sorted(tiers),
        "approver_families": sorted(approver_families),
        "expires_at": expires_at.isoformat(),
        "sampling": policy.delegations.default_sampling if sampling is None else sampling,
        "constraints": constraints,
    }
    return create_request(
        db,
        policy,
        duty="delegation_grant",
        subject_ref=f"delegation:{duty}:{','.join(sorted(tiers))}",
        requested_by=requested_by,
        statement=statement,
        context={"proposal": proposal},
    )


def activate_delegation(session: Session, request: ApprovalRequest) -> None:
    """`on_approved` for `delegation_grant`: the approved proposal becomes live."""
    p = request.evidence["proposal"]
    session.add(
        Delegation(
            granted_by=request.requested_by,
            grant_request_id=request.id,
            duty=p["duty"],
            tiers=list(p["tiers"]),
            approver_families=list(p["approver_families"]),
            constraints=dict(p.get("constraints") or {}),
            sampling=float(p.get("sampling", 0.2)),
            expires_at=datetime.fromisoformat(p["expires_at"]),
        )
    )


def revoke_delegation(db: Any, *, delegation_id: str, revoked_by: Principal) -> None:
    if not (revoked_by.is_human and revoked_by.may_write):
        raise ApprovalError("Only a person may revoke a delegation.")
    with db.session() as session:
        d = session.get(Delegation, delegation_id)
        if d is None or d.revoked_at is not None:
            raise ApprovalError(f"No active delegation {delegation_id}.")
        d.revoked_at = utcnow()
        d.revoked_by = revoked_by.actor
        db.audit(
            session,
            actor=revoked_by.actor,
            action="delegation.revoked",
            entity_type="delegation",
            entity_id=delegation_id,
        )


register_adapter("delegation_grant", delegation_grant_adapter)
register_dedicated_route("delegation_grant", "/api/approvals/delegations")
register_on_approved("delegation_grant", activate_delegation)
