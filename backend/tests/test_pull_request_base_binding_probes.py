"""The #1289 reviewer's behaviour probes of the base-void retry (TheHub #62714).

p1, p1b, p2 and p8 are guards, green on the code #1289 merged. p4, p6 and
p7 each documented a gap there: the retry never stops (AC8), and a void
whose post never ran leaves the check green (AC9).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select

from mykronos.approvals import pull_requests
from mykronos.db.models import ApprovalRequest, ApprovalStamp
from mykronos.github.client import GitHubError
from mykronos.schemas import utcnow
from tests.conftest import REPO
from tests.test_pull_request_base_binding import (  # noqa: F401
    DOCS,
    DOCS_AND_POLICY,
    MAIN,
    MAIN_BASE,
    MOVED_BASE,
    NEXT_TIP,
    SHA,
    SIDE,
    SIDE_BASE,
    TIP,
    _approved,
    _audit,
    _diff,
    _events,
    _open,
    _publish_due,
    _requests_at_head,
    _state,
    required,
)
from tests.test_pull_request_review import _checks, _decide, _poll


def _fails(monkeypatch, owner: Any, name: str, exc: Exception, times: int) -> list[int]:
    real = getattr(owner, name)
    calls: list[int] = []

    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) <= times:
            raise exc
        return await real(*args, **kwargs)

    monkeypatch.setattr(owner, name, wrapped)
    return calls


def _stamps(client, request_id: str) -> list[tuple[str, str | None]]:
    with client.app.state.db.session() as session:
        return [
            (s, e)
            for s, e in session.execute(
                select(ApprovalStamp.state, ApprovalStamp.error)
                .where(ApprovalStamp.request_id == request_id)
                .order_by(ApprovalStamp.created_at)
            ).all()
        ]


def test_p1_newer_approval_is_not_painted_red(client, admin_auth, github, monkeypatch):
    """Void unheard (propose fails, post fails); next pass opens N; N approved;
    the job's retry must not post the old failure over N's success."""
    old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
    _open(github, MAIN)
    _diff(github, MAIN, DOCS, MAIN_BASE)
    _fails(monkeypatch, pull_requests, "propose", GitHubError("pulls -> 502", status=502), 1)
    _fails(monkeypatch, github, "create_check_run", GitHubError("cr -> 502", status=502), 1)
    now = utcnow()
    assert _poll(client, now) == []
    assert _state(client, old["id"]) == "superseded"
    assert _stamps(client, old["id"])[-1][0] == "superseded" and _stamps(client, old["id"])[-1][1]
    assert _checks(github)[-1]["conclusion"] == "success"  # stale green, unheard
    opened = _poll(client, now + timedelta(minutes=1))
    assert len(opened) == 1
    assert _checks(github)[-1]["conclusion"] is None
    with client.app.state.db.session() as session:
        row = session.get(ApprovalRequest, opened[0])
        body = {"id": row.id, "evidence_digest": row.evidence_digest}
        assert row.requested_by == pull_requests.AUTO_REQUESTER.actor
        assert row.state == "pending"
    r = _decide(client, admin_auth, body)
    assert r.json()["state"] == "approved", r.text
    assert _checks(github)[-1]["conclusion"] == "success"
    n = len(_checks(github))
    _publish_due(client)
    _publish_due(client)
    assert len(_checks(github)) == n, [c["conclusion"] for c in _checks(github)]
    assert _checks(github)[-1]["conclusion"] == "success"


def test_p1b_new_request_is_pending_not_inheriting(client, admin_auth, github, monkeypatch):
    """The no-grace request is a fresh pending one with no decisions."""
    old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
    _open(github, MAIN)
    _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
    _fails(monkeypatch, pull_requests, "propose", GitHubError("pulls -> 502", status=502), 1)
    now = utcnow()
    _poll(client, now)
    opened = _poll(client, now + timedelta(minutes=1))
    assert len(opened) == 1 and opened[0] != old["id"]
    from mykronos.db.models import ApprovalDecision
    with client.app.state.db.session() as session:
        row = session.get(ApprovalRequest, opened[0])
        assert (row.state, row.tier, row.requested_by) == (
            "pending", "governance", pull_requests.AUTO_REQUESTER.actor)
        assert row.evidence["base_branch"] == MAIN and row.evidence["merge_base_sha"] == MAIN_BASE
        assert session.execute(
            select(ApprovalDecision).where(ApprovalDecision.request_id == row.id)
        ).first() is None
    assert _checks(github)[-1]["conclusion"] is None


def test_p2_head_moved_superseded_is_never_reposted(client, admin_auth, github, monkeypatch):
    """A pending request superseded because the head moved, with an errored
    stamp recorded as superseded, is not re-posted."""
    from tests.test_pull_request_review import _agent, _request
    _open(github, MAIN)
    _diff(github, MAIN, DOCS, MAIN_BASE)
    body = _request(client, _agent(client, admin_auth)).json()
    with client.app.state.db.session() as session:
        row = session.get(ApprovalRequest, body["id"])
        row.state = "superseded"
        pull_requests._append_event(session, row.id, "superseded", "x", {"head_sha": "b" * 40})
        session.add(ApprovalStamp(request_id=row.id, target=f"github_check:{REPO}@{SHA}",
                                  state="superseded", conclusion="failure", error="boom",
                                  created_at=utcnow()))
    n = len(_checks(github))
    _publish_due(client)
    assert len(_checks(github)) == n


def test_p4_permanent_post_failure_never_stops(client, admin_auth, github, monkeypatch):
    """The retry's own errored stamp renews the selection window."""
    old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
    _open(github, MAIN, draft=True)
    _diff(github, MAIN, DOCS, MAIN_BASE)
    _poll(client, utcnow())  # void, failure heard
    assert _checks(github)[-1]["conclusion"] == "failure"
    # make that stamp errored instead, as if unheard
    with client.app.state.db.session() as session:
        s = session.execute(select(ApprovalStamp).where(
            ApprovalStamp.request_id == old["id"]).order_by(ApprovalStamp.created_at.desc())
        ).scalars().first()
        s.error = "GitHubError: 404"
    calls = _fails(
        monkeypatch, github, "create_check_run", GitHubError("cr -> 404", status=404), 10**6
    )
    real = utcnow
    offset = [timedelta(0)]
    monkeypatch.setattr(pull_requests, "utcnow", lambda: real() + offset[0])
    for day in range(1, 61):  # one pass a day for 60 days; window is 168h+24h = 8 days
        offset[0] = timedelta(days=day)
        _publish_due(client)
    print("P4 attempts over 60 days:", len(calls), "stamps:", len(_stamps(client, old["id"])))
    assert len(calls) < 10, f"{len(calls)} attempts, {len(_stamps(client, old['id']))} stamp rows"


def test_p6_void_with_no_stamp_is_not_retried(client, admin_auth, github, monkeypatch):
    """merge_base_unknown void; _post dies once (crash / unexpected error) so no
    errored stamp exists. Is the stale success corrected inside the hour?"""
    github.repos[REPO].branch_heads = {MAIN: TIP}
    old = _approved(client, admin_auth, github, MAIN, MAIN_BASE)
    github.repos[REPO].branch_heads = {MAIN: NEXT_TIP}
    _diff(github, MAIN, DOCS, "")
    _fails(monkeypatch, pull_requests, "_post", RuntimeError("process died"), 1)
    now = utcnow()
    assert _poll(client, now) == []
    assert _state(client, old["id"]) == "superseded"
    for m in (2, 4, 30, 58):
        assert _poll(client, now + timedelta(minutes=m)) == []
        _publish_due(client)
    print("P6 check after 58 min:", _checks(github)[-1]["conclusion"])
    assert _checks(github)[-1]["conclusion"] != "success", "stale green for the whole hour"


def test_p7_draft_void_with_no_stamp(client, admin_auth, github, monkeypatch):
    old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
    _open(github, MAIN, draft=True)
    _diff(github, MAIN, DOCS_AND_POLICY, MAIN_BASE)
    _fails(monkeypatch, pull_requests, "_post", RuntimeError("process died"), 1)
    now = utcnow()
    assert _poll(client, now) == []
    assert _state(client, old["id"]) == "superseded"
    for m in (2, 4, 30, 600):
        assert _poll(client, now + timedelta(minutes=m)) == []
        _publish_due(client)
    print("P7 draft check after 10 h:", _checks(github)[-1]["conclusion"])
    assert _checks(github)[-1]["conclusion"] != "success", "stale green on the draft indefinitely"


def test_p8_a_rejection_after_a_void_is_not_reopened_at_once(
    client, admin_auth, github, monkeypatch
):
    """Void, no-grace request N, N rejected: the next pass must not open
    another at once (the voided request is no longer the newest at the head)."""
    old = _approved(client, admin_auth, github, SIDE, SIDE_BASE)
    _open(github, MAIN)
    _diff(github, MAIN, DOCS, MAIN_BASE)
    now = utcnow()
    opened = _poll(client, now)  # rebind voids and opens N at once
    assert len(opened) == 1 and _state(client, old["id"]) == "superseded"
    with client.app.state.db.session() as session:
        row = session.get(ApprovalRequest, opened[0])
        body = {"id": row.id, "evidence_digest": row.evidence_digest}
    r = _decide(client, admin_auth, body, verdict="reject")
    assert r.json()["state"] == "rejected", r.text
    assert _poll(client, now + timedelta(minutes=2)) == []
    assert len(_requests_at_head(client)) == 2
    assert _checks(github)[-1]["conclusion"] == "failure"
