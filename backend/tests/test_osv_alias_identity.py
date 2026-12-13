"""A dependency finding keeps its decision when osv-scanner re-leads its alias
group (TheHub #63215).

osv-scanner names each SARIF rule after one id of an alias group -- a CVE, a
GHSA, a PYSEC id that all describe one vulnerability -- and the rule id is
part of a dependency finding's identity (`fingerprint.compute_finding_id`).
Which member leads is the scanner's choice, and 2.7 changed it. On the first
scan after the bump, the same vulnerability in the same package arrives under
another id: a new finding, `open`, first seen by that commit, while the old
one waits to close by absence with the false-positive mark or the acceptance
a person recorded against it.

Identity is not changed (that would re-key every osv-scanner finding once).
The adapter records the group; ingestion links the new id to the one live
finding the group names for the same package, exactly as D-139 links a
re-keyed code finding, and the decision lands with it.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from mykronos.adapters import atlas_osv
from mykronos.adapters.base import ScanContext
from mykronos.db.models import AuditLogEntry
from mykronos.fingerprint import (
    IDENTITY_KEY,
    alias_ids_of,
    alias_predecessor_ids,
    compute_finding_id,
)
from mykronos.lake import Catalog
from mykronos.lake.carry_forward import INHERITED_ACTION
from tests.conftest import (
    ADMIN_TOKEN,
    REPO,
    dependency_finding,
    issue_token,
    post_findings,
    post_scan,
)

OSV_223 = Path(__file__).parent / "data" / "osv-scanner-2.2.3-requirements.sarif"

CAPABILITY = "atlas"
PACKAGE = "urllib3"
#: One vulnerability, three names. 2.5 led the group with the CVE; 2.7 leads
#: it with the GHSA.
GROUP = ["CVE-2025-66471", "GHSA-2xpw-w6gg-jr37", "PYSEC-2026-1994"]
OLD_LEAD = "CVE-2025-66471"
NEW_LEAD = "GHSA-2xpw-w6gg-jr37"

SCAN_OLD = "cccccccc-0000-0000-0000-000000000001"
SCAN_OLD_AGAIN = "cccccccc-0000-0000-0000-000000000002"
SCAN_NEW = "cccccccc-0000-0000-0000-000000000003"


def _raw(rule_id: str, group: list[str] | None = GROUP) -> dict[str, Any]:
    raw: dict[str, Any] = {"ruleId": rule_id}
    if group is not None:
        raw[IDENTITY_KEY] = {"rule": "v3-snippet", "aliases": list(group)}
    return raw


def _id(rule_id: str, package: str = PACKAGE, image: str | None = None) -> str:
    return compute_finding_id(
        repo_full_name=REPO,
        capability=CAPABILITY,
        rule_id=rule_id,
        package_name=package,
        image=image,
    )[0]


def _linked(rule_id: str, package: str = PACKAGE, image: str | None = None) -> set[str]:
    raw = _raw(rule_id)
    if image:
        raw["image"] = image
    return {_id(rule_id, package, image)} | set(
        alias_predecessor_ids(
            repo_full_name=REPO,
            capability=CAPABILITY,
            rule_id=rule_id,
            package_name=package,
            image=image,
            raw_finding_json=raw,
        )
    )


# ---------------------------------------------------------------------------
# The link: pure functions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lead", GROUP)
def test_one_alias_group_names_one_set_of_identities_whichever_member_leads(lead: str) -> None:
    """The AC's property. Whichever id the scanner leads the group with, the
    finding and the ids it links to are the same set, so the finding under
    the old lead is always among the new one's predecessors."""
    assert _linked(lead) == {_id(member) for member in GROUP}
    assert _id(OLD_LEAD) in _linked(NEW_LEAD)


def test_the_order_the_aliases_were_recorded_in_does_not_matter() -> None:
    reordered = _raw(NEW_LEAD, list(reversed(GROUP)))
    assert alias_ids_of(reordered) == tuple(GROUP)


def test_another_package_is_never_linked() -> None:
    assert _linked(NEW_LEAD, package="requests").isdisjoint(_linked(NEW_LEAD))


def test_a_container_finding_links_only_within_its_image() -> None:
    in_one = _linked(NEW_LEAD, image="registry.local:5000/thehub:abc")
    assert _id(OLD_LEAD, image="registry.local:5000/thehub:def") in in_one
    assert _id(OLD_LEAD, image="postgres:16") not in in_one
    assert _id(OLD_LEAD) not in in_one


@pytest.mark.parametrize(
    ("raw", "package"),
    [
        ({"ruleId": NEW_LEAD}, PACKAGE),  # no aliases recorded
        (_raw(NEW_LEAD, [NEW_LEAD]), PACKAGE),  # a group of one
        (_raw(NEW_LEAD), None),  # not a dependency finding
        ("not a dict", PACKAGE),
    ],
)
def test_nothing_is_linked_without_a_group_and_a_package(raw: Any, package: str | None) -> None:
    assert (
        alias_predecessor_ids(
            repo_full_name=REPO,
            capability=CAPABILITY,
            rule_id=NEW_LEAD,
            package_name=package,
            image=None,
            raw_finding_json=raw,
        )
        == []
    )


# ---------------------------------------------------------------------------
# The adapter records the group
# ---------------------------------------------------------------------------


def _ctx() -> ScanContext:
    return ScanContext(
        repo_full_name=REPO,
        capability=CAPABILITY,
        tool_name="osv-scanner",
        tool_version="2.2.3",
        commit_sha="abc",
        branch="main",
    )


def test_the_osv_adapter_records_each_rules_alias_group() -> None:
    raw_output = OSV_223.read_bytes()
    rules = {
        r["id"]: r for r in json.loads(raw_output)["runs"][0]["tool"]["driver"]["rules"]
    }
    out = atlas_osv.normalize(raw_output, _ctx())
    grouped = [f for f in out.findings if f.package_name and f.rule_id in rules]
    assert grouped, "the fixture should carry dependency findings"
    for finding in grouped:
        rule = rules[finding.rule_id]
        expected = sorted({rule["id"], *rule.get("deprecatedIds", [])})
        if len(expected) < 2:
            assert alias_ids_of(finding.raw_finding_json) == ()
            continue
        assert list(alias_ids_of(finding.raw_finding_json)) == expected
        # The identity rule it already declared is kept beside the group.
        assert finding.raw_finding_json[IDENTITY_KEY].get("rule") == "v3-snippet"


def test_a_reordered_osv_output_links_back_to_the_old_lead() -> None:
    """The same advisory, led by another member of its group: the finding the
    old output produced is one of the new finding's predecessors."""
    document = json.loads(OSV_223.read_bytes())
    driver = document["runs"][0]["tool"]["driver"]
    rule = next(r for r in driver["rules"] if len(set(r.get("deprecatedIds") or [])) >= 2)
    old_lead = rule["id"]
    new_lead = sorted(set(rule["deprecatedIds"]) - {old_lead})[0]

    before = atlas_osv.normalize(json.dumps(document).encode(), _ctx())
    old = next(f for f in before.findings if f.rule_id == old_lead)

    rule["id"] = rule["name"] = new_lead
    for result in document["runs"][0]["results"]:
        if result.get("ruleId") == old_lead:
            result["ruleId"] = new_lead
    after = atlas_osv.normalize(json.dumps(document).encode(), _ctx())
    new = next(f for f in after.findings if f.rule_id == new_lead)

    assert new.package_name == old.package_name
    old_id = compute_finding_id(
        repo_full_name=REPO,
        capability=CAPABILITY,
        rule_id=old.rule_id,
        package_name=old.package_name,
    )[0]
    assert old_id in alias_predecessor_ids(
        repo_full_name=REPO,
        capability=CAPABILITY,
        rule_id=new.rule_id,
        package_name=new.package_name,
        image=None,
        raw_finding_json=new.raw_finding_json,
    )


# ---------------------------------------------------------------------------
# Ingestion carries the decision
# ---------------------------------------------------------------------------


@pytest.fixture
def atlas(client: TestClient) -> dict[str, str]:
    return {"Authorization": f"Bearer {issue_token(client, REPO, CAPABILITY)}"}


def _scan(client: TestClient, auth: dict[str, str], scan_run_id: str, minute: int) -> None:
    started = datetime(2026, 12, 10, 18, minute, tzinfo=UTC).replace(tzinfo=None)
    for completed in (None, started.isoformat()):
        body: dict[str, Any] = {
            "scan_run_id": scan_run_id,
            "capability": CAPABILITY,
            "commit_sha": f"{minute:08d}",
            "branch": "develop",
            "tool_name": "osv-scanner",
            "started_at": started.isoformat(),
            "scan_status": "success",
            "pr_number": None,
            "triggered_by": "push",
        }
        if completed:
            body["completed_at"] = completed
        response = post_scan(client, auth, **body)
        assert response.status_code == 200, response.text


def _upload(
    client: TestClient,
    auth: dict[str, str],
    scan_run_id: str,
    minute: int,
    findings: list[dict[str, Any]],
    run_compaction: Callable[[], Any],
) -> None:
    _scan(client, auth, scan_run_id, minute)
    response = post_findings(client, auth, findings, scan_run_id=scan_run_id, capability=CAPABILITY)
    assert response.status_code == 200, response.text
    run_compaction()


def _dep(rule_id: str, package: str = PACKAGE, group: list[str] | None = GROUP) -> dict[str, Any]:
    return dependency_finding(
        rule_id=rule_id,
        title=f"{package} streaming API decompression",
        severity="medium",
        package_name=package,
        package_version="1.26.20",
        raw_finding_json=_raw(rule_id, group),
    )


def _dispose(client: TestClient, finding_id: str) -> None:
    response = client.patch(
        f"/api/dashboard/findings/{finding_id}/status",
        json={"status": "false_positive", "reason": "the streaming API is never called"},
        headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
    )
    assert response.status_code == 200, response.text


def _row(catalog: Catalog, finding_id: str) -> tuple[Any, ...] | None:
    rows = catalog.query(
        "SELECT status, first_seen_scan_run_id FROM findings WHERE finding_id = ?",
        [finding_id],
    )
    return tuple(rows[0]) if rows else None


def _before_the_bump(
    client: TestClient,
    auth: dict[str, str],
    run_compaction: Callable[[], Any],
    findings: list[dict[str, Any]],
    dispose: list[str],
) -> None:
    """Two scans on the old lead, with the decisions recorded between them."""
    _upload(client, auth, SCAN_OLD, 0, findings, run_compaction)
    for finding_id in dispose:
        _dispose(client, finding_id)
    run_compaction()
    _upload(client, auth, SCAN_OLD_AGAIN, 10, findings, run_compaction)


def test_a_false_positive_survives_the_scanner_re_leading_its_alias_group(
    client: TestClient,
    atlas: dict[str, str],
    catalog: Catalog,
    run_compaction: Callable[[], Any],
) -> None:
    _before_the_bump(client, atlas, run_compaction, [_dep(OLD_LEAD)], [_id(OLD_LEAD)])
    assert _row(catalog, _id(OLD_LEAD)) == ("false_positive", SCAN_OLD)

    _upload(client, atlas, SCAN_NEW, 30, [_dep(NEW_LEAD)], run_compaction)

    assert _row(catalog, _id(NEW_LEAD)) == ("false_positive", SCAN_OLD)


def test_an_open_finding_is_not_introduced_by_the_scan_that_re_led_it(
    client: TestClient,
    atlas: dict[str, str],
    catalog: Catalog,
    run_compaction: Callable[[], Any],
) -> None:
    """Nothing was decided, but the first sighting still moves: a gate asking
    what this commit introduced must not count a renamed advisory."""
    _before_the_bump(client, atlas, run_compaction, [_dep(OLD_LEAD)], [])

    _upload(client, atlas, SCAN_NEW, 30, [_dep(NEW_LEAD)], run_compaction)

    assert _row(catalog, _id(NEW_LEAD)) == ("open", SCAN_OLD)


def test_each_carried_decision_is_audited_naming_both_ids(
    client: TestClient,
    atlas: dict[str, str],
    catalog: Catalog,
    run_compaction: Callable[[], Any],
) -> None:
    _before_the_bump(client, atlas, run_compaction, [_dep(OLD_LEAD)], [_id(OLD_LEAD)])
    _upload(client, atlas, SCAN_NEW, 30, [_dep(NEW_LEAD)], run_compaction)

    with client.app.state.db.session() as session:  # type: ignore[attr-defined]
        entries = list(
            session.scalars(
                select(AuditLogEntry).where(AuditLogEntry.action == INHERITED_ACTION)
            )
        )
    assert len(entries) == 1
    detail = entries[0].detail
    assert entries[0].entity_id == _id(NEW_LEAD)
    assert detail["predecessor_finding_id"] == _id(OLD_LEAD)
    assert detail["disposition"] == "false_positive"
    assert detail["link"] == "alias"


def test_another_package_with_the_same_advisory_opens_as_new(
    client: TestClient,
    atlas: dict[str, str],
    catalog: Catalog,
    run_compaction: Callable[[], Any],
) -> None:
    _before_the_bump(client, atlas, run_compaction, [_dep(OLD_LEAD)], [_id(OLD_LEAD)])

    _upload(
        client,
        atlas,
        SCAN_NEW,
        30,
        [_dep(NEW_LEAD), _dep(NEW_LEAD, package="urllib3-secure-extra")],
        run_compaction,
    )

    assert _row(catalog, _id(NEW_LEAD, package="urllib3-secure-extra")) == ("open", SCAN_NEW)


def test_a_finding_with_no_recorded_group_opens_as_new(
    client: TestClient,
    atlas: dict[str, str],
    catalog: Catalog,
    run_compaction: Callable[[], Any],
) -> None:
    """An upload from an uploader that predates the group: nothing to link on,
    and nothing is guessed."""
    _before_the_bump(client, atlas, run_compaction, [_dep(OLD_LEAD)], [_id(OLD_LEAD)])

    _upload(client, atlas, SCAN_NEW, 30, [_dep(NEW_LEAD, group=None)], run_compaction)

    assert _row(catalog, _id(NEW_LEAD)) == ("open", SCAN_NEW)


def test_two_live_findings_the_group_now_joins_are_refused(
    client: TestClient,
    atlas: dict[str, str],
    catalog: Catalog,
    run_compaction: Callable[[], Any],
) -> None:
    """The old scanner reported two members of the group separately and both
    were decided. Which decision the joined finding takes is a person's call."""
    third = "PYSEC-2026-1994"
    _before_the_bump(
        client,
        atlas,
        run_compaction,
        [_dep(OLD_LEAD, group=[OLD_LEAD]), _dep(third, group=[third])],
        [_id(OLD_LEAD), _id(third)],
    )

    _upload(client, atlas, SCAN_NEW, 30, [_dep(NEW_LEAD)], run_compaction)

    assert _row(catalog, _id(NEW_LEAD)) == ("open", SCAN_NEW)


def test_a_predecessor_still_reported_hands_nothing_on(
    client: TestClient,
    atlas: dict[str, str],
    catalog: Catalog,
    run_compaction: Callable[[], Any],
) -> None:
    """If the old id is still reported it went nowhere: the new one is not it."""
    _before_the_bump(client, atlas, run_compaction, [_dep(OLD_LEAD)], [_id(OLD_LEAD)])

    _upload(client, atlas, SCAN_NEW, 30, [_dep(OLD_LEAD), _dep(NEW_LEAD)], run_compaction)

    assert _row(catalog, _id(NEW_LEAD)) == ("open", SCAN_NEW)
    assert _row(catalog, _id(OLD_LEAD)) == ("false_positive", SCAN_OLD)
