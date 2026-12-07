"""The agent-purpose allow-list loads, and refuses what D-187 §1.3 refuses (TheHub #63020, PR a).

`agent-purpose-policy-v1.yaml` names every purpose an agent credential may
carry, each with its route scope (D-187 §1.2). This is PR a: the file, its
loader and the governance listing. It changes no behaviour: mint, request
time and the deploy check come in later pull requests. At startup the file
is loaded and checked against the routes the app serves, and any error stops
startup, because an agent's authority is never read from a file that does
not parse.

Each §1.3 rule has a refusing case. The collision cases are the ones the ADR
names, including the two (`verip-hier`, `verip_hier`) that only collide if
the digraphs are read AFTER non-letters are dropped, and a trailing newline
that only a full match (`\\Z`, never `$`) refuses.
"""
from __future__ import annotations

import copy
import dataclasses
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from mykronos import gate
from mykronos.config import Settings
from tests.test_verifier_purpose import READ_ROUTES, SERVED

try:
    from mykronos import agent_purposes as AP
except ImportError:  # red on main: the module does not exist yet
    AP = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "agent-purpose-policy-v1.yaml"
SERVED_KEYS = frozenset(f"{m} {p}" for m, p in SERVED)


@pytest.fixture(autouse=True)
def _the_module_exists() -> None:
    assert AP is not None, "mykronos.agent_purposes does not exist"


def _real() -> dict[str, Any]:
    return yaml.safe_load(POLICY.read_text(encoding="utf-8"))


def _load(doc: dict[str, Any], tmp_path: Path) -> AP.PurposePolicy:
    path = tmp_path / "agent-purpose-policy-v1.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return AP.load_purpose_policy(path, served=SERVED_KEYS)


def _refused(doc: dict[str, Any], tmp_path: Path, words: str) -> None:
    with pytest.raises(AP.PurposePolicyError) as err:
        _load(doc, tmp_path)
    assert words in str(err.value), str(err.value)


def _viewer(**over: Any) -> dict[str, Any]:
    return {"role": "viewer", "reads": "all", "writes": [], "alone_at_gate": False,
            "minted_by": ["human"], "may_mint": [], "owner": "test", **over}


# -- the real file -----------------------------------------------------------------
def test_the_real_file_loads_against_the_served_routes() -> None:
    policy = AP.load_purpose_policy(POLICY, served=SERVED_KEYS)
    assert policy.version == "agent-purposes-v1.0"
    assert set(policy.purposes) == {
        "author", "security-champion", "delivery", "verifier", "hubops-reviewer", "secrets",
        "ux", "ci-triage", "docs", "triage", "platform-reviewer"}


def test_every_listed_route_is_served() -> None:
    policy = AP.load_purpose_policy(POLICY)
    for group, routes in policy.route_groups.items():
        assert set(routes) <= SERVED_KEYS, (group, set(routes) - SERVED_KEYS)


def test_the_proposed_list_has_no_collision() -> None:
    """§1.3: no pair of the eleven names collides by any of the three tests."""
    policy = AP.load_purpose_policy(POLICY)
    assert {n: AP.skeleton(n) for n in policy.purposes} == {
        "author": "author", "security-champion": "securitychampion",
        "platform-reviewer": "piatformreviewer", "delivery": "deiivery",
        "verifier": "verifier", "hubops-reviewer": "hubopsreviewer", "secrets": "secrets",
        "ux": "ux", "ci-triage": "citriage", "docs": "docs", "triage": "triage"}


def test_the_policy_is_frozen() -> None:
    policy = AP.load_purpose_policy(POLICY)
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.purposes["author"].role = "viewer"  # type: ignore[misc]


# -- §1.7: the file and the code cannot drift apart before Part 2 -------------------
def test_alone_at_gate_is_the_gates_agent_read_purposes() -> None:
    policy = AP.load_purpose_policy(POLICY)
    alone = {n for n, p in policy.purposes.items() if p.alone_at_gate}
    assert alone == set(gate.AGENT_READ_PURPOSES)


def test_agent_read_is_the_pinned_verifier_read_routes() -> None:
    policy = AP.load_purpose_policy(POLICY)
    assert set(policy.route_groups["agent-read"]) == set(READ_ROUTES)


# -- rule 1: a known version, known keys, every field present ----------------------
def test_rule_1_an_unknown_version_is_refused(tmp_path: Path) -> None:
    doc = _real()
    doc["version"] = "agent-purposes-v2.0"
    _refused(doc, tmp_path, "version")


@pytest.mark.parametrize("where", ["top", "purpose"])
def test_rule_1_an_unknown_key_is_refused(tmp_path: Path, where: str) -> None:
    doc = _real()
    (doc if where == "top" else doc["purposes"]["author"])["colour"] = "blue"
    _refused(doc, tmp_path, "colour")


@pytest.mark.parametrize("field", ["role", "reads", "writes", "alone_at_gate", "minted_by",
                                   "may_mint", "owner"])
def test_rule_1_a_missing_field_is_refused_never_defaulted(tmp_path: Path, field: str) -> None:
    doc = _real()
    del doc["purposes"]["delivery"][field]
    _refused(doc, tmp_path, field)


# -- rule 2: a full match of [a-z][a-z0-9-]{1,31} -----------------------------------
@pytest.mark.parametrize("name", ["Author", "a", "9lives", "auth or", "auth_or", "a" * 33,
                                  "author\n", "author\r"])
def test_rule_2_a_name_outside_the_pattern_is_refused(tmp_path: Path, name: str) -> None:
    doc = _real()
    doc["purposes"][name] = _viewer()
    _refused(doc, tmp_path, "name")


def test_rule_2_is_a_full_match_so_a_trailing_newline_fails() -> None:
    """`$` matches before a final newline; `\\Z` does not (§1.3 rule 2, §2.2)."""
    assert AP.valid_name("author")
    assert not AP.valid_name("author\n")


# -- rule 3: no two names are confusable ---------------------------------------------
SKELETON_VERIFIER = ["v3rifier", "verlfier", "veriphier", "verip-hier", "verip_hier",
                     "Verifier", "verifier-2", "veri-fier", "ｖｅｒｉｆｉｅｒ", "vеrіfiеr"]


@pytest.mark.parametrize("name", SKELETON_VERIFIER)
def test_rule_3_these_read_as_verifier(name: str) -> None:
    assert AP.skeleton(name) == "verifier", name


def test_rule_3_the_digraphs_are_read_after_the_drop() -> None:
    """Read before non-letters are dropped, `verip-hier` would stay `veriphier`:
    two edits from `verifier`, so no collision."""
    assert AP.skeleton("verip-hier") == AP.skeleton("verip_hier") == "verifier"
    assert AP.skeleton("rn") == "m" and AP.skeleton("vv") == "w"


@pytest.mark.parametrize("name", [*SKELETON_VERIFIER, "verifiers", "verifer"])
def test_rule_3_each_collides_with_verifier(name: str) -> None:
    assert AP.collision(name, "viewer", "verifier", "viewer")


def test_rule_3_a_writer_containing_a_viewer_collides() -> None:
    assert AP.collision("verifier-agent", "agent", "verifier", "viewer")
    assert not AP.collision("verifier-agent", "viewer", "verifier", "viewer"), (
        "containment is an agent-over-viewer rule")


def test_rule_3_short_names_need_equal_skeletons() -> None:
    assert not AP.collision("docs", "viewer", "dogs", "viewer"), "one edit, but under six letters"
    assert not AP.collision("verification-bot", "viewer", "verifier", "viewer")


@pytest.mark.parametrize("name,role", [("v3rifier", "viewer"), ("verlfier", "viewer"),
                                       ("veriphier", "viewer"), ("verip-hier", "viewer"),
                                       ("verifiers", "viewer"), ("verifer", "viewer"),
                                       ("verifier-agent", "agent")])
def test_rule_3_the_file_refuses_a_colliding_name(tmp_path: Path, name: str, role: str) -> None:
    doc = _real()
    doc["purposes"][name] = _viewer(role=role)
    _refused(doc, tmp_path, "collides")


# -- rule 4: every entry is served, writes are mutating, reads are GETs -------------
def test_rule_4_an_unserved_route_is_refused(tmp_path: Path) -> None:
    doc = _real()
    doc["route_groups"]["review-requests"].append("POST /api/no/such/route")
    _refused(doc, tmp_path, "not served")


def test_rule_4_a_writes_group_holds_only_mutating_methods(tmp_path: Path) -> None:
    doc = _real()
    doc["route_groups"]["review-requests"].append("GET /api/approvals")
    _refused(doc, tmp_path, "writes")


def test_rule_4_a_reads_group_holds_only_gets(tmp_path: Path) -> None:
    doc = _real()
    doc["route_groups"]["agent-read"].append("POST /api/approvals/pull-requests")
    _refused(doc, tmp_path, "reads")


def test_rule_4_an_unknown_group_is_refused(tmp_path: Path) -> None:
    doc = _real()
    doc["purposes"]["author"]["writes"] = ["review-requests", "no-such-group"]
    _refused(doc, tmp_path, "no-such-group")


# -- rule 5: a viewer writes nothing; a platform purpose has no other minter --------
def test_rule_5_a_viewer_with_writes_is_refused(tmp_path: Path) -> None:
    doc = _real()
    doc["purposes"]["delivery"]["writes"] = ["review-requests"]
    _refused(doc, tmp_path, "viewer")


def test_rule_5_platform_minted_by_has_no_other_minter(tmp_path: Path) -> None:
    doc = _real()
    doc["purposes"]["platform-reviewer"]["minted_by"] = ["platform", "human"]
    _refused(doc, tmp_path, "platform")


# -- rule 6: minting cannot escalate ------------------------------------------------
def test_rule_6_a_child_with_wider_writes_is_refused(tmp_path: Path) -> None:
    doc = _real()
    doc["purposes"]["author"]["may_mint"] = ["author", "security-champion"]
    doc["purposes"]["security-champion"]["minted_by"] = ["human", "agent"]
    _refused(doc, tmp_path, "may_mint")


def test_rule_6_a_child_with_wider_reads_is_refused(tmp_path: Path) -> None:
    doc = _real()
    doc["purposes"]["verifier"]["role"] = "agent"
    doc["purposes"]["verifier"]["may_mint"] = ["docs"]   # reads all, wider than [agent-read]
    doc["purposes"]["docs"]["minted_by"] = ["human", "agent"]
    _refused(doc, tmp_path, "may_mint")


def test_rule_6_a_child_whose_minted_by_lacks_agent_is_refused(tmp_path: Path) -> None:
    """D-187 §1.7: a `may_mint` entry whose `minted_by` lacks `agent` fails rule 6."""
    doc = _real()
    doc["purposes"]["author"]["may_mint"] = ["author", "docs"]   # docs: minted_by [human]
    _refused(doc, tmp_path, "may_mint")


def test_rule_6_a_child_that_is_not_listed_is_refused(tmp_path: Path) -> None:
    doc = _real()
    doc["purposes"]["author"]["may_mint"] = ["helper"]
    _refused(doc, tmp_path, "helper")


# -- rule 7 (a test, not startup): writes name no person-only route -----------------
def test_rule_7_no_writes_group_names_a_person_only_route() -> None:
    import tempfile

    from mykronos.main import create_app

    unused = Path(tempfile.gettempdir()) / "mykronos-agent-purposes-route-table"
    app = create_app(Settings(datalake_dir=unused / "datalake",
                              database_url=f"sqlite:///{(unused / 'mykronos.db').as_posix()}",
                              run_compaction_in_background=False, run_jobs_in_background=False))
    policy = AP.load_purpose_policy(POLICY)
    human_only = AP.person_only_routes(app)
    written = {r for p in policy.purposes.values() for g in p.writes
               for r in policy.route_groups[g]}
    assert human_only, "the person-only routes were found"
    assert written.isdisjoint(human_only), written & human_only


# -- the row helpers PR b/d use (pure; no database here) ---------------------------
@pytest.mark.parametrize("row,kind", [
    ({"platform_started": True, "lineage": ["x"]}, "platform"),
    ({"platform_started": False, "lineage": ["root"]}, "agent"),
    ({"platform_started": False, "lineage": []}, "human"),
    (SimpleNamespace(platform_started=None, lineage=None), "human"),
])
def test_minter_kind_reads_the_row_as_the_gate_does(row: Any, kind: str) -> None:
    assert AP.minter_kind(row) == kind


def test_off_list_is_an_unlisted_purpose_or_a_minter_outside_minted_by() -> None:
    policy = AP.load_purpose_policy(POLICY)
    assert not AP.is_off_list("author", "agent", policy)
    assert AP.is_off_list("security-champion", "agent", policy), "an agent-minted champion"
    assert AP.is_off_list("helper", "human", policy)
    assert AP.is_off_list("", "human", policy)
    assert AP.is_off_list("platform-reviewer", "human", policy)


def test_a_near_miss_is_a_viewer_lookalike_and_never_containment() -> None:
    policy = AP.load_purpose_policy(POLICY)
    for name in ("v3rifier", "verlfier", "veriphier", "verifiers", "deiivery"):
        assert AP.near_miss(name, policy), name
    for name in ("verifier", "auto-triage", "triage-helper", "secrets-scan",
                 "ci-triage-watch", "verification-bot", "author"):
        assert not AP.near_miss(name, policy), name


# -- a1: it ships, and is governed -----------------------------------------------------
def test_the_setting_defaults_to_the_repo_file() -> None:
    assert Settings().agent_purpose_policy_path == POLICY


def test_the_image_carries_it_and_points_the_setting_at_it() -> None:
    dockerfile = (ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    block = re.search(r"COPY --chown=mykronos:mykronos oracle-policy-v1\.yaml(?:[^\n]*\\\n)*[^\n]*",
                      dockerfile)
    assert block and "agent-purpose-policy-v1.yaml" in block.group(0), "copied beside the others"
    assert "MYKRONOS_AGENT_PURPOSE_POLICY_PATH=/app/agent-purpose-policy-v1.yaml" in dockerfile


def test_the_file_and_the_module_are_governance() -> None:
    governance = yaml.safe_load((ROOT / "approval-policy-v1.yaml").read_text(encoding="utf-8"))
    classes = next(iter(_find(governance, "change_classes")))
    assert "*-policy-v1.yaml" in classes["governance"]
    for path in ("backend/mykronos/agent_purposes.py", "backend/mykronos/gate.py"):
        assert path in classes["governance"], path


def _find(node: Any, key: str):  # noqa: ANN202 - a small walker
    if isinstance(node, dict):
        if key in node:
            yield node[key]
        for value in node.values():
            yield from _find(value, key)
    elif isinstance(node, list):
        for value in node:
            yield from _find(value, key)


# -- startup: any error stops it -----------------------------------------------------
def test_a_broken_file_stops_startup(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from mykronos.main import create_app

    bad = tmp_path / "agent-purpose-policy-v1.yaml"
    doc = copy.deepcopy(_real())
    doc["version"] = "nope"
    bad.write_text(yaml.safe_dump(doc), encoding="utf-8")
    AP.cached_purpose_policy.cache_clear()
    app = create_app(Settings(datalake_dir=tmp_path / "lake",
                              database_url=f"sqlite:///{(tmp_path / 'db.sqlite').as_posix()}",
                              run_compaction_in_background=False, run_jobs_in_background=False,
                              agent_purpose_policy_path=bad))
    with pytest.raises(AP.PurposePolicyError):
        with TestClient(app):
            pass
