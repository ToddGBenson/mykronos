"""Every step and resource check sits where its row in STEP-PLACEMENT.md says (TheHub #63494).

`scripts/step_placement.py` classifies each step and check of the three
pipelines by what it references (the registry, Docker, a host service, the
LAN) and by the rules that hold a step here although it needs none of those
(its consumers, the host side of a remote step, trust, the timed wrapper, the
build gate a check is, a task config it cannot read). It writes
`deploy/concourse/STEP-PLACEMENT.md`.

These tests fail when that table is stale, when a step's or resource's tags
contradict its row (a row that needs nothing from this host and is not tagged
`linux`, or a tagged one that must stay), and when the classifier stops being
able to tell the rules apart. A step's tags are the ones it runs with,
inherited from its `do:`, `in_parallel:` or job when it has none of its own.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "step_placement.py"


def _load_script() -> Any:
    """Import the script by path, as test_pipeline_conformance.py does.

    Registered in sys.modules first: its dataclasses resolve their module.
    """
    spec = importlib.util.spec_from_file_location("step_placement", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["step_placement"] = module
    spec.loader.exec_module(module)
    return module


placement = _load_script()

# The resource checks that run on the `linux` workers: none. A check gates the
# start of every build of a job that gets its resource without `passed:`, and
# a job resolves a pinned resource's new version only once its check has
# recorded it (R9), so every check a job depends on stays here until the web
# node runs on the remote host and has held (review D1).
# Pinned literally, so widening the list is a reviewed change.
MOVED_CHECKS: dict[str, set[str]] = {
    "thehub": set(),
    "mykronos": set(),
    "personal-soc": set(),
}


@pytest.fixture(scope="module")
def rows() -> dict[str, list[Any]]:
    return {p: placement.classify(p) for p in placement.PIPELINES}


def test_the_committed_table_is_current() -> None:
    committed = placement.TABLE.read_text(encoding="utf-8")
    assert placement.generated_part(committed) == placement.render(), (
        "deploy/concourse/STEP-PLACEMENT.md is stale: run python scripts/step_placement.py"
    )


@pytest.mark.parametrize("pipeline", placement.PIPELINES)
def test_every_tag_agrees_with_its_row(pipeline: str, rows: dict[str, list[Any]]) -> None:
    faults = [f for row in rows[pipeline] for f in placement.tag_faults(row)]
    assert faults == [], faults


@pytest.mark.parametrize("pipeline", placement.PIPELINES)
def test_exactly_the_declared_resource_checks_run_on_linux(pipeline: str) -> None:
    doc, _ = placement.load(pipeline)
    tagged = {r["name"] for r in doc.get("resources") or []
              if placement.LINUX in (r.get("tags") or [])}
    assert tagged == MOVED_CHECKS[pipeline]


@pytest.mark.parametrize("pipeline", placement.PIPELINES)
def test_no_resource_type_is_tagged(pipeline: str) -> None:
    """A type's tags come before a step's for the fetch of its image (atc
    FetchImagePlan): a tagged type would send that fetch, for every check and
    step of the type, to the remote workers."""
    doc, _ = placement.load(pipeline)
    assert [t["name"] for t in doc.get("resource_types") or [] if t.get("tags")] == []


def test_personal_soc_keeps_its_tags() -> None:
    """Paused by the operator: classified, not moved."""
    doc, _ = placement.load("personal-soc")
    remote = [row.step for row in placement.classify("personal-soc")
              if set(row.tags) & placement.REMOTE_TAGS]
    remote += [r["name"] for r in doc.get("resources") or [] if r.get("tags")]
    assert remote == []


def _every_step(node: Any) -> int:
    """An independent count: every dict under a job that is a step."""
    if isinstance(node, list):
        return sum(_every_step(n) for n in node)
    if not isinstance(node, dict):
        return 0
    found = int(any(k in node for k in ("task", "get", "put", "set_pipeline", "load_var")))
    nested = ("plan", "do", "in_parallel", "aggregate", "try", "steps", *placement.HOOKS)
    return found + sum(_every_step(node[k]) for k in nested if k in node)


@pytest.mark.parametrize("pipeline", placement.PIPELINES)
def test_the_table_has_a_row_for_every_step_and_check(
    pipeline: str, rows: dict[str, list[Any]]
) -> None:
    doc, _ = placement.load(pipeline)
    steps = sum(_every_step(job) for job in doc["jobs"])
    checks = len(doc.get("resources") or []) + len(doc.get("resource_types") or [])
    assert steps > 50
    assert len(rows[pipeline]) == steps + checks


def test_the_summary_adds_up(rows: dict[str, list[Any]]) -> None:
    """Review N1: the `linux` column counted the linux-3 rows too."""
    for line in placement._summary(rows)[2:]:
        cells = [c.strip() for c in line.strip("|").split("|")]
        assert int(cells[1]) == sum(int(c) for c in cells[2:]), line


def test_the_table_states_every_rule() -> None:
    text = placement.TABLE.read_text(encoding="utf-8")
    for rule in placement.RULES:
        assert f"**{rule}**" in text, rule
    assert "deferred: pipeline paused by the operator" in text


# ── the classifier can fail ───────────────────────────────────────────────

# No `registry`: like the real vars files, it leaves that value to Vault
# (TheHub #63537), and STORE_HOST_VARS says which rule the name carries.
SYNTHETIC_VARS = {
    "hub-url": "http://192.168.65.254:8000",
    "box": "10.0.0.5",
    "branch": "main",
}

SYNTHETIC: dict[str, Any] = {
    "resource_types": [{"name": "registry-image", "type": "registry-image",
                        "source": {"repository": "concourse/registry-image-resource"}}],
    "resources": [
        {"name": "private", "type": "git",
         "source": {"uri": "git@github.com:o/r.git", "private_key": "((deploy-key))"}},
        {"name": "public", "type": "git", "source": {"uri": "https://github.com/o/p.git"}},
        {"name": "img", "type": "registry-image", "source": {"repository": "python"}},
        {"name": "tools", "type": "registry-image", "source": {"repository": "node"}},
        {"name": "local", "type": "registry-image",
         "source": {"repository": "((registry))/x/y"}},
        {"name": "tick", "type": "time", "source": {"interval": "1h"}},
        {"name": "store", "type": "s3", "source": {"endpoint": "((hub-url))"}},
        # Pinned and got: no build waits for its check, but `j` resolves a new
        # pin only once the check has recorded it, so the check stays (D1).
        {"name": "pinned", "type": "registry-image", "source": {"repository": "alpine"},
         "version": {"digest": "sha256:0"}},
        # Got only with `passed:`: no build waits for its check either.
        {"name": "built", "type": "registry-image", "source": {"repository": "o/built"}},
    ],
    "jobs": [{
        "name": "j",
        "plan": [
            {"get": "pinned"},
            {"get": "tick", "trigger": True},
            {"get": "private"},
            {"get": "img"},
            {"get": "public"},
            {"get": "local"},
            {"task": "registry", "image": "local", "config": {"run": {"path": "true"}}},
            {"task": "hub", "image": "img", "params": {"URL": "((hub-url))"}},
            {"task": "lan", "image": "img",
             "config": {"run": {"path": "sh", "args": ["-c", "curl ((box))"]}}},
            {"task": "docker", "image": "img", "params": {"DOCKER_HOST": "tcp://x"}},
            {"task": "vault", "image": "img", "params": {"X": "((a-secret))"}},
            {"task": "history", "image": "img", "config": {"inputs": [{"name": "private"}]}},
            {"task": "copy", "image": "img",
             "config": {"inputs": [{"name": "private"}], "outputs": [{"name": "copied"}],
                        "run": {"path": "sh", "args": ["-c", "cp -a private/.git copied/"]}}},
            {"task": "export", "image": "img",
             "config": {"inputs": [{"name": "private"}], "outputs": [{"name": "tree"}],
                        "run": {"path": "sh", "args": [
                            "-c", "tar -C private --exclude=./.git -cf - . | tar -C tree -x"]}}},
            {"task": "reads-copy", "image": "img", "config": {"inputs": [{"name": "copied"}]}},
            {"task": "bare", "image": "img", "config": {"inputs": [{"name": "public"}]}},
            {"task": "push", "image": "img",
             "config": {"run": {"path": "sh", "args": ["-c", "/kaniko/executor -d r/x"]}}},
            {"do": [{"task": "remote", "tags": ["linux"], "image": "img",
                     "config": {"inputs": [{"name": "tree"}], "outputs": [{"name": "ran"}]}}],
             "timeout": "10m",
             "on_failure": {"task": "fallback", "image": "img",
                            "config": {"inputs": [{"name": "public"}]}}},
            {"task": "verdict", "image": "img", "config": {"inputs": [{"name": "ran"}]}},
            {"do": [{"get": "tools", "tags": ["linux"]},
                    {"task": "remote-tools", "tags": ["linux"], "image": "tools"}],
             "timeout": "10m"},
            {"put": "store", "inputs": ["public"]},
            {"set_pipeline": "self", "file": "public/p.yml"},
            # B2: a host step that takes `linux` from its `do:` or `in_parallel:`.
            {"do": [{"task": "host-in-do", "image": "img", "params": {"URL": "((hub-url))"}}],
             "tags": ["linux"], "timeout": "10m"},
            {"in_parallel": [{"task": "host-in-parallel", "image": "img",
                              "params": {"URL": "((hub-url))"}}],
             "tags": ["linux"]},
            # B3: a full copy that never names .git still carries the history.
            {"task": "copy-all", "image": "img",
             "config": {"inputs": [{"name": "private"}], "outputs": [{"name": "copied-all"}],
                        "run": {"path": "sh", "args": ["-c", "cp -a private/. copied-all/"]}}},
            {"do": [{"task": "reads-copy-all", "tags": ["linux"], "image": "img",
                     "config": {"inputs": [{"name": "copied-all"}]}}],
             "timeout": "10m"},
            # N3: a config the classifier does not read is held here.
            {"do": [{"task": "from-file", "tags": ["linux"], "file": "public/task.yml"}],
             "timeout": "10m"},
            {"put": "built", "inputs": ["public"]},
        ],
    }, {
        # B2: a host step that takes `linux` from its job.
        "name": "tagged-job",
        "tags": ["linux"],
        "plan": [
            {"get": "built", "passed": ["j"]},
            {"task": "host-in-job", "params": {"URL": "((hub-url))"},
             "config": {"image_resource": {"type": "registry-image",
                                           "source": {"repository": "python"}},
                        "inputs": [{"name": "built"}]}},
        ],
    }],
}


@pytest.fixture()
def synthetic(tmp_path: Path) -> dict[str, Any]:
    (tmp_path / "pipelines").mkdir()
    (tmp_path / "vars").mkdir()
    (tmp_path / "pipelines" / "synthetic.yml").write_text(yaml.safe_dump(SYNTHETIC))
    (tmp_path / "vars" / "synthetic.yml").write_text(yaml.safe_dump(SYNTHETIC_VARS))
    return {r.step: r for r in placement.classify("synthetic", tmp_path)}


def test_the_classifier_tells_the_rules_apart(synthetic: dict[str, Any]) -> None:
    want = {
        "check: registry-image": "R5",  # checks and steps of the type run here
        "check: private": "R7",
        "check: public": "R9",  # a build of `j` waits for it
        "check: img": "R9",
        "check: pinned": "R9",  # a new pin resolves only once its check records it
        "check: built": "linux",  # got only with passed:
        "check: local": "R1",
        "check: tick": "R9",
        "check: store": "R3",
        "get: tick": "R5",  # nothing reads it
        "get: private": "R7",
        "get: img": "R5",  # read here
        "get: local": "R1",
        "task: registry": "R1",
        "task: hub": "R3",
        "task: lan": "R4",
        "task: docker": "R2",
        "task: vault": "R7",
        "task: history": "R7",
        "task: reads-copy": "R7",  # a copy that kept .git is still history
        "task: bare": "R8",
        "task: push": "R1",
        "task: remote": "linux",  # reads `tree`, which export made without .git
        "task: fallback": "R6",
        "task: verdict": "R6",
        "get: tools": "linux",  # read only by a remote task, inside the wrapper
        "task: remote-tools": "linux",
        "put: store": "R3",
        "set_pipeline: self": "web node",
        "task: host-in-do": "R3",
        "task: host-in-parallel": "R3",
        "task: host-in-job": "R3",
        "task: copy-all": "R7",
        "task: reads-copy-all": "R7",  # copied-all keeps private's .git
        "task: from-file": "R10",
    }
    got = {
        step: (row.placement if row.placement != placement.HOST_PLACE else row.rules[0])
        for step, row in synthetic.items() if step in want
    }
    assert got == want


def test_a_var_vault_holds_keeps_the_rule_its_value_gave_it() -> None:
    """TheHub #63537: the values of `registry` and `minio-endpoint` left the vars
    files, and no row moved. A step that names one is held here as it was when
    the classifier could read the value, and never falls to R7 (a Vault var)."""
    values = {"registry": "192.168.65.254:5000", "minio-endpoint": "http://192.168.65.254:9000"}
    assert set(placement.STORE_HOST_VARS) == set(values)
    assert placement.host_vars({}) == placement.host_vars(values)
    for pipeline in placement.PIPELINES:
        doc, committed = placement.load(pipeline)
        assert not set(values) & set(committed), pipeline
        for item in doc["resources"]:
            assert placement.resource_evidence(item, committed) == placement.resource_evidence(
                item, {**committed, **values}
            ), (pipeline, item["name"])


@pytest.mark.parametrize("step", ["task: host-in-do", "task: host-in-parallel",
                                  "task: host-in-job"])
def test_an_inherited_tag_on_a_host_step_is_a_fault(
    step: str, synthetic: dict[str, Any]
) -> None:
    """Review B2: Concourse 8.3.4 gives a step with no tags of its own those of
    its `do:`, `in_parallel:` or job (atc/builds/planner.go effectiveTags)."""
    row = synthetic[step]
    assert row.tags == ("linux",)
    assert placement.tag_faults(row), row


def test_a_copy_that_keeps_the_history_is_a_fault(synthetic: dict[str, Any]) -> None:
    """Review B3: `cp -a private/. copied-all/` never names .git; the tagged
    task that reads its output would put the history on a remote worker."""
    row = synthetic["task: reads-copy-all"]
    assert row.rules == ("R7",)
    assert placement.tag_faults(row), row


def test_a_task_config_from_a_file_is_held_here(synthetic: dict[str, Any]) -> None:
    """Review N3: the classifier does not read `file:`, so it cannot clear it."""
    assert placement.tag_faults(synthetic["task: from-file"])


def test_a_pinned_check_a_job_gets_is_held_here(synthetic: dict[str, Any]) -> None:
    """Review D1 (2026-12-21): a `version:` pin exempts its resource from the
    wait at build start, but a job resolves a new pin only once the check has
    recorded it (atc/scheduler/algorithm/pinned_resolver.go). Tagged, a pin
    changed while no `linux` worker runs would stop every job that gets it,
    with nothing reported."""
    row = synthetic["check: pinned"]
    assert row.rules == ("R9",), row
    assert placement.tag_faults(type(row)(**{**row.__dict__, "tags": ("linux",)}))


def _task(doc: dict[str, Any], job_name: str, label: str) -> dict[str, Any]:
    job = next(j for j in doc["jobs"] if j["name"] == job_name)
    step: dict[str, Any] = next(s.step for s in placement.walk_job(job) if s.label == label)
    return step


def test_every_history_free_exemption_is_the_script_a_reviewer_read() -> None:
    """Delta review N3: an exemption names the script it was read for, so an
    edit to the task lapses it. Re-read the task, then pin the digest shown."""
    for (pipeline, job, label), (digest, _) in placement.HISTORY_FREE_OUTPUTS.items():
        doc, _ = placement.load(pipeline)
        now = placement.script_digest(_task(doc, job, label))
        assert now == digest, f"{pipeline} {job} {label} changed: re-read it, then pin {now}"


def test_an_edited_exempt_task_loses_its_exemption(tmp_path: Path) -> None:
    """Delta review N3: give `plan` a copy of the repository and its `refresh`
    holds the history again, so the remote `build` that reads it is a fault."""
    doc, values = placement.load("thehub")
    run = _task(doc, "image-refresh", "task: plan")["config"]["run"]
    run["args"] = [*run["args"][:-1], run["args"][-1] + "cp -a source/. refresh/\n"]
    (tmp_path / "pipelines").mkdir()
    (tmp_path / "vars").mkdir()
    (tmp_path / "pipelines" / "thehub.yml").write_text(yaml.safe_dump(doc))
    (tmp_path / "vars" / "thehub.yml").write_text(yaml.safe_dump(values))
    build = next(r for r in placement.classify("thehub", tmp_path)
                 if r.job == "image-refresh" and r.step == "task: build")
    assert build.rules == ("R7",), build
    assert placement.tag_faults(build)


def test_tags_are_inherited_as_concourse_does() -> None:
    """Own tags first, then the nearest `do:` / `in_parallel:` with tags, then
    the job's. A hook inherits what its step inherited, not the step's own;
    `try:` passes tags through; the web node's steps take none."""
    job = {"name": "x", "tags": ["job"], "plan": [
        {"task": "a"},
        {"do": [{"task": "b"}, {"task": "c", "tags": ["own"]}], "tags": ["do"],
         "on_failure": {"task": "d"}},
        {"in_parallel": {"steps": [{"get": "e"}]}, "tags": ["par"]},
        {"try": {"put": "f"}},
        {"set_pipeline": "self", "file": "p/p.yml"},
    ], "ensure": {"task": "g"}}
    got = {s.label: s.tags for s in placement.walk_job(job)}
    assert got == {
        "task: a": ("job",), "task: b": ("do",), "task: c": ("own",), "task: d": ("job",),
        "get: e": ("par",), "put: f": ("job",), "set_pipeline: self": (), "task: g": ("job",),
    }


def test_a_contradicting_tag_is_a_fault(synthetic: dict[str, Any]) -> None:
    """`get: tools` is tagged; drop the tag and it is a fault. `task: bare`
    stays (R8); tag it and it is a fault."""
    tools, bare = synthetic["get: tools"], synthetic["task: bare"]
    assert placement.tag_faults(tools) == []
    assert placement.tag_faults(bare) == []
    assert placement.tag_faults(type(tools)(**{**tools.__dict__, "tags": ()}))
    assert placement.tag_faults(type(bare)(**{**bare.__dict__, "tags": ("linux",)}))
    assert placement.tag_faults(type(bare)(**{**bare.__dict__, "tags": ("small",)}))
