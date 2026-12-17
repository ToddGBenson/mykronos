"""ci-tools follow-ups from the #1249 Fable review (TheHub #62700).

1. The image records the mykronos ref it was built from, and thehub's
   derive-estate-images (which imports mykronos.estate_images from the image)
   refuses an image built from another ref. Before this, a ref bump that
   edited the three text values (vars, compose recipe, Dockerfile ARG)
   without a rebuild passed test_ci_tools_image's drift test while the image
   still carried the old code.
2. A Hub report in a hook is pinned INSIDE `try:` structurally. The outcome
   simulation in test_ci_tools_image cannot see it for on_failure: a failing
   report there leaves a failed build failed, which is what the plan said.
3. A job fetches no image it does not use.
6. The Dockerfile's checkov skip reasons say what is true, and the
   bootstrap build-and-push is in the repository.

(Item 2's widened install regex is in test_ci_tools_image.py; item 5 is in
test_thehub_superseded.py.)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import job_hook

ROOT = Path(__file__).resolve().parents[2]
PIPELINES = ROOT / "deploy" / "concourse" / "pipelines"
DOCKERFILE = ROOT / "deploy" / "images" / "ci-tools" / "Dockerfile"
RUNBOOK = ROOT / "deploy" / "images" / "ci-tools" / "README.md"
REF_FILE = "/usr/local/share/ci-tools/mykronos-ref"
HOOKS = ("on_success", "on_failure", "on_error", "on_abort", "ensure")


def _doc(name: str) -> dict[str, Any]:
    return yaml.safe_load((PIPELINES / f"{name}.yml").read_text(encoding="utf-8"))


def _job(pipeline: str, name: str) -> dict[str, Any]:
    return next(j for j in _doc(pipeline)["jobs"] if j["name"] == name)


def _steps(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, list):
        for item in node:
            yield from _steps(item)
    elif isinstance(node, dict):
        if any(k in node for k in ("task", "get", "put", "load_var")):
            yield node
        for key in ("do", "try", "in_parallel", "aggregate", "steps", *HOOKS):
            if key in node:
                yield from _steps(node[key])


# -- 1: the image says which mykronos ref it carries ---------------------------
def _derive() -> dict[str, Any]:
    plan = _job("thehub", "containers")["plan"]
    return next(s for s in _steps(plan) if s.get("task") == "derive-estate-images")


def test_the_image_records_the_ref_it_was_built_from() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert re.search(r'"\$\{MYKRONOS_REF\}"\s*>\s*' + re.escape(REF_FILE), text), (
        "the Dockerfile writes ${MYKRONOS_REF} to " + REF_FILE)


def test_derive_estate_images_is_told_the_pipelines_ref() -> None:
    assert _derive()["params"]["MYKRONOS_REF"] == "((mykronos-ref))"


def _run_derive(tmp_path: Path, recorded: str | None,
                want: str = "v19") -> subprocess.CompletedProcess:
    if not shutil.which("bash"):
        pytest.skip("bash is required")
    ref = tmp_path / "mykronos-ref"
    if recorded is not None:
        ref.write_text(recorded + "\n", encoding="utf-8")
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "python").write_text('#!/bin/sh\necho "estate-images ran"\n', encoding="utf-8")
    (stub / "python").chmod(0o755)
    env = {"PATH": f"{stub}{os.pathsep}/usr/bin:/bin", "REGISTRY": "registry.invalid",
           "MYKRONOS_REF": want, "CI_TOOLS_REF_FILE": str(ref)}
    script = _derive()["config"]["run"]["args"][-1]
    return subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True,
                          text=True, timeout=30)


def test_an_image_from_the_pipelines_ref_derives(tmp_path: Path) -> None:
    r = _run_derive(tmp_path, "v19")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "estate-images ran" in r.stdout


@pytest.mark.parametrize("recorded", ["v18", "", None])
def test_an_image_from_another_ref_is_refused(tmp_path: Path, recorded: str | None) -> None:
    """v18 baked in while the pipeline names v19; or an image older than the
    record (no file): the estate reader it would run is not the pipeline's."""
    r = _run_derive(tmp_path, recorded)
    assert r.returncode != 0
    assert "estate-images ran" not in r.stdout
    assert "v19" in r.stdout + r.stderr and "rebuild" in (r.stdout + r.stderr).lower()


# -- 2: Hub reports in hooks sit inside try:, structurally ---------------------
def _reports_outside_try(node: Any, inside: bool = False) -> list[str]:
    out: list[str] = []
    if isinstance(node, list):
        for item in node:
            out += _reports_outside_try(item, inside)
    elif isinstance(node, dict):
        if node.get("task") == "report-to-hub" and not inside:
            out.append("report-to-hub")
        for key in ("do", "in_parallel", "aggregate", "steps"):
            if key in node:
                out += _reports_outside_try(node[key], inside)
        if "try" in node:
            out += _reports_outside_try(node["try"], True)
    return out


# Item 4 (measured on the PC, 2026-12-07 01:57Z, last 30 builds per job, cap
# 300 s): api-inventory's reports reached the cap in 4 of 55 (p95 301 s, max
# 448 s), so a report timeout turned the lane red; it joins pr-gates and
# post-merge. unit, build and containers stayed under it (p95 46/34/221 s, max
# 58/51/238 s): left as they are, with the rule rolled out as a follow-up.
@pytest.mark.parametrize("job", ["pr-gates", "post-merge", "api-inventory"])
@pytest.mark.parametrize("hook", ["on_success", "on_failure", "on_error", "on_abort"])
def test_every_hub_report_in_a_hook_is_inside_try(job: str, hook: str) -> None:
    j = _job("thehub", job)
    hooked = job_hook(j, hook)
    assert hooked, f"{job} has no {hook}"
    assert _reports_outside_try(hooked) == [], f"{job}.{hook}"


def test_the_structural_check_sees_a_report_that_left_its_try() -> None:
    """The mutation the outcome simulation misses: on_failure's report out of try."""
    hook = {"do": [{"task": "report-check-run"}, {"task": "report-to-hub"}]}
    assert _reports_outside_try(hook) == ["report-to-hub"]
    assert _reports_outside_try({"do": [{"try": {"task": "report-to-hub"}}]}) == []


# -- 3: no job fetches an image it does not use --------------------------------
def _unused_image_gets(pipeline: str) -> list[str]:
    doc = _doc(pipeline)
    images = {r["name"] for r in doc.get("resources", []) if r.get("type") == "registry-image"}
    unused = []
    for job in doc["jobs"]:
        text = json.dumps(job)
        for step in _steps([job["plan"], *(job.get(h) for h in HOOKS if job.get(h))]):
            name = step.get("get")
            if not name or step.get("resource", name) not in images:
                continue
            rest = text.replace(f'"get": "{name}"', "", 1)
            if not re.search(rf'"(?:image|fallback|name|[\w-]+)": "{re.escape(name)}"', rest):
                unused.append(f"{job['name']}: get {name}")
    return unused


@pytest.mark.parametrize("pipeline", ["thehub", "mykronos"])
def test_no_job_fetches_an_image_it_does_not_use(pipeline: str) -> None:
    assert _unused_image_gets(pipeline) == []


# -- 6: the Dockerfile's reasons are true, and the bootstrap is in the repo ----
def test_the_root_skip_reason_claims_no_write_to_etc() -> None:
    """No hook on the tools image writes /etc any more (the apt config line
    went with the run-time installs, #1249)."""
    line = next(ln for ln in DOCKERFILE.read_text(encoding="utf-8").splitlines()
                if "CKV_DOCKER_3" in ln)
    assert "/etc" not in line, line


def test_the_bootstrap_build_and_push_is_a_runbook_in_the_repo() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    for needle in ("docker build", "--build-arg MYKRONOS_REF=", "--build-arg BASE_IMAGE=",
                   "docker push", "RepoDigests", "deploy/images/ci-tools"):
        assert needle in text, needle
