"""TheHub #62487: `api-inventory` checks a backend of its own, never the demo
or production.

The job read the demo instance through ``((thehub-demo-url))`` and ran behind
``deploy-demo``. The demo has been off since the 11-18 decision, so the job
never started, and its last builds were red against a backend that was gone.
It now runs behind ``build``, in the commit's own image (``fetch-image``, as
``container-tiers`` does), and TheHub's ``scripts/ci/api-inventory-ephemeral.sh``
starts that commit's backend on loopback inside the task and checks the
committed inventory against it.

``dast-prod`` reads ``docs/api/inventory.json`` from its own ``source`` to
seed its crawl, with its own ``TARGET_URL``. It never read this job's target,
so it is unaffected; the last test here pins that.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

PIPELINE = Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "thehub.yml"

#: What the job must never be pointed at: the demo and production ports and
#: the variables that name a deployed TheHub.
FORBIDDEN = (
    re.compile(r":8002\b"),
    re.compile(r":8000\b"),
    re.compile(r"\(\(thehub-(demo|prod|public)[a-z-]*url\)\)"),
)


def _jobs() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return {job["name"]: job for job in doc["jobs"]}


def _steps(plan: Any) -> Iterator[dict[str, Any]]:
    if isinstance(plan, list):
        for step in plan:
            yield from _steps(step)
    elif isinstance(plan, dict):
        yield plan
        for key in ("do", "in_parallel", "try", "steps"):
            if key in plan:
                inner = plan[key]
                yield from _steps(inner.get("steps") if isinstance(inner, dict) else inner)


def _job() -> dict[str, Any]:
    jobs = _jobs()
    assert "api-inventory" in jobs, "the api-inventory job is gone"
    return jobs["api-inventory"]


def _check_task() -> dict[str, Any]:
    tasks = [s for s in _steps(_job()["plan"]) if s.get("task") == "check-inventory"]
    assert len(tasks) == 1, "expected exactly one check-inventory task"
    return tasks[0]


def test_the_job_names_no_demo_or_production_target() -> None:
    text = yaml.safe_dump(_job()["plan"])
    for pattern in FORBIDDEN:
        assert not pattern.search(text), f"api-inventory's plan names {pattern.pattern}"
    for step in _steps(_job()["plan"]):
        assert "TARGET_URL" not in (step.get("params") or {}), (
            f"{step.get('task') or step.get('get')}: a TARGET_URL param would point "
            "the check at someone else's backend"
        )


def test_the_job_runs_behind_build_not_behind_the_demo_deploy() -> None:
    gets = [s for s in _steps(_job()["plan"]) if s.get("get") == "source"]
    assert len(gets) == 1
    assert gets[0].get("passed") == ["build"], gets[0].get("passed")
    assert gets[0].get("trigger") is True


def test_the_check_runs_in_the_commits_own_image() -> None:
    steps = list(_steps(_job()["plan"]))
    fetch = [s for s in steps if s.get("task") == "fetch-image"]
    assert len(fetch) == 1, "the job no longer fetches the commit's image"
    assert fetch[0]["params"]["TAG"] == "((.:sha))"
    assert fetch[0]["params"]["REPOSITORY"] == "((registry))/thehub"
    assert any(s.get("load_var") == "sha" for s in steps), "no load_var sha for the image tag"
    assert _check_task().get("image") == "thehub-image"


def test_the_check_starts_its_own_backend_through_thehubs_script() -> None:
    script = _check_task()["config"]["run"]["args"][-1]
    assert "scripts/ci/api-inventory-ephemeral.sh" in script
    assert "api_inventory.py --url" not in script, "the task still calls the checker against a URL"


def test_the_check_still_reports_to_mykronos_as_qa() -> None:
    script = _check_task()["config"]["run"]["args"][-1]
    assert "--capability qa --tool junit" in script
    assert "mykronos.junit_stage" in script


def test_dast_prod_seeds_from_its_own_source_and_target() -> None:
    job = _jobs()["dast-prod"]
    text = yaml.safe_dump(job["plan"])
    assert "source/docs/api/inventory.json" in text
    assert "((thehub-prod-url))" in text
