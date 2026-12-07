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
so it is unaffected; a test here pins that.

After Fable's review of TheHub #803, the task that runs the backend
(``check-inventory``) holds no Mykronos credential, says it is disposable
(``API_INVENTORY_DISPOSABLE=1``, which the script requires), and runs under
memory-guard with a budget. ``container_limits.memory`` is refused on these
workers (test_thehub_task_limits.py), so memory-guard is the repo's way.
An outage (75), a refusal (2) or a memory kill (137) leaves ``infra/reason``,
so the hooks report errored, not failed. A separate ``report-inventory`` task
uploads the verdict, and only it gets ``MYKRONOS_TOKEN``.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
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


def _task(name: str) -> dict[str, Any]:
    tasks = [s for s in _steps(_job()["plan"]) if s.get("task") == name]
    assert len(tasks) == 1, f"expected exactly one {name} task"
    return tasks[0]


def _task_names() -> list[str]:
    return [s["task"] for s in _steps(_job()["plan"]) if "task" in s]


def test_the_check_still_reports_to_mykronos_as_qa() -> None:
    script = _task("report-inventory")["config"]["run"]["args"][-1]
    assert "--capability qa --tool junit" in script
    assert "mykronos.junit_stage" in script


# ---------------------------------------------------------------- Fable on #803


def test_the_task_that_runs_the_backend_holds_no_mykronos_credential() -> None:
    task = _check_task()
    params = task.get("params") or {}
    assert not [k for k in params if "TOKEN" in k or k.startswith("MYKRONOS")], sorted(params)
    assert "MYKRONOS_TOKEN" not in task["config"]["run"]["args"][-1]


def test_the_upload_is_its_own_task_after_the_check_and_alone_has_the_token() -> None:
    names = _task_names()
    assert names.index("report-inventory") > names.index("check-inventory")
    report = _task("report-inventory")
    assert "MYKRONOS_TOKEN" in (report.get("params") or {})
    assert "api-inventory-ephemeral.sh" not in report["config"]["run"]["args"][-1]
    inputs = {i["name"] for i in report["config"]["inputs"]}
    assert "checked" in inputs, "the report does not read the check's result"
    # Only a task before any verdict may declare `infra` (install_uploader's
    # rule): an upload failing after a red check must not launder it.
    assert "infra" not in {o["name"] for o in report["config"].get("outputs") or []}


def test_the_backend_task_says_it_is_disposable() -> None:
    assert (_check_task().get("params") or {}).get("API_INVENTORY_DISPOSABLE") == "1"


def test_the_backend_runs_under_memory_guard_with_a_budget() -> None:
    task = _check_task()
    params = task.get("params") or {}
    assert "memory-guard" in (params.get("MEMORY_GUARD") or ""), "no memory-guard program"
    assert int(params.get("MEMORY_BUDGET_MB") or 0) > 0
    assert "memory" not in (task.get("container_limits") or {})
    script = task["config"]["run"]["args"][-1]
    guarded = r'python -c "\$MEMORY_GUARD" bash scripts/ci/api-inventory-ephemeral\.sh'
    assert re.search(guarded, script), "the backend does not run under memory-guard"


def test_the_check_publishes_infra_for_the_hooks() -> None:
    outputs = {o["name"] for o in _check_task()["config"].get("outputs") or []}
    assert {"infra", "checked"} <= outputs


def test_every_report_still_says_demo() -> None:
    job = _job()
    for hook in ("on_success", "on_failure", "on_error", "on_abort"):
        step = job[hook]["do"][0]
        step = step.get("try", step)   # TheHub #62700: the reports sit inside try:
        params = step["params"]
        assert params["TARGET_ENV"] == "demo", hook


def _run_check(tmp_path: Path, script_rc: int | None) -> tuple[int, Path]:
    """Run check-inventory's own bash against a fake TheHub tree whose
    ephemeral script exits `script_rc` (None: the commit predates it)."""
    work = tmp_path / "task"
    src = work / "source"
    (src / "scripts" / "ci").mkdir(parents=True)
    for out in ("infra", "checked"):
        (work / out).mkdir()
    (work / "commit").mkdir()
    (work / "commit" / "sha").write_text("a" * 40 + "\n")
    if script_rc is not None:
        (src / "scripts" / "ci" / "api-inventory-ephemeral.sh").write_text(
            f"echo fake ephemeral; exit {script_rc}\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "python").symlink_to(sys.executable)
    task = _check_task()
    env = {
        "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
        "MEMORY_GUARD": task["params"]["MEMORY_GUARD"],
        "MEMORY_BUDGET_MB": str(task["params"]["MEMORY_BUDGET_MB"]),
        "API_INVENTORY_DISPOSABLE": "1",
    }
    proc = subprocess.run(["bash", "-c", task["config"]["run"]["args"][-1]], cwd=work,
                          env=env, capture_output=True, text=True, timeout=60, check=False)
    return proc.returncode, work


@pytest.mark.skipif(sys.platform == "win32", reason="runs the task's bash")
@pytest.mark.parametrize("rc", [0, 1])
def test_a_verdict_passes_to_the_report_and_leaves_no_infra(tmp_path: Path, rc: int) -> None:
    code, work = _run_check(tmp_path, rc)
    assert code == 0, "the check task must hand a verdict on, not end the job"
    assert (work / "checked" / "rc").read_text().strip() == str(rc)
    assert "fake ephemeral" in (work / "checked" / "inventory.txt").read_text()
    assert not (work / "infra" / "reason").exists(), "a real verdict became an outage"


@pytest.mark.skipif(sys.platform == "win32", reason="runs the task's bash")
@pytest.mark.parametrize("rc", [75, 2, 137])
def test_no_verdict_is_infra_so_the_hooks_say_errored(tmp_path: Path, rc: int) -> None:
    code, work = _run_check(tmp_path, rc)
    assert code == rc
    assert (work / "infra" / "reason").read_text().strip()
    assert (work / "infra" / "exit_code").read_text().strip() == str(rc)


@pytest.mark.skipif(sys.platform == "win32", reason="runs the task's bash")
def test_a_commit_that_predates_the_script_is_no_verdict(tmp_path: Path) -> None:
    code, work = _run_check(tmp_path, None)
    assert code == 2
    assert "predates" in (work / "infra" / "reason").read_text()


def test_dast_prod_seeds_from_its_own_source_and_target() -> None:
    job = _jobs()["dast-prod"]
    text = yaml.safe_dump(job["plan"])
    assert "source/docs/api/inventory.json" in text
    assert "((thehub-prod-url))" in text
