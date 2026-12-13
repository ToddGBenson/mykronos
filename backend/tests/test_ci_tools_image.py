"""No runtime apt on the verdict path: one pre-baked tools image (TheHub #62655).

Every hook report, every resolve-sha, every supersede check, `pick` and
`derive-estate-images` used to start with `apt-get update && apt-get install`
before doing seconds of work. Measured 2026-12-01: report-to-hub 0:24-2:09 on
unit and pr-gates; containers' resolve-sha hit its 5m cap three times and
stopped a production deploy, with apt update alone at 34 s on one CPU. That
time sat on the verdict path of every job.

These tasks now run on ONE small image, `mykronos/ci-tools`, from the local
registry and pinned by digest:

  AC1  none of them runs apt-get, apk or pip install at run time
  AC2  each one names that image by digest, the same pin in both pipelines;
       image-refresh rebuilds it (an `x-mykronos-build` recipe) and the
       containers lane scans it (estate_images derives it from compose)
  AC4  a report that fails never fails a build: post-merge (#61938, #62349)
       and now pr-gates, replayed with report-to-hub timing out
  AC6  on pr-gates, that leaves the build green after a passing `gates`
  AC7  no cap on these tasks is lower than it was

The judging tasks that install the toolchain they judge with (pytest, semgrep,
osv-scanner, gitleaks ...) and the post-verdict uploaders are not plumbing and
are not covered here; they are the follow-up the 62655 inventory names.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import job_hook

ROOT = Path(__file__).resolve().parents[2]
PIPELINES = ROOT / "deploy" / "concourse" / "pipelines"
COMPOSE = ROOT / "deploy" / "concourse" / "docker-compose.yml"
DOCKERFILE = ROOT / "deploy" / "images" / "ci-tools" / "Dockerfile"

#: The plumbing on each pipeline's verdict path: tasks that judge nothing.
PLUMBING = {
    "thehub": {"report-to-hub", "resolve-sha", "superseded", "derive-estate-images", "pick"},
    "mykronos": {"resolve-sha"},
}

#: Caps on main at 792819e6 (#1247): none may go lower (AC7). A cap counts
#: the container start wait too (2m16s-4m22s on this host), which a baked
#: image does not shorten.
FLOOR_MINUTES = {
    ("thehub", "report-to-hub"): 5,
    ("thehub", "resolve-sha"): 15,
    ("thehub", "superseded"): 5,
    ("thehub", "derive-estate-images"): 20,
    ("thehub", "pick"): 15,
    ("mykronos", "resolve-sha"): 5,
}

REPOSITORY = "((registry))/mykronos/ci-tools"
PLACEHOLDER = "sha256:" + "0" * 64
INSTALL = re.compile(
    r"\bapt(?:-get)?\s+(?:(?:-o\s+\S+|-\S+)\s+)*(?:update|install)"
    r"|\bapk\s+(?:-\S+\s+)*add|\bpip3?\s+install"
    r"|python3?\s+-m\s+pip\s+install|MYKRONOS_INSTALL_UPLOADER"
)


@pytest.mark.parametrize("line", [
    # TheHub #62700 (the #1249 review): forms the first regex let through.
    "apt install -y git",
    "apt-get -o Acquire::Retries=3 update",
    "apt-get -o Dpkg::Options::=--force-confold install -y curl",
    "apk --no-cache add git",
    "apk add --no-cache git",
])
def test_the_install_pattern_sees_every_form(line: str) -> None:
    assert INSTALL.search(line), line
HOOKS = ("on_success", "on_failure", "on_error", "on_abort", "ensure")


def _doc(name: str) -> dict[str, Any]:
    doc: dict[str, Any] = yaml.safe_load((PIPELINES / f"{name}.yml").read_text(encoding="utf-8"))
    return doc


def _walk(step: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(step, dict):
        return
    if "task" in step:
        yield step
    for key in ("try", "do", "in_parallel"):
        if key in step:
            inner = step[key]
            if isinstance(inner, dict):
                inner = inner.get("steps", [inner]) if key == "in_parallel" else [inner]
            for s in inner:
                yield from _walk(s)
    for hook in HOOKS:
        if hook in step:
            yield from _walk(step[hook])


def _tasks(pipeline: str) -> Iterator[tuple[str, dict[str, Any]]]:
    for job in _doc(pipeline)["jobs"]:
        for step in job.get("plan", []):
            for task in _walk(step):
                yield job["name"], task
        for hook in HOOKS:
            for task in _walk(job.get(hook)):
                yield job["name"], task


def _plumbing(pipeline: str) -> list[tuple[str, dict[str, Any]]]:
    return [(j, t) for j, t in _tasks(pipeline) if t["task"] in PLUMBING[pipeline]]


def _script(task: dict[str, Any]) -> str:
    """The task's script with comment lines dropped: a comment that tells
    the history of an apt call is not an apt call."""
    run = (task.get("config") or {}).get("run") or {}
    text = "\n".join(str(a) for a in run.get("args") or [])
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def _minutes(value: str) -> float:
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", value)
    assert m and value, f"unreadable timeout {value!r}"
    h, mi, s = (int(x or 0) for x in m.groups())
    return h * 60 + mi + s / 60


@pytest.mark.parametrize("pipeline", sorted(PLUMBING))
def test_the_inventory_still_finds_every_plumbing_task(pipeline: str) -> None:
    found = {t["task"] for _, t in _plumbing(pipeline)}
    assert found == PLUMBING[pipeline], f"{pipeline}: missing {PLUMBING[pipeline] - found}"


@pytest.mark.parametrize("pipeline", sorted(PLUMBING))
def test_no_plumbing_task_installs_anything_at_run_time(pipeline: str) -> None:
    """AC1, over the rendered pipeline (anchors expanded): 108 hook sites in thehub."""
    offenders = sorted(
        {f"{job}/{t['task']}: {INSTALL.search(_script(t)).group(0)}"  # type: ignore[union-attr]
         for job, t in _plumbing(pipeline) if INSTALL.search(_script(t))}
    )
    assert not offenders, "runtime installs on the verdict path:\n" + "\n".join(offenders)


@pytest.mark.parametrize("pipeline", sorted(PLUMBING))
def test_every_plumbing_task_runs_on_the_tools_image_by_digest(pipeline: str) -> None:
    """AC2: an image_resource, not a pipeline `image:`, so a hook that runs
    before any `get:` still has its image, and pinned by digest."""
    for job, task in _plumbing(pipeline):
        where = f"{pipeline}/{job}/{task['task']}"
        assert "image" not in task, f"{where} still runs on `image: {task['image']}`"
        res = (task.get("config") or {}).get("image_resource") or {}
        assert res.get("type") == "registry-image", where
        assert res.get("source", {}).get("repository") == REPOSITORY, where
        assert res["source"].get("insecure") is True, f"{where}: the LAN registry is plain HTTP"
        digest = (res.get("version") or {}).get("digest", "")
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest), f"{where}: not pinned by digest"


def _pins() -> set[tuple[str, str]]:
    return {
        (t["config"]["image_resource"]["source"].get("tag", ""),
         t["config"]["image_resource"]["version"]["digest"])
        for p in PLUMBING for _, t in _plumbing(p)
        if (t.get("config") or {}).get("image_resource", {}).get("version")
    }


def test_both_pipelines_pin_one_image() -> None:
    pins = _pins()
    assert len(pins) == 1, f"more than one tools image pinned: {sorted(pins)}"


def test_the_pin_is_what_delivery_pushed_not_the_placeholder() -> None:
    """The merge gate for the two-step pin. The digest exists only once
    Delivery has built and pushed the image (the registry is on the Concourse
    host), and merging a pipeline change IS the apply, so the branch carries
    the all-zero placeholder until the pin-only commit lands, and this stays
    red until then: a placeholder would make every report hook fail to pull."""
    (_, digest), = _pins()
    assert digest != PLACEHOLDER, (
        "ci-tools is still the placeholder digest: Delivery's push has not been pinned"
    )


def _compose_service() -> dict[str, Any]:
    services = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]
    assert "ci-tools" in services, "no ci-tools entry in deploy/concourse/docker-compose.yml"
    service: dict[str, Any] = services["ci-tools"]
    return service


def test_the_compose_entry_names_the_pinned_image_and_never_starts() -> None:
    """AC2 refresh and scan: the pipelines and compose name the same bytes."""
    service = _compose_service()
    (tag, digest), = _pins()
    assert service["image"] == f"${{REGISTRY:-localhost:5000}}/mykronos/ci-tools:{tag}@{digest}"
    assert service.get("profiles"), "a tools image is not a service: it must never start with `up`"
    build = service["x-mykronos-build"]
    assert build["context"] == "../images/ci-tools"
    assert build["publish"] == "mykronos/ci-tools:" + tag.split("-p")[0]
    assert re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", build["base"]), "base not pinned by digest"
    assert service.get("x-mykronos-role") == "tool"


def test_image_refresh_plans_it_and_the_containers_lane_scans_it() -> None:
    from mykronos import estate_images, image_refresh

    recipes = image_refresh.plan_mykronos(
        ROOT, "20990101", "reg:5000", env={"REGISTRY": "reg:5000"}
    )
    assert any(r.candidate.startswith("reg:5000/mykronos/ci-tools:") for r in recipes)
    images = estate_images.derive(ROOT, {"REGISTRY": "reg:5000"}).images()
    assert any(i.startswith("reg:5000/mykronos/ci-tools:") for i in images), images


def test_the_dockerfile_bakes_the_tools_and_the_estate_reader_at_the_pipelines_ref() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert re.search(r"(?m)^FROM \$\{BASE_IMAGE\}$", text)
    for tool in ("git", "curl", "jq", "openssh-client", "ca-certificates"):
        assert re.search(rf"\b{tool}\b", text), tool
    # derive-estate-images ran the uploader install at ((mykronos-ref)) to get
    # mykronos.estate_images; the image carries that module at the same ref.
    ref = yaml.safe_load((ROOT / "deploy/concourse/vars/thehub.yml").read_text())["mykronos-ref"]
    assert _compose_service()["x-mykronos-build"]["args"]["MYKRONOS_REF"] == ref
    assert re.search(rf"(?m)^ARG MYKRONOS_REF={re.escape(str(ref))}$", text)


def _instructions(text: str) -> list[str]:
    """The Dockerfile's instructions, comments dropped and continuations joined."""
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    joined = re.sub(r"\\\n", " ", "\n".join(lines))
    return [i.strip() for i in re.split(r"\n(?=\S)", joined) if i.strip()]


def test_the_image_ships_without_pip() -> None:
    """oracle-gate 299 on cf0df860: 5 of the 84 introduced HIGHs were pip's
    vendored copies (pip/_vendor/vendor.txt): setuptools 70.3.0, msgpack
    1.1.2, urllib3 2.7.0. pip 26.3 still vendors setuptools 70.3.0, so the
    image drops pip after its last install, and the build proves it gone."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    script = " ".join(i for i in _instructions(text) if i.startswith("RUN "))
    last_install = max(m.end() for m in re.finditer(r"\bpip3?\s+install\b", script))
    uninstall = re.search(r"python3?\s+-m\s+pip\s+uninstall\s+(?:--yes|-y)\s+pip\b", script)
    assert uninstall, "the image keeps pip, and with it pip's vendored setuptools/msgpack/urllib3"
    assert uninstall.start() > last_install, "pip is removed before an install that needs it"
    assert re.search(r"!\s*python3?\s+-m\s+pip\s+--version", script[uninstall.end():]), (
        "the build does not prove pip is gone"
    )


@pytest.mark.parametrize("pipeline", sorted(PLUMBING))
def test_no_task_on_the_tools_image_calls_pip(pipeline: str) -> None:
    """The image has no pip, so no task that runs on it, plumbing or not,
    may call it."""
    pip = re.compile(r"(?<![\w.-])pip3?(?![\w-])")
    def on_tools_image(task: dict[str, Any]) -> bool:
        res = (task.get("config") or {}).get("image_resource") or {}
        return bool(res.get("source", {}).get("repository") == REPOSITORY)

    offenders = sorted(
        {f"{job}/{t['task']}" for job, t in _tasks(pipeline)
         if on_tools_image(t) and pip.search(_script(t))}
    )
    assert not offenders, f"{pipeline}: pip on the pip-less tools image: {offenders}"


@pytest.mark.parametrize(("pipeline", "name"), sorted(FLOOR_MINUTES))
def test_no_plumbing_cap_is_lowered(pipeline: str, name: str) -> None:
    """AC7."""
    for job, task in _plumbing(pipeline):
        if task["task"] == name:
            assert _minutes(task["timeout"]) >= FLOOR_MINUTES[(pipeline, name)], f"{job}/{name}"


# -- AC4 / AC6: a report that fails never fails the build -------------------


def _run(step: Any, outcomes: dict[str, str]) -> str:
    """Concourse's status for a hook step: a task is what `outcomes` says
    (default succeeded), `do` stops at the first non-success, `try` is
    always succeeded."""
    if step is None:
        return "succeeded"
    if "try" in step:
        _run(step["try"], outcomes)
        return "succeeded"
    if "do" in step:
        for s in step["do"]:
            status = _run(s, outcomes)
            if status != "succeeded":
                return status
        return "succeeded"
    if "task" in step:
        return outcomes.get(step["task"], "succeeded")
    return "succeeded"


def _build(job: dict[str, Any], plan: str, outcomes: dict[str, str]) -> str:
    hook = {"succeeded": "on_success", "failed": "on_failure", "errored": "on_error",
            "aborted": "on_abort"}[plan]
    status = _run(job_hook(job, hook), outcomes)
    return plan if status == "succeeded" else "failed"


def _job(name: str) -> dict[str, Any]:
    return next(j for j in _doc("thehub")["jobs"] if j["name"] == name)


@pytest.mark.parametrize("job", ["pr-gates", "post-merge"])
@pytest.mark.parametrize("plan", ["succeeded", "failed", "errored", "aborted"])
def test_a_report_that_times_out_leaves_the_build_as_its_plan_ended(job: str, plan: str) -> None:
    """AC4 (post-merge, #61938/#62349) and AC6 (pr-gates: build 3193 on #863
    passed `gates`, posted the check success, then report-to-hub timed out
    twice and failed the build)."""
    j = _job(job)
    assert _build(j, plan, {"report-to-hub": "failed"}) == plan
    assert _build(j, plan, {"report-to-hub": "errored"}) == plan


def test_pr_gates_posts_no_check_after_a_passing_plan() -> None:
    """The check posted from the plan stands: nothing in on_success touches it."""
    names = [t["task"] for t in _walk(job_hook(_job("pr-gates"), "on_success"))]
    assert names == ["report-to-hub"]


@pytest.mark.parametrize("hook", ["on_failure", "on_error"])
def test_pr_gates_still_posts_its_check_before_the_report(hook: str) -> None:
    names = [t["task"] for t in _walk(job_hook(_job("pr-gates"), hook))]
    assert names[0] == "report-check-run" and "report-to-hub" in names, names
