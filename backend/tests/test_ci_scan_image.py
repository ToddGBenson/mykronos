"""The judging lanes that paid most for installing their toolchain run on a
pre-baked image (TheHub #62689).

Measured 2026-12-09 from Concourse build logs, ranked by worker minutes a
day: thehub/sast (166 s of installs a build, 5.5 builds a day, 15 min/day),
thehub/dependencies (147 s, 4.5 a day, 11 min/day) and thehub/containers
(77 s, 4.6 a day, 6 min/day). thehub/unit (62438/62722 own it) and
mykronos/sast (its semgrep task runs on a `linux` remote worker, which
cannot reach the local registry) are left out. Their tasks ran apt for
git/curl/jq, pip for semgrep and the mykronos uploader, and curl for
osv-scanner and syft, every build.

They now run on ONE image, `mykronos/ci-scan`, from the local registry and
pinned by digest:

  AC2  no task in those lanes runs apt, apk, pip or a release download at
       run time, over the rendered pipelines (anchors expanded, hooks
       walked); each task that did runs on the ci-scan resource, pinned by
       digest, one pin in the pipeline and the compose recipe;
       image-refresh rebuilds it and the containers lane scans it.

PSScriptAnalyzer's `Install-Module` from the PowerShell Gallery (the
`psscriptanalyzer` task, on the pwsh image) is not apt, apk or pip and is
left for the follow-up list on the pull request.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PIPELINES = ROOT / "deploy" / "concourse" / "pipelines"
COMPOSE = ROOT / "deploy" / "concourse" / "docker-compose.yml"
DOCKERFILE = ROOT / "deploy" / "images" / "ci-scan" / "Dockerfile"

#: The converted lanes, and the tasks in each that installed their toolchain.
LANES = {
    ("thehub", "sast"): {"semgrep", "upload-psscriptanalyzer"},
    ("thehub", "dependencies"): {"osv-scanner", "sbom-and-evidence"},
    ("thehub", "containers"): {"upload"},
}
PIPELINE_NAMES = ("thehub",)
#: Runs `Install-Module` on the pwsh image: not apt/apk/pip, a follow-up.
NOT_CONVERTED = {"psscriptanalyzer"}

RESOURCE = "ci-scan"
REPOSITORY = "((registry))/mykronos/ci-scan"
PLACEHOLDER = "sha256:" + "0" * 64
INSTALL = re.compile(
    r"\bapt(?:-get)?\s+(?:(?:-o\s+\S+|-\S+)\s+)*(?:update|install)"
    r"|\bapk\s+(?:-\S+\s+)*add|\bpip3?\s+install"
    r"|python3?\s+-m\s+pip\s+install|MYKRONOS_INSTALL_UPLOADER"
    r"|\bcurl\b[^\n]*(?:\\\n[^\n]*)*releases/download"
)
HOOKS = ("on_success", "on_failure", "on_error", "on_abort", "ensure")


@pytest.mark.parametrize("line", [
    "apt-get update -qq && apt-get install -y -qq git >/dev/null",
    'pip install --quiet "setuptools<81" semgrep==1.97.0',
    'bash -c "$MYKRONOS_INSTALL_UPLOADER"',
    "curl -sSfL -o /usr/local/bin/osv-scanner \\\n"
    "  https://github.com/google/osv-scanner/releases/download/v2.5.0/osv-scanner_linux_amd64",
    "if curl -sSfL -o /tmp/syft.tar.gz \\\n"
    "     https://github.com/anchore/syft/releases/download/v1.51.0/syft_1.51.0_linux_amd64.tar.gz",
])
def test_the_install_pattern_sees_every_form_these_lanes_used(line: str) -> None:
    assert INSTALL.search(line), line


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


def _job(pipeline: str, name: str) -> dict[str, Any]:
    return next(j for j in _doc(pipeline)["jobs"] if j["name"] == name)


def _tasks(pipeline: str, job_name: str) -> list[dict[str, Any]]:
    job = _job(pipeline, job_name)
    found: list[dict[str, Any]] = []
    for step in job.get("plan", []):
        found.extend(_walk(step))
    for hook in HOOKS:
        found.extend(_walk(job.get(hook)))
    return found


def _script(task: dict[str, Any]) -> str:
    """The task's script with comment lines dropped."""
    run = (task.get("config") or {}).get("run") or {}
    text = "\n".join(str(a) for a in run.get("args") or [])
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def _resource(pipeline: str) -> dict[str, Any]:
    found = [r for r in _doc(pipeline)["resources"] if r["name"] == RESOURCE]
    assert len(found) == 1, f"{pipeline}: no `{RESOURCE}` resource"
    return found[0]


@pytest.mark.parametrize(("pipeline", "job"), sorted(LANES))
def test_the_inventory_still_finds_every_converted_task(pipeline: str, job: str) -> None:
    names = {t["task"] for t in _tasks(pipeline, job)}
    want = LANES[(pipeline, job)]
    assert want <= names, f"{pipeline}/{job}: missing {want - names}"


@pytest.mark.parametrize(("pipeline", "job"), sorted(LANES))
def test_no_task_in_a_converted_lane_installs_at_run_time(pipeline: str, job: str) -> None:
    """AC2, over every task of the job: plan, `try`, `ensure` and job hooks."""
    offenders = sorted(
        {f"{t['task']}: {m.group(0)[:60]!r}"
         for t in _tasks(pipeline, job) if t["task"] not in NOT_CONVERTED
         for m in [INSTALL.search(_script(t))] if m}
    )
    assert not offenders, f"{pipeline}/{job} installs at run time:\n" + "\n".join(offenders)


@pytest.mark.parametrize(("pipeline", "job"), sorted(LANES))
def test_every_converted_task_runs_on_the_ci_scan_resource(pipeline: str, job: str) -> None:
    by_name: dict[str, list[dict[str, Any]]] = {}
    for t in _tasks(pipeline, job):
        by_name.setdefault(t["task"], []).append(t)
    for name in LANES[(pipeline, job)]:
        for task in by_name.get(name, []):
            assert task.get("image") == RESOURCE, (
                f"{pipeline}/{job}/{name} runs on {task.get('image')!r}, not `{RESOURCE}`"
            )
    gets = [s.get("get") for s in _job(pipeline, job)["plan"] if isinstance(s, dict)]
    assert RESOURCE in gets, f"{pipeline}/{job} never fetches `{RESOURCE}`"


@pytest.mark.parametrize("pipeline", PIPELINE_NAMES)
def test_the_resource_is_the_local_registry_pinned_by_digest(pipeline: str) -> None:
    res = _resource(pipeline)
    assert res["type"] == "registry-image"
    assert res["source"]["repository"] == REPOSITORY
    assert res["source"].get("insecure") is True, "the LAN registry is plain HTTP"
    assert re.fullmatch(r"\d+-p\d{8}", str(res["source"]["tag"]))
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", res.get("version", {}).get("digest", "")), (
        f"{pipeline}: `{RESOURCE}` not pinned by digest"
    )


def _pins() -> set[tuple[str, str]]:
    return {(str(_resource(p)["source"]["tag"]), _resource(p)["version"]["digest"])
            for p in PIPELINE_NAMES}


def test_one_image_is_pinned() -> None:
    assert len(_pins()) == 1, f"more than one ci-scan pinned: {sorted(_pins())}"


def test_no_remote_linux_task_runs_on_it() -> None:
    """A `linux` worker cannot reach the local registry, so the image is for
    host tasks only (test_concourse_worker_tags.py holds the general rule)."""
    offenders = sorted(
        f"{p}/{job}/{t['task']}"
        for p in ("mykronos", "thehub", "personal-soc")
        for job in (j["name"] for j in _doc(p)["jobs"])
        for t in _tasks(p, job) if t.get("image") == RESOURCE and "linux" in (t.get("tags") or [])
    )
    assert not offenders, offenders


def test_the_pin_is_what_delivery_pushed_not_the_placeholder() -> None:
    """The merge gate for the two-step pin, as for ci-tools. The digest exists
    only once Delivery has built and pushed the image, and merging a pipeline
    change IS the apply, so the branch carries the all-zero placeholder until
    the pin-only commit lands, and this stays red until then."""
    (_, digest), = _pins()
    assert digest != PLACEHOLDER, (
        "ci-scan is still the placeholder digest: Delivery's push has not been pinned"
    )


def _compose_service() -> dict[str, Any]:
    services = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]
    assert "ci-scan" in services, "no ci-scan entry in deploy/concourse/docker-compose.yml"
    service: dict[str, Any] = services["ci-scan"]
    return service


def test_the_compose_recipe_names_the_pinned_image_and_never_starts() -> None:
    service = _compose_service()
    (tag, digest), = _pins()
    assert service["image"] == f"${{REGISTRY:-localhost:5000}}/mykronos/ci-scan:{tag}@{digest}"
    assert service.get("profiles"), "a tools image is not a service: it must never start with `up`"
    assert service.get("x-mykronos-role") == "tool"
    build = service["x-mykronos-build"]
    assert build["context"] == "../images/ci-scan"
    assert build["publish"] == "mykronos/ci-scan:" + tag.split("-p")[0]
    assert build.get("refresh_arg") == "APT_REFRESH"
    assert re.fullmatch(r"python:3\.13-slim@sha256:[0-9a-f]{64}", build["base"]), (
        "base not python 3.13 pinned by digest: semgrep 1.97 fails on 3.14"
    )


def test_image_refresh_plans_it_and_the_containers_lane_scans_it() -> None:
    from mykronos import estate_images, image_refresh

    recipes = image_refresh.plan_mykronos(
        ROOT, "20990101", "reg:5000", env={"REGISTRY": "reg:5000"}
    )
    assert any(r.candidate.startswith("reg:5000/mykronos/ci-scan:") for r in recipes)
    images = estate_images.derive(ROOT, {"REGISTRY": "reg:5000"}).images()
    assert any(i.startswith("reg:5000/mykronos/ci-scan:") for i in images), images


def test_the_image_bakes_the_uploader_at_the_pipelines_ref() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert re.search(r"(?m)^FROM \$\{BASE_IMAGE\}$", text)
    refs = {
        name: yaml.safe_load((
            ROOT / f"deploy/concourse/vars/{name}.yml").read_text())["mykronos-ref"]
        for name in ("mykronos", "thehub")
    }
    assert len(set(refs.values())) == 1, refs
    ref = str(next(iter(refs.values())))
    assert _compose_service()["x-mykronos-build"]["args"]["MYKRONOS_REF"] == ref
    assert re.search(rf"(?m)^ARG MYKRONOS_REF={re.escape(ref)}$", text)
    assert "/usr/local/share/ci-scan/mykronos-ref" in text


def _anchor(pipeline: str) -> str:
    return str(_doc(pipeline)["anchors"]["check_baked_uploader"])


def test_the_ref_check_refuses_a_stale_image_as_infrastructure() -> None:
    text = _anchor("thehub")
    assert "/usr/local/share/ci-scan/mykronos-ref" in text
    assert re.search(r'\[ "\$baked" = "\$\{MYKRONOS_REF\}" \]', text)
    assert "INFRASTRUCTURE, NOT A VERDICT" in text and text.rstrip().endswith("exit 75")


@pytest.mark.parametrize(("pipeline", "job"), sorted(LANES))
def test_every_uploader_run_on_ci_scan_checks_the_baked_ref_first(pipeline: str, job: str) -> None:
    """A stale image is an outage, never a scan run with an older uploader."""
    check = 'bash -c "$MYKRONOS_CHECK_BAKED_UPLOADER"'
    for task in _tasks(pipeline, job):
        if task.get("image") != RESOURCE:
            continue
        script = _script(task)
        first = script.find("python -m mykronos")
        if first == -1:
            continue
        where = f"{pipeline}/{job}/{task['task']}"
        assert -1 < script.find(check) < first, f"{where} runs the uploader before checking its ref"
        assert task["params"]["MYKRONOS_CHECK_BAKED_UPLOADER"] == _anchor(pipeline), where
        assert "MYKRONOS_REF" in task["params"], where


def test_a_task_on_ci_scan_calls_no_pip() -> None:
    """The image has no pip."""
    pip = re.compile(r"(?<![\w.-])pip3?(?![\w-])")
    offenders = sorted(
        f"{p}/{job}/{t['task']}"
        for p in PIPELINE_NAMES for job in (j["name"] for j in _doc(p)["jobs"])
        for t in _tasks(p, job) if t.get("image") == RESOURCE and pip.search(_script(t))
    )
    assert not offenders, offenders


def _instructions(text: str) -> str:
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    return re.sub(r"\\\n", " ", "\n".join(lines))


def test_the_image_ships_without_pip_and_proves_it() -> None:
    script = _instructions(DOCKERFILE.read_text(encoding="utf-8"))
    last_install = max(m.end() for m in re.finditer(r"\bpip3?\s+install\b", script))
    uninstall = [m.start() for m in re.finditer(
        r"python3?\s+-m\s+pip\s+uninstall\s+(?:--yes|-y)\s+pip\b", script)]
    assert uninstall and max(uninstall) > last_install, "pip is kept, or removed before an install"
    assert re.search(r"!\s*python3?\s+-m\s+pip\s+--version", script[max(uninstall):])
    assert re.search(r"/opt/semgrep/bin/python\s+-m\s+pip\s+uninstall\s+--yes\s+pip", script), (
        "semgrep's venv keeps its own pip"
    )


def _all_text() -> str:
    return "\n".join((PIPELINES / f"{n}.yml").read_text(encoding="utf-8")
                     for n in ("mykronos", "thehub", "personal-soc"))


@pytest.mark.parametrize(("what", "pattern"), [
    ("semgrep", r"semgrep==(\d+\.\d+\.\d+)"),
    ("osv-scanner", r"osv-scanner/releases/download/(v[\d.]+)/osv-scanner_linux_amd64"),
    ("osv-scanner sha256", r"\"([0-9a-f]{64})  /usr/local/bin/osv-scanner\""),
    ("syft", r"syft/releases/download/(v[\d.]+)/syft_"),
    ("syft sha256", r"\"([0-9a-f]{64})  /tmp/syft\.tar\.gz\""),
])
def test_the_baked_versions_are_the_ones_the_other_lanes_still_pin(what: str, pattern: str) -> None:
    """One version of each scanner in the estate: a bump in a lane that still
    downloads it must bump the image too, or two lanes judge differently."""
    baked = set(re.findall(pattern, DOCKERFILE.read_text(encoding="utf-8")))
    assert len(baked) == 1, f"{what}: the Dockerfile pins {baked}"
    elsewhere = set(re.findall(pattern, _all_text()))
    assert elsewhere <= baked, f"{what}: the pipelines pin {elsewhere}, the image {baked}"
