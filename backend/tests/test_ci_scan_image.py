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

import hashlib
import os
import re
import subprocess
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
    # TheHub #63493: its upload alone; the check runs in TheHub's own image.
    ("thehub", "api-inventory"): {"report-inventory"},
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


CHECK = 'bash -c "$MYKRONOS_CHECK_BAKED_UPLOADER"'
REF_FILE = "/usr/local/share/ci-scan/mykronos-ref"

#: The first ci-scan task of each job: it checks before anything is scanned,
#: so it declares `infra` and a stale image reads `errored`. The rest follow a
#: verdict (a marker there would launder a real failure) and declare none.
INFRA_DECLARERS = {("thehub", "sast", "semgrep"), ("thehub", "dependencies", "osv-scanner")}


def _run_check(
    tmp_path: Path, baked: str | None, with_infra: bool
) -> subprocess.CompletedProcess[str]:
    ref_file = tmp_path / "mykronos-ref"
    if baked is not None:
        ref_file.write_text(baked + "\n", encoding="utf-8")
    script = _anchor("thehub").replace(REF_FILE, ref_file.as_posix())
    assert script != _anchor("thehub"), "the check no longer reads the image's ref file"
    if with_infra:
        (tmp_path / "infra").mkdir()
    return subprocess.run(
        ["bash", "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=30,
        env={**os.environ, "MYKRONOS_REF": "v18"},
    )


def test_a_matching_ref_passes_and_marks_nothing(tmp_path: Path) -> None:
    r = _run_check(tmp_path, "v18", with_infra=True)
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "infra" / "reason").exists()


@pytest.mark.parametrize("baked", ["v17", "", None])
def test_a_stale_or_missing_ref_is_infrastructure_with_the_marker(
    tmp_path: Path, baked: str | None
) -> None:
    r = _run_check(tmp_path, baked, with_infra=True)
    assert r.returncode == 75
    reason = (tmp_path / "infra" / "reason").read_text(encoding="utf-8")
    assert reason.startswith("INFRASTRUCTURE, NOT A VERDICT") and "v18" in reason


def test_without_the_infra_output_it_says_the_check_reports_failure(tmp_path: Path) -> None:
    r = _run_check(tmp_path, "v17", with_infra=False)
    assert r.returncode == 75
    assert "declares no infra output" in r.stderr


def test_only_the_first_ci_scan_task_of_a_job_declares_infra_and_it_checks_first() -> None:
    declared = set()
    for pipeline, job in LANES:
        plan = _job(pipeline, job)["plan"]
        for task in _tasks(pipeline, job):
            outputs = (task.get("config") or {}).get("outputs") or []
            if task.get("image") == RESOURCE and any(o.get("name") == "infra" for o in outputs):
                declared.add((pipeline, job, task["task"]))
                commands = [ln.strip() for ln in _script(task).splitlines()
                            if ln.strip() and not ln.strip().startswith(("set ", "-"))]
                assert commands[0] == CHECK, f"{job}/{task['task']} scans before it checks"
                index = next(i for i, s in enumerate(plan) if s.get("task") == task["task"])
                for step in plan[:index]:
                    assert "get" in step or step.get("task") == "preflight", (
                        f"{job}: {step} runs before {task['task']}"
                    )
    assert declared == INFRA_DECLARERS


def test_every_python_package_in_the_image_is_pinned_and_hashed() -> None:
    script = _instructions(DOCKERFILE.read_text(encoding="utf-8"))
    for line in re.findall(r"pip\s+install\b[^&]*", script):
        assert "--require-hashes" in line or "--no-deps" in line, line
    for name in ("semgrep-requirements.txt", "uploader-requirements.txt"):
        text = (DOCKERFILE.parent / name).read_text(encoding="utf-8")
        assert f"-r /tmp/ci-scan/{name}" in script, name
        blocks = re.split(r"\n(?=[A-Za-z0-9])", text)
        pins = [b for b in blocks if re.match(r"[A-Za-z0-9][\w.-]*==", b)]
        assert len(pins) > 10, name
        for block in pins:
            assert "--hash=sha256:" in block, f"{name}: {block.splitlines()[0]} has no hash"
    semgrep = (DOCKERFILE.parent / "semgrep-requirements.txt").read_text(encoding="utf-8")
    assert re.search(r"(?m)^semgrep==1\.97\.0 ", semgrep)
    assert re.search(r"(?m)^setuptools==(7[89]|80)\.", semgrep), "setuptools must stay below 81"


def _lf_sha256(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def test_the_uploader_lock_is_the_recorded_backend_lock_at_the_ref() -> None:
    """Never skipped: CI's shallow checkout has no tags, so the lock is held to
    `uploader-requirements.sha256`, `<ref> <sha256 of git show
    <ref>:backend/requirements.txt>`, committed beside it. A ref bump that
    forgets the lock fails here (the recorded ref is not MYKRONOS_REF), and a
    lock edited by hand fails on the hash."""
    ref = str(_compose_service()["x-mykronos-build"]["args"]["MYKRONOS_REF"])
    recorded_ref, recorded_sha = (
        (DOCKERFILE.parent / "uploader-requirements.sha256").read_text(encoding="utf-8").split()
    )
    assert recorded_ref == ref, (
        f"the uploader lock is recorded for {recorded_ref}, the image builds {ref}: replace it "
        f"with `git show {ref}:backend/requirements.txt` and record its sha256"
    )
    ours = (DOCKERFILE.parent / "uploader-requirements.txt").read_bytes()
    assert _lf_sha256(ours) == recorded_sha, "uploader-requirements.txt is not the recorded lock"
    assert ours.startswith(b"# This file was autogenerated by uv")
    assert b"--python-version 3.13 --python-platform x86_64-manylinux_2_28" in ours.split(b"\n")[1]


def test_the_recorded_sha256_is_the_tags_lock_where_the_tag_is_here() -> None:
    """The record itself, checked against git wherever the tag is readable (a
    developer clone); the test above is what CI enforces."""
    recorded_ref, recorded_sha = (
        (DOCKERFILE.parent / "uploader-requirements.sha256").read_text(encoding="utf-8").split()
    )
    shown = subprocess.run(
        ["git", "-C", str(ROOT), "show", f"{recorded_ref}:backend/requirements.txt"],
        capture_output=True, timeout=30,
    )
    if shown.returncode != 0:
        if os.environ.get("CI"):
            return  # no tags in CI's shallow checkout; the record test covers it
        pytest.skip(f"tag {recorded_ref} is not in this clone")
    assert _lf_sha256(shown.stdout) == recorded_sha


@pytest.mark.parametrize(("pipeline", "job"), sorted(LANES))
def test_every_uploader_run_on_ci_scan_checks_the_baked_ref_first(pipeline: str, job: str) -> None:
    """A stale image is an outage, never a scan run with an older uploader."""
    check = CHECK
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


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.lstrip("v").split("."))


@pytest.mark.parametrize(("what", "pattern"), [
    ("semgrep", r"semgrep==(\d+\.\d+\.\d+)"),
    ("osv-scanner", r"osv-scanner/releases/download/(v[\d.]+)/osv-scanner_linux_amd64"),
    ("syft", r"syft/releases/download/(v[\d.]+)/syft_"),
])
def test_the_image_is_never_older_than_a_lane_that_still_downloads_it(
    what: str, pattern: str
) -> None:
    """One version per scanner in the image, and none older than a lane that
    still fetches it at run time (mykronos/dependencies, until it moves): the
    image was bumped past them for go1.27.3 (TheHub #62689)."""
    image = DOCKERFILE.read_text(encoding="utf-8") + (
        DOCKERFILE.parent / "semgrep-requirements.txt").read_text(encoding="utf-8")
    baked = set(re.findall(pattern, image))
    assert len(baked) == 1, f"{what}: the image pins {baked}"
    (ours,) = baked
    elsewhere = set(re.findall(pattern, _all_text()))
    newer = sorted(v for v in elsewhere if _version(v) > _version(ours))
    assert not newer, f"{what}: a lane pins {newer}, newer than the image's {ours}"


@pytest.mark.parametrize("target", ["/usr/local/bin/osv-scanner", "/tmp/syft.tar.gz"])
def test_each_release_download_is_checked_by_one_sha256(target: str) -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    sums = re.findall(rf"\"([0-9a-f]{{64}})  {re.escape(target)}\" \\\n\s*\| sha256sum -c -", text)
    assert len(sums) == 1, f"{target}: {sums}"
