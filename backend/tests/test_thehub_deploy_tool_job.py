"""thehub/deploy-tool: build deploy-tool/ and push estate/stack-deploy (TheHub #63480).

TheHub keeps a small tool in `deploy-tool/`, with its own Dockerfile. This job
runs the tool's own test suite, builds it with kaniko, pushes
`((registry))/estate/stack-deploy:<sha>`, scans the pushed digest with Trivy,
and only then prints the one line a reader takes the digest from:

    pushed <registry>/estate/stack-deploy:<sha> at sha256:<64 hex>

What these hold, each for a reason:

* The plan runs in one order: the checkout, the two images, the SHA, the
  suite, kaniko, the scan, and the scan reads the digest kaniko wrote.
* The suite runs before kaniko, from the job's own checkout, in thehub-ci by
  its pinned digest, and a failure, an error, an empty run or a single skip
  stops the job before `/kaniko/executor` runs (review B1 of TheHub #63480).
  A skip counts because the suite's conftest skips every test when it cannot
  find `deploy-tool/`, and a run that tested nothing is not a green one.
* kaniko passes the commit as `STACK_DEPLOY_BUILD_SHA`, which the Dockerfile
  bakes into the image and the runbook's install check reads (review B2).
* Only a commit that changes `deploy-tool/` starts it. Its trigger is a second
  git resource on TheHub's branch with `paths: [deploy-tool/]`, and nothing in
  the job gets `source`, which every commit moves.
* It never stops for a newer head. `superseded` stops a build whose commit is
  no longer the branch head, which is right for the per-commit lanes and wrong
  here: the newer head usually does not touch `deploy-tool/`, so nothing would
  ever build the tool again.
* The digest line comes after the scan, from the scan step, once. A build whose
  image carries a CRITICAL with a published fix prints no digest line, and a
  scan that could not run says so as an infrastructure fault, not a verdict
  (the rule `deploy.sh`'s pre-live scan uses, TheHub #60649).
* It reports all four terminal states to the Hub, under its own stage, and
  never `Concourse / thehub`: that check is the commit's verdict, written only
  by the gate's chain (TheHub #349), and a red tool build is not one.
* The job text is public. The pipeline's source of truth is this public
  repository, so the job names no host, address, host path or allowlist.

The kaniko and scan steps run as the job's real scripts with stub executables.
The suite step runs as its real script with this interpreter's pytest, over
small suites laid out where the job's checkout has the real one.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest
import yaml

from mykronos import timeout_audit

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml"
JOB = "deploy-tool"
STAGE = "package_deploy_tool"
SUITE = "deploy-tool-suite"
SUITE_DIR = "backend/tests/unit/deploy_tool"
EXECUTOR = "/kaniko/executor"
SHA = "b" * 40
HEX = "e" * 64
DIGEST = f"sha256:{HEX}"
REGISTRY = "registry.invalid"
REPO = f"{REGISTRY}/estate/stack-deploy"
PUSHED = re.compile(r"^pushed (\S+) at (sha256:[0-9a-f]{64})$", re.M)
# The kaniko image's /busybox before the executor runs. After it, none of
# them is left (kaniko builds into the task's own root filesystem, TheHub
# #62515), so the script must use builtins from there on.
BUSYBOX = ("awk", "cat", "cp", "grep", "head", "mkdir", "rm", "sed", "tail", "tr", "wc")
HOOKS = ("on_success", "on_failure", "on_error", "on_abort")
TERMINAL = {
    "on_success": "success",
    "on_failure": "failed",
    "on_error": "errored",
    "on_abort": "aborted",
}


# -- reading the pipeline ------------------------------------------------------


# Parsed once: the file is about 11,000 lines and the pure-Python loader takes
# seconds over it, so a parse per lookup made this file run for minutes. The
# tests only read the result.
@lru_cache(maxsize=1)
def _doc() -> dict[str, Any]:
    doc: dict[str, Any] = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return doc


def _job() -> dict[str, Any]:
    found = [j for j in _doc()["jobs"] if j["name"] == JOB]
    assert found, f"thehub.yml has no `{JOB}` job"
    return found[0]


def _resources() -> dict[str, dict[str, Any]]:
    return {r["name"]: r for r in _doc()["resources"]}


def _steps(node: Any) -> list[dict[str, Any]]:
    """Every step under a node: plan, do/try/in_parallel and hooks."""
    found: list[dict[str, Any]] = []
    if isinstance(node, dict):
        if "task" in node or "get" in node or "put" in node:
            found.append(node)
        for value in node.values():
            found.extend(_steps(value))
    elif isinstance(node, list):
        for value in node:
            found.extend(_steps(value))
    return found


def _tasks(node: Any) -> list[dict[str, Any]]:
    return [s for s in _steps(node) if "task" in s]


def _plan_task(name: str) -> dict[str, Any]:
    found = [t for t in _tasks(_job()["plan"]) if t["task"] == name]
    assert len(found) == 1, f"{JOB} has {len(found)} `{name}` task(s) in its plan, not one"
    return found[0]


def _script(task: str) -> str:
    return str(_plan_task(task)["config"]["run"]["args"][-1])


def _trigger() -> dict[str, Any]:
    triggers = [s for s in _steps(_job()["plan"]) if "get" in s and s.get("trigger")]
    assert len(triggers) == 1, f"{JOB} has {len(triggers)} triggering gets, not one"
    return triggers[0]


def _tool_resource_name() -> str:
    step = _trigger()
    return str(step.get("resource") or step["get"])


# -- what starts it ------------------------------------------------------------


def test_the_job_is_in_the_build_group() -> None:
    """Concourse hides a job that is in no group."""
    groups = {g["name"]: g["jobs"] for g in _doc()["groups"]}
    assert JOB in groups["build"]


def test_only_a_change_under_deploy_tool_starts_it() -> None:
    resources = _resources()
    tool = resources[_tool_resource_name()]
    source = resources["source"]["source"]
    assert tool["type"] == "git"
    assert tool["source"].get("paths") == ["deploy-tool/"], tool["source"].get("paths")
    assert "ignore_paths" not in tool["source"]
    # The same repository, branch and read-only deploy key as `source`: a
    # second credential or a literal branch would be drift (PS-6).
    for key in ("uri", "branch", "private_key"):
        assert tool["source"].get(key) == source.get(key), key


def test_nothing_in_the_job_gets_the_per_commit_source() -> None:
    """A `get: source` would put the job on every commit's chain, and a
    triggering one would run it on every commit."""
    gets = [s for s in _steps(_job()) if "get" in s]
    assert gets, "the job gets nothing"
    for step in gets:
        assert step["get"] != "source" and step.get("resource") != "source", step


def test_no_other_job_gets_the_tool_resource() -> None:
    name = _tool_resource_name()
    users = sorted(
        j["name"]
        for j in _doc()["jobs"]
        for s in _steps(j)
        if "get" in s and (s.get("resource") or s["get"]) == name
    )
    assert users == [JOB], users


def test_it_never_stops_for_a_newer_head() -> None:
    names = {t["task"] for t in _tasks(_job())}
    assert "superseded" not in names, (
        "a newer head that does not touch deploy-tool/ never starts this job again, "
        "so stopping for it would leave the tool unbuilt"
    )


# -- the order of the plan (review N3) -------------------------------------------

# Every step of the plan, top level, in the order Concourse runs them. A step
# wrapped in `try:`, `do:` or `in_parallel:` shows as that wrapper, so a suite
# whose failure no longer stops the plan cannot hide in this list.
PLAN = [
    ("get", "deploy-tool-source"),
    ("get", "kaniko"),
    ("get", "trivy"),
    ("task", "resolve-sha"),
    ("task", SUITE),
    ("task", "kaniko"),
    ("task", "scan-image"),
]


def _plan_order() -> list[tuple[str, str]]:
    order: list[tuple[str, str]] = []
    for step in _job()["plan"]:
        kind = next((k for k in ("get", "put", "task") if k in step), None)
        if kind is None:
            order.append(("+".join(sorted(step)), ""))
        else:
            order.append((kind, str(step[kind])))
    return order


def test_the_plan_is_checkout_images_sha_suite_kaniko_scan_in_that_order() -> None:
    assert _plan_order() == PLAN


def test_scan_image_reads_the_digest_file_kaniko_wrote() -> None:
    """The scan judges what kaniko pushed: `built` is kaniko's output, no other
    step writes it, and the scan takes it under its own name."""
    producers = [
        t["task"]
        for t in _tasks(_job())
        if {"name": "built"} in ((t.get("config") or {}).get("outputs") or [])
    ]
    assert producers == ["kaniko"], producers
    scan = _plan_task("scan-image")
    assert {"name": "built"} in scan["config"]["inputs"]
    assert "built" not in (scan.get("input_mapping") or {})
    assert "--digest-file built/digest" in " ".join(_script("kaniko").split())
    assert "< built/digest" in _script("scan-image")


# -- where it runs -------------------------------------------------------------


def test_it_waits_in_the_lane_of_host_jobs_off_the_commits_clock() -> None:
    """`dast` holds "the host jobs off the commit's clock" (the lanes note in
    thehub.yml), and this is one: no verdict waits for it. Not `unit-chain`:
    `containers` is `passed: [build]` there, so a tool build created with the
    commit would queue in front of a gating scan. One lane, so the host keeps
    its bound of three heavy jobs (test_thehub_serial_lanes.py). The registry
    is reachable from the `thehub` worker only."""
    job = _job()
    assert job.get("serial_groups") == ["dast"]
    for task in _tasks(job["plan"]):
        assert task.get("tags") == ["thehub"], task["task"]
        assert task.get("container_limits") == {"cpu": 512}, task["task"]
        assert task.get("timeout"), task["task"]


# TheHub #63509: the slowest kaniko run that compiled docker and compose (38.2m
# on 2 CPUs, 2026-12-31), plus the slowest container start among CI's last
# twelve kaniko steps on this worker. The cap counts the start too.
KANIKO_WORST_MINUTES = 38.2 + 6.3


def test_the_kaniko_cap_clears_a_build_that_compiles_both_programs() -> None:
    """PS-7, with the timeout audit's own headroom. The audit compares a whole
    job with the sum of its caps, so it would not warn before this one fires."""
    cap = timeout_audit.to_minutes(_plan_task("kaniko")["timeout"])
    assert cap is not None
    assert cap >= KANIKO_WORST_MINUTES * timeout_audit.HEADROOM_FLOOR, f"{cap}m"


# -- what it reports -----------------------------------------------------------


def _hook_reports(hook: str) -> list[dict[str, Any]]:
    return [t for t in _tasks(_job().get(hook)) if t["task"] == "report-to-hub"]


@pytest.mark.parametrize("hook", HOOKS)
def test_every_terminal_state_reports_its_own_stage_to_the_hub(hook: str) -> None:
    reports = _hook_reports(hook)
    assert len(reports) == 1, f"{JOB}/{hook} has {len(reports)} Hub reports, not one"
    params = reports[0]["params"]
    assert params["STAGE"] == STAGE
    assert params["STATUS"] == TERMINAL[hook]
    assert "HUB_URL" in params and "HUB_DEPLOY_TOKEN" in params
    if TERMINAL[hook] in ("failed", "errored"):
        assert params.get("JOB") == JOB
    # The reporter reads the commit from its `source` input. Here that is the
    # tool's checkout; unmapped, it would find none and file the report as a
    # pipeline apply.
    assert reports[0].get("input_mapping") == {"source": _tool_resource_name()}


def test_its_stage_is_its_own() -> None:
    """`build` reports `package_artifact` under the same commit; sharing it
    would let a red tool build turn the commit's image build red."""
    stages = {
        t["params"]["STAGE"]
        for j in _doc()["jobs"]
        if j["name"] != JOB
        for t in _tasks(j)
        if t["task"] == "report-to-hub" and isinstance(t.get("params"), dict)
    }
    assert STAGE not in stages


def test_it_never_writes_the_commits_check() -> None:
    assert not [t for t in _tasks(_job()) if t["task"] == "report-check-run"]


# -- the suite, before kaniko (review B1) ----------------------------------------


def _anchor(name: str) -> dict[str, Any]:
    found: dict[str, Any] = _doc()["anchors"][name]
    return found


def test_the_suite_runs_from_the_jobs_own_checkout() -> None:
    """The git resource hands over the whole commit, so the suite and
    deploy-tool/ are both in the checkout kaniko builds from."""
    task = _plan_task(SUITE)
    assert task.get("input_mapping") == {"source": _tool_resource_name()}
    assert {"name": "source"} in task["config"]["inputs"]
    script = _script(SUITE)
    assert f"python -B -m pytest {SUITE_DIR}" in script
    assert f"--confcutdir={SUITE_DIR}" in script, "backend/tests/conftest.py imports the app"


def test_the_suite_runs_in_thehub_ci_by_the_pinned_digest() -> None:
    """thehub-ci has pytest baked in, so nothing is installed at run time, and
    is pinned by digest. Its image_resource is the `thehub_ci` anchor's pin,
    written twice because YAML cannot build one from the other."""
    task = _plan_task(SUITE)
    assert "image" not in task and "file" not in task
    resource = task["config"]["image_resource"]
    assert resource == _anchor("thehub_ci_image")
    pin = _anchor("thehub_ci")
    assert resource["type"] == "registry-image"
    assert resource["source"] == {
        "repository": f"((registry))/{pin['THEHUB_CI_REPOSITORY']}",
        "tag": pin["THEHUB_CI_TAG"],
        "insecure": True,
    }
    assert resource["version"] == {"digest": pin["THEHUB_CI_DIGEST"]}
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", pin["THEHUB_CI_DIGEST"])
    assert not re.search(r"apt-get|pip3? install|apk add", _script(SUITE))


def test_the_job_comment_no_longer_leaves_the_suite_to_a_reader() -> None:
    """The comment used to tell the reader to check `unit` by hand before
    pinning; the suite step does that now, and the comment says so."""
    lines = PIPELINE.read_text(encoding="utf-8").splitlines()
    start = lines.index(f"  - name: {JOB}")
    top = start
    while top > 0 and lines[top - 1].lstrip().startswith("#"):
        top -= 1
    header = " ".join(" ".join(ln.lstrip("# ").split()) for ln in lines[top:start])
    assert "Pin a digest only from a green build" not in header
    assert f"`{SUITE}`" in header
    assert "0 skipped is the bar" in header


def _python_shim(tmp_path: Path) -> Path:
    """`python` on the PATH is this interpreter, which has pytest, as
    thehub-ci's has."""
    shim = tmp_path / "shim"
    shim.mkdir(exist_ok=True)
    python = shim / "python"
    python.write_text(
        f"#!/bin/sh\nexec '{Path(sys.executable).as_posix()}' \"$@\"\n", encoding="utf-8"
    )
    python.chmod(0o755)
    return shim


def _lay_out(tmp_path: Path, suite: dict[str, str] | None) -> None:
    """A checkout as the git resource hands it over: deploy-tool/ with its
    Dockerfile, backend/pytest.ini (TheHub's sets --color=yes), and the suite's
    files under backend/tests/unit/deploy_tool, or no such folder at all."""
    source = tmp_path / "source"
    tool = source / "deploy-tool"
    tool.mkdir(parents=True)
    (tool / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    (source / "backend" / "pytest.ini").parent.mkdir(parents=True)
    (source / "backend" / "pytest.ini").write_text(
        "[pytest]\naddopts = -v --color=yes\n", encoding="utf-8"
    )
    (tmp_path / "suite").mkdir()
    if suite is None:
        return
    folder = source / SUITE_DIR
    folder.mkdir(parents=True)
    for name, body in suite.items():
        (folder / name).write_text(body, encoding="utf-8")


def _run_suite(tmp_path: Path) -> tuple[int, str]:
    """The suite task's real script, with pytest from this interpreter."""
    sh = _bash()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "COV_CORE_"))}
    env["PATH"] = str(_python_shim(tmp_path)) + os.pathsep + os.environ.get("PATH", "")
    out = subprocess.run(
        [sh, "-ec", _script(SUITE)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    return out.returncode, out.stdout + out.stderr


def _walk_the_plan(tmp_path: Path) -> tuple[dict[str, tuple[int, str]], list[str]]:
    """The plan's tasks in the plan's order, as Concourse runs them: the first
    that fails stops the job. The suite and kaniko run as their real scripts
    (kaniko with a stub executor); resolve-sha's file is laid down by
    _run_kaniko and the scan is not reached here. Returns each task's (rc,
    output) and the arguments /kaniko/executor got, [] if it never ran."""
    ran: dict[str, tuple[int, str]] = {}
    executor: list[str] = []
    for step in _job()["plan"]:
        name = step.get("task")
        if name == SUITE:
            ran[name] = _run_suite(tmp_path)
        elif name == "kaniko":
            rc, out, executor = _run_kaniko(tmp_path)
            ran[name] = (rc, out)
        else:
            continue
        if ran[name][0] != 0:
            break
    return ran, executor


GREEN = {
    "test_tool.py": "def test_one():\n    assert True\n\n\ndef test_two():\n    assert True\n",
}
FAILING = "def test_bad():\n    assert 1 == 2\n"
SKIP_ONE = "import pytest\n\n\ndef test_three():\n    pytest.skip('POSIX only')\n"
# The suite's own conftest does this when it cannot find deploy-tool/.
SKIP_ALL = (
    "import pytest\n\n\n@pytest.fixture(autouse=True)\ndef _tool_present():\n"
    "    pytest.skip('deploy-tool/ is not mounted in the container layout')\n"
)
XFAIL = (
    "import pytest\n\n\n@pytest.mark.xfail(reason='known')\n"
    "def test_known():\n    assert False\n"
)
FAILED = "the deploy-tool suite failed"
# (the suite's files, or None for no suite folder; what the suite step says)
RED: dict[str, tuple[dict[str, str] | None, str]] = {
    "a failing test": ({**GREEN, "test_bad.py": FAILING}, f"{FAILED} (pytest exit 1)"),
    "a collection error": (
        {**GREEN, "test_broken.py": "import no_such_module_63480\n"},
        f"{FAILED} (pytest exit 2)",
    ),
    "one skipped test": ({**GREEN, "test_posix.py": SKIP_ONE}, "1 deploy-tool test(s) skipped"),
    "a conftest that skips every test": (
        {**GREEN, "conftest.py": SKIP_ALL},
        "2 deploy-tool test(s) skipped",
    ),
    "an xfail": ({**GREEN, "test_known.py": XFAIL}, "1 deploy-tool test(s) skipped"),
    "no tests at all": ({"__init__.py": ""}, f"{FAILED} (pytest exit 5)"),
    "no suite folder": (None, "has no backend/tests/unit/deploy_tool"),
}


def test_a_green_suite_lets_kaniko_build(tmp_path: Path) -> None:
    _lay_out(tmp_path, GREEN)
    ran, executor = _walk_the_plan(tmp_path)
    assert list(ran) == [SUITE, "kaniko"], ran
    rc, out = ran[SUITE]
    assert rc == 0, out
    assert "deploy-tool suite: 2 passed, 0 skipped" in out, out
    assert ran["kaniko"][0] == 0, ran["kaniko"][1]
    assert executor, "kaniko never ran after a green suite"


@pytest.mark.parametrize("case", sorted(RED))
def test_a_red_or_skipped_suite_stops_the_job_before_kaniko(tmp_path: Path, case: str) -> None:
    files, said = RED[case]
    _lay_out(tmp_path, files)
    ran, executor = _walk_the_plan(tmp_path)
    assert SUITE in ran, "the plan never ran the suite"
    rc, out = ran[SUITE]
    assert rc != 0, out
    assert said in out, out
    assert "kaniko" not in ran and executor == [], f"{EXECUTOR} ran after {case}: {executor}"


def test_a_skip_is_named_in_the_log(tmp_path: Path) -> None:
    """The log says which test skipped and why, so the fix is one read away."""
    _lay_out(tmp_path, RED["one skipped test"][0])
    rc, out = _run_suite(tmp_path)
    assert rc != 0, out
    assert re.search(r"skipped: \S*test_posix::test_three \(.*POSIX only\)", out), out


# -- kaniko --------------------------------------------------------------------


def _busybox(tmp_path: Path) -> Path:
    box = tmp_path / "busybox"
    box.mkdir(exist_ok=True)
    for tool in BUSYBOX:
        real = shutil.which(tool)
        if real is None:
            continue
        wrapper = box / tool
        wrapper.write_text(f"#!/bin/sh\nexec '{Path(real).as_posix()}' \"$@\"\n", encoding="utf-8")
        wrapper.chmod(0o755)
    return box


def _bash() -> str:
    sh = shutil.which("bash")
    if sh is None or shutil.which("rm") is None:
        pytest.skip("no bash on this host")
    return sh


def _run_kaniko(
    tmp_path: Path, digest: str | None = DIGEST, dockerfile: bool = True
) -> tuple[int, str, list[str]]:
    """The kaniko task's script with a stub executor. Returns (rc, output, args)."""
    sh = _bash()
    rm = shutil.which("rm")
    assert rm is not None
    box = _busybox(tmp_path)
    write = ""
    if digest is not None:
        write = f"  [ \"$prev\" = --digest-file ] && printf '%s' '{digest}' > \"$a\"\n"
    stub = tmp_path / "executor"
    stub.write_text(
        "#!/bin/sh\nprev=''\nfor a in \"$@\"; do echo \"ARG $a\";\n"
        f"{write}"
        "  prev=\"$a\"; done\n"
        f"'{Path(rm).as_posix()}' -f '{box.as_posix()}'/*\n",
        encoding="utf-8",
    )
    (tmp_path / "meta").mkdir(exist_ok=True)
    (tmp_path / "meta" / "sha").write_text(SHA, encoding="utf-8")
    (tmp_path / "built").mkdir(exist_ok=True)
    tool = tmp_path / "source" / "deploy-tool"
    tool.mkdir(parents=True, exist_ok=True)
    if dockerfile:
        (tool / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    script = _script("kaniko")
    assert EXECUTOR in script, f"{JOB}/kaniko no longer calls {EXECUTOR}"
    out = subprocess.run(
        [sh, "-ec", script.replace(EXECUTOR, f"'{Path(sh).as_posix()}' '{stub.as_posix()}'")],
        cwd=tmp_path,
        env={"REGISTRY": REGISTRY, "PATH": str(box)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    text = out.stdout + out.stderr
    args = [line[4:] for line in out.stdout.splitlines() if line.startswith("ARG ")]
    return out.returncode, text, args


def test_kaniko_builds_the_tool_in_its_own_folder_and_pushes_estate_stack_deploy(
    tmp_path: Path,
) -> None:
    rc, out, args = _run_kaniko(tmp_path)
    assert rc == 0, out
    assert args[args.index("--context") + 1] == "source/deploy-tool"
    assert args[args.index("--dockerfile") + 1] == "source/deploy-tool/Dockerfile"
    assert args[args.index("--destination") + 1] == f"{REPO}:{SHA}"
    assert args[args.index("--label") + 1] == f"org.opencontainers.image.revision={SHA}"
    assert "--digest-file" in args
    for flag in ("--single-snapshot", "--compressed-caching=false"):
        assert flag in args, flag


def test_kaniko_passes_the_commit_as_stack_deploy_build_sha(tmp_path: Path) -> None:
    """Review B2. TheHub's deploy-tool/Dockerfile takes STACK_DEPLOY_BUILD_SHA
    as a build argument, defaults it to `unknown` and bakes it into the image's
    environment and revision label; the runbook's install check reads it. With
    no build argument every CI image would say `unknown`."""
    rc, out, args = _run_kaniko(tmp_path)
    assert rc == 0, out
    build_args = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg == "--build-arg"]
    named = [arg for arg in build_args if arg.startswith("STACK_DEPLOY_BUILD_SHA=")]
    assert named == [f"STACK_DEPLOY_BUILD_SHA={SHA}"], build_args


def test_kaniko_prints_no_digest_line_of_its_own(tmp_path: Path) -> None:
    """The line means "built and scanned clean", so the scan prints it."""
    rc, out, _ = _run_kaniko(tmp_path)
    assert rc == 0, out
    assert not PUSHED.search(out), out
    assert (tmp_path / "built" / "digest").read_text(encoding="utf-8") == DIGEST


@pytest.mark.parametrize("digest", [None, "", "sha256:xyz", "sha256:" + "e" * 63, HEX])
def test_a_digest_that_is_not_sha256_hex_fails_the_build(
    tmp_path: Path, digest: str | None
) -> None:
    rc, out, _ = _run_kaniko(tmp_path, digest=digest)
    assert rc != 0, out
    assert "not sha256:<64 hex>" in out, out


def test_a_commit_with_no_dockerfile_fails_by_name_before_kaniko(tmp_path: Path) -> None:
    """A commit that deletes deploy-tool/ matches the path filter too."""
    rc, out, args = _run_kaniko(tmp_path, dockerfile=False)
    assert rc != 0
    assert args == [], "kaniko ran with no Dockerfile"
    assert "deploy-tool/Dockerfile" in out


# -- the scan, and the digest line -----------------------------------------------


def _run_scan(
    tmp_path: Path, trivy_rc: int, digest: str | None = DIGEST
) -> tuple[int, str, list[str]]:
    """The scan task's script with a stub trivy. Returns (rc, output, trivy's args).
    With `digest=None` it scans what an earlier step left in built/digest."""
    sh = _bash()
    box = _busybox(tmp_path)
    calls = tmp_path / "trivy-args"
    stub = box / "trivy"
    stub.write_text(
        "#!/bin/sh\n"
        f"for a in \"$@\"; do printf '%s\\n' \"$a\" >> '{calls.as_posix()}'; done\n"
        f"echo 'Total: 0 (CRITICAL: 0)'\nexit {trivy_rc}\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    for name in ("meta", "built", "infra"):
        (tmp_path / name).mkdir(exist_ok=True)
    (tmp_path / "meta" / "sha").write_text(SHA, encoding="utf-8")
    if digest is not None:
        (tmp_path / "built" / "digest").write_text(digest, encoding="utf-8")
    out = subprocess.run(
        [sh, "-ec", _script("scan-image")],
        cwd=tmp_path,
        env={"REGISTRY": REGISTRY, "PATH": str(box)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    args = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
    return out.returncode, out.stdout + out.stderr, args


def test_a_clean_scan_prints_the_digest_line_once(tmp_path: Path) -> None:
    rc, out, args = _run_scan(tmp_path, trivy_rc=0)
    assert rc == 0, out
    assert PUSHED.findall(out) == [(f"{REPO}:{SHA}", DIGEST)], out
    assert out.rstrip().splitlines()[-1] == f"pushed {REPO}:{SHA} at {DIGEST}"


def test_the_scan_reads_the_pushed_digest_not_the_tag(tmp_path: Path) -> None:
    """A tag can move between the push and the scan; a digest cannot."""
    _, _, args = _run_scan(tmp_path, trivy_rc=0)
    assert args[:2] == ["image", f"{REPO}@{DIGEST}"], args
    assert f"{REPO}:{SHA}" not in args


def test_the_scan_judges_the_digest_kaniko_wrote(tmp_path: Path) -> None:
    """Review N3, run end to end: the digest kaniko wrote to built/digest is
    the one the scan scans and the one its line prints."""
    pushed = "sha256:" + "7" * 64
    rc, out, _ = _run_kaniko(tmp_path, digest=pushed)
    assert rc == 0, out
    rc, out, args = _run_scan(tmp_path, trivy_rc=0, digest=None)
    assert rc == 0, out
    assert args[:2] == ["image", f"{REPO}@{pushed}"], args
    assert PUSHED.findall(out) == [(f"{REPO}:{SHA}", pushed)], out


def test_the_scan_blocks_on_a_fixable_critical_as_the_pre_live_scan_does(tmp_path: Path) -> None:
    """TheHub's deploy.sh Step 4.45 (TheHub #60649): a fixable CRITICAL
    blocks, a no-fix CRITICAL never does (no rebuild could remediate it)."""
    _, _, args = _run_scan(tmp_path, trivy_rc=0)
    assert args[args.index("--severity") + 1] == "CRITICAL"
    assert "--ignore-unfixed" in args
    assert args[args.index("--scanners") + 1] == "vuln"
    found = args[args.index("--exit-code") + 1]
    assert found not in ("0", "1"), (
        "the found-a-vulnerability code must differ from trivy's own error exit"
    )


def test_a_fixable_critical_fails_the_build_and_prints_no_digest_line(tmp_path: Path) -> None:
    probe, run = tmp_path / "probe", tmp_path / "run"
    probe.mkdir()
    run.mkdir()
    _, _, args = _run_scan(probe, trivy_rc=0)
    found = int(args[args.index("--exit-code") + 1])
    rc, out, _ = _run_scan(run, trivy_rc=found)
    assert rc != 0, out
    assert not PUSHED.search(out), out
    assert not (run / "infra" / "reason").exists(), "a verdict is not an infrastructure fault"


def test_a_scan_that_could_not_run_is_an_infrastructure_fault_not_a_verdict(tmp_path: Path) -> None:
    """hub_report reads infra/reason and reports `errored`, not `failed`."""
    rc, out, _ = _run_scan(tmp_path, trivy_rc=1)
    assert rc != 0, out
    assert not PUSHED.search(out), out
    reason = (tmp_path / "infra" / "reason").read_text(encoding="utf-8")
    assert "NOT A VERDICT" in reason


@pytest.mark.parametrize("digest", ["", "sha256:nothex", HEX])
def test_a_bad_digest_is_never_scanned_or_printed(tmp_path: Path, digest: str) -> None:
    rc, out, args = _run_scan(tmp_path, trivy_rc=0, digest=digest)
    assert rc != 0, out
    assert args == [], "trivy ran on a digest that is not sha256:<64 hex>"
    assert not PUSHED.search(out), out


def test_the_digest_line_is_printed_by_one_step() -> None:
    scripts = {
        t["task"]: str(t["config"]["run"]["args"][-1])
        for t in _tasks(_job()["plan"])
        if "config" in t
    }
    printing = sorted(name for name, body in scripts.items() if 'echo "pushed ' in body)
    assert printing == ["scan-image"], printing
    assert scripts["scan-image"].count('echo "pushed ') == 1


# -- the public text ---------------------------------------------------------------

# Hosts, addresses, host paths and allowlists, by their general shape. A
# public test cannot list the estate's own machine names without publishing
# them, so those are a review item (TheHub #63480 AC2); a numbered name such
# as `<word>-<n>` is caught here. The registry is `((registry))`; the git URI
# is the same public one `source` uses.
FORBIDDEN = {
    "an IPv4 address": re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    "a host name": re.compile(
        r"\b(?!github\.com\b)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:net|com|org|io|lan|local|home|internal)\b",
        re.I,
    ),
    "a named machine": re.compile(
        r"\b[a-z]+-\d+\b|\blocalhost\b|host\.docker\.internal", re.I
    ),
    "a host path": re.compile(
        r"(?<![\w./-])/(?:etc|srv|opt|var|home|root|usr/local)/|\b[A-Za-z]:\\"
    ),
    "an allowlist or key detail": re.compile(
        r"allow-?list|authori[sz]ed_keys|sudoers?\b|forced[ -]command", re.I
    ),
}


def _raw_entry(lines: list[str], name: str) -> str:
    """One `  - name: <name>` entry as written, with the comments above it."""
    start = lines.index(f"  - name: {name}")
    end = next(
        (i for i in range(start + 1, len(lines)) if re.match(r"^  - name: |^\S", lines[i])),
        len(lines),
    )
    while end > start and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
        end -= 1
    top = start
    while top > 0 and (not lines[top - 1].strip() or lines[top - 1].lstrip().startswith("#")):
        top -= 1
    return "\n".join(lines[top:end])


def test_the_public_job_text_names_no_host_address_path_or_allowlist() -> None:
    lines = PIPELINE.read_text(encoding="utf-8").splitlines()
    text = _raw_entry(lines, JOB) + "\n" + _raw_entry(lines, _tool_resource_name())
    assert "estate/stack-deploy" in text
    hits = {
        what: sorted(set(m.group(0) for m in rx.finditer(text)))
        for what, rx in FORBIDDEN.items()
    }
    assert not any(hits.values()), hits


def test_the_hygiene_check_can_fail() -> None:
    planted = "\n".join(
        [
            "  # pushed to 192.0.2.7 from /etc/example/ on host-2",
            "  - name: x",
            "    uri: ssh://registry.example.net/allowlist",
        ]
    )
    hits = {what for what, rx in FORBIDDEN.items() if rx.search(planted)}
    assert hits == set(FORBIDDEN), sorted(set(FORBIDDEN) - hits)
