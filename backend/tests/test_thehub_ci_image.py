"""TheHub's pre-baked CI image, pinned by digest, and its drift check (TheHub #62438, PR A).

A pull request's unit run (62722, not built here) needs TheHub's whole
dependency set, Postgres with pgvector, node and git. Installing them per run
is ~200 s of every unit build on develop (62416). PR A bakes them once:

  AC1  `deploy/images/thehub-ci/Dockerfile`, built by Delivery with build.sh
       from TheHub develop's requirements.txt blob and pushed to the local
       registry; the pipeline pins tag, digest AND the sha256 of the
       requirements.txt it was built from, in one anchor (`thehub_ci`), and
       the compose entry names the same reference. The image never floats:
       a refresh is a pin-only commit.
  drift  "built when requirements change" under that pin: every night
       gate-smoke compares develop's requirements.txt with the pinned hash,
       and a mismatch reaches the Hub as a failed `thehub_ci_drift` stage
       (one CI incident per drift, keyed by the new hash), never as a red
       gate-smoke.
  AC2  (the shape half, extended 2026-12-06) a task that runs TheHub's unit
       tier for a pull request names thehub-ci by the anchor's digest, and
       every step of the TheHub pipeline can be placed on a worker
       deploy/concourse plans. No pull request runs the unit tier yet; the
       checks are proven on built examples and hold whatever adds one.

The environment matches develop's `unit` lane (same base as TheHub's
backend/Dockerfile, Debian's postgresql + pgvector, nodejs, git,
build-essential, and since #62673 pwsh 7.5.13 by the lane's own sha256). pip
stays: 62722 installs a pull request's changed requirements.txt over the
baked set at run time. Delivery builds it with build.sh, beside the
Dockerfile, which takes develop's requirements.txt from git, never from a
working tree (test_thehub_ci_build_script.py).
"""

from __future__ import annotations

import copy
import hashlib
import http.server
import json
import os
import re
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml"
COMPOSE = ROOT / "deploy" / "concourse" / "docker-compose.yml"
DOCKERFILE = ROOT / "deploy" / "images" / "thehub-ci" / "Dockerfile"

BASE = "python:3.14-slim@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f"
ZERO_DIGEST = "sha256:" + "0" * 64
ZERO_HASH = "0" * 64
KEYS = {
    "THEHUB_CI_REPOSITORY", "THEHUB_CI_TAG", "THEHUB_CI_DIGEST", "THEHUB_CI_REQUIREMENTS_SHA256",
}


def _doc() -> dict[str, Any]:
    doc: dict[str, Any] = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return doc


def _anchor() -> dict[str, str]:
    pin = _doc().get("anchors", {}).get("thehub_ci")
    assert isinstance(pin, dict), "thehub.yml has no `thehub_ci` anchor"
    return {k: str(v) for k, v in pin.items()}


def _code() -> str:
    """The Dockerfile without its comment lines."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def _walk(step: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(step, dict):
        return
    if "task" in step:
        yield step
    for key in ("try", "do"):
        inner = step.get(key)
        if isinstance(inner, dict):
            yield from _walk(inner)
        elif isinstance(inner, list):
            for s in inner:
                yield from _walk(s)


def _job(name: str) -> dict[str, Any]:
    return next(j for j in _doc()["jobs"] if j["name"] == name)


def _drift_step() -> tuple[int, dict[str, Any], dict[str, Any]]:
    plan = _job("gate-smoke")["plan"]
    for i, step in enumerate(plan):
        for task in _walk(step):
            if task["task"] == "thehub-ci-drift":
                return i, step, task
    raise AssertionError("gate-smoke has no thehub-ci-drift task")


# -- AC1: the image and its pin --------------------------------------------


def test_the_anchor_pins_tag_digest_and_requirements_hash() -> None:
    pin = _anchor()
    assert set(pin) == KEYS
    assert pin["THEHUB_CI_REPOSITORY"] == "mykronos/thehub-ci"
    assert re.fullmatch(r"\d+-p\d{8}", pin["THEHUB_CI_TAG"]), "a tag with its recipe date"
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", pin["THEHUB_CI_DIGEST"])
    assert re.fullmatch(r"[0-9a-f]{64}", pin["THEHUB_CI_REQUIREMENTS_SHA256"])


def test_the_pin_is_what_delivery_pushed_not_the_placeholder() -> None:
    """Red on purpose until Delivery's push is pinned (the #1249 flow)."""
    pin = _anchor()
    assert pin["THEHUB_CI_DIGEST"] != ZERO_DIGEST, "thehub-ci is still the placeholder digest"
    assert pin["THEHUB_CI_REQUIREMENTS_SHA256"] != ZERO_HASH, (
        "thehub-ci's requirements hash is still the placeholder")


def test_the_compose_entry_names_the_pinned_image_and_never_starts() -> None:
    pin = _anchor()
    svc = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["thehub-ci"]
    want = (f"${{REGISTRY:-localhost:5000}}/{pin['THEHUB_CI_REPOSITORY']}:"
            f"{pin['THEHUB_CI_TAG']}@{pin['THEHUB_CI_DIGEST']}")
    assert svc["image"] == want
    assert svc["x-mykronos-role"] == "tool", "the containers lane scans it as a tool"
    assert svc["profiles"] == ["thehub-ci"], "`up` never starts it"


def _run_holding(marker: str) -> str:
    """The one RUN instruction (with its continuation lines) that contains `marker`."""
    runs = re.findall(r"(?m)^RUN (?:.*\\\n)*.*$", _code())
    (run,) = [r for r in runs if marker in r]
    return run


def _stages() -> list[str]:
    """The Dockerfile split at each FROM; the last is what ships (TheHub #63063)."""
    parts = re.split(r"(?m)^(?=FROM )", _code())
    return [p for p in parts if p.startswith("FROM ")]


def test_the_dockerfile_bakes_develops_unit_environment() -> None:
    code = _code()
    final = _stages()[-1]
    assert re.search(rf"^ARG BASE_IMAGE={re.escape(BASE)}$", code, re.M), "a pinned default"
    assert final.startswith("FROM ${BASE_IMAGE}"), "the shipped stage is the pinned base"
    assert re.search(r'^SHELL \["/bin/bash", "-o", "pipefail", "-c"\]$', final, re.M), (
        "a pipe in a RUN fails when any stage fails")
    # TheHub #63063: what develop's unit lane runs (62722): git, a local postgres with
    # pgvector, node and pwsh; the toolchain and Debian's node are not in the final stage.
    for pkg in ("git", "postgresql"):
        assert re.search(rf"\b{re.escape(pkg)}\b", final), f"{pkg} is not installed"
    assert "pgvector" in final, "library_items.embedding needs pgvector"
    assert re.search(r"pip install [^\n]*-r requirements\.txt", final)
    for baked in ("requirements.sha256", "pip-freeze.txt", "pwsh-version.txt"):
        assert f"/opt/thehub-ci/{baked}" in code, f"{baked} is not baked in for the pin review"
    assert "pip freeze --all" in code


def _lane_pwsh() -> tuple[str, dict[str, str]]:
    """The version and per-arch sha256 develop's unit lane installs (#62673)."""
    text = PIPELINE.read_text(encoding="utf-8")
    versions = set(re.findall(r"^\s*PWSH_VERSION=(\S+)$", text, re.M))
    hashes = dict(re.findall(r"PWSH_ARCH=(x64|arm64);\s+PWSH_SHA256=([0-9a-f]{64})", text))
    assert len(versions) == 1 and set(hashes) == {"x64", "arm64"}, (versions, hashes)
    return versions.pop(), hashes


def test_the_image_carries_the_lanes_pwsh_by_its_version_and_hash() -> None:
    """The lane runs the pwsh-gated tests with REQUIRE_PWSH=1; a pull request
    must be judged on them too, by the same verified binary."""
    version, hashes = _lane_pwsh()
    code = _code()
    assert f"PWSH_VERSION={version}" in code
    for arch, digest in hashes.items():
        assert re.search(rf"PWSH_ARCH={arch};\s+PWSH_SHA256={digest}", code), arch
    # TheHub #63063 review (nit 1): this RUN's own check, not another stage's.
    run = _run_holding("PWSH_VERSION=")
    assert "sha256sum -c" in run, "pwsh's own RUN verifies its tarball"
    assert run.index("sha256sum -c") < run.index("tar -xzf"), "verified before it is unpacked"
    assert "libicu" in code, ".NET's globalization"
    assert "$PSVersionTable.PSVersion" in code, "the version is asserted, not assumed"


def test_the_dockerfile_refuses_a_requirements_file_with_carriage_returns(tmp_path: Path) -> None:
    """A Windows checkout (core.autocrlf) turns requirements.txt CRLF, and its
    sha256 is then not develop's: the image would read as stale forever."""
    # TheHub #63063: each stage that reads requirements.txt (wheels and final) guards it.
    guards = [ln.strip().rstrip("\\").strip() for ln in _code().splitlines()
              if "$'\\r'" in ln and "requirements.txt" in ln]
    assert len(guards) == 2, guards
    for guard in guards:
        guard = guard.removeprefix("RUN ").removeprefix("&& ")
        (tmp_path / "requirements.txt").write_bytes(b"a==1\r\nb==2\r\n")
        bad = subprocess.run(["bash", "-o", "pipefail", "-c", guard], cwd=tmp_path,
                             capture_output=True, text=True)
        assert bad.returncode != 0 and "CR" in bad.stderr + bad.stdout
        (tmp_path / "requirements.txt").write_bytes(b"a==1\nb==2\n")
        good = subprocess.run(["bash", "-o", "pipefail", "-c", guard], cwd=tmp_path)
        assert good.returncode == 0


CONSTRAINTS = DOCKERFILE.parent / "test-constraints.txt"


def test_every_pip_install_takes_the_constraints_file() -> None:
    """The argument shape only: TheHub's requirements.txt is floors (>=), so
    what resolves is recorded (pip freeze --all) and pinned by the image's
    digest; the test runner's own stack is exact, from test-constraints.txt."""
    code = " ".join(ln for ln in DOCKERFILE.read_text(encoding="utf-8").splitlines()
                    if not ln.lstrip().startswith("#"))
    # TheHub #63063: the wheels stage builds under the constraints; the final
    # stage installs those wheels offline, under the same constraints.
    installs = re.findall(r"pip3? install ([^&]*)", code)
    assert installs, "the image installs TheHub's requirements"
    for args in installs:
        words = [w for w in args.split() if w != "\\"]
        assert words == ["--no-cache-dir", "--no-index", "--find-links", "/wheels",
                         "-c", "test-constraints.txt", "-r", "requirements.txt"]
    builds = re.findall(r"pip3? wheel ([^&\n]*)", _code())
    assert builds, "the wheels stage builds TheHub's requirements"
    for args in builds:
        words = [w for w in args.split() if w != "\\"]
        assert words == ["--no-cache-dir", "-c", "test-constraints.txt", "-r", "requirements.txt",
                         "-w", "/wheels"]
    pins = [ln.strip() for ln in CONSTRAINTS.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")]
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9][0-9A-Za-z.+-]*", p) for p in pins), pins
    names = {p.split("==")[0].lower() for p in pins}
    assert {"pytest", "pluggy", "iniconfig", "packaging", "pygments"} <= names
    assert "pytest==9.2.0" in pins, "what develop's unit lane resolved"


def test_the_containers_lane_scores_it_as_a_tool(tmp_path: Path) -> None:
    """Its findings stay listed but out of the risk score (#666): estate_images
    derives the compose role, annotate_reports stamps `mykronosRole: tool` on
    the image's Trivy report, the adapter carries it onto every finding, and
    the Oracle's `exclude_tool_images` leaves them out. No image label is read."""
    from mykronos import estate_images

    derivation = estate_images.derive(ROOT, {"REGISTRY": "reg:5000"})
    pin = _anchor()
    ref = f"reg:5000/{pin['THEHUB_CI_REPOSITORY']}:{pin['THEHUB_CI_TAG']}@{pin['THEHUB_CI_DIGEST']}"
    roles = {i["reference"]: i.get("role") for i in derivation.as_dict()["images"]}
    assert roles.get(ref) == "tool", roles.get(ref)
    report = tmp_path / "thehub-ci.sarif"
    report.write_text(json.dumps({"runs": [{"properties": {"imageName": ref}}]}))
    assert estate_images.annotate_reports(derivation, tmp_path)["tool_reports"] == 1
    run = json.loads(report.read_text())["runs"][0]
    assert run["properties"]["mykronosRole"] == "tool"


# -- AC2: a pull request's unit tier runs thehub-ci by digest, on a planned worker


# The jobs that judge a TheHub pull request: pr-gates, and gate-smoke, which
# runs pr-gates' steps (the `pr_gates_task` anchor) every night on a fixed head.
PR_JOBS = ("pr-gates", "gate-smoke")
# TheHub's unit tier: `tests/unit` itself, as an argument or a value, not a
# path below it (pr-gates' `gates` runs one SBOM test in tests/unit/scripts).
UNIT_TIER = re.compile(r"(?<![\w/.-])tests/unit/?(?![\w/.-])")
LINUX_WORKER = ROOT / "deploy" / "concourse" / "linux-worker"
HOOKS = ("on_success", "on_failure", "on_error", "on_abort", "ensure")


def _steps(node: Any) -> Iterator[dict[str, Any]]:
    """Every get, put and task of a plan, hooks included: tags place a hook too."""
    if isinstance(node, list):
        for item in node:
            yield from _steps(item)
        return
    if not isinstance(node, dict):
        return
    if any(key in node for key in ("task", "get", "put")):
        yield node
    for key in ("do", "in_parallel", "aggregate"):
        inner = node.get(key)
        yield from _steps(inner.get("steps") if isinstance(inner, dict) else inner)
    for key in ("try", *HOOKS):
        if key in node:
            yield from _steps(node[key])


def _run_text(task: dict[str, Any]) -> str:
    run = (task.get("config") or {}).get("run") or {}
    return "\n".join([str(run.get("path", "")), *(str(a) for a in run.get("args") or [])])


def _is_unit_task(task: dict[str, Any]) -> bool:
    return bool(UNIT_TIER.search(_run_text(task))) or bool(
        re.search(r"(^|-)unit(-|$)", str(task["task"])))


def _pr_unit_tasks(doc: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [(job["name"], step) for job in doc["jobs"] if job["name"] in PR_JOBS
            for step in _steps(job.get("plan")) if "task" in step and _is_unit_task(step)]


def _planned_workers() -> set[frozenset[str]]:
    """The tag set of each worker deploy/concourse defines: this host's
    compose workers, and the linux-worker compose's default tags plus each
    WORKER_TAGS its .env.example names (linux-3's `linux,small`)."""
    planned: set[frozenset[str]] = set()
    for svc in yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"].values():
        if svc.get("command") == "worker":
            tag = str((svc.get("environment") or {}).get("CONCOURSE_TAG") or "")
            planned.add(frozenset(t.strip() for t in tag.split(",") if t.strip()))
    linux = yaml.safe_load((LINUX_WORKER / "docker-compose.yml").read_text(encoding="utf-8"))
    tag = str(linux["x-worker-env"]["CONCOURSE_TAG"])
    default = re.fullmatch(r"\$\{WORKER_TAGS:-([\w,-]+)\}", tag)
    assert default, tag
    env_example = (LINUX_WORKER / ".env.example").read_text(encoding="utf-8")
    for value in (default.group(1), *re.findall(r"WORKER_TAGS=([\w,-]+)", env_example)):
        planned.add(frozenset(value.split(",")))
    return planned


def _placeable(tags: Any, planned: set[frozenset[str]]) -> bool:
    """Concourse runs a tagged step on a worker carrying ALL its tags, and an
    untagged step only on an untagged worker."""
    want = frozenset(tags or ())
    return any(want <= worker if want else not worker for worker in planned)


def _unit_task_faults(task: dict[str, Any], pin: dict[str, str],
                      planned: set[frozenset[str]]) -> list[str]:
    name = task["task"]
    faults = [f"{name}: its image comes from `{key}:`, not the thehub_ci image_resource"
              for key in ("file", "image") if key in task]
    resource = (task.get("config") or {}).get("image_resource") or {}
    source = resource.get("source") or {}
    want = f"((registry))/{pin['THEHUB_CI_REPOSITORY']}"
    if source.get("repository") != want:
        faults.append(f"{name}: runs {source.get('repository') or 'no image_resource'}, not {want}")
    digest = (resource.get("version") or {}).get("digest")
    if resource and not digest:
        faults.append(f"{name}: names its image by tag alone, with no version digest")
    elif digest and digest != pin["THEHUB_CI_DIGEST"]:
        faults.append(f"{name}: digest {digest} is not the thehub_ci anchor's")
    if source.get("tag") not in (None, pin["THEHUB_CI_TAG"]):
        faults.append(f"{name}: tag {source.get('tag')} is not the thehub_ci anchor's")
    if not _placeable(task.get("tags"), planned):
        faults.append(f"{name}: tags {task.get('tags')}, which no planned worker carries")
    return faults


def test_the_planned_workers_are_the_ones_deploy_concourse_defines() -> None:
    """This host's untagged worker and its `thehub` one, the linux workers'
    `linux`, and linux-3's `linux,small` (the staging host's, #62099). A new
    worker's tags reach this set through its compose file or .env.example."""
    assert _planned_workers() == {
        frozenset(), frozenset({"thehub"}), frozenset({"linux"}), frozenset({"linux", "small"}),
    }


def test_the_unit_tier_finder_sees_develops_unit_lanes() -> None:
    """A finder that matched nothing would pass every pull request check below."""
    found = {(job["name"], step["task"]) for job in _doc()["jobs"]
             for step in _steps(job.get("plan")) if "task" in step and _is_unit_task(step)}
    assert {("unit", "pytest-on-linux"), ("post-merge", "grade")} <= found, found
    assert ("pr-gates", "gates") not in found, "one SBOM test below tests/unit is not the tier"


def test_every_pull_request_unit_task_runs_thehub_ci_by_digest_on_a_planned_worker() -> None:
    doc = _doc()
    assert set(PR_JOBS) <= {job["name"] for job in doc["jobs"]}, "a renamed job hides its tasks"
    pin, planned = _anchor(), _planned_workers()
    faults = [f"{job}/{fault}" for job, task in _pr_unit_tasks(doc)
              for fault in _unit_task_faults(task, pin, planned)]
    assert faults == [], faults


def test_every_step_of_the_thehub_pipeline_can_be_placed() -> None:
    """A step whose tags no worker carries waits for one forever: in Concourse
    8.3 the wait comes before a step's own timeout starts."""
    doc, planned = _doc(), _planned_workers()
    stranded = [f"{job['name']}/{step.get('task') or step.get('get') or step.get('put')}: "
                f"{step.get('tags')}" for job in doc["jobs"] for step in _steps(job.get("plan"))
                if not _placeable(step.get("tags"), planned)]
    stranded += [f"{kind} {item['name']}: {item.get('tags')}"
                 for kind in ("resources", "resource_types") for item in doc.get(kind) or []
                 if not _placeable(item.get("tags"), planned)]
    assert stranded == [], stranded


def test_the_unit_task_checks_can_fail() -> None:
    pin, planned = _anchor(), _planned_workers()
    good: dict[str, Any] = {
        "task": "unit-shard", "tags": ["thehub"],
        "config": {
            "platform": "linux",
            "image_resource": {
                "type": "registry-image",
                "source": {"repository": f"((registry))/{pin['THEHUB_CI_REPOSITORY']}",
                           "tag": pin["THEHUB_CI_TAG"], "insecure": True},
                "version": {"digest": pin["THEHUB_CI_DIGEST"]},
            },
            "run": {"path": "bash", "args": ["-c", "python -m pytest -n 2 tests/unit"]},
        },
    }
    assert _unit_task_faults(good, pin, planned) == []

    def source(t: dict[str, Any]) -> dict[str, Any]:
        found: dict[str, Any] = t["config"]["image_resource"]["source"]
        return found

    bad = {
        "another image": lambda t: source(t).update(repository="((registry))/mykronos/ci-tools"),
        "another registry": lambda t: source(t).update(repository="docker.io/mykronos/thehub-ci"),
        "a tag-only reference": lambda t: t["config"]["image_resource"].pop("version"),
        "another digest": lambda t: t["config"]["image_resource"].update(
            version={"digest": "sha256:" + "f" * 64}),
        "another tag": lambda t: source(t).update(tag="2-p20990101"),
        "an artifact image": lambda t: t.update(image="thehub-image"),
        "a config file": lambda t: t.update(file="source/ci/unit.yml"),
        "an unplanned tag": lambda t: t.update(tags=["pr-check"]),
        "tags no single worker carries": lambda t: t.update(tags=["linux", "thehub"]),
    }
    for case, mutate in bad.items():
        task = copy.deepcopy(good)
        mutate(task)
        assert _unit_task_faults(task, pin, planned), case

    def unit(script: str, name: str = "gates") -> bool:
        return _is_unit_task({"task": name, "config": {"run": {"path": "bash",
                                                               "args": ["-c", script]}}})

    assert unit("python -m pytest tests/unit tests/integration -q")
    assert unit("TIER=tests/unit\npytest \"$TIER\"")
    assert unit("pytest -n 2 tests/unit/")
    assert unit("true", name="unit")
    assert not unit("python3 -m pytest --noconftest tests/unit/scripts/test_sbom.py")
    assert not unit("ls backend/tests/unitary")


# -- the drift check --------------------------------------------------------


def test_gate_smoke_checks_drift_first_and_it_can_never_fail_the_job() -> None:
    i, step, task = _drift_step()
    plan = _job("gate-smoke")["plan"]
    names = [s.get("task") for s in plan]
    assert i < names.index("smoke-inputs"), "before the gates' own work"
    assert "try" in step, "a drift report is a signal, never a red gate-smoke"
    assert task["tags"] == ["thehub"], "this host: it posts to the Hub"
    assert task["config"]["image_resource"]["source"]["repository"].endswith("/mykronos/ci-tools")
    params = task["params"]
    for key in KEYS | {"HUB_URL", "HUB_DEPLOY_TOKEN"}:
        assert key in params, key
    assert params["THEHUB_CI_REQUIREMENTS_SHA256"] == _anchor()["THEHUB_CI_REQUIREMENTS_SHA256"]
    script = "\n".join(task["config"]["run"]["args"])
    assert not re.search(r"apt-get|pip3? install|apk add", script), "plumbing installs nothing"


class _Hub(http.server.BaseHTTPRequestHandler):
    posts: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def do_POST(self) -> None:  # noqa: N802 - the stdlib's name
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        _Hub.posts.append((self.path, dict(self.headers), json.loads(body)))
        self.send_response(201)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *_: Any) -> None:
        pass


@pytest.fixture
def hub() -> Iterator[str]:
    _Hub.posts = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _Hub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


SHA = "c" * 40


def _run(tmp_path: Path, requirements: bytes | None, want: str, url: str,
         extra: dict[str, bytes] | None = None) -> subprocess.CompletedProcess[str]:
    """`extra` paths are from the repository root, as the lane's install loop."""
    backend = tmp_path / "source" / "backend"
    backend.mkdir(parents=True)
    if requirements is not None:
        (backend / "requirements.txt").write_bytes(requirements)
    for name, data in (extra or {}).items():
        (tmp_path / "source" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "source" / name).write_bytes(data)
    (tmp_path / "source" / ".git").mkdir()
    (tmp_path / "source" / ".git" / "HEAD").write_text(SHA + "\n")
    _, _, task = _drift_step()
    env = {k: str(v) for k, v in task["params"].items() if not str(v).startswith("((")}
    pinned = want or hashlib.sha256(requirements or b"").hexdigest()
    env.update(PATH=os.environ.get("PATH", "/usr/bin:/bin"), HUB_URL=url, HUB_DEPLOY_TOKEN="t0ken",
               SCANNED_BRANCH="develop", THEHUB_CI_REQUIREMENTS_SHA256=pinned)
    run = task["config"]["run"]
    return subprocess.run([run["path"], *run["args"]], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=60)


def test_matching_requirements_post_nothing(tmp_path: Path, hub: str) -> None:
    r = _run(tmp_path, b"fastapi==1.0\n", "", hub)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _Hub.posts == []
    assert "matches" in r.stdout


def test_a_changed_requirements_file_reaches_the_hub_as_a_ci_incident(
    tmp_path: Path, hub: str
) -> None:
    reqs = b"fastapi==2.0\n"
    have = hashlib.sha256(reqs).hexdigest()
    r = _run(tmp_path, reqs, "a" * 64, hub)
    assert r.returncode == 0, "never a red gate-smoke"
    assert "THEHUB-CI IS STALE" in r.stdout
    assert [p[2]["stage"] for p in _Hub.posts] == ["thehub_ci_drift", "finish"]
    path, headers, body = _Hub.posts[0]
    assert path == "/api/ops/deploys"
    assert headers.get("X-Ops-Deploy-Token") == "t0ken"
    assert body["status"] == "failed", "a failed stage is what files a devops incident"
    assert body["stage"] == "thehub_ci_drift"
    assert body["deploy_id"] == f"thehub-ci-drift-{have[:12]}", "one incident per drift"
    assert body["git_sha"] == SHA and body["git_branch"] == "develop"
    assert "re-pin" in body["log_tail"] and have[:12] in body["log_tail"]
    assert body["meta"]["develop_requirements_sha256"] == have
    assert body["meta"]["pinned_requirements_sha256"] == "a" * 64
    assert body["meta"]["source"] == "concourse"
    _, _, finish = _Hub.posts[1]
    assert finish["deploy_id"] == body["deploy_id"], "the run it opened is closed (N3)"
    assert finish["status"] == "failed" and finish["meta"]["self_contained"] is True


@pytest.mark.parametrize("name", ["requirements-dev.txt", "requirements.txt",
                                  "backend/requirements-dev.txt", "tools/requirements.txt"])
def test_a_file_the_lane_installs_and_the_image_does_not_carry_is_drift(
    tmp_path: Path, hub: str, name: str
) -> None:
    r = _run(tmp_path, b"x==1\n", "", hub, extra={name: b"pytest==9\n"})
    assert r.returncode == 0
    assert _Hub.posts and name in _Hub.posts[0][2]["log_tail"], r.stdout


def test_a_file_the_lane_never_installs_is_not_drift(tmp_path: Path, hub: str) -> None:
    """The lane's loop is `requirements*.txt` at the root and one level down."""
    r = _run(tmp_path, b"x==1\n", "", hub, extra={"backend/tests/requirements.txt": b"y==1\n"})
    assert r.returncode == 0 and _Hub.posts == [], r.stdout


def test_a_missing_requirements_file_is_reported_not_skipped(tmp_path: Path, hub: str) -> None:
    r = _run(tmp_path, None, "a" * 64, hub)
    assert r.returncode == 0
    assert _Hub.posts and _Hub.posts[0][2]["status"] == "failed", r.stdout
    assert "requirements.txt" in _Hub.posts[0][2]["log_tail"]


def test_an_unreachable_hub_is_said_and_still_never_fails(tmp_path: Path) -> None:
    r = _run(tmp_path, b"x==2\n", "b" * 64, "http://127.0.0.1:9")
    assert r.returncode == 0
    assert "could not report" in r.stdout.lower()


# -- TheHub #63063: the final stage ships only what the tests run -------------------
TOOLCHAIN = ("build-essential", "gcc", "g++", "binutils", "linux-libc-dev", "libc6-dev",
             "dpkg-dev", "nodejs", "postgresql-contrib")


def test_the_image_is_multi_stage() -> None:
    assert len(_stages()) >= 2


def test_the_final_stage_has_no_toolchain() -> None:
    final = _stages()[-1]
    installs = " ".join(re.findall(r"apt-get install[^&]*", final))
    for pkg in TOOLCHAIN:
        assert not re.search(rf"(?<![\w-]){re.escape(pkg)}(?![\w-])", installs), (
            f"{pkg} is installed in the shipped stage")


def _lane_node() -> tuple[str, dict[str, str]]:
    code = _doc_text()
    version = re.search(r"NODE_VERSION=(\d+\.\d+\.\d+)", code).group(1)  # type: ignore[union-attr]
    shas = dict(re.findall(r"(amd64|arm64)\) NODE_ARCH=\w+; +NODE_SHA256=([0-9a-f]{64})", code))
    return version, shas


def _doc_text() -> str:
    return (ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml").read_text(encoding="utf-8")


def test_node_is_the_lanes_pinned_official_binary() -> None:
    """pr-gates' fetch-node pins the official build by version and sha256; the
    image carries the same one, checked before it is unpacked."""
    version, shas = _lane_node()
    code = _code()
    assert f"NODE_VERSION={version}" in code
    for arch, sha in shas.items():
        assert sha in code, f"the {arch} sha256 of node {version}"
    # TheHub #63063 review (nit 1): node's own RUN, not pwsh's check.
    run = _run_holding("NODE_VERSION=")
    assert "sha256sum -c" in run, "node's own RUN verifies its download"
    assert run.index("sha256sum -c") < run.index("tarfile"), "checked, then unpacked"
    assert "nodejs.org/dist/v${NODE_VERSION}" in code
    assert "COPY --from=node" in _stages()[-1]


def test_pip_installs_offline_from_the_built_wheels() -> None:
    final = _stages()[-1]
    assert re.search(r"pip install [^\n]*--no-index[^\n]*--find-links[ =]/wheels", final)
    # Mounted for the install, never COPYed: a COPY keeps the wheels in a layer.
    assert "--mount=type=bind,from=wheels,source=/wheels,target=/wheels" in final
    assert "COPY --from=wheels" not in final
    assert any(re.search(r"pip wheel [^\n]*-c test-constraints\.txt", st) for st in _stages()[:-1])


def test_the_smoke_test_creates_every_extension_the_migrations_need() -> None:
    final = _stages()[-1].replace('\\"', '"')   # the smoke test quotes inside su -c
    for ext in ('"uuid-ossp"', "pgcrypto", "vector"):
        assert f"CREATE EXTENSION {ext}" in final, ext
