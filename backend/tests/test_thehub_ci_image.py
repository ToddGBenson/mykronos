"""TheHub's pre-baked CI image, pinned by digest, and its drift check (TheHub #62438, PR A).

A pull request's unit run (62722, not built here) needs TheHub's whole
dependency set, Postgres with pgvector, node and git. Installing them per run
is ~200 s of every unit build on develop (62416). PR A bakes them once:

  AC1  `deploy/images/thehub-ci/Dockerfile`, built by Delivery from a TheHub
       checkout's backend/ and pushed to the local registry; the pipeline
       pins tag, digest AND the sha256 of the requirements.txt it was built
       from, in one anchor (`thehub_ci`), and the compose entry names the same
       reference. The image never floats: a refresh is a pin-only commit.
  drift  "built when requirements change" under that pin: every night
       gate-smoke compares develop's requirements.txt with the pinned hash,
       and a mismatch reaches the Hub as a failed `thehub_ci_drift` stage
       (one CI incident per drift, keyed by the new hash), never as a red
       gate-smoke.

The environment matches develop's `unit` lane (same base as TheHub's
backend/Dockerfile, Debian's postgresql + pgvector, nodejs, git,
build-essential, and since #62673 pwsh 7.5.13 by the lane's own sha256). pip
stays: 62722 installs a pull request's changed requirements.txt over the
baked set at run time. Delivery builds it with build.sh, beside the
Dockerfile, which takes develop's requirements.txt from git, never from a
working tree (test_thehub_ci_build_script.py).
"""

from __future__ import annotations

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


def test_the_dockerfile_bakes_develops_unit_environment() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert re.search(rf"^ARG BASE_IMAGE={re.escape(BASE)}$", code, re.M), "a pinned default"
    assert "FROM ${BASE_IMAGE}" in code
    assert re.search(r'^SHELL \["/bin/bash", "-o", "pipefail", "-c"\]$', code, re.M), (
        "a pipe in a RUN fails when any stage fails")
    for pkg in ("git", "build-essential", "postgresql", "postgresql-contrib", "nodejs"):
        assert re.search(rf"\b{re.escape(pkg)}\b", code), f"{pkg} is not installed"
    assert "pgvector" in code, "library_items.embedding needs pgvector"
    assert re.search(r"pip install [^\n]*-r requirements\.txt", code)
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
    check = code.index("sha256sum -c")
    assert check < code.index("tar -xzf"), "the tarball is verified before it is unpacked"
    assert "libicu" in code, ".NET's globalization"
    assert "$PSVersionTable.PSVersion" in code, "the version is asserted, not assumed"


def test_the_dockerfile_refuses_a_requirements_file_with_carriage_returns(tmp_path: Path) -> None:
    """A Windows checkout (core.autocrlf) turns requirements.txt CRLF, and its
    sha256 is then not develop's: the image would read as stale forever."""
    (guard,) = [ln.strip().rstrip("\\").strip() for ln in _code().splitlines()
                if "$'\\r'" in ln and "requirements.txt" in ln]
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
    installs = re.findall(r"pip3? install ([^&]*)", code)
    assert installs, "the image installs TheHub's requirements"
    for args in installs:
        words = [w for w in args.split() if w != "\\"]
        assert words == ["--no-cache-dir", "-c", "test-constraints.txt", "-r", "requirements.txt"]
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
