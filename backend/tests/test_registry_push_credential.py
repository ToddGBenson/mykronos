"""The registry takes uploads from CI only, and no build can read the password (TheHub #63483).

Each pipeline has one password for uploads, in Vault at pipeline scope
(`registry_push`), and the registry lets it write that pipeline's repositories
only. Four things must hold in the pipelines:

* every step that uploads can take the password, and uploads without one while
  Vault holds none, so this could merge before the registry asked for it;
* no step that runs a commit's code holds it. kaniko runs a Dockerfile's RUN
  lines in its own container, so kaniko only builds, and another step uploads;
* the step that uploads takes plain files and folders from a build, nothing
  else, and its log shows no content of theirs;
* the password goes over TLS only, and no step prints it.

The scripts run here as the pipelines hold them, with crane replaced by a stub.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

PIPELINES = Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines"
SHA = "a" * 40
DIGEST = "sha256:" + "d" * 64
REGISTRY = "registry.invalid"
PASSWORD = "Zm9vYmFyYmF6cXV4" * 4
AUTH = {"name": "registry-auth", "optional": True}
# A step uploads when it runs one of these.
CRANE_WRITE = re.compile(r"/crane (push|tag|copy|cp|append|mutate|delete)\b")
OTHER_WRITE = re.compile(r"\b(skopeo copy|docker (image )?push|oras push)\b")

UPLOADS = {
    "mykronos": {
        ("promote", "promote-tags"), ("publish-backend", "push-image"),
        ("publish-frontend", "push-image"), ("containers", "push-image"),
        ("image-refresh", "publish"),
    },
    "thehub": {
        ("build", "push-image"), ("deploy-tool", "push-image"), ("image-refresh", "publish"),
    },
    "personal-soc": set(),
}
OWN_REPOSITORIES = {
    ("mykronos", "publish-backend"): "mykronos-backend",
    ("mykronos", "publish-frontend"): "mykronos-frontend",
    ("mykronos", "containers"): "",  # estate/builds.txt
    ("thehub", "build"): "thehub",
    ("thehub", "deploy-tool"): "estate/stack-deploy",
}


def _tasks(pipeline: str) -> list[tuple[str, dict[str, Any], bool]]:
    """(job, task step, is it inside a `try:`) for every task, in plan order."""
    doc = yaml.safe_load((PIPELINES / f"{pipeline}.yml").read_text(encoding="utf-8"))
    found: list[tuple[str, dict[str, Any], bool]] = []

    def walk(job: str, node: Any, tried: bool) -> None:
        if isinstance(node, dict):
            if "task" in node:
                found.append((job, node, tried))
            for key, value in node.items():
                if key != "config":
                    walk(job, value, tried or key == "try")
        elif isinstance(node, list):
            for value in node:
                walk(job, value, tried)

    for job in doc["jobs"]:
        walk(job["name"], job, False)
    return found


def _script(step: dict[str, Any]) -> str:
    run = (step.get("config") or {}).get("run") or {}
    return str((run.get("args") or [""])[-1])


def _code(step: dict[str, Any]) -> str:
    return "\n".join(line for line in _script(step).splitlines()
                     if not line.lstrip().startswith("#")).replace("\\\n", " ")


def _step(pipeline: str, job: str, task: str) -> dict[str, Any]:
    return next(s for j, s, _ in _tasks(pipeline) if j == job and s["task"] == task)


def _uploads(step: dict[str, Any]) -> bool:
    code = _code(step)
    kaniko = [line for line in code.splitlines() if "/kaniko/executor" in line]
    return bool(CRANE_WRITE.search(code) or OTHER_WRITE.search(code)
                or any("--no-push" not in line for line in kaniko))


@pytest.mark.parametrize("pipeline", sorted(UPLOADS))
class TestWhoHoldsThePassword:
    def test_the_steps_that_upload_are_the_known_ones(self, pipeline: str) -> None:
        assert {(j, s["task"]) for j, s, _ in _tasks(pipeline) if _uploads(s)} == UPLOADS[pipeline]

    def test_only_registry_login_reads_it_and_only_uploads_take_it(self, pipeline: str) -> None:
        readers = {(j, s["task"]) for j, s, _ in _tasks(pipeline) if "((registry_push))" in str(s)}
        assert readers == {(j, "registry-login") for j, _ in UPLOADS[pipeline]}
        takers = {(j, s["task"]) for j, s, _ in _tasks(pipeline)
                  if "registry-auth" in str((s.get("config") or {}).get("inputs"))
                  or "registry-auth" in str(s.get("input_mapping"))}
        assert takers == UPLOADS[pipeline]

    def test_kaniko_never_holds_it(self, pipeline: str) -> None:
        for job, step, _ in _tasks(pipeline):
            if "/kaniko/executor" in _script(step):
                assert "--no-push" in _code(step), f"{job}/{step['task']} uploads from the build"
                assert "registry-auth" not in str(step) and "registry_push" not in str(step)

    def test_the_layout_goes_to_an_absolute_path(self, pipeline: str) -> None:
        """kaniko changes to / first and leaves this one option as it is, so a
        relative path writes the image where no later step sees it."""
        for job, step, _ in _tasks(pipeline):
            for path in re.findall(r"--oci-layout-path[ =](\S+)", _code(step)):
                assert path.startswith('"$PWD/push/'), f"{job}/{step['task']}: {path}"

    def test_it_is_read_after_the_build_and_may_be_absent(self, pipeline: str) -> None:
        """An unknown var errors its step: `try:` keeps the upload working until
        Vault holds the password, and the optional input lets it start."""
        for job, task in UPLOADS[pipeline]:
            plan = [(s, tried) for j, s, tried in _tasks(pipeline) if j == job]
            names = [s["task"] for s, _ in plan]
            login = names.index("registry-login")
            assert plan[login][1], f"{job}/registry-login is not in a try:"
            assert names.index(task) == login + 1
            assert not [s["task"] for s, _ in plan[login:] if "/kaniko/executor" in _script(s)]
            assert AUTH in plan[login + 1][0]["config"]["inputs"]

    def test_the_image_that_is_handed_it_is_pinned(self, pipeline: str) -> None:
        for job, task in UPLOADS[pipeline]:
            for name in ("registry-login", task):
                image = _step(pipeline, job, name)["config"]["image_resource"]
                assert re.fullmatch(r"sha256:[0-9a-f]{64}", image["version"]["digest"])


def test_kaniko_is_pinned_too() -> None:
    """It writes the image that is uploaded, so a changed one would forge every build."""
    for name in UPLOADS:
        text = (PIPELINES / f"{name}.yml").read_text(encoding="utf-8")
        pinned = re.findall(
            r"kaniko-project/executor.*\n(?: +tag: .*\n)? +version: \{ digest: \"sha256:", text)
        assert len(pinned) == text.count("gcr.io/kaniko-project/executor")


@pytest.mark.parametrize(("where", "repository"), sorted(OWN_REPOSITORIES.items()))
def test_each_upload_names_its_own_repository(where: tuple[str, str], repository: str) -> None:
    step = _step(*where, "push-image")
    assert (step.get("params") or {}).get("REPOSITORIES", "") == repository
    login = _step(*where, "registry-login")
    assert login["config"]["params"]["REGISTRY_USER"] == where[0]


# -- the scripts ---------------------------------------------------------------

#: Notes each call and the content of the files it is handed. No tag exists yet,
#: and an upload fails when CRANE_SAYS holds an error text.
CRANE = """#!/bin/sh
echo "$* config=${DOCKER_CONFIG:-none}" >> "$CALLS"
for given in "$@"; do
  case "$given" in
    push/* | images/*) find -L "$given" -type f -exec cat {} + >> "$CALLS.read" ;;
  esac
done
case "$*" in
  "digest --tarball "*) echo "$CRANE_SAYS" >&2; echo "sha256:0" ;;
  digest*) echo "MANIFEST_UNKNOWN" >&2; exit 1 ;;
  push*) [ -z "$CRANE_SAYS" ] || { echo "$CRANE_SAYS" >&2; exit 1; } ;;
esac
"""


def _run(
    tmp_path: Path, step: dict[str, Any], env: dict[str, str] | None = None,
) -> tuple[int, str, list[str]]:
    sh = shutil.which("bash")
    if sh is None:
        pytest.skip("no bash on this host")
    stub = tmp_path / "crane"
    stub.write_bytes(CRANE.encode())
    calls = tmp_path / "calls"
    calls.write_bytes(b"")
    params = {**(step["config"].get("params") or {}), **(step.get("params") or {})}
    out = subprocess.run(
        [sh, "-ec", _script(step).replace("/ko-app/crane", f"sh '{stub.as_posix()}'")],
        cwd=tmp_path, capture_output=True, text=True, timeout=60, check=False,
        env={**{k: str(v) for k, v in params.items()}, "REGISTRY": REGISTRY,
             "PATH": "/usr/bin:/bin", "CALLS": calls.as_posix(), **(env or {})},
    )
    return out.returncode, out.stdout + out.stderr, calls.read_text(encoding="utf-8").splitlines()


def _login(tmp_path: Path, pipeline: str, password: str) -> tuple[int, str]:
    (tmp_path / "registry-auth").mkdir(exist_ok=True)
    job = sorted(UPLOADS[pipeline])[0][0]
    rc, out, _ = _run(tmp_path, _step(pipeline, job, "registry-login"),
                      {"REGISTRY_USER": pipeline, "REGISTRY_PUSH": password})
    return rc, out


def _login_file(tmp_path: Path) -> Path:
    (found,) = (tmp_path / "registry-auth").rglob("config.json")
    return found


def _built(tmp_path: Path, *digests: str) -> None:
    (tmp_path / "meta").mkdir()
    (tmp_path / "meta" / "sha").write_text(SHA, encoding="utf-8")
    for n, digest in enumerate(digests, 1):
        layout = tmp_path / "push" / str(n)
        layout.mkdir(parents=True)
        (layout / "index.json").write_text(json.dumps({"manifests": [{"digest": DIGEST}]}), "utf-8")
        (tmp_path / "push" / f"{n}.digest").write_text(digest, encoding="utf-8")


@pytest.mark.parametrize("pipeline", ["mykronos", "thehub"])
class TestTheScripts:
    JOB = {"mykronos": "publish-backend", "thehub": "build"}

    def _push(self, tmp_path: Path, pipeline: str, repositories: str) -> tuple[int, str, list[str]]:
        return _run(tmp_path, _step(pipeline, self.JOB[pipeline], "push-image"),
                    {"REPOSITORIES": repositories})

    def test_login_writes_the_password_for_this_registry_and_prints_none(
        self, tmp_path: Path, pipeline: str,
    ) -> None:
        rc, out = _login(tmp_path, pipeline, PASSWORD)
        assert rc == 0, out
        given = json.loads(_login_file(tmp_path).read_text("utf-8"))
        pair = base64.b64encode(f"{pipeline}:{PASSWORD}".encode()).decode()
        assert given == {"auths": {REGISTRY: {"auth": pair}}}
        assert PASSWORD not in out and pair not in out

    @pytest.mark.parametrize("bad", ["", "has space", 'quote"', "new\nline", "a:b"])
    def test_login_refuses_a_value_it_cannot_write(
        self, tmp_path: Path, pipeline: str, bad: str,
    ) -> None:
        rc, out = _login(tmp_path, pipeline, bad)
        assert rc == 1 and not list((tmp_path / "registry-auth").iterdir())
        assert not bad or bad not in out

    def test_without_a_password_the_upload_goes_as_it_did(
        self, tmp_path: Path, pipeline: str,
    ) -> None:
        _built(tmp_path, DIGEST)
        rc, out, calls = self._push(tmp_path, pipeline, "thehub")
        assert rc == 0, out
        assert calls == [f"push --insecure push/1 {REGISTRY}/thehub:{SHA} config=none"]
        assert "No registry password was read" in out

    def test_with_one_it_goes_over_tls_only(self, tmp_path: Path, pipeline: str) -> None:
        _built(tmp_path, DIGEST, DIGEST)
        _login(tmp_path, pipeline, PASSWORD)
        rc, out, calls = self._push(tmp_path, pipeline, "one pgsty/two")
        assert rc == 0, out
        assert [c.split(" config=")[0] for c in calls] == [
            f"push push/1 {REGISTRY}/one:{SHA}", f"push push/2 {REGISTRY}/pgsty/two:{SHA}"]
        folder = _login_file(tmp_path).parent.name
        assert all(c.endswith(f"/registry-auth/{folder}") for c in calls), calls
        assert PASSWORD not in out

    @pytest.mark.parametrize("digest", ["", "sha256:" + "e" * 64])
    def test_an_image_kaniko_did_not_report_is_not_uploaded(
        self, tmp_path: Path, pipeline: str, digest: str,
    ) -> None:
        _built(tmp_path, digest)
        rc, out, calls = self._push(tmp_path, pipeline, "thehub")
        assert rc == 1 and not calls, out


def test_the_tool_images_come_from_the_derived_list(tmp_path: Path) -> None:
    _built(tmp_path, DIGEST, DIGEST)
    (tmp_path / "estate").mkdir()
    (tmp_path / "estate" / "builds.txt").write_bytes(b"zap deploy/zap f\npgsty/silo deploy/s f\n")
    rc, out, calls = _run(tmp_path, _step("mykronos", "containers", "push-image"))
    assert rc == 0, out
    assert [c.split()[3] for c in calls] == [
        f"{REGISTRY}/zap:{SHA}", f"{REGISTRY}/pgsty/silo:{SHA}"]


def _judged(tmp_path: Path) -> None:
    """What image-refresh's `decide` leaves for `publish`: one image to upload."""
    verdict = tmp_path / "verdict"
    verdict.mkdir()
    (verdict / "publish.txt").write_bytes(b"r/a:1\n")
    (verdict / "plan.tsv").write_bytes(b"r/a:0\tr/a:1\tctx\t\n")
    (verdict / "date").write_bytes(b"20270101")
    (verdict / "verdict.json").write_text('{"verdict": "improved"}', encoding="utf-8")
    (tmp_path / "images").mkdir()
    (tmp_path / "images" / "r_a_1.tar").write_bytes(b"an image")


@pytest.mark.parametrize("password", [False, True])
@pytest.mark.parametrize(("pipeline", "job", "task"), [
    ("mykronos", "promote", "promote-tags"), ("mykronos", "image-refresh", "publish"),
    ("thehub", "image-refresh", "publish")])
def test_the_other_uploads_take_it_the_same_way(
    tmp_path: Path, pipeline: str, job: str, task: str, password: bool,
) -> None:
    (tmp_path / "meta").mkdir()
    (tmp_path / "meta" / "sha").write_text(SHA, encoding="utf-8")
    _judged(tmp_path)
    if password:
        assert _login(tmp_path, pipeline, PASSWORD)[0] == 0
    _, out, calls = _run(tmp_path, _step(pipeline, job, task))
    remote = [c for c in calls if "--tarball" not in c]
    assert remote, out
    for call in remote:
        assert ("--insecure" in call) is not password, call
        assert ("/registry-auth/" in call) is password, call


# -- what a build leaves for the step that holds the password --------------------


def _readers() -> list[tuple[str, str, str, str]]:
    """(pipeline, job, task, folder) for every upload that takes a folder kaniko wrote."""
    found = []
    for pipeline, uploads in UPLOADS.items():
        for job, task in sorted(uploads):
            written = {o["name"] for j, s, _ in _tasks(pipeline)
                       if j == job and "/kaniko/executor" in _script(s)
                       for o in s["config"].get("outputs") or []}
            taken = [i["name"] for i in _step(pipeline, job, task)["config"]["inputs"]]
            found += [(pipeline, job, task, name) for name in taken if name in written]
    return found


READERS = _readers()
#: Files in those folders that the step reads itself, or hands to crane.
READ = {"push": ["1.digest", "1/blobs/sha256/" + "d" * 64], "images": ["r_a_1.tar"]}


def _ready(tmp_path: Path, pipeline: str, job: str, task: str) -> dict[str, Any]:
    """A build that went well, and a login with PASSWORD, which stands for the real one."""
    _built(tmp_path, DIGEST)
    _judged(tmp_path)
    (tmp_path / "estate").mkdir()
    (tmp_path / "estate" / "builds.txt").write_bytes(b"zap deploy/zap f\n")
    assert _login(tmp_path, pipeline, PASSWORD)[0] == 0
    return _step(pipeline, job, task)


def _pushed(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("push ")]


def test_every_upload_of_a_build_is_looked_at() -> None:
    assert len(READERS) == 7 and {folder for *_, folder in READERS} == set(READ)


@pytest.mark.parametrize("where", READERS, ids="/".join)
def test_plain_files_and_folders_are_uploaded(
    tmp_path: Path, where: tuple[str, str, str, str],
) -> None:
    rc, out, calls = _run(tmp_path, _ready(tmp_path, *where[:3]))
    assert rc == 0 and len(_pushed(calls)) == 1, out


@pytest.mark.parametrize(("where", "name"), [(w, n) for w in READERS for n in READ[w[3]]])
def test_the_step_reads_no_file_but_the_builds_own(
    tmp_path: Path, where: tuple[str, str, str, str], name: str,
) -> None:
    step = _ready(tmp_path, *where[:3])
    outside = _login_file(tmp_path)
    marker = json.loads(outside.read_text("utf-8"))["auths"][REGISTRY]["auth"]
    file = tmp_path / where[3] / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.unlink(missing_ok=True)
    try:
        file.symlink_to(outside)
    except OSError:
        pytest.skip("this host does not let a test make a link")
    rc, out, calls = _run(tmp_path, step)
    read = tmp_path / "calls.read"
    assert marker not in out, "the log shows it"
    assert not read.exists() or marker not in read.read_text("utf-8"), "crane is handed it"
    assert rc == 1 and not _pushed(calls), out


@pytest.mark.parametrize("where", READERS, ids="/".join)
def test_anything_but_plain_files_and_folders_is_refused(
    tmp_path: Path, where: tuple[str, str, str, str],
) -> None:
    """Whatever its name, and also when nothing would have read it."""
    step = _ready(tmp_path, *where[:3])
    if not hasattr(os, "mkfifo"):
        pytest.skip("no named pipes on this host")
    os.mkfifo(tmp_path / where[3] / "-a\nb")
    rc, out, calls = _run(tmp_path, step)
    assert rc == 1 and not _pushed(calls) and "not a plain file or folder" in out, out


@pytest.mark.parametrize("where", READERS, ids="/".join)
def test_a_folder_that_cannot_be_looked_at_is_refused(
    tmp_path: Path, where: tuple[str, str, str, str],
) -> None:
    step = _ready(tmp_path, *where[:3])
    shutil.rmtree(tmp_path / where[3])
    rc, out, calls = _run(tmp_path, step)
    assert rc == 1 and not _pushed(calls) and "not a plain file or folder" in out, out


@pytest.mark.parametrize("digest", [
    "some text", "d" * 64, "sha256:" + "d" * 63, "sha256:" + "D" * 64, DIGEST + "\nmore"])
@pytest.mark.parametrize("where", [w for w in READERS if w[3] == "push"], ids="/".join)
def test_only_a_digest_is_taken_as_one(
    tmp_path: Path, where: tuple[str, str, str, str], digest: str,
) -> None:
    step = _ready(tmp_path, *where[:3])
    (tmp_path / "push" / "1.digest").write_text(digest, encoding="utf-8")
    (tmp_path / "push" / "1" / "index.json").write_text(f'"{digest}"', encoding="utf-8")
    rc, out, calls = _run(tmp_path, step)
    assert rc == 1 and not _pushed(calls), out
    assert digest not in out


@pytest.mark.parametrize("where", READERS, ids="/".join)
def test_a_failed_upload_gives_its_reason_in_known_words_only(
    tmp_path: Path, where: tuple[str, str, str, str],
) -> None:
    """crane quotes an image's files in some errors, and the log is public."""
    says = 'cannot parse hash: "text from a file"; PUT: unexpected status code 401 Unauthorized'
    rc, out, _ = _run(tmp_path, _ready(tmp_path, *where[:3]), {"CRANE_SAYS": says})
    assert rc == 1 and "status code 401" in out and "cannot parse hash" in out, out
    assert "text from a file" not in out


@pytest.mark.parametrize("pipeline", ["mykronos", "thehub"])
def test_where_the_password_lies_is_not_known_before(tmp_path: Path, pipeline: str) -> None:
    """Its folder gets a new random name in each build."""
    places = []
    for run in ("one", "two"):
        (tmp_path / run).mkdir()
        assert _login(tmp_path / run, pipeline, PASSWORD)[0] == 0
        places.append(_login_file(tmp_path / run).relative_to(tmp_path / run).as_posix())
    assert places[0] != places[1]
    assert all(re.fullmatch(r"registry-auth/[A-Za-z0-9]{32,}/config\.json", p) for p in places)
