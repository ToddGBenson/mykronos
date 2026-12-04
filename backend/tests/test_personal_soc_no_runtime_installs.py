"""personal-soc tasks install nothing at run time (TheHub #62389, slice 2).

personal-soc CI went red on infrastructure alone. Every task that ran
`apt-get install` on worker-1 stopped at its 150 s deadline (exit 124): the
packages arrived in about 7 s, then dpkg ran past 150 s inside the Concourse
job container. The analysers themselves passed. lint's analyser reported 0
errors; only its upload task's `apt-get install git` failed.

TheHub #62351 (mykronos#1230) moved `guard` and `doc-drift` onto `pwsh-git`, a
digest-pinned image that already carries git. This file holds the same rule for
every other job, except the two that slice 1 of #62389 owns
(`external-exposure` and `netassess-freshness`): no task runs a package manager
at run time.

Two run-time installs are kept on purpose. Each one is named below with its
bound, and the test fails if either one spreads or loses its bound:

* The mykronos uploader is installed with pip into the upload tasks, at
  `((mykronos-ref))`, through `install_uploader` (three attempts) under a hard
  240 s `timeout`. Pip installs wheels, so dpkg never runs, and the measured
  fault was dpkg. The tasks run on `checkov`, which already carries git, so
  `pip install git+https://...` needs no apt. Baking the uploader into an
  image is an estate-wide change, because thehub.yml and mykronos.yml install
  it the same way. It is a separate story and not part of this one.
* lint's analyser runs `Install-Module PSScriptAnalyzer`, a single PSGallery
  package with no apt and no dpkg, under the task's 10m cap. No pinned image
  carries the module yet.

The tests read the scripts, not the comments: a comment that tells the history
of an apt call is not an apt call.
"""

from __future__ import annotations

import http.server
import re
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

PIPELINE = (
    Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "personal-soc.yml"
)

#: Owned by slice 1 of #62389 (mykronos#1266); test_personal_soc_task_images.py
#: holds these two jobs to the same rule.
SLICE_1 = frozenset({"external-exposure", "netassess-freshness"})

#: Every job this file holds. Listed, not only derived, so a renamed or removed
#: job is noticed here instead of silently leaving the scope.
IN_SCOPE = frozenset(
    {
        "set-pipeline",
        "guard",
        "secrets",
        "iac",
        "oracle",
        "lint",
        "functional",
        "skill-integrity",
        "all-lanes",
        "package",
        "doc-drift",
        "netassess-ingest",
    }
)

HOOKS = ("on_success", "on_failure", "on_error", "on_abort", "ensure")

#: Each form a run-time install takes in this estate's pipelines. A form is
#: matched anywhere on a code line, so `timeout 150s sh -c 'apt-get install'`
#: is caught as well as a bare `apt-get install`. Options may stand between the
#: tool and its verb, and an option may take a value (`apt-get -o Key=value
#: install`, `pip --no-cache-dir install`).
_OPTS = r"(?:-\S+\s+(?:[^-\s]\S*\s+)?)*?"
INSTALL_FORMS: dict[str, re.Pattern[str]] = {
    "apt": re.compile(
        rf"\b(?:apt-get|apt|aptitude)\s+{_OPTS}(?:update|install|upgrade)\b"
    ),
    "dpkg": re.compile(r"\bdpkg\s+(?:-\S+\s+)*(?:-i|--install)\b"),
    "apk": re.compile(rf"\bapk\s+{_OPTS}add\b"),
    "pip": re.compile(rf"\b(?:pip3?|python3?\s+-m\s+pip|uv\s+pip)\s+{_OPTS}install\b"),
    "uploader": re.compile(r"\$\{?MYKRONOS_INSTALL_UPLOADER\b"),
    "Install-Module": re.compile(
        r"\b(?:Install-Module|Install-PSResource|Install-Package)\b", re.I
    ),
    "dotnet tool": re.compile(r"\bdotnet\s+tool\s+(?:install|update|restore)\b"),
}

#: The uploader's install, wrapped in its hard deadline. Every task that
#: installs the uploader must do it exactly this way.
BOUNDED_UPLOADER = re.compile(
    r"timeout\s+--kill-after=\d+s\s+240s\s+bash\s+-ec\s+'\s*"
    r"bash\s+-c\s+\"\$MYKRONOS_INSTALL_UPLOADER\"\s*'"
)

#: (job, task) -> the install forms that task is allowed, and nothing else.
KEPT: dict[tuple[str, str], frozenset[str]] = {
    ("secrets", "gitleaks"): frozenset({"uploader"}),
    ("iac", "checkov"): frozenset({"uploader"}),
    ("lint", "upload"): frozenset({"uploader"}),
    ("functional", "upload"): frozenset({"uploader"}),
    ("netassess-ingest", "upload-network-findings"): frozenset({"uploader"}),
    ("lint", "psscriptanalyzer"): frozenset({"Install-Module"}),
}

#: The tasks this slice moved off a run-time apt, the pinned image each now
#: runs on, and the tools the script checks that image carries before it uses
#: them.
MOVED: dict[tuple[str, str], tuple[str, tuple[str, ...]]] = {
    ("secrets", "gitleaks"): ("checkov", ("git", "python3", "pip", "sha256sum", "tar")),
    ("oracle", "evaluate"): ("ci-tools", ("git", "curl", "jq")),
    ("lint", "upload"): ("checkov", ("git", "python", "pip")),
    ("functional", "run-tests"): ("pwsh-git", ("git", "pwsh")),
    ("functional", "upload"): ("checkov", ("git", "python", "pip")),
    ("skill-integrity", "check-skills"): ("ci-tools", ("python3",)),
    ("package", "bundle-and-publish"): ("ci-tools", ("git", "curl", "python3", "sha256sum")),
    ("netassess-ingest", "verify-and-diff"): ("pwsh-git", ("pwsh", "curl", "sha256sum")),
    ("netassess-ingest", "upload-network-findings"): ("checkov", ("git", "python", "pip")),
}

#: The ci-tools pin every pipeline must share (TheHub #62655).
MYKRONOS_PIPELINE = PIPELINE.with_name("mykronos.yml")


def _doc() -> dict[str, Any]:
    doc: dict[str, Any] = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return doc


def _walk(step: Any) -> Iterator[dict[str, Any]]:
    if isinstance(step, list):
        for s in step:
            yield from _walk(s)
        return
    if not isinstance(step, dict):
        return
    if "task" in step:
        yield step
    for key in ("do", "try", "in_parallel"):
        inner = step.get(key)
        if isinstance(inner, dict) and key == "in_parallel":
            inner = inner.get("steps", [])
        yield from _walk(inner)
    for hook in HOOKS:
        yield from _walk(step.get(hook))


def _tasks() -> Iterator[tuple[str, dict[str, Any]]]:
    for job in _doc()["jobs"]:
        if job["name"] in SLICE_1:
            continue
        for task in _walk(job.get("plan", [])):
            yield job["name"], task
        for hook in HOOKS:
            for task in _walk(job.get(hook)):
                yield job["name"], task


def _code(task: dict[str, Any]) -> list[str]:
    """The task's command and script, comment lines dropped."""
    run = (task.get("config") or {}).get("run") or {}
    text = "\n".join([str(run.get("path", ""))] + [str(a) for a in run.get("args") or []])
    return [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]


def _installs(lines: list[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for line in lines:
        for form, pattern in INSTALL_FORMS.items():
            if pattern.search(line):
                found.setdefault(form, []).append(line.strip())
    return found


def _resource(name: str) -> dict[str, Any] | None:
    resources = _doc()["resources"]
    return next((r for r in resources if r["name"] == name), None)


def _task(job: str, name: str) -> dict[str, Any]:
    for j, task in _tasks():
        if j == job and task["task"] == name:
            return task
    pytest.fail(f"{job} has no `{name}` task")


def test_the_scope_is_every_job_but_slice_1s() -> None:
    names = {job["name"] for job in _doc()["jobs"]}
    assert names - SLICE_1 == IN_SCOPE, (
        "the pipeline's jobs changed; decide whether the new or renamed job belongs in "
        f"IN_SCOPE: added {sorted(names - SLICE_1 - IN_SCOPE)}, gone {sorted(IN_SCOPE - names)}"
    )


@pytest.mark.parametrize(
    "line,form",
    [
        (
            "timeout --kill-after=10s 150s sh -c "
            "'apt-get update -qq && apt-get install -y -qq git'",
            "apt",
        ),
        ("apt install -y curl", "apt"),
        ("dpkg -i ./tool.deb", "dpkg"),
        ("apk add --no-cache git", "apk"),
        ('pip install --quiet "$spec" && exit 0', "pip"),
        ("python3 -m pip install checkov", "pip"),
        ("uv pip install requests", "pip"),
        # Options between the tool and its verb, including one that takes a
        # value (review of #1267, F3).
        ("apt-get -o Acquire::ForceIPv4=true install -y git", "apt"),
        ("apt-get -o Dpkg::Use-Pty=0 -qq update", "apt"),
        ("pip --no-cache-dir install requests", "pip"),
        ("python -m pip --quiet install checkov", "pip"),
        ("python3 -m pip --disable-pip-version-check -q install x", "pip"),
        ('bash -c "$MYKRONOS_INSTALL_UPLOADER"', "uploader"),
        ("Install-Module PSScriptAnalyzer -Scope CurrentUser -Force", "Install-Module"),
        ("Install-PSResource Pester", "Install-Module"),
        ("dotnet tool install --global dotnet-format", "dotnet tool"),
    ],
)
def test_the_detector_catches_each_install_form(line: str, form: str) -> None:
    assert form in _installs([line]), f"{line!r} was not read as a {form} install"


@pytest.mark.parametrize(
    "line",
    [
        "checkov --version",
        "git config --global --add safe.directory \"$PWD\"",
        "curl -sSfL --connect-timeout 20 -o /tmp/gitleaks.tar.gz https://example.invalid/x",
        "pwsh -NonInteractive -NoProfile -File source/skills/x.ps1",
        "pip --version",
        "python -m pip --quiet list",
        "apt-get -o Debug::NoLocking=1 --help",
    ],
)
def test_the_detector_ignores_lines_that_install_nothing(line: str) -> None:
    assert _installs([line]) == {}


def test_a_comment_about_apt_is_not_an_apt_call() -> None:
    task = {"config": {"run": {"path": "bash", "args": ["-ec", "# apt-get install git\necho ok"]}}}
    assert _installs(_code(task)) == {}


def test_no_task_installs_anything_at_run_time_beyond_what_is_kept() -> None:
    unexpected = []
    for job, task in _tasks():
        allowed = KEPT.get((job, task["task"]), frozenset())
        for form, lines in _installs(_code(task)).items():
            if form not in allowed:
                unexpected.append(f"{job}/{task['task']}: {form}: {lines[0]}")
    assert not unexpected, "run-time installs (TheHub #62389):\n" + "\n".join(unexpected)


def test_every_kept_install_is_still_there() -> None:
    """A kept install that has gone should leave KEPT too, so the exceptions
    cannot outlive their reason."""
    for (job, name), forms in KEPT.items():
        found = set(_installs(_code(_task(job, name))))
        gone = sorted(forms - found)
        assert not gone, f"{job}/{name} no longer runs {gone}; drop it from KEPT"


@pytest.mark.parametrize(
    "job,name", sorted(k for k, v in KEPT.items() if "uploader" in v)
)
def test_the_uploader_install_is_bounded(job: str, name: str) -> None:
    task = _task(job, name)
    script = "\n".join(_code(task))
    assert BOUNDED_UPLOADER.search(script), (
        f"{job}/{name} installs the uploader outside its 240s deadline"
    )
    params = task.get("params") or {}
    assert "MYKRONOS_INSTALL_UPLOADER" in params, "the retried install script is a param"
    assert params.get("MYKRONOS_REF") == "((mykronos-ref))"
    # pip at run time needs git for `git+https://`, so the image must carry
    # git and pip already: that is what makes this install apt-free.
    image = task.get("image")
    assert image == "checkov", f"{job}/{name} installs the uploader on `{image}`, not `checkov`"
    # Into a venv of its own, so its dependencies never touch checkov's.
    code = [ln.strip() for ln in _code(task)]
    venv = code.index("python -m venv /tmp/uploader")
    assert code[venv + 1] == 'export PATH="/tmp/uploader/bin:$PATH"'
    assert venv < code.index('bash -c "$MYKRONOS_INSTALL_UPLOADER"')


@pytest.mark.parametrize("job,name", sorted(MOVED))
def test_each_moved_task_runs_on_a_digest_pinned_image(job: str, name: str) -> None:
    image, _tools = MOVED[(job, name)]
    task = _task(job, name)
    assert task.get("image") == image, f"{job}/{name} runs on `{task.get('image')}`, not `{image}`"
    resource = _resource(image)
    assert resource is not None, f"`{image}` is not a resource"
    assert resource["type"] == "registry-image"
    digest = (resource.get("version") or {}).get("digest", "")
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest), f"`{image}` is not pinned by digest"
    plan = next(j for j in _doc()["jobs"] if j["name"] == job)["plan"]
    gets = [s for s in plan if isinstance(s, dict) and s.get("get") == image]
    assert gets, f"{job} never fetches `{image}`"
    assert all(s.get("attempts") for s in gets), "PS-12: a fetch retries"


@pytest.mark.parametrize("job,name", sorted(MOVED))
def test_each_moved_task_checks_its_image_carries_its_tools(job: str, name: str) -> None:
    """An image that lost a tool must fail the task by name, before anything is
    judged, rather than let a scan read an empty answer as a clean one."""
    _image, tools = MOVED[(job, name)]
    code = _code(_task(job, name))
    probe = next((i for i, ln in enumerate(code) if "command -v" in ln), None)
    assert probe is not None, f"{job}/{name} does not check its image carries {tools}"
    for tool in tools:
        assert re.search(rf"(?<![\w-]){re.escape(tool)}(?![\w-])", code[probe]), (
            f"{job}/{name}: the tool check does not name {tool}"
        )


def test_the_ci_tools_pin_is_the_one_mykronos_and_thehub_use() -> None:
    """One tools image across the estate. When #1257 or image-refresh re-pins
    `ci_tools` in mykronos.yml (test_ci_tools_image.py holds thehub.yml to the
    same value), this fails until personal-soc moves with it."""
    resource = _resource("ci-tools")
    assert resource is not None, "personal-soc has no `ci-tools` resource"
    theirs = yaml.safe_load(MYKRONOS_PIPELINE.read_text(encoding="utf-8"))["anchors"]["ci_tools"]
    assert resource["source"] == theirs["source"], "repository, tag or insecure differ"
    assert resource["version"] == theirs["version"], "the digest differs from ci_tools"


def test_no_job_in_scope_fetches_an_image_it_no_longer_uses() -> None:
    """`get: python` and `get: pwsh` cost a check and a fetch on the single
    worker; a job that moved off them should not still fetch them."""
    idle = []
    for job in _doc()["jobs"]:
        if job["name"] in SLICE_1:
            continue
        used = {t.get("image") for t in _walk(job.get("plan", []))}
        for hook in HOOKS:
            used |= {t.get("image") for t in _walk(job.get(hook))}
        for step in job.get("plan", []):
            name = step.get("get") if isinstance(step, dict) else None
            resource = _resource(name) if name else None
            if resource and resource["type"] == "registry-image" and name not in used:
                idle.append(f"{job['name']}: get {name}")
    assert not idle, "image fetched but no task runs on it:\n" + "\n".join(idle)


def _gitleaks_fetch() -> str:
    """The inline python that fetches the pinned gitleaks release."""
    script = str(_task("secrets", "gitleaks")["config"]["run"]["args"][1])
    start = script.index("python3 -c '\n") + len("python3 -c '\n")
    end = script.index("\n' https://github.com/gitleaks/", start)
    return script[start:end]


class _TruncatedThenWhole(http.server.BaseHTTPRequestHandler):
    """First request: a chunked body cut off mid-stream, which urllib reports
    as http.client.IncompleteRead (an HTTPException, not an OSError). Every
    later request: the whole body."""

    protocol_version = "HTTP/1.1"
    body = b"the pinned gitleaks bytes"
    served = 0

    def do_GET(self) -> None:  # noqa: N802 - http.server's name
        type(self).served += 1
        self.send_response(200)
        if type(self).served == 1:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"5\r\nthe p\r\n")
            self.close_connection = True
            return
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args: Any) -> None:
        pass


def test_the_gitleaks_fetch_retries_a_truncated_download(tmp_path: Path) -> None:
    """A download cut off mid-body raises IncompleteRead, which is not an
    OSError, so the fetch must catch it to retry it (review of #1267, F4)."""
    _TruncatedThenWhole.served = 0
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TruncatedThenWhole)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        dest = tmp_path / "gitleaks.tar.gz"
        url = f"http://127.0.0.1:{server.server_address[1]}/gitleaks.tar.gz"
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _gitleaks_fetch(), url, str(dest)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        server.shutdown()
        server.server_close()
    assert proc.returncode == 0, proc.stderr
    assert "attempt 1 of 3 failed" in proc.stderr
    assert dest.read_bytes() == _TruncatedThenWhole.body
    assert _TruncatedThenWhole.served == 2


def test_the_gitleaks_fetch_still_fails_closed(tmp_path: Path) -> None:
    """Nothing listening: every attempt fails, and the fetch exits non-zero,
    so `sha256sum -c` and the scan never run on a missing file."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _gitleaks_fetch(),
            f"http://127.0.0.1:{port}/x",
            str(tmp_path / "x"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 1, proc.stderr
    assert "attempt 3 of 3 failed" in proc.stderr


def _unpack_ps1() -> str:
    script = str(_task("netassess-ingest", "verify-and-diff")["config"]["run"]["args"][1])
    start = script.index("cat > /tmp/unpack.ps1 <<'PS'\n")
    return script[start : script.index("\nPS\n", start)]


def test_unpack_compares_paths_ordinally() -> None:
    """`String.StartsWith(string)` is culture-sensitive. Under ICU a zero-width
    joiner is ignorable, so `/w/T<U+200D>/x` "starts with" `/w/T/`, and an
    entry named `../T<U+200D>/x` passed the traversal guard into a sibling
    directory (review of #1267, F1). Every path comparison in unpack.ps1
    names the ordinal comparison."""
    ps = _unpack_ps1()
    calls = re.findall(r"\.(StartsWith|EndsWith)\(((?:[^()]|\([^()]*\))*)\)", ps)
    assert calls, "unpack.ps1 has no StartsWith/EndsWith; the guard moved"
    for method, args in calls:
        assert args.rstrip().endswith("[System.StringComparison]::Ordinal"), (
            f".{method}({args}) is culture-sensitive"
        )
