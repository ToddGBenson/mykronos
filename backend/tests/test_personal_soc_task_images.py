"""guard and doc-drift install nothing when they run (TheHub #62351).

Both tasks ran `apt-get install git` on the `pwsh` image at the start of every
build, inside a 150 s deadline. guard 28 to 29.1 and doc-drift 29 to 30.1
(2026-11-26 to 2026-11-28) all stopped there, exit 75, with nothing judged.
The mirror was not always the slow part. In doc-drift 30.1, apt had fetched
everything 7 s in, and dpkg still had not finished when the deadline hit; in
the last green build (28) it took 11 s. A cache of the downloads would not
have helped. An image that already carries git does: no apt and no dpkg.

So the two tasks run on a prebuilt, digest-pinned image that ships PowerShell
and git together. These tests hold that: no apt line in either script, an
image pinned by digest that the job fetches with retries, and a plain failure
when git is missing, rather than a doc-drift report that lists no changes.

TheHub #62389 (slice 1): external-exposure #20 and netassess-freshness #23
died the same way, in a 150 s apt deadline on worker-1, on 2026-12-03. Both
jobs now install nothing at run time but the mykronos uploader, which still
comes from pip through the shared `install_uploader` anchor, into a venv and
under its own hard deadline. The verdict tasks run on `pwsh-git`, the upload
hooks on `checkov` (git and python, as the `iac` lane already uses it).
`_INSTALLS` is widened, as the #1230 review asked, to every installer a task
image here could run: apt under `timeout ... sh -c`, pip, apk, Install-Module
and `dotnet tool install`.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from tests.test_personal_soc_check_run_wiring import _doc, _jobs

#: (job, task) pairs that must install nothing at run time. A task may sit in
#: the plan or in a step hook (`ensure:`); `_task` finds either.
NO_RUNTIME_INSTALL = [
    ("guard", "no-personal-data"),
    ("doc-drift", "find-doc-drift"),
    ("external-exposure", "shodan-internetdb"),
    ("external-exposure", "upload-network-findings"),
    ("netassess-freshness", "check-age"),
    ("netassess-freshness", "upload-network-findings"),
]

#: The tasks that run git, and so must check their image carries it.
GIT_TASKS = [("guard", "no-personal-data"), ("doc-drift", "find-doc-drift")]

#: Whole jobs that install nothing at run time (TheHub #62389), with the tasks
#: each is expected to hold, so a renamed or added task is not skipped quietly.
NO_INSTALL_JOBS = {
    "external-exposure": {"preflight", "shodan-internetdb", "upload-network-findings"},
    "netassess-freshness": {"preflight", "check-age", "upload-network-findings"},
}

#: A line that RUNS an installer, wherever it sits on the line: first, after a
#: separator, inside `sh -c '...'`, or as the argument of `timeout`. Comments
#: are stripped before this is applied (`_code`). Wide on purpose: a message
#: that merely quotes an install command would match too, and failing closed
#: on that is the better error.
_INSTALLS = re.compile(
    r"(?<![\w./-])(?:"
    r"(?:apt-get|apt|aptitude)\s+(?:-\S+\s+)*(?:install|update|upgrade|dist-upgrade)\b"
    r"|dpkg\s+(?:-i|--install)\b"
    r"|apk\s+(?:-\S+\s+)*(?:add|update|upgrade)\b"
    r"|(?:python3?\s+-m\s+)?pip3?\s+install\b"
    r"|Install-(?:Module|PSResource|Package)\b"
    r"|dotnet\s+tool\s+(?:install|update)\b"
    r")",
    re.IGNORECASE,
)

#: What `_INSTALLS` must catch, and what it must leave alone. The first two
#: are the shapes the #1230 version missed (`sh -c '` and a bare `timeout`).
_RUNS = [
    "timeout --kill-after=10s 150s sh -c 'apt-get install -y -qq git >/dev/null' \\",
    "timeout 150s apt-get install -y git",
    "timeout --kill-after=10s 150s sh -c 'apt-get update -qq && apt-get install -y -qq git' \\",
    "apt-get -y -qq install curl",
    "apt install curl",
    "dpkg -i ./tool.deb",
    "apk add --no-cache git",
    "pip install --quiet \"$spec\" && exit 0",
    "python -m pip install pyyaml",
    "pip3 install x",
    "pwsh -NoProfile -Command 'Install-Module PSScriptAnalyzer -Force'",
    "Install-PSResource Pester",
    "dotnet tool install --global powershell",
]
_DOES_NOT_RUN = [
    "echo 'Acquire::ForceIPv4 \"true\";' > /etc/apt/apt.conf.d/99force-ipv4",
    'echo "::error:: apt failed (exit ${apt_rc}) before this task reached anything to judge." >&2',
    'bash -c "$MYKRONOS_INSTALL_UPLOADER"',
    "python -m venv /tmp/uploader",
    "python -m mykronos.upload \\",
    "curl -sSfL --connect-timeout 20 --max-time 180 --retry 2 -o /usr/local/bin/mc \\",
    "hits=$(git ls-files | grep -E 'x' || true)",
]

_UPLOADER_CALL = 'bash -c "$MYKRONOS_INSTALL_UPLOADER"'


def _hook_tasks(node: Any, found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every task under `node`, in the plan or in any hook, in file order."""
    if isinstance(node, dict):
        if "task" in node and isinstance(node.get("config"), dict):
            found.append(node)
        for value in node.values():
            _hook_tasks(value, found)
    elif isinstance(node, list):
        for value in node:
            _hook_tasks(value, found)
    return found


def _job_tasks(job: str) -> list[dict[str, Any]]:
    return _hook_tasks(_jobs()[job], [])


def _task(job: str, name: str) -> dict[str, Any]:
    step = next((t for t in _job_tasks(job) if t.get("task") == name), None)
    assert step is not None, f"{job} has no `{name}` task"
    return dict(step)


def _script(step: dict[str, Any]) -> str:
    return str(step["config"]["run"]["args"][-1])


def _code(script: str) -> list[str]:
    return [line.strip() for line in script.splitlines() if not line.strip().startswith("#")]


@pytest.mark.parametrize("line", _RUNS)
def test_the_install_pattern_catches_every_installer(line: str) -> None:
    assert _INSTALLS.search(line), line


@pytest.mark.parametrize("line", _DOES_NOT_RUN)
def test_the_install_pattern_leaves_other_lines_alone(line: str) -> None:
    assert not _INSTALLS.search(line), line


@pytest.mark.parametrize("job,name", NO_RUNTIME_INSTALL)
def test_the_task_installs_no_package(job: str, name: str) -> None:
    runs = [line for line in _code(_script(_task(job, name))) if _INSTALLS.search(line)]
    assert not runs, f"{job}/{name} still installs at run time: {runs}"


@pytest.mark.parametrize("job,name", NO_RUNTIME_INSTALL)
def test_the_image_is_pinned_by_digest_and_fetched_with_retries(job: str, name: str) -> None:
    image = _task(job, name).get("image")
    assert image, f"{job}/{name} names no `image:` resource"
    resource = next((r for r in _doc()["resources"] if r["name"] == image), None)
    assert resource is not None, f"`{image}` is not a resource"
    assert resource["type"] == "registry-image"
    # PS-8: a digest, so the bytes the worker caches cannot change under the
    # tag. test_every_digest_pin_records_its_date checks the pinned: line.
    digest = (resource.get("version") or {}).get("digest", "")
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest), f"`{image}` is not pinned by digest"
    gets = [s for s in _jobs()[job]["plan"] if s.get("get") == image]
    assert gets, f"{job} never fetches `{image}`"
    assert all(s.get("attempts") for s in gets), "PS-12: a fetch retries"


@pytest.mark.parametrize("job", sorted(NO_INSTALL_JOBS))
def test_the_job_installs_nothing_at_run_time(job: str) -> None:
    """TheHub #62389 AC: no task in the job, plan or hook, runs an installer.
    The uploader's pip install is not in any script: it is the shared
    `install_uploader` anchor, held by the next test."""
    tasks = _job_tasks(job)
    assert {t["task"] for t in tasks} == NO_INSTALL_JOBS[job]
    runs = [
        f"{t['task']}: {line}"
        for t in tasks
        for line in _code(_script(t))
        if _INSTALLS.search(line)
    ]
    assert not runs, f"{job} still installs at run time: {runs}"


@pytest.mark.parametrize("job", sorted(NO_INSTALL_JOBS))
def test_the_one_install_left_is_the_bounded_uploader_in_a_venv(job: str) -> None:
    """The uploader still comes from pip at ((mykronos-ref)): no image here
    carries it with its dependencies. It must be the shared anchor (three
    attempts, no apt), into a venv of its own as in `iac`, under the hard
    240 s deadline that #61842 measured the need for."""
    hook = _task(job, "upload-network-findings")
    anchor = str(hook["params"]["MYKRONOS_INSTALL_UPLOADER"])
    installs = [line for line in _code(anchor) if _INSTALLS.search(line)]
    assert installs and all(line.startswith('pip install --quiet "$spec"') for line in installs)

    code = _code(_script(hook))
    call = code.index(_UPLOADER_CALL)
    assert code[call - 1] == "if timeout --kill-after=10s 240s bash -ec '"
    venv = code.index("python -m venv /tmp/uploader")
    assert venv < call
    assert code[venv + 1] == 'export PATH="/tmp/uploader/bin:$PATH"'


@pytest.mark.parametrize("job,name", GIT_TASKS)
def test_a_missing_git_fails_before_anything_is_judged(job: str, name: str) -> None:
    # Find-DocDrift with no git prints no changed files, which reads as "the
    # docs are current"; guard's ls-files check would pass on empty output.
    code = _code(_script(_task(job, name)))
    probe = next((i for i, line in enumerate(code) if "command -v git" in line), None)
    assert probe is not None, f"{job}/{name} does not check that its image carries git"
    first_git = next(i for i, line in enumerate(code) if re.match(r"git\s", line))
    assert probe < first_git
