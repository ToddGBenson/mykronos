"""`pr-gates` never posts a red verdict for a run that judged nothing.

On 2026-11-15 the worker's disk was starved and every step slowed 2-13x.
`integration` ran into its Concourse timeout while still installing Postgres
(builds 1333-1341). A Concourse timeout kills the task with no outputs, so the
infra/reason marker could never be written and the failure hook posted
`failure` on four heads whose code was never run. Two more were left
`in_progress` because `report-to-hub` ran first in the hook and timed out.

Since TheHub #62416 the integration task is gone from the pull request (dev
process v2 step 4: integration tiers run after the merge only, in
container-tiers), and with it the tests that executed its budget. What #1175
fixed in the reporter stays and is still EXECUTED here, with curl stubbed: an
infra marker turns `failure` into `cancelled`, an error is never a verdict,
and the check is posted before the Hub report.

[TheHub #62588] A timeout INSIDE the remote `gates` step is one of those runs.
Build 2968 (TheHub #831 at f85434a6) hit the 25m wrapper in its second
shape-test pass; the task's EXIT trap wrote ran/rc 0 on the SIGTERM, so
`linux-worker-absent` let the timeout stand as the head's verdict and the
check went `failure`. The gates script is EXECUTED here and its process group
signalled, as `unit`'s is in test_thehub_unit_on_linux.py: the timeout has to
reach GitHub as `cancelled`, which `pick` asks once more and then parks
(test_thehub_pr_gates.py, test_a_head_cancelled_twice_is_not_asked_again).
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import job_hook, job_plan

PIPELINE = Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "thehub.yml"
JOB = "pr-gates"
HEAD = "a" * 40
CHECK = "report-check-run"
HUB = "report-to-hub"


def _job() -> dict[str, Any]:
    doc = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return next(j for j in doc["jobs"] if j["name"] == JOB)


def _hook_steps(hook: str) -> list[dict[str, Any]]:
    """A hook's steps, with a `try:` unwrapped to the step it guards."""
    return [s.get("try", s) for s in (job_hook(_job(), hook) or {}).get("do", [])]


def _step(task: str) -> dict[str, Any]:
    """A plan step by task name, inside a `do:` wrapper too."""
    for s in job_plan(_job()):
        if s.get("task") == task:
            return s
        for inner in s.get("do") or []:
            if inner.get("task") == task:
                return inner
    raise AssertionError(f"no {task!r} step in {JOB}")


# -- the reporter, executed ----------------------------------------------------


_CURL_STUB = """curl() {
  while [ $# -gt 0 ]; do
    case "$1" in -d|--data) printf '%s' "$2" > "$CAPTURE" ;; esac
    shift
  done
  return 0
}
"""


def _report(tmp_path: Path, hook: str) -> dict[str, Any]:
    """Run the pr-gates `hook`'s check-run step against `tmp_path`'s outputs."""
    sh = shutil.which("sh")
    if not sh:
        pytest.skip("sh is required")
    step = next(s for s in _hook_steps(hook) if s.get("task") == CHECK)
    (tmp_path / "source" / ".git").mkdir(parents=True, exist_ok=True)
    (tmp_path / "source" / ".git" / "HEAD").write_text(HEAD + "\n")
    if (tmp_path / "memory-infra").exists():
        shutil.copytree(tmp_path / "memory-infra", tmp_path / "infra")
    env = {**os.environ, "CAPTURE": str(tmp_path / "body.json"),
           "MYKRONOS_URL": "http://mykronos.test", "MYKRONOS_TOKEN": "tok",
           "REPO_FULL_NAME": "ToddGBenson/TheHub",
           **{k: str(v) for k, v in step["params"].items()
              if k not in ("MYKRONOS_URL", "MYKRONOS_TOKEN", "REPO_FULL_NAME")}}
    r = subprocess.run([sh, "-s"], input=_CURL_STUB + step["config"]["run"]["args"][-1],
                       env=env, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    body: dict[str, Any] = json.loads((tmp_path / "body.json").read_text(encoding="utf-8"))
    return body


def _infra_marker(tmp_path: Path, reason: str) -> None:
    """What `linux-verdict` leaves when the gates' remote result failed this
    host's check: infra/reason, so nothing was judged."""
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "reason").write_text(reason + "\n")


def test_a_failure_with_an_infra_marker_reaches_github_as_cancelled(tmp_path: Path) -> None:
    """The job fails, so on_failure reports; the marker turns its `failure`
    into `cancelled`: nothing was judged."""
    _infra_marker(tmp_path, "INFRASTRUCTURE, NOT A VERDICT: gates' result failed this host's check")
    body = _report(tmp_path, "on_failure")
    assert (body["commit_sha"], body["phase"], body["conclusion"]) == (HEAD, "end", "cancelled")


def test_a_real_failure_still_reaches_github_as_failure(tmp_path: Path) -> None:
    assert _report(tmp_path, "on_failure")["conclusion"] == "failure"


# -- A2: a Concourse error is never a verdict -------------------------------


def test_an_error_posts_cancelled(tmp_path: Path) -> None:
    """A lost worker, an image check that failed, no worker satisfying a step:
    there is no infra marker (nothing ran to write one), and still no verdict."""
    assert _report(tmp_path, "on_error")["conclusion"] == "cancelled"


def test_only_on_failure_can_post_failure() -> None:
    for hook in ("on_error", "on_abort", "on_success"):
        for step in _hook_steps(hook):
            if step.get("task") == CHECK:
                # [TheHub #62730] on_abort's claim release carries no conclusion.
                assert step["params"].get("CONCLUSION") != "failure", hook


# -- A3: the check is posted before the Hub report --------------------------


@pytest.mark.parametrize("hook", ["on_failure", "on_error"])
def test_the_check_run_is_posted_before_the_hub_report(hook: str) -> None:
    """A timed-out or unschedulable `report-to-hub` must not stop the check:
    the check gates the merge, the Hub report is telemetry."""
    tasks = [s.get("task") for s in _hook_steps(hook)]
    assert tasks == [CHECK, HUB], tasks


@pytest.mark.parametrize("hook", ["on_failure", "on_error"])
def test_a_refused_check_post_cannot_skip_the_hub_report(hook: str) -> None:
    """Review of #1175, N4: the check step is first, so it is wrapped in
    `try:`; a refused or unreachable post still lets the Hub hear the result."""
    first = job_hook(_job(), hook)["do"][0]
    assert set(first) == {"try"} and first["try"]["task"] == CHECK


# -- C: the caps (PS-7) -------------------------------------------------------


def test_the_pick_keeps_its_cap() -> None:
    assert _step("pick")["timeout"] == "15m"


# -- D: a timeout inside the remote gates step (TheHub #62588) ---------------
#
# Concourse ends a timed-out step by sending SIGTERM to every process in the
# task (SIGKILL 10 s later) and registers its outputs anyway. An EXIT trap
# alone then runs on the signal with `$?` 0, which is what build 2968's
# `linux-worker-absent` read: "The linux step ran and exited 0; its own
# verdict stands."


def _wrapper() -> dict[str, Any]:
    """The timed `do:` that holds `gates`, with its linux_absent hooks."""
    return next(s for s in job_plan(_job())
                if any(i.get("task") == "gates" for i in s.get("do") or []))


def _gates_script() -> str:
    return str(_step("gates")["config"]["run"]["args"][-1])


def test_a_signal_never_writes_the_gates_ran_rc() -> None:
    lines = [ln.strip() for ln in _gates_script().splitlines() if not ln.strip().startswith("#")]
    exit_trap = next((i for i, ln in enumerate(lines) if ln.startswith("trap ")
                      and '> "$RAN_DIR/rc"' in ln and ln.endswith(" EXIT")), None)
    assert exit_trap is not None, "pr-gates/gates never writes ran/rc"
    # PIPE too (TheHub #62735): this task's stderr is its tee, and a group
    # signal that ends the tee first makes bash 5.3 run the EXIT trap on the
    # SIGPIPE. The deterministic case is test_thehub_remote_tasks_ignore_signals'
    # [gates-tee-first].
    term = next((i for i, ln in enumerate(lines)
                 if ln == "trap 'trap - EXIT; exit 143' TERM INT HUP PIPE"), None)
    assert term is not None and term < exit_trap, "a signal must clear the EXIT trap, set before it"


_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)


def _signal_group(pgid: int, sig: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.kill(-pgid, sig)


def _run_gates(tmp_path: Path, mode: str, rc: int = 0) -> Path:
    """Run the `gates` script as its task runs it (`bash -ec`), in a task
    directory laid out as `export-pr` leaves it. The process gates (python3)
    are stubbed, and the base branch's pr_deploy_gates.sh either hangs
    (`hang`: the step's wrapper then times out) or exits `rc`."""
    if not hasattr(os, "killpg") or shutil.which("bash") is None:
        pytest.skip("needs bash and POSIX process groups (CI runs this on linux)")
    work, stubs, scratch = tmp_path / "task", tmp_path / "bin", tmp_path / "tmp"
    git = work / "pr" / ".git"
    for d in (stubs, scratch, git / "process-gates", git / "judge" / "scripts",
              work / "live-pipeline", work / "hub_log", work / "ran"):
        d.mkdir(parents=True, exist_ok=True)
    (git / "HEAD").write_text(HEAD + "\n", encoding="ascii")
    (git / "pr-number").write_text("831\n", encoding="ascii")
    started = tmp_path / "started"
    (git / "judge" / "scripts" / "pr_deploy_gates.sh").write_text(
        "# The base branch's deploy gates, which take --audit-as.\n"
        'if [ "$STUB_MODE" = hang ]; then : > "$STUB_STARTED"; exec sleep 120; fi\n'
        'exit "$STUB_RC"\n', encoding="ascii")
    (stubs / "python3").write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="ascii")
    (stubs / "python3").chmod(0o755)
    env = {**os.environ, "PATH": f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}",
           "TMPDIR": str(scratch), "STUB_MODE": mode, "STUB_STARTED": str(started),
           "STUB_RC": str(rc)}
    proc = subprocess.Popen(
        ["bash", "-ec", _gates_script()], cwd=work, env=env, start_new_session=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        if mode == "hang":
            deadline = time.monotonic() + 30
            while not started.exists() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            assert started.exists(), "the gates script never reached pr_deploy_gates.sh"
            _signal_group(proc.pid, signal.SIGTERM)  # the 25m wrapper's timeout
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                _signal_group(proc.pid, _SIGKILL)  # what Concourse sends 10 s later
                proc.communicate(timeout=10)
        else:
            proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            _signal_group(proc.pid, _SIGKILL)
            proc.communicate(timeout=10)
    return work


def _absent(work: Path) -> str:
    """The wrapper's on_failure hook (`linux_absent`), as the job runs it."""
    hook = _wrapper()["on_failure"]
    (work / "infra").mkdir(exist_ok=True)
    r = subprocess.run(
        ["sh", *hook["config"]["run"]["args"]], cwd=work,
        env={**os.environ, **{k: str(v) for k, v in hook["params"].items()}},
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


def test_gates_cut_off_by_their_wrapper_timeout_reach_github_as_cancelled(tmp_path: Path) -> None:
    work = _run_gates(tmp_path, "hang")
    rc = work / "ran" / "rc"
    assert not rc.exists(), (
        f"gates wrote ran/rc={rc.read_text(encoding='ascii').strip()!r} on SIGTERM"
    )
    _absent(work)
    reason = (work / "infra" / "reason").read_text(encoding="utf-8")
    assert reason.startswith(
        "INFRASTRUCTURE, NOT A VERDICT: no linux worker finished gates"
    ), reason
    assert _report(work, "on_failure")["conclusion"] == "cancelled"


def test_gates_left_to_finish_keep_their_own_red(tmp_path: Path) -> None:
    """The control: the harness reaches the EXIT trap, and a real finding is
    still `failure` (a pull request is never made green by the guard)."""
    work = _run_gates(tmp_path, "done", rc=1)
    assert (work / "ran" / "rc").read_text(encoding="ascii").strip() == "1"
    assert (work / "ran" / "commit").read_text(encoding="ascii").strip() == HEAD
    assert "its own verdict stands" in _absent(work)
    assert not (work / "infra" / "reason").exists()
    assert _report(work, "on_failure")["conclusion"] == "failure"


def test_a_remote_result_for_another_commit_reaches_github_as_cancelled(tmp_path: Path) -> None:
    """The operator's third infrastructure shape (2026-11-30): the remote
    step's result fails this host's check. `linux-verdict` refuses it and
    leaves the marker, so the head is asked again like a timed-out one."""
    sh = shutil.which("sh")
    if not sh:
        pytest.skip("sh is required")
    step = _step("linux-verdict")
    for d in ("ran", "expect/.git", "infra"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "ran" / "rc").write_text("0\n", encoding="ascii")
    (tmp_path / "ran" / "commit").write_text("f" * 40 + "\n", encoding="ascii")
    (tmp_path / "expect" / ".git" / "HEAD").write_text(HEAD + "\n", encoding="ascii")
    r = subprocess.run(
        [sh, *step["config"]["run"]["args"]], cwd=tmp_path,
        env={**os.environ, **{k: str(v) for k, v in step["params"].items()}},
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 1, r.stdout + r.stderr
    assert _report(tmp_path, "on_failure")["conclusion"] == "cancelled"
