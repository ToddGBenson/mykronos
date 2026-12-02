"""A signal never writes a remote task's `ran/rc` (TheHub #62719).

Each remote task in thehub.yml writes `ran/rc` from an EXIT trap, and
`linux_absent` (the hook on the task's timed `do:`) reads the FILE: present,
"the linux step ran and exited N; its own verdict stands"; absent, an
infrastructure reason, so the job reports `errored` to TheHub (and, for
pr-gates, `cancelled` to GitHub) instead of a verdict nobody reached.

A timeout breaks that. Concourse ends a timed-out step with SIGTERM and keeps
its outputs; bash then runs the EXIT trap, and `ran/rc` says the step ran to
its end. pr-gates build 2968 is that run (TheHub #62588, mykronos #1251), and
post-merge's `grade`, container-tiers' `tiers` and dast-staging's
`zap-baseline` had the same trap with no guard.

Each task's script is EXECUTED here as its task runs it (`bash -c`/`-ec`),
with the tools it calls stubbed, and signalled in its long step two ways:

* `group`: every process in the task, the easy case;
* `root`: the task's root bash ONLY, which is what Concourse does. Its
  containerd killer signals the process it started (`task.Exec`) and sends
  SIGKILL 10 s later (review of mykronos #1251, follow-up A). Bash defers a
  trapped signal until its foreground child ends, so the child here ends
  inside that grace and the shell's own handling decides the outcome;
* `root-kill`: the root bash only, with a child that outlives the grace, so
  the SIGKILL ends it.

In each, the task must leave no `ran/rc` and `linux_absent` must write the
infrastructure reason. The control lets each script run to its end: `ran/rc`
is written and the verdict stands, so the guard never hides a real result.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

PIPELINE = Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "thehub.yml"
SHA = "0123456789abcdef0123456789abcdef01234567"
GUARD = "trap 'trap - EXIT; exit 143' TERM INT HUP"
GRACE_S = 10  # Concourse's SIGTERM-to-SIGKILL grace
_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)

# task name -> (job, LINUX_STEP its wrapper names)
TASKS = {
    "gates": ("pr-gates", "gates"),
    "grade": ("post-merge", "post-merge/grade"),
    "tiers": ("container-tiers", "container-tiers/tiers"),
    "zap-baseline": ("dast-staging", "dast-staging/zap-baseline"),
}


def _job(name: str) -> dict[str, Any]:
    doc = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return next(j for j in doc["jobs"] if j["name"] == name)


def _located(task: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The task's step and the timed `do:` that holds it."""
    job = TASKS[task][0]
    for s in _job(job)["plan"]:
        for inner in s.get("do") or []:
            if inner.get("task") == task:
                return inner, s
    raise AssertionError(f"no {task!r} inside a `do:` in {job}")


def _argv(task: str) -> list[str]:
    run = _located(task)[0]["config"]["run"]
    return [str(run["path"]), *[str(a) for a in run["args"]]]


# -- the guard, read ---------------------------------------------------------


@pytest.mark.parametrize("task", sorted(TASKS))
def test_a_signal_clears_the_exit_trap_before_it_is_set(task: str) -> None:
    script = _argv(task)[-1]
    lines = [ln.strip() for ln in script.splitlines() if not ln.strip().startswith("#")]
    exit_trap = next((i for i, ln in enumerate(lines) if ln.startswith("trap ")
                      and "/rc" in ln and ln.endswith(" EXIT")), None)
    assert exit_trap is not None, f"{task} never writes ran/rc from an EXIT trap"
    guard = next((i for i, ln in enumerate(lines) if ln == GUARD), None)
    assert guard is not None and guard < exit_trap, (
        f"{task}: a signal must clear the EXIT trap, and the guard must be set before it"
    )


@pytest.mark.parametrize("task", sorted(TASKS))
def test_each_guarded_task_sits_under_linux_absent(task: str) -> None:
    wrapper = _located(task)[1]
    for hook in ("on_failure", "on_error"):
        assert wrapper[hook]["task"] == "linux-worker-absent", (task, hook)
        assert wrapper[hook]["params"]["LINUX_STEP"] == TASKS[task][1], (task, hook)


# -- the guard, executed -----------------------------------------------------

_HANG = (
    "#!/bin/sh\n"
    '_long() { [ "$STUB_MODE" = done ] && return 0\n'
    '  : > "$STUB_STARTED"; exec sleep "$STUB_SLEEP"; }\n'
)


def _stub(stubs: Path, name: str, body: str) -> None:
    (stubs / name).write_text(_HANG + body + "\n", encoding="ascii")
    (stubs / name).chmod(0o755)


def _gates(work: Path, stubs: Path, scratch: Path) -> tuple[str, dict[str, str]]:
    """Laid out as `export-pr` leaves it; the base branch's
    pr_deploy_gates.sh is the long step."""
    git = work / "pr" / ".git"
    for d in (git / "process-gates", git / "judge" / "scripts", work / "live-pipeline",
              work / "hub_log", work / "ran"):
        d.mkdir(parents=True, exist_ok=True)
    (git / "HEAD").write_text(SHA + "\n", encoding="ascii")
    (git / "pr-number").write_text("831\n", encoding="ascii")
    (git / "judge" / "scripts" / "pr_deploy_gates.sh").write_text(
        "# The base branch's deploy gates, which take --audit-as.\n"
        'if [ "$STUB_MODE" != done ]; then : > "$STUB_STARTED"; exec sleep "$STUB_SLEEP"; fi\n'
        "exit 1\n", encoding="ascii")
    _stub(stubs, "python3", "cat >/dev/null\nexit 0")
    return _argv("gates")[-1], {}


def _grade(work: Path, stubs: Path, scratch: Path) -> tuple[str, dict[str, str]]:
    """The bootstrap stubbed through; pytest's collection (under
    memory-guard) is the long step, inside run_tier's subshell."""
    backend = work / "source" / "backend"
    for d in (backend / "db" / "migrations", work / "commit", work / "ran", work / "verdict",
              work / "memory-infra", scratch / "postgresql" / "17", scratch / "watermark"):
        d.mkdir(parents=True, exist_ok=True)
    (backend / "db" / "migrations" / "001.sql").write_text("select 1;\n", encoding="ascii")
    (work / "commit" / "sha").write_text(SHA + "\n", encoding="ascii")
    for name in ("apt-get", "pip", "service", "pg_ctlcluster"):
        _stub(stubs, name, "exit 0")
    # psql's counts (enum types, tables), all over their floors.
    _stub(stubs, "su", "cat >/dev/null 2>&1 || true\necho 60")
    _stub(stubs, "python", 'case "$1 $2" in "-c "*memory-guard*) _long ;; esac\nexit 0')
    script = (_argv("grade")[-1]
              .replace("/tmp/", f"{scratch}/")
              .replace("/etc/apt/apt.conf.d/", f"{scratch}/")
              .replace("/usr/lib/postgresql", f"{scratch}/postgresql")
              .replace("/watermark", f"{scratch}/watermark"))
    step = _located("grade")[0]
    return script, {k: str(v) for k, v in (step.get("params") or {}).items()}


def _tiers(work: Path, stubs: Path, scratch: Path) -> tuple[str, dict[str, str]]:
    """TheHub's container-tiers.sh is the long step."""
    ci = work / "source" / "scripts" / "ci"
    for d in (ci, work / "commit", work / "ran", work / "memory-infra"):
        d.mkdir(parents=True, exist_ok=True)
    (work / "commit" / "sha").write_text(SHA + "\n", encoding="ascii")
    (ci / "container-tiers.sh").write_text(
        'if [ "$STUB_MODE" != done ]; then : > "$STUB_STARTED"; exec sleep "$STUB_SLEEP"; fi\n'
        "exit 0\n", encoding="ascii")
    script = _argv("tiers")[-1].replace("/tmp/", f"{scratch}/")
    return script, {}


def _zap(work: Path, stubs: Path, scratch: Path) -> tuple[str, dict[str, str]]:
    """The target answers; ZAP's baseline scan is the long step."""
    for d in (work / "source", work / "dast", work / "ran"):
        d.mkdir(parents=True, exist_ok=True)
    _stub(stubs, "curl", "exit 0")
    _stub(stubs, "zap-baseline.py", "_long\nexit 0")
    script = _argv("zap-baseline")[-1].replace("/zap/wrk", f"{scratch}/zapwrk")
    return script, {"TARGET_URL": "http://staging.invalid/"}


LAYOUT: dict[str, Callable[[Path, Path, Path], tuple[str, dict[str, str]]]] = {
    "gates": _gates, "grade": _grade, "tiers": _tiers, "zap-baseline": _zap,
}


def _kill(pid: int, sig: int, group: bool) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(-pid if group else pid, sig)


def _run(tmp_path: Path, task: str, mode: str) -> tuple[Path, str]:
    """Run `task`'s script as its task runs it. `mode` is `done` (no signal),
    `group`, `root` or `root-kill` (see the module docstring)."""
    if not hasattr(os, "killpg") or shutil.which("bash") is None:
        pytest.skip("needs bash and POSIX process groups (CI runs this on linux)")
    work, stubs, scratch = tmp_path / "task", tmp_path / "bin", tmp_path / "tmp"
    for d in (work, stubs, scratch):
        d.mkdir(parents=True, exist_ok=True)
    script, params = LAYOUT[task](work, stubs, scratch)
    started = tmp_path / "started"
    # A child that outlives the grace, except in `root`, where it ends inside it.
    sleep = "3" if mode == "root" else "120"
    env = {**os.environ, **params,
           "PATH": f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}",
           "TMPDIR": str(scratch), "STUB_MODE": mode, "STUB_STARTED": str(started),
           "STUB_SLEEP": sleep}
    log = tmp_path / "out.log"
    with open(log, "w", encoding="utf-8") as out:
        proc = subprocess.Popen(
            [*_argv(task)[:-1], script], cwd=work, env=env, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
        )
        try:
            if mode == "done":
                proc.wait(timeout=60)
            else:
                deadline = time.monotonic() + 30
                while not started.exists() and proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                assert started.exists(), (
                    f"{task} never reached its long step:\n{log.read_text(encoding='utf-8')}"
                )
                _kill(proc.pid, signal.SIGTERM, group=(mode == "group"))  # the timeout
                try:
                    proc.wait(timeout=GRACE_S)
                except subprocess.TimeoutExpired:
                    # What Concourse sends after the grace: to the same target.
                    _kill(proc.pid, _SIGKILL, group=(mode == "group"))
                    proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                _kill(proc.pid, _SIGKILL, group=False)
                proc.wait(timeout=10)
            _kill(proc.pid, _SIGKILL, group=True)  # a child the root's end left behind
    return work, log.read_text(encoding="utf-8", errors="replace")


def _absent(task: str, work: Path) -> str:
    """The wrapper's on_failure hook (`linux_absent`), as the job runs it."""
    hook = _located(task)[1]["on_failure"]
    (work / "infra").mkdir(exist_ok=True)
    r = subprocess.run(
        ["sh", *hook["config"]["run"]["args"]], cwd=work,
        env={**os.environ, **{k: str(v) for k, v in hook["params"].items()}},
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


@pytest.mark.parametrize("mode", ["group", "root", "root-kill"])
@pytest.mark.parametrize("task", sorted(TASKS))
def test_a_task_cut_off_by_its_timeout_reads_as_infrastructure(
    tmp_path: Path, task: str, mode: str,
) -> None:
    work, out = _run(tmp_path, task, mode)
    rc = work / "ran" / "rc"
    assert not rc.exists(), (
        f"{task} wrote ran/rc={rc.read_text(encoding='ascii').strip()!r} "
        f"on SIGTERM ({mode}):\n{out}"
    )
    _absent(task, work)
    reason = (work / "infra" / "reason").read_text(encoding="utf-8")
    assert reason.startswith(
        f"INFRASTRUCTURE, NOT A VERDICT: no linux worker finished {TASKS[task][1]}"
    ), reason


@pytest.mark.parametrize("task", sorted(TASKS))
def test_a_task_left_to_finish_keeps_its_own_verdict(tmp_path: Path, task: str) -> None:
    """The control: the harness reaches the EXIT trap, so the test above
    cannot pass on a script that died before it, and a run that ended is
    never turned into infrastructure by the guard."""
    work, out = _run(tmp_path, task, "done")
    rc = work / "ran" / "rc"
    assert rc.exists(), f"{task} left no ran/rc when it ran to its end:\n{out}"
    assert "its own verdict stands" in _absent(task, work)
    assert not (work / "infra" / "reason").exists()


def test_container_tiers_prints_no_digest_verdict_for_a_cut_off_run(tmp_path: Path) -> None:
    """`digest-verdict` (the `ensure:` on tiers' wrapper) reads ran/rc too.
    A run cut off at its cap has none, so the fast deploy reads `missing`."""
    work, _ = _run(tmp_path, "tiers", "group")
    ensure = _located("tiers")[1]["ensure"]
    python = shutil.which("python3") or shutil.which("python")
    assert python
    r = subprocess.run(
        [python, *ensure["config"]["run"]["args"]], cwd=work,
        env={**os.environ, "DIGEST": "sha256:" + "b" * 64},
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert "No DIGEST VERDICT" in r.stdout and "DIGEST VERDICT:" not in r.stdout, r.stdout
