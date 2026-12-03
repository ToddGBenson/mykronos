"""A step cut off by a signal never leaves a verdict (TheHub #62735).

`pr-gates`' `gates` and `unit`'s `pytest-on-linux` write `ran/rc` from an
EXIT trap, and the job reads the FILE: present, the step "ran and exited N;
its own verdict stands"; absent, nothing was judged (#62588, #62325).

Since #1251 a TERM/INT/HUP to the task's ROOT bash clears that trap first
(`trap 'trap - EXIT; exit 143' TERM INT HUP`). That only works when the root
acts on its own signal before the script ends. When the long CHILD (the
deploy gates, pytest) dies of the signal first and the root's signal lands
after it has run on, the child's 143 flows through `|| DEPLOY_RC=$?` (or
`|| rc=$?`) to the final `exit`, and the EXIT trap wrote ran/rc=143: a
verdict from a run nobody finished. It is the 143 the hosted runner wrote in
test_gates_cut_off_by_their_wrapper_timeout_reach_github_as_cancelled
("gates wrote ran/rc='143' on SIGTERM", mykronos #1254-#1257), and what a
task whose processes are signalled one by one, not as a group, would write.

The EXIT trap now records no `ran/rc` for an exit status of 129, 130 or 143
(HUP, INT, TERM: the signals the guard covers), whichever process heard the
signal first. Executed here with the child signalled and the root not at
all, the order that writes 143 every time. 137 is left alone: `unit` exits
137 on purpose for memory-guard's verdict-less kill and keeps its ran/rc.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

from tests.test_thehub_pr_gates_infra_timeouts import HEAD, _absent, _gates_script, _report
from tests.test_thehub_unit_on_linux import _STUBS, HOST, REMOTE, _linux_finished, _script, _task

_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)
# The long step: `started` once, then a sleep; a second call (unit's
# tests/security tier) returns at once, so the script can reach its end.
_STUB_HEAD = (
    "#!/bin/sh\n"
    '_long() { [ "$STUB_MODE" = hang ] || return 0; [ -e "$STUB_STARTED" ] && return 0\n'
    '  : > "$STUB_STARTED"; exec sleep 120; }\n'
)


def _needs_linux() -> None:
    posix = hasattr(os, "killpg") and Path("/proc/self/stat").exists()
    if not posix or shutil.which("bash") is None:
        pytest.skip("needs bash, POSIX process groups and /proc (CI runs this on linux)")


def _descendants(root: int) -> dict[int, str]:
    """pid -> comm for every process under `root`."""
    parent: dict[int, int] = {}
    comm: dict[int, str] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        with contextlib.suppress(OSError, ValueError, IndexError):
            stat = Path(f"/proc/{entry}/stat").read_text(encoding="ascii", errors="replace")
            head, tail = stat.rsplit(")", 1)
            parent[int(entry)] = int(tail.split()[1])
            comm[int(entry)] = head.split("(", 1)[1]
    found, frontier = {}, [root]
    while frontier:
        pid = frontier.pop()
        for child, ppid in parent.items():
            if ppid == pid and child not in found:
                found[child] = comm[child]
                frontier.append(child)
    return found


def _signal_the_child_first(argv: list[str], cwd: Path, env: dict[str, str], started: Path) -> str:
    """Run the task's script, and in its long step SIGTERM the sleeping child
    alone: the root bash hears nothing until it has finished (it is signalled
    after the grace only if it is somehow still running)."""
    proc = subprocess.Popen(
        argv, cwd=cwd, env=env, start_new_session=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        deadline = time.monotonic() + 30
        sleeper = None
        while sleeper is None and proc.poll() is None and time.monotonic() < deadline:
            if started.exists():
                sleeper = next((p for p, c in _descendants(proc.pid).items() if c == "sleep"), None)
            time.sleep(0.05)
        assert sleeper is not None, "the script never reached its long step"
        os.kill(sleeper, signal.SIGTERM)
        try:
            out = proc.communicate(timeout=10)[0]
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.kill(-proc.pid, signal.SIGTERM)
            try:
                out = proc.communicate(timeout=10)[0]
            except subprocess.TimeoutExpired:
                os.kill(-proc.pid, _SIGKILL)
                out = proc.communicate(timeout=10)[0]
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(-proc.pid, _SIGKILL)
        if proc.poll() is None:
            proc.communicate(timeout=10)
    return str(out)


# -- pr-gates / gates ----------------------------------------------------------


def _gates_task(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    """The task directory as `export-pr` leaves it (as in
    test_thehub_pr_gates_infra_timeouts), the deploy gates hanging."""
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
        ': > "$STUB_STARTED"; exec sleep 120\n', encoding="ascii")
    (stubs / "python3").write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="ascii")
    (stubs / "python3").chmod(0o755)
    env = {**os.environ, "PATH": f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}",
           "TMPDIR": str(scratch), "STUB_STARTED": str(started)}
    return work, started, env


def test_gates_whose_child_dies_of_the_signal_first_leave_no_verdict(tmp_path: Path) -> None:
    _needs_linux()
    work, started, env = _gates_task(tmp_path)
    out = _signal_the_child_first(["bash", "-ec", _gates_script()], work, env, started)
    rc = work / "ran" / "rc"
    assert not rc.exists(), (
        f"gates wrote ran/rc={rc.read_text(encoding='ascii').strip()!r} when the deploy gates "
        f"died of SIGTERM before the task's bash heard it:\n{out}"
    )
    _absent(work)
    reason = (work / "infra" / "reason").read_text(encoding="utf-8")
    assert reason.startswith(
        "INFRASTRUCTURE, NOT A VERDICT: no linux worker finished gates"
    ), reason
    assert _report(work, "on_failure")["conclusion"] == "cancelled"


# -- unit / pytest-on-linux ----------------------------------------------------


def _unit_task(tmp_path: Path) -> tuple[Path, Path, str, dict[str, str]]:
    """The layout test_thehub_unit_on_linux's harness uses, pytest (under
    memory-guard) the long step."""
    stubs, work, scratch = tmp_path / "bin", tmp_path / "task", tmp_path / "scratch"
    backend = work / "source" / "backend"
    for d in (stubs, scratch, scratch / "postgresql" / "17", backend / "tests" / "unit",
              backend / "db" / "migrations", work / "source" / "config", work / "commit",
              *(work / o for o in ("ran", "results", "memory-infra", "notify"))):
        d.mkdir(parents=True, exist_ok=True)
    for name, body in _STUBS.items():
        (stubs / name).write_text(_STUB_HEAD + body + "\n", encoding="ascii")
        (stubs / name).chmod(0o755)
    (backend / "db" / "migrations" / "001.sql").write_text("select 1;\n", encoding="ascii")
    for name in ("lifecycle_pipelines.yaml", "hub-config.yaml"):
        (work / "source" / "config" / name).write_text("{}\n", encoding="ascii")
    (work / "commit" / "sha").write_text(HOST + "\n", encoding="ascii")
    step = _task(REMOTE)
    script = (_script(step).replace("/tmp/", f"{scratch}/")
              .replace("/etc/apt/apt.conf.d/", f"{scratch}/")
              .replace("/usr/lib/postgresql", f"{scratch}/postgresql"))
    started = scratch / "started"
    env = {**os.environ, **{k: str(v) for k, v in (step.get("params") or {}).items()},
           "PATH": f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}",
           "STUB_MODE": "hang", "STUB_STARTED": str(started)}
    return work, started, script, env


def test_a_suite_whose_pytest_dies_of_the_signal_first_leaves_no_ran_rc(tmp_path: Path) -> None:
    _needs_linux()
    work, started, script, env = _unit_task(tmp_path)
    out = _signal_the_child_first(["bash", "-ec", script], work, env, started)
    rc = work / "ran" / "rc"
    assert not rc.exists(), (
        f"unit/pytest wrote ran/rc={rc.read_text(encoding='ascii').strip()!r} when pytest "
        f"died of SIGTERM before the task's bash heard it:\n{out}"
    )
    assert _linux_finished(work) == 1, "linux-finished must fall back to this host"
