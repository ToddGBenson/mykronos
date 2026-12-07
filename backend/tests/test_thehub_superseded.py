"""A newer develop merge supersedes an older sha's chain (TheHub #62433, scope 2).

Concourse already skips queued builds of an older version (no `version: every`),
so what is left is a build already running when develop moves. Each chain job
asks, right before its heavy step, whether its commit is still the branch head.
If not, it stops there as SUPERSEDED, NOT A VERDICT: infra/reason makes the
hooks report errored to TheHub and cancelled to GitHub, never green, and the
reason reads SUPERSEDED in TheHub's log_tail. The older sha is then unjudged,
which risk_gate refuses; the newest head is the one that deploys.

It never interrupts a running step (the PO's call, 2026-12-01: abort before the
heavy steps, never kill a running pytest), and a head it cannot read is not a
supersede: GitHub unreachable runs the job as before.
"""

from __future__ import annotations

import re
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from test_thehub_serial_lanes import _jobs

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml"

# The heavy step each check must come straight before.
GUARDED = {
    "unit": "pytest-on-linux",
    "build": "kaniko",
    "containers": "scan-image",
    "container-tiers": "fetch-image",
}


def _names(step: dict[str, Any]) -> list[str]:
    """Task names in a step, depth first (try/do/in_parallel)."""
    if "task" in step:
        return [step["task"]]
    for key in ("try", "do", "in_parallel"):
        if key in step:
            inner = step[key]
            if isinstance(inner, dict):
                inner = inner.get("steps", [inner]) if key == "in_parallel" else [inner]
            return [n for s in inner for n in _names(s)]
    return []


def _check_steps() -> dict[str, dict[str, Any]]:
    out = {}
    for name in GUARDED:
        for step in _jobs()[name]["plan"]:
            if step.get("task") == "superseded":
                out[name] = step
    return out


@pytest.mark.parametrize("job", sorted(GUARDED))
def test_each_chain_job_checks_right_before_its_heavy_step(job: str) -> None:
    plan = _jobs()[job]["plan"]
    flat = [(i, n) for i, s in enumerate(plan) for n in _names(s)]
    names = [n for _, n in flat]
    assert "superseded" in names, f"{job} has no superseded check"
    assert GUARDED[job] in names, f"{job} lost its {GUARDED[job]} step"
    check = next(i for i, n in flat if n == "superseded")
    heavy = next(i for i, n in flat if n == GUARDED[job])
    # Before it, not after it (the #1244 review moved build's check past
    # kaniko and the old `or all(...)` passed over an empty range).
    assert check < heavy, f"{job}: the check runs after {GUARDED[job]}"
    between = [plan[i] for i in range(check + 1, heavy)]
    assert all(s.get("load_var") for s in between), (
        f"{job}: the check must come straight before {GUARDED[job]}"
    )
    assert plan[check].get("task") == "superseded", (
        f"{job}: the check is a top-level step, outside any try"
    )


def test_post_merge_is_not_guarded() -> None:
    """It already grades only the tip (its watermark), so it has nothing to supersede."""
    names = [n for s in _jobs()["post-merge"]["plan"] for n in _names(s)]
    assert "superseded" not in names


def test_the_check_is_a_short_host_step_holding_only_the_read_only_key() -> None:
    steps = _check_steps()
    assert set(steps) == set(GUARDED), f"checks found in {sorted(steps)}"
    for job, step in steps.items():
        assert step.get("tags") == ["thehub"], f"{job}: the check runs on this host"
        # 5m: a backstop only. Every call inside has its own deadline that
        # ends in carry_on (next test), because a step that hits THIS cap
        # ends failed with no infra/reason: a red on the newest head (B3).
        assert step.get("timeout") == "5m", f"{job}: {step.get('timeout')}"
        params = step.get("params") or {}
        assert set(params) == {"SOURCE_DEPLOY_KEY", "REPO_URI", "BRANCH"}, (
            f"{job}: {sorted(params)}"
        )
        assert params["SOURCE_DEPLOY_KEY"] == "((source-deploy-key))"
        cfg = step["config"]
        assert [i["name"] for i in cfg["inputs"]] == ["source"]
        assert [o["name"] for o in cfg["outputs"]] == ["infra"]


def test_every_external_call_has_its_own_deadline() -> None:
    """ls-remote and fetch each run under `timeout`, so a hang ends in
    carry_on, not at the step's cap (the #1244 review, B3). apt-get is gone:
    git and ssh are baked into ci-tools (TheHub #62655)."""
    script = _script()
    calls = [ln.strip() for ln in script.splitlines()
             if re.search(r"\b(apt-get|ls-remote|fetch)\b", ln) and not ln.strip().startswith("#")]
    assert calls, "no external calls found"
    for ln in calls:
        assert re.search(r"\btimeout\b", ln), f"no deadline: {ln}"
    assert "ServerAliveInterval" in script


# -- the script, run with git and apt stubbed ----------------------------------

def _script() -> str:
    step = next(iter(_check_steps().values()), None)
    assert step is not None, "no superseded step to run"
    script: str = step["config"]["run"]["args"][-1]
    return script


def _stub(bindir: Path, name: str, body: str) -> None:
    p = bindir / name
    p.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


def _run(
    tmp_path: Path, own: str, head: str | None, remote: str | None = None
) -> tuple[int, str, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (tmp_path / "source").mkdir()
    (tmp_path / "infra").mkdir()
    if remote is None:
        remote = (
            f'printf "%s\\trefs/heads/develop\\n" "{head}"; exit 0'
            if head
            else 'echo "ssh: connect to host github.com port 22: unreachable" >&2; exit 128'
        )
    _stub(bindir, "git", f'''case "$*" in
  *rev-parse*) echo "{own}" ;;
  *ls-remote*) {remote} ;;
  *fetch*) exit 0 ;;
  *rev-list*) echo "{head}" ;;
  *) exit 2 ;;
esac
''')
    _stub(bindir, "apt-get", "exit 0\n")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "SOURCE_DEPLOY_KEY": "dummy", "BRANCH": "develop",
           "REPO_URI": "git@github.com:ToddGBenson/TheHub.git", "HOME": str(tmp_path),
           "APT_CONF_DIR": str(tmp_path), "SUPERSEDED_CALL_TIMEOUT": "2"}
    r = subprocess.run(
        ["bash", "-c", _script()], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30
    )
    reason = (tmp_path / "infra" / "reason")
    text = reason.read_text(encoding="utf-8") if reason.exists() else ""
    return r.returncode, r.stdout + r.stderr, text


OWN = "a" * 40
NEWER = "b" * 40


def test_still_the_head_carries_on(tmp_path: Path) -> None:
    rc, out, reason = _run(tmp_path, OWN, OWN)
    assert rc == 0, out
    assert reason == ""


def test_a_newer_head_stops_the_build_as_superseded_not_a_verdict(tmp_path: Path) -> None:
    rc, out, reason = _run(tmp_path, OWN, NEWER)
    assert rc != 0, out
    assert reason.startswith("SUPERSEDED, NOT A VERDICT:"), reason
    assert OWN[:12] in reason and NEWER[:12] in reason, reason
    assert "SUPERSEDED" in out


def test_an_unreadable_head_is_not_a_supersede(tmp_path: Path) -> None:
    rc, out, reason = _run(tmp_path, OWN, None)
    assert rc == 0, out
    assert reason == ""
    assert "could not read" in out


def test_the_hub_report_carries_the_reason_first() -> None:
    """A person reading TheHub sees SUPERSEDED, not a bare `errored`: hub_report
    puts infra/reason first in log_tail when a failed build left one."""
    text = PIPELINE.read_text(encoding="utf-8")
    assert 'if [ "$STATUS" = "failed" ] && [ -s infra/reason ]; then' in text
    doc = yaml.safe_load(text)
    for name in GUARDED:
        job = next(j for j in doc["jobs"] if j["name"] == name)
        assert "on_failure" in job, f"{name} reports its failures"


def test_a_hanging_head_read_carries_on_before_the_cap(tmp_path: Path) -> None:
    """B3: an ls-remote that never answers ends in carry_on at its own
    deadline (SUPERSEDED_CALL_TIMEOUT, 2s here), never at the step's cap."""
    began = time.monotonic()
    # Longer than _run's 30s limit: without its own deadline the step hangs.
    rc, out, reason = _run(tmp_path, OWN, NEWER, remote="exec sleep 60")
    # The hang is 60 s and _run gives up at 30 s, so anything under 25 s still
    # shows the 2 s deadline ended it; 15 s failed on a loaded runner (TheHub #63042).
    assert time.monotonic() - began < 25, "carried on only after the hang ended"
    assert rc == 0, out
    assert reason == ""
    assert "could not read" in out


@pytest.mark.parametrize("own", ["", "not-a-sha", "a" * 12])
def test_an_own_commit_that_is_not_a_full_sha_carries_on(tmp_path: Path, own: str) -> None:
    rc, out, reason = _run(tmp_path, own, NEWER)
    assert rc == 0, out
    assert reason == ""


def test_a_head_that_is_not_a_full_sha_carries_on(tmp_path: Path) -> None:
    rc, out, reason = _run(tmp_path, OWN, "b" * 12)
    assert rc == 0, out
    assert reason == ""


# -- [skip ci], with real git (B2) ---------------------------------------------
#
# The `source` resource has no disable_ci_skip, so Concourse never emits a
# commit whose message holds [skip ci] or [ci skip]. A head like that has no
# chain of its own: stopping the commit under it would leave the newest
# commit Concourse can judge unjudged for good.


def _require_git(path: str = "/usr/bin:/bin") -> None:
    """[TheHub #62700] The real-git tests run git and the script under bash with
    PATH=/usr/bin:/bin. Where that has no git (a Windows host's Git Bash keeps
    it elsewhere), they skip, naming why, rather than fail on the host."""
    bash = shutil.which("bash") or "/bin/bash"
    found = subprocess.run([bash, "-c", "command -v git"], env={"PATH": path},
                           capture_output=True, text=True)
    if found.returncode != 0:
        pytest.skip(f"no git on bash's PATH={path}; the real-git tests need it")


def test_no_git_on_bashs_path_is_a_skip_not_a_failure(tmp_path: Path) -> None:
    with pytest.raises(pytest.skip.Exception):
        _require_git(str(tmp_path))


def _git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd),
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True,
                          check=True).stdout.strip()


def _real(tmp_path: Path, *later: str) -> tuple[int, str, str]:
    """`source` at commit OWN; the upstream branch then gets `later` commits."""
    _require_git()
    up = tmp_path / "up"
    up.mkdir()
    _git(up, "init", "-q", "-b", "develop")
    _git(up, "commit", "-q", "--allow-empty", "-m", "own")
    _git(tmp_path, "clone", "-q", str(up), "source")
    for msg in later:
        _git(up, "commit", "-q", "--allow-empty", "-m", msg)
    (tmp_path / "infra").mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "apt-get", "exit 0\n")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "SOURCE_DEPLOY_KEY": "dummy", "BRANCH": "develop",
           "REPO_URI": str(up), "HOME": str(tmp_path), "SUPERSEDED_CALL_TIMEOUT": "20"}
    r = subprocess.run(
        ["bash", "-c", _script()], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
    )
    reason = tmp_path / "infra" / "reason"
    text = reason.read_text(encoding="utf-8") if reason.exists() else ""
    return r.returncode, r.stdout + r.stderr, text


@pytest.mark.parametrize("msg", [
    "docs: a note [skip ci]",
    "[ci skip] bump",
    "chore: tidy\n\nThe body only quotes the marker: [skip ci]",
])
def test_a_skip_ci_head_does_not_supersede_the_commit_under_it(tmp_path: Path, msg: str) -> None:
    rc, out, reason = _real(tmp_path, msg)
    assert rc == 0, out
    assert reason == "", reason


def test_a_buildable_commit_under_a_skip_ci_head_still_supersedes(tmp_path: Path) -> None:
    rc, out, reason = _real(tmp_path, "feat: a real change", "docs: a note [skip ci]")
    assert rc != 0, out
    assert reason.startswith("SUPERSEDED, NOT A VERDICT:"), reason


def test_an_ordinary_newer_head_supersedes(tmp_path: Path) -> None:
    rc, out, reason = _real(tmp_path, "feat: a real change")
    assert rc != 0, out
    assert reason.startswith("SUPERSEDED, NOT A VERDICT:"), reason
