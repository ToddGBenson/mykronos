"""`pr-gates` on a tick with nothing to judge stops at `pick` (TheHub #63296).

Most `pr-gates` builds judge nothing: pick finds every open head already has
a verdict or another run. Every later step still started a container, only to
print "no head on this run": eight or nine task containers after pick, ~1
minute a tick while artifact streaming was fast and ~6.5 minutes while it was
slow (builds 5500 and 5876), about 18 ticks an hour.

The judging steps now run `across` the list pick leaves in pr/.git/judge.json:
one entry when it took a head, none when it took none. `across` runs each
value in its own artifact scope, so what a judging step makes (`infra`,
`hub_log`, `ran`) is invisible to a hook outside it. The job's on_success,
on_failure and on_error therefore moved onto two inner `do:` blocks (choosing,
judging); on_abort, which reads only pick's `pr`, stays on the job.

What is pinned here, by running the job's plan as Concourse runs it (the
hook order, `across` and its artifact scope, `try`, `load_var`), with the
three tasks that decide a check (`linux-worker-absent`, `linux-verdict`,
`report-check-run`) run from their own scripts against the MyKronos model in
test_thehub_pr_gates_not_judged.py, and every other task stubbed:

* AC1: an idle tick starts no task container after pick, and posts nothing.
* AC2: an outage on a head that needs judging (a linux worker lost mid-run,
  an image this host could not fetch) posts `cancelled`, never `failure`;
  a real gate failure still posts `failure`; a pass still posts `success`.
* The model itself sees the scope: the job's old hooks around a bare
  `across` post FAILURE for the same outage, the regression this layout
  exists to avoid.
* pick writes the list: `[]` when it takes no head, one entry when it does.
"""

from __future__ import annotations

import contextlib
import copy
import json
from collections import ChainMap
from pathlib import Path
from typing import Any

import pytest

from tests import test_thehub_pr_gates_not_judged as not_judged
from tests.test_thehub_pr_gates import DEVELOP_TIP, OLDER_HEAD, REFS
from tests.test_thehub_pr_gates_not_judged import FakeBuild, _job, _needs_shells

#: The MyKronos check-run model, the fixture test_thehub_pr_gates_not_judged uses.
mykronos = not_judged.mykronos

SHA = OLDER_HEAD
#: The three tasks whose own scripts decide what the check says.
REAL = frozenset({"linux-worker-absent", "linux-verdict", "report-check-run"})
HOOKS = ("ensure", "on_error", "on_abort", "on_failure", "on_success")


class _Build(FakeBuild):
    """FakeBuild, also running linux-verdict from its own script."""

    RUNNABLE = FakeBuild.RUNNABLE | REAL


class _Error(Exception):
    """A Concourse error (a lost worker, no worker): not a failed step."""


class Run:
    """One build of a job, its plan walked as Concourse 8 walks it.

    Hooks wrap a step from the outside in, in Concourse's precedence
    (ensure, on_error, on_abort, on_failure, on_success), and all of them wrap
    `across`. `across` runs each value in a child scope: what its steps make
    is invisible outside it, what was made before it is visible inside.
    A failed task's outputs are kept; an errored one has none.
    """

    def __init__(self, build: FakeBuild, outcomes: dict[str, str], picked: bool) -> None:
        self.build, self.outcomes, self.picked = build, outcomes, picked
        self.started: list[str] = []
        self.vars: ChainMap[str, Any] = ChainMap()
        self.artifacts: ChainMap[str, Path] = ChainMap()
        built = build.root / "artifacts" / "built"
        (built / ".git").mkdir(parents=True)
        (built / ".git" / "ref").write_text(DEVELOP_TIP + "\n", encoding="utf-8")
        self.artifacts["built"] = built

    # -- steps -------------------------------------------------------------

    def step(self, s: dict[str, Any]) -> bool:
        for hook in HOOKS:
            if hook in s:
                inner = {k: v for k, v in s.items() if k != hook}
                return self._hooked(hook, s[hook], inner)
        if "across" in s:
            return self._across(s)
        if "try" in s:
            with contextlib.suppress(_Error):
                self.step(s["try"])
            return True
        if "do" in s:
            return all(self.step(x) for x in s["do"])  # stops at the first False
        if "get" in s:
            made = self.build.root / "artifacts" / f"get-{s['get']}"
            made.mkdir(parents=True, exist_ok=True)
            self.artifacts.setdefault(s["get"], made)
            return True
        if "load_var" in s:
            name, _, rel = s["file"].partition("/")
            path = self.artifacts[name] / rel if name in self.artifacts else None
            if path is None or not path.is_file():
                raise _Error(f"load_var {s['load_var']}: no {s['file']}")
            text = path.read_text(encoding="utf-8")
            json_var = s.get("format") == "json"
            self.vars[s["load_var"]] = json.loads(text) if json_var else text.strip()
            return True
        return self._task(s)

    def _hooked(self, hook: str, body: Any, inner: dict[str, Any]) -> bool:
        if hook == "on_error":
            try:
                return self.step(inner)
            except _Error:
                self.step(body)
                raise
        if hook in ("on_abort", "ensure"):
            return self.step(inner)  # nothing here aborts; ensure is not used
        ok = self.step(inner)
        if hook == "on_failure" and not ok:
            self.step(body)
        if hook == "on_success" and ok:
            return self.step(body)
        return ok

    def _across(self, s: dict[str, Any]) -> bool:
        (var,) = s["across"]
        values = var["values"]
        if isinstance(values, str):
            assert values.startswith("((.:") and values.endswith("))"), values
            values = self.vars[values[4:-2]]
        body = {k: v for k, v in s.items() if k != "across"}
        ok = True
        for value in values:
            outer_a, outer_v = self.artifacts, self.vars
            self.artifacts, self.vars = outer_a.new_child(), outer_v.new_child({var["var"]: value})
            try:
                ok = self.step(body) and ok
            finally:
                self.artifacts, self.vars = outer_a, outer_v
        return ok

    def _task(self, s: dict[str, Any]) -> bool:
        name = s["task"]
        self.started.append(name)
        if name in REAL:
            self.build.artifacts = self.artifacts  # the scope this step sees
            return self.build.execute(s) == 0
        if name == "report-to-hub":
            return True  # telemetry, always in a `try:`
        return self._stub(name, s)

    def _stub(self, name: str, s: dict[str, Any]) -> bool:
        outcome = self.outcomes.get(name, "ok")
        if outcome == "error":
            raise _Error(f"{name}: the worker was lost")
        config = s.get("config") or {}
        imap, omap = s.get("input_mapping") or {}, s.get("output_mapping") or {}
        ins = {i["name"]: self.artifacts.get(imap.get(i["name"], i["name"]))
               for i in config.get("inputs") or []}
        outs: dict[str, Path] = {}
        self.build.n += 1
        for o in config.get("outputs") or []:
            made = self.build.root / "artifacts" / f"{self.build.n:02d}-{o['name']}"
            made.mkdir(parents=True)
            outs[o["name"]] = made
        judged = self.picked
        if name == "pick":
            git = outs["pr"] / ".git"
            git.mkdir()
            (git / "judge.json").write_text('["judge"]\n' if judged else "[]\n", encoding="utf-8")
            if judged:
                (git / "HEAD").write_text(SHA + "\n", encoding="utf-8")
        elif name == "export-pr" and ins["pr"] and (ins["pr"] / ".git" / "HEAD").is_file():
            (outs["pr-tree"] / ".git").mkdir()
            (outs["pr-tree"] / ".git" / "HEAD").write_text(SHA + "\n", encoding="utf-8")
        elif name in ("gates", "api-inventory"):
            (outs["ran"] / "rc").write_text("1\n" if outcome == "fail" else "0\n", encoding="utf-8")
            (outs["ran"] / "commit").write_text(SHA + "\n" if judged else "", encoding="utf-8")
        elif name == "fetch-image" and outcome == "fail":
            (outs["infra"] / "reason").write_text(
                "INFRASTRUCTURE, NOT A VERDICT: this host could not fetch the image\n",
                encoding="utf-8")
        for o in config.get("outputs") or []:
            self.artifacts[omap.get(o["name"], o["name"])] = outs[o["name"]]
        return outcome != "fail"


def _build(job: dict[str, Any], tmp_path: Path, url: str, *, picked: bool,
           outcomes: dict[str, str] | None = None) -> Run:
    run = Run(_Build(tmp_path / "build", tmp_path / "caches", url), outcomes or {}, picked)
    whole = {k: v for k, v in job.items() if k in HOOKS}
    with contextlib.suppress(_Error):  # the build errored; its hooks have run
        run.step({**whole, "do": job["plan"]})
    return run


def _after_pick(run: Run) -> list[str]:
    return run.started[run.started.index("pick") + 1:]


def _conclusions(server: Any) -> list[str]:
    return [p["conclusion"] for p in server.posted
            if p["commit_sha"] == SHA and p["phase"] == "end"]


# -- AC1: an idle tick ends at pick ------------------------------------------


def test_an_idle_tick_starts_no_container_after_pick(tmp_path: Path, mykronos: Any) -> None:
    _needs_shells()
    url, server = mykronos
    run = _build(_job(), tmp_path, url, picked=False)
    assert "pick" in run.started, run.started
    assert _after_pick(run) == [], f"containers after pick on an idle tick: {_after_pick(run)}"
    assert server.posted == [], server.posted


def test_a_tick_with_a_head_still_runs_every_judging_step(tmp_path: Path, mykronos: Any) -> None:
    _needs_shells()
    url, server = mykronos
    run = _build(_job(), tmp_path, url, picked=True)
    for task in ("export-pr", "fetch-node", "gates", "linux-verdict", "fetch-image",
                 "api-inventory", "report-check-run", "report-to-hub"):
        assert task in _after_pick(run), (task, run.started)
    assert _conclusions(server) == ["success"], run.build.log()


# -- AC2: an outage on a judged head is cancelled, never failure --------------

OUTAGES = {
    # a linux worker lost while `gates` ran: the wrapper's on_error names it
    "gates lost": {"gates": "error"},
    # the merged tree's image could not be fetched: fetch-image fails with infra/reason
    "image not fetched": {"fetch-image": "fail"},
    # the API inventory's worker lost
    "api-inventory lost": {"api-inventory": "error"},
}


@pytest.mark.parametrize("outage", sorted(OUTAGES))
def test_an_outage_on_a_judged_head_posts_cancelled_never_failure(
    tmp_path: Path, mykronos: Any, outage: str
) -> None:
    _needs_shells()
    url, server = mykronos
    run = _build(_job(), tmp_path, url, picked=True, outcomes=OUTAGES[outage])
    assert _conclusions(server) == ["cancelled"], (outage, _conclusions(server), run.build.log())
    assert server.state[SHA]["conclusion"] == "cancelled"


def test_a_real_gate_failure_still_posts_failure(tmp_path: Path, mykronos: Any) -> None:
    _needs_shells()
    url, server = mykronos
    run = _build(_job(), tmp_path, url, picked=True, outcomes={"gates": "fail"})
    assert _conclusions(server) == ["failure"], run.build.log()


def test_the_model_sees_what_a_bare_guard_would_lose(tmp_path: Path, mykronos: Any) -> None:
    """The job's hooks left on the job, around the same `across`: the outage's
    infra/reason is inside the iteration's scope, so the job-level check posts
    FAILURE. This is why the hooks moved; if this ever passes, the model no
    longer scopes `across` and the tests above prove nothing."""
    _needs_shells()
    url, server = mykronos
    job = copy.deepcopy(_job())
    choose, judge = job["plan"]
    job["on_failure"], job["on_error"] = choose.pop("on_failure"), choose.pop("on_error")
    inner = judge["do"][0]
    job["on_success"] = inner.pop("on_success")
    inner.pop("on_failure"), inner.pop("on_error")
    _build(job, tmp_path, url, picked=True, outcomes={"fetch-image": "fail"})
    assert "failure" in _conclusions(server), _conclusions(server)


# -- the layout ----------------------------------------------------------------


def test_the_hooks_sit_inside_the_across_and_on_abort_on_the_job() -> None:
    job = _job()
    assert set(job) & set(HOOKS) == {"on_abort"}, sorted(set(job) & set(HOOKS))
    choose, judge = job["plan"]
    assert {"on_failure", "on_error"} <= set(choose) and "on_success" not in choose
    assert choose["do"][-1] == {"load_var": "judge", "file": "pr/.git/judge.json", "format": "json"}
    assert judge["across"] == [{"var": "head", "values": "((.:judge))"}]
    assert not set(judge) & set(HOOKS), "a hook beside `across` runs outside its scope"
    (inner,) = judge["do"]
    assert {"on_success", "on_failure", "on_error"} <= set(inner)
    assert inner["on_failure"] == choose["on_failure"] and inner["on_error"] == choose["on_error"]


# -- pick writes the list ------------------------------------------------------


def _pick_step() -> dict[str, Any]:
    (choose, _) = _job()["plan"]
    (pick,) = [s for s in choose["do"] if s.get("task") == "pick"]
    return pick


@pytest.mark.parametrize("refs,want", [
    (f"{DEVELOP_TIP}\trefs/heads/develop\n", []),
    (REFS, ["judge"]),
])
def test_pick_leaves_the_list_the_judging_steps_run_across(
    tmp_path: Path, mykronos: Any, refs: str, want: list[str]
) -> None:
    """No open head: `[]`, and pick succeeds. A head to judge: one entry,
    written before the head is fetched (the fetch fails here: no network)."""
    _needs_shells()
    url, _ = mykronos
    build = FakeBuild(tmp_path / "pick", tmp_path / "caches", url, refs=refs)
    rc = build.execute(_pick_step())
    assert (rc == 0) == (want == []), build.log()
    assert json.loads((build.artifacts["pr"] / ".git" / "judge.json").read_text()) == want
