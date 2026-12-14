"""`pr-gates` with no linux worker says so on the pull request (TheHub #63033).

When the remote `linux` workers stalled, every TheHub pull request sat on a
required `Concourse / thehub` that nothing ever posted. The probe that asks for
a linux worker runs before `pick`, so no head had been chosen when it failed:
its hook `linux_absent` wrote infra/reason, the build errored, and the job's
`on_error` report found no checkout ("No checked-out commit to report on") and
posted nothing. A pending check with no explanation, on every open head.

What is pinned here:

* AC1, EXECUTED: with no linux worker, the probe's hooks and then the job's
  run as Concourse runs them, with the network stubbed and MyKronos's
  check-run rules modelled, and the head pick would have judged ends with a
  `failure` whose summary says "not judged: no Linux worker" and names the
  build (the `pr-tick` tick that triggered it; Concourse gives a task no
  build number).
* AC2, shape: that path selects and reports only. It runs on this host with
  pick's own credentials and none more, it is handed no pull request content,
  and every task that is handed it runs on a linux worker.
* AC3: with a worker up nothing changes. A real failure is still a verdict pick
  remembers; a not-judged one is not, so the next run with a worker judges
  that head and its own end report replaces the not-judged result.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import flat, job_hook, job_plan
from tests.test_thehub_pr_gates import (
    CLOSED_HEAD,
    DEVELOP_TIP,
    FORK_HEAD,
    OLDER_HEAD,
    OPEN_HEAD,
    REFS,
    _pick_script,
)

PIPELINE = Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "thehub.yml"
JOB = "pr-gates"
PROBE = "linux-worker-probe"
#: The `pr-tick` version that triggered the build, as the time resource
#: writes it to `<dest>/input` (its request: source and version).
TICK = "2026-12-06T14:20:00.358118Z"
NOT_JUDGED = "not judged: no Linux worker"
#: What each pipeline var resolves to here.
VALUES = {
    "((mykronos-url))": None,  # the stub's address, per test
    "((thehub-ingestion-token))": "tok",
    "((source-deploy-key))": "not-a-key",
    "((thehub-branch))": "develop",
}


def _doc() -> dict[str, Any]:
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))


def _job() -> dict[str, Any]:
    return next(j for j in _doc()["jobs"] if j["name"] == JOB)


def _repo() -> str:
    """The repository every report names, as `check_params` sets it."""
    return str(_doc()["anchors"]["check_params"]["REPO_FULL_NAME"])


def _choosing() -> dict[str, Any]:
    """[TheHub #63296] The plan's first part, the gets, the probe and pick,
    whose own on_failure and on_error run when the probe fails."""
    return _job()["plan"][0]


def _probe_wrapper() -> dict[str, Any]:
    """The step of the choosing part that holds the linux-worker probe."""
    (step,) = [s for s in job_plan(_job())
               if s.get("do") and any(t.get("task") == PROBE for t in s["do"])]
    return step


def _hook_steps(hook: Any) -> list[dict[str, Any]]:
    """A hook's steps in order: a `do:` list, or the one step it is."""
    if not hook:
        return []
    return list(hook["do"]) if "do" in hook else [hook]


def _not_judged_steps() -> list[dict[str, Any]]:
    """Every step the probe's hooks run, `try:` unwrapped."""
    wrapper = _probe_wrapper()
    steps = []
    for hook in ("on_failure", "on_error"):
        for step in _hook_steps(wrapper.get(hook)):
            steps.extend(s.get("try", s) for s in flat([step]))
    return steps


def _vars(node: Any) -> set[str]:
    """The pipeline vars a node names (shell arithmetic `$((a + 1))` is not one)."""
    return set(re.findall(r"\(\([-/.:@\"\w]+\)\)", json.dumps(node)))


# -- MyKronos's check-run rules, modelled -----------------------------------


class _Mykronos(BaseHTTPRequestHandler):
    """`POST /api/ingest/check-runs` with the rules of mykronos.ci_check_run:
    one check run per commit; a start never reopens one that exists; a
    cancelled never replaces a failure; an end replaces anything else, its
    detail with it. [TheHub #62730] And the claim, with no lease (every claim
    in these tests is live): a start with `claim` is granted the commit unless
    another claim holds it, a start without one is told `held` when one does,
    and any end gives it up. A test ends a claim's lease by removing it from
    `claims`, as MyKronos stops honouring a claim older than CLAIM_LEASE."""

    state: dict[str, dict[str, Any]] = {}
    posted: list[dict[str, Any]] = []
    claims: dict[str, str] = {}

    def do_POST(self) -> None:  # noqa: N802 - http.server's name
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cls = type(self)
        cls.posted.append(body)
        if body.get("detail") is not None and body["phase"] != "end":
            return self._answer(422, {"detail": "detail only with phase end"})
        sha = body["commit_sha"]
        row = cls.state.get(sha)
        claim, holder = body.get("claim"), cls.claims.get(sha)
        if body["phase"] == "release":
            if holder == claim:
                cls.claims.pop(sha, None)
            return self._answer(200, {**(row or {}), "outcome": "unchanged"})
        if body["phase"] == "start" and holder is not None and holder != claim:
            return self._answer(200, {**(row or {}), "outcome": "unchanged", "claim": "held"})
        if body["phase"] == "start" and claim is not None:
            cls.claims[sha] = claim
        if body["phase"] == "end":
            cls.claims.pop(sha, None)
        granted = {"claim": "granted"} if claim is not None else {}
        if row is not None and (
            body["phase"] == "start"
            or (body.get("conclusion") == "cancelled" and row["conclusion"] == "failure")
        ):
            return self._answer(200, {**row, "outcome": "unchanged", **granted})
        outcome = "created" if row is None else "updated"
        if body["phase"] == "start":
            row = {"status": "in_progress", "conclusion": None, "detail": None}
        else:
            row = {"status": "completed", "conclusion": body["conclusion"],
                   "detail": body.get("detail")}
        cls.state[sha] = row
        self._answer(200, {**row, "outcome": outcome, **granted})

    def _answer(self, code: int, payload: dict[str, Any]) -> None:
        payload = {"name": "Concourse / thehub", "check_run_id": "1",
                   **{k: v for k, v in payload.items() if k != "detail" or code != 200}}
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def mykronos():
    _Mykronos.state, _Mykronos.posted, _Mykronos.claims = {}, [], {}
    server = HTTPServer(("127.0.0.1", 0), _Mykronos)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", _Mykronos
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


# -- one pr-gates build, its steps run here as Concourse runs them ------------

# git: ls-remote answers from REFS, `init` makes the directory, anything else
# (a fetch) fails, and every call is logged. The same body is a shell function
# (git called directly) and an executable first on PATH (git called through
# `timeout env`, as the head-times fetch is), so no call escapes the log.
# curl forwards its POST to the MyKronos stub, so the anchors' reports land in
# the same model.
GIT_BODY = r"""
  printf 'git %s\n' "$*" >> "$GIT_LOG"
  if [ "$1" = -C ]; then shift 2; fi
  case "$1" in
    ls-remote) cat "$FAKE_REFS" ;;
    init) for last; do :; done; mkdir -p "$last" ;;
    *) return 1 ;;
  esac
"""
STUBS = "git() {" + GIT_BODY + "}\n" + r"""
curl() {
  printf 'curl %s\n' "$*" >> "$GIT_LOG"
  python3 -c 'import sys, urllib.error, urllib.request
a = sys.argv[1:]
req = urllib.request.Request(a[-1], data=a[a.index("-d") + 1].encode(), method="POST",
                             headers={"Content-Type": "application/json"})
try:
    print(urllib.request.urlopen(req, timeout=10).read().decode())
except urllib.error.HTTPError as e:
    print(e.read().decode())
    sys.exit(22)
' "$@"
}
"""


class FakeBuild:
    """The artifacts of one pr-gates build, and its task steps run in order.

    Each task gets a directory with its inputs and outputs linked in by name
    (input_mapping and output_mapping applied), its caches keyed by task name
    and path as Concourse keys them for one job on one worker, its params as
    its environment with the pipeline vars resolved, and its script run by its
    own `run.path` with `/tmp/` moved under the test's directory. A step that
    is not a task this test knows how to run fails the test.
    """

    RUNNABLE = frozenset({"linux-worker-absent", "pick", "report-check-run"})
    #: Telemetry, in a `try:` in every hook: not run here.
    SKIPPED = frozenset({"report-to-hub"})

    def __init__(self, root: Path, caches: Path, url: str, refs: str = REFS) -> None:
        self.root, self.caches, self.url = root, caches, url
        root.mkdir(parents=True)
        self.n = 0
        self.transcript: list[str] = []
        self.git_log = root / "git.log"
        self.git_log.touch()
        self.bin = root / "bin"
        self.bin.mkdir()
        (self.bin / "git").write_text(
            "#!/bin/sh\nmain() {" + GIT_BODY + "}\nmain \"$@\"\n", encoding="utf-8")
        (self.bin / "git").chmod(0o755)
        (root / "refs").write_text(refs, encoding="utf-8")
        tick = root / "artifacts" / "pr-tick"
        tick.mkdir(parents=True)
        (tick / "input").write_text(json.dumps(
            {"source": {"interval": "2m30s"}, "version": {"time": TICK}}), encoding="utf-8")
        self.artifacts: dict[str, Path] = {"pr-tick": tick}

    def run_hook(self, hook: Any) -> None:
        """A hook's steps in order; a step that fails outside `try:` stops it."""
        for step in _hook_steps(hook):
            if self.execute(step) != 0 and "try" not in step:
                return

    def execute(self, step: dict[str, Any]) -> int:
        step = step.get("try", step)
        if "do" in step:
            for inner in step["do"]:
                rc = self.execute(inner)
                if rc != 0:
                    return rc
            return 0
        task = step["task"]
        if task in self.SKIPPED:
            self.transcript.append(f"[{task}] not run here")
            return 0
        assert task in self.RUNNABLE, f"a step this test does not know how to run: {task}"
        self.n += 1
        work = self.root / f"{self.n:02d}-{task}"
        work.mkdir()
        config = step["config"]
        inputs, outputs = step.get("input_mapping") or {}, step.get("output_mapping") or {}
        for i in config.get("inputs") or []:
            name = inputs.get(i["name"], i["name"])
            if name in self.artifacts:
                (work / i.get("path", i["name"])).symlink_to(self.artifacts[name])
            else:
                assert i.get("optional"), f"{task}: its input {name} is not in the build"
        for o in config.get("outputs") or []:
            name = outputs.get(o["name"], o["name"])
            dest = work / o.get("path", o["name"])
            if not dest.is_symlink():  # an input of the same name is the same volume
                made = self.root / "artifacts" / f"{self.n:02d}-{name}"
                made.mkdir(parents=True)
                dest.symlink_to(made)
            self.artifacts[name] = dest.resolve()
        for c in config.get("caches") or []:
            cache = self.caches / task / c["path"]
            cache.mkdir(parents=True, exist_ok=True)
            (work / c["path"]).symlink_to(cache)
        params = {**(config.get("params") or {}), **(step.get("params") or {})}
        values = {**VALUES, "((mykronos-url))": self.url}
        env = {**os.environ, "GIT_LOG": str(self.git_log), "FAKE_REFS": str(self.root / "refs"),
               "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}"}
        for key, value in params.items():
            text = str(value)
            env[key] = values.get(text, text)
        # Never the network: a fetch that got past the stub reads a path that is not there.
        env["REPO_URI"] = (self.root / "no-such-repository").as_uri()
        scratch = work / "tmp"
        scratch.mkdir()
        *flags, script = config["run"]["args"]
        script = STUBS + script.replace("/tmp/", f"{scratch}/")
        r = subprocess.run([config["run"]["path"], *flags, script],
                           cwd=work, env=env, capture_output=True, text=True, timeout=240)
        self.transcript.append(f"[{task}] exit {r.returncode}\n{r.stdout}{r.stderr}")
        return r.returncode

    def log(self) -> str:
        return "\n".join(self.transcript)


def _plan_pick(cache: Path, url: str, refs: str = REFS) -> str:
    """The plan's own pick (its Python, as test_thehub_pr_gates runs it) on a
    tick with a linux worker, with the cache the build's `pick` steps share."""
    cache.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="plan-pick-", dir=cache.parent.parent))
    (work / "memo").symlink_to(cache)
    (work / "refs").write_text(refs, encoding="utf-8")
    env = {**os.environ, "PR_REFS": str(work / "refs"), "PR_PICK": str(work / "pick"),
           "PR_TIMES": str(work / "no-times"), "PR_CLAIM": str(work / "claim"),
           "THEHUB_BRANCH": "develop",
           "MYKRONOS_URL": url, "MYKRONOS_TOKEN": "tok", "REPO_FULL_NAME": _repo()}
    r = subprocess.run([sys.executable, "-I", "-c", _pick_script()], env=env, cwd=work,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return (work / "pick").read_text(encoding="utf-8")


def _report(build: FakeBuild, step: dict[str, Any], sha: str) -> None:
    """A report-check-run step on a `pr` that holds `sha`, as a judged run has it."""
    pr = build.root / "artifacts" / f"pr-{sha[:8]}"
    (pr / ".git").mkdir(parents=True)
    (pr / ".git" / "HEAD").write_text(sha + "\n", encoding="utf-8")
    build.artifacts["pr"] = pr
    assert build.execute(step) == 0, build.log()


def _needs_shells() -> None:
    if not (shutil.which("bash") and shutil.which("sh") and shutil.which("python3")):
        pytest.skip("bash, sh and python3 are required")


# -- AC1: the outage is on the pull request, executed -------------------------


@pytest.mark.parametrize("how", ["on_error", "on_failure"])
def test_with_no_linux_worker_the_head_it_would_have_judged_gets_a_not_judged_failure(
    tmp_path: Path, mykronos: Any, how: str
) -> None:
    """`on_error`: the probe found no worker satisfying `linux` (today's
    outage). `on_failure`: its 5m wrapper timed out waiting for one. Either
    way the probe's hooks run, then the choosing part's, and the build still ends as
    the probe ended."""
    _needs_shells()
    url, server = mykronos
    # The head a run with a worker would judge: the plan's own pick, on the
    # same refs and, like the hook, no commit times (so by number).
    would_judge = _plan_pick(tmp_path / "probe" / "pick" / "memo", url).split()[1]
    server.state.clear()
    server.posted.clear()
    # [TheHub #63201] That pick only names the head; no build holds it.
    server.claims.clear()

    build = FakeBuild(tmp_path / "build", tmp_path / "caches", url)
    build.run_hook(_probe_wrapper().get(how))
    build.run_hook(_choosing().get(how))

    failures = [p for p in server.posted if p["phase"] == "end" and p["conclusion"] == "failure"]
    assert failures, "no failure was posted on any head, so the check stays pending:\n" + (
        build.log())
    first = failures[0]
    assert first["commit_sha"] == would_judge == OLDER_HEAD
    assert first["job"] == "pr-gates"
    assert first["repo_full_name"] == _repo()
    assert NOT_JUDGED in first["detail"]
    # It names the build: the job and the tick that triggered it.
    assert "pr-gates" in first["detail"] and TICK in first["detail"]
    # And what clears it: the next judged run once a worker is back, or a push.
    assert "linux worker is back" in first["detail"] and "a push" in first["detail"]
    assert "Nothing needs pushing" not in first["detail"]
    # What GitHub shows once every hook has run: FAILURE, not neutral or
    # cancelled, on every open same-repository head that had no result.
    for sha in (OLDER_HEAD, OPEN_HEAD):
        assert server.state[sha]["status"] == "completed"
        assert server.state[sha]["conclusion"] == "failure"
        assert NOT_JUDGED in server.state[sha]["detail"]
    assert not {p["commit_sha"] for p in server.posted} & {FORK_HEAD, CLOSED_HEAD, DEVELOP_TIP}


def test_the_not_judged_path_fetches_no_pull_request_content(tmp_path: Path, mykronos: Any) -> None:
    """AC2, executed: it lists the heads and reports. No head is fetched, and
    no `pr` it could hand on is made."""
    _needs_shells()
    url, server = mykronos
    build = FakeBuild(tmp_path / "build", tmp_path / "caches", url)
    build.run_hook(_probe_wrapper()["on_error"])

    assert [p for p in server.posted if p["phase"] == "end"], build.log()
    calls = build.git_log.read_text(encoding="utf-8").splitlines()
    fetches = [c for c in calls if c.startswith("git ") and " fetch " in f" {c} "]
    assert not any(sha in c for c in fetches for sha in (OPEN_HEAD, OLDER_HEAD)), fetches
    assert "pr" not in build.artifacts and "pr-tree" not in build.artifacts


def test_the_not_judged_path_fetches_no_commit_of_any_head(tmp_path: Path, mykronos: Any) -> None:
    """Not even the head-times block's commit objects (depth 1, no trees): in
    the not-judged mode git only lists refs. The control: the same block, run
    as the plan runs it, does fetch refs/pull/*, so the log would show it."""
    _needs_shells()
    url, server = mykronos
    build = FakeBuild(tmp_path / "build", tmp_path / "caches", url)
    build.run_hook(_probe_wrapper()["on_error"])

    assert [p for p in server.posted if p["phase"] == "end"], build.log()
    calls = [c for c in build.git_log.read_text(encoding="utf-8").splitlines()
             if c.startswith("git ")]
    assert calls and all(" ls-remote " in f" {c} " for c in calls), calls
    assert not [c for c in calls if "refs/pull/" in c and " ls-remote " not in f" {c} "], calls

    plan = FakeBuild(tmp_path / "plan", tmp_path / "plan-caches", url)
    step = next(s for s in flat(_job()["plan"]) if s.get("task") == "pick")
    plan.execute(step)
    fetched = [c for c in plan.git_log.read_text(encoding="utf-8").splitlines()
               if " fetch " in f" {c} " and "refs/pull/" in c]
    assert fetched, "the control: the plan's pick fetches the heads' commits\n" + plan.log()


def test_a_head_whose_run_died_in_progress_is_judged_after_a_not_judged_report(
    tmp_path: Path, mykronos: Any
) -> None:
    """The plan's pick handed #10 to the gates (memo/picked) and the run died
    with its check in progress (a build lost with its worker posts no end).
    [TheHub #63201] While its claim is live, a not-judged run cannot tell it
    from a build still judging #10, and leaves it alone. Once the claim's
    lease has run out, the next tick with no linux worker reports #10 and drops
    it from memo/picked, so the tick after, with a worker, judges #10 again
    instead of remembering that failure as its own."""
    _needs_shells()
    url, server = mykronos
    caches = tmp_path / "caches"
    picked = caches / "pick" / "memo" / "picked"
    assert _plan_pick(caches / "pick" / "memo", url) == f"10 {OLDER_HEAD}\n"
    assert OLDER_HEAD in picked.read_text(encoding="utf-8")
    assert server.state[OLDER_HEAD]["status"] == "in_progress"
    # [TheHub #62730] The dead run's claim is still live: it never ended.
    claim = server.claims[OLDER_HEAD]

    build = FakeBuild(tmp_path / "within-lease", caches, url)
    build.run_hook(_probe_wrapper()["on_error"])
    assert server.state[OLDER_HEAD]["status"] == "in_progress", build.log()
    assert server.claims.get(OLDER_HEAD) == claim, build.log()
    assert OLDER_HEAD in picked.read_text(encoding="utf-8")

    # The lease runs out: MyKronos no longer answers `held` for it.
    del server.claims[OLDER_HEAD]
    build = FakeBuild(tmp_path / "outage", caches, url)
    build.run_hook(_probe_wrapper()["on_error"])
    assert server.state[OLDER_HEAD]["conclusion"] == "failure", build.log()
    assert NOT_JUDGED in server.state[OLDER_HEAD]["detail"]
    assert OLDER_HEAD not in picked.read_text(encoding="utf-8")
    assert OLDER_HEAD not in server.claims

    assert _plan_pick(caches / "pick" / "memo", url) == f"10 {OLDER_HEAD}\n"


def test_a_head_another_build_is_judging_keeps_its_check_and_claim(
    tmp_path: Path, mykronos: Any
) -> None:
    """[TheHub #63201] Two pr-gates builds run at once. One found a linux
    worker, claimed #10 and is judging it; the other's probe found none. The
    not-judged run's start on #10 is answered `held`: it posts no end there (no
    false red over a head being judged) and clears no claim (no third build
    judges #10 beside the second). #12, in progress with no live claim (a run
    that died, its lease run out), still gets the not-judged end: it is the
    claim that spares a head, not its being in progress. And the build that
    holds #10 still ends it with its own verdict."""
    _needs_shells()
    url, server = mykronos
    caches = tmp_path / "caches"
    assert _plan_pick(caches / "pick" / "memo", url) == f"10 {OLDER_HEAD}\n"
    claim = server.claims[OLDER_HEAD]
    server.state[OPEN_HEAD] = {"status": "in_progress", "conclusion": None, "detail": None}
    assert OPEN_HEAD not in server.claims
    server.posted.clear()

    build = FakeBuild(tmp_path / "outage", caches, url)
    build.run_hook(_probe_wrapper()["on_error"])

    on_older = [p for p in server.posted if p["commit_sha"] == OLDER_HEAD]
    assert [p["phase"] for p in on_older] == ["start"], build.log()
    assert "claim" not in on_older[0], "the not-judged mode claims nothing"
    assert server.state[OLDER_HEAD] == {"status": "in_progress", "conclusion": None,
                                        "detail": None}
    assert server.claims.get(OLDER_HEAD) == claim
    assert OLDER_HEAD in (caches / "pick" / "memo" / "picked").read_text(encoding="utf-8")
    assert "being judged by another run" in build.log()

    assert server.state[OPEN_HEAD]["status"] == "completed", build.log()
    assert server.state[OPEN_HEAD]["conclusion"] == "failure"
    assert NOT_JUDGED in server.state[OPEN_HEAD]["detail"]

    # The other run's own verdict ends #10, and a real failure is remembered.
    judged = FakeBuild(tmp_path / "judged", caches, url)
    (check,) = [s["try"] for s in job_hook(_job(), "on_failure")["do"]
                if s["try"].get("task") == "report-check-run"]
    _report(judged, check, OLDER_HEAD)
    assert server.state[OLDER_HEAD]["conclusion"] == "failure"
    assert NOT_JUDGED not in (server.state[OLDER_HEAD]["detail"] or "")
    assert OLDER_HEAD not in server.claims
    # memo/picked kept #10, so its failure is a verdict this job reached; #12's
    # not-judged failure is not, and #12 is judged next.
    assert _plan_pick(caches / "pick" / "memo", url) == f"12 {OPEN_HEAD}\n"


def test_a_head_that_already_shows_a_result_is_left_as_it_is(tmp_path: Path, mykronos: Any) -> None:
    """A verdict stands, and a `cancelled` already says nothing was judged:
    only a head with no result, or one stuck in progress, is reported."""
    _needs_shells()
    url, server = mykronos
    server.state.update({
        OLDER_HEAD: {"status": "completed", "conclusion": "success", "detail": None},
        OPEN_HEAD: {"status": "completed", "conclusion": "cancelled", "detail": None},
    })
    build = FakeBuild(tmp_path / "build", tmp_path / "caches", url)
    build.run_hook(_probe_wrapper()["on_error"])

    assert not [p for p in server.posted if p["phase"] == "end"], build.log()
    assert server.state[OLDER_HEAD]["conclusion"] == "success"
    assert server.state[OPEN_HEAD]["conclusion"] == "cancelled"

    server.state[OLDER_HEAD] = {"status": "in_progress", "conclusion": None, "detail": None}
    build = FakeBuild(tmp_path / "again", tmp_path / "caches", url)
    build.run_hook(_probe_wrapper()["on_error"])
    assert server.state[OLDER_HEAD]["conclusion"] == "failure", build.log()


# -- AC3: with a worker, the not-judged result is replaced ------------------


@pytest.mark.parametrize("verdict", ["success", "failure"])
def test_a_later_judged_run_replaces_the_not_judged_result(
    tmp_path: Path, mykronos: Any, verdict: str
) -> None:
    """Tick 1 has no worker; tick 2 has one. pick judges the not-judged head
    (it is not a verdict pick reached), the run's own end report replaces it,
    and from tick 3 that verdict is remembered like any other."""
    _needs_shells()
    url, server = mykronos
    caches = tmp_path / "caches"
    build = FakeBuild(tmp_path / "tick1", caches, url)
    build.run_hook(_probe_wrapper()["on_error"])
    build.run_hook(_choosing()["on_error"])
    assert server.state.get(OLDER_HEAD, {}).get("conclusion") == "failure", build.log()

    assert _plan_pick(caches / "pick" / "memo", url) == f"10 {OLDER_HEAD}\n"
    # The run judged it: the plan's last step on success, the job's on_failure
    # check on a real failure (an inventory drift, a gate that refused it).
    tick2 = FakeBuild(tmp_path / "tick2", caches, url)
    if verdict == "success":
        _report(tick2, job_plan(_job())[-1], OLDER_HEAD)
    else:
        (check,) = [s["try"] for s in job_hook(_job(), "on_failure")["do"]
                    if s["try"].get("task") == "report-check-run"]
        _report(tick2, check, OLDER_HEAD)
    assert server.state[OLDER_HEAD] == {"status": "completed", "conclusion": verdict,
                                        "detail": None}

    # Tick 3: that verdict is remembered, and the next not-judged head is judged.
    assert _plan_pick(caches / "pick" / "memo", url) == f"12 {OPEN_HEAD}\n"
    server.posted.clear()
    _plan_pick(caches / "pick" / "memo", url)
    assert OLDER_HEAD not in [p["commit_sha"] for p in server.posted]


def test_a_real_failure_is_still_a_verdict_pick_remembers(tmp_path: Path, mykronos: Any) -> None:
    """AC3, unchanged: pick hands a head to the gates, they refuse it, and the
    head is not judged again on the next tick."""
    _needs_shells()
    url, server = mykronos
    caches = tmp_path / "caches"
    assert _plan_pick(caches / "pick" / "memo", url) == f"10 {OLDER_HEAD}\n"
    build = FakeBuild(tmp_path / "judged", caches, url)
    (check,) = [s["try"] for s in job_hook(_job(), "on_failure")["do"]
                if s["try"].get("task") == "report-check-run"]
    _report(build, check, OLDER_HEAD)
    assert server.state[OLDER_HEAD]["conclusion"] == "failure"

    assert _plan_pick(caches / "pick" / "memo", url) == f"12 {OPEN_HEAD}\n"
    server.posted.clear()
    _plan_pick(caches / "pick" / "memo", url)
    assert OLDER_HEAD not in [p["commit_sha"] for p in server.posted]


def test_with_a_worker_the_plan_is_unchanged() -> None:
    """AC3: the probe still comes before pick (no `start` on any head until a
    linux worker has taken the build), and the judged path is the one it was:
    the gates and the API inventory check on linux workers, this host
    deciding each, and the success check last."""
    def name(step: dict[str, Any]) -> str:
        if "do" in step:
            return "do:" + ",".join(name(s) for s in step["do"])
        return step.get("task") or step.get("get") or step.get("load_var") or "?"

    assert [name(s) for s in job_plan(_job())] == [
        "pr-tick", "live-pipeline", "python313", "built", "image-fetcher", "preflight",
        f"do:{PROBE}", "pick", "judge", "export-pr", "do:fetch-node,gates", "linux-verdict",
        "built_sha", "fetch-image", "do:api-inventory", "linux-verdict", "report-check-run",
    ]
    wrapper = _probe_wrapper()
    assert wrapper["timeout"] == "5m"
    assert not {"on_success", "ensure", "on_abort"} & set(wrapper), (
        "the not-judged report runs only when the probe failed or errored"
    )


# -- AC2: the shape -------------------------------------------------------------


def test_the_not_judged_path_is_pick_selecting_and_reporting_only() -> None:
    """The probe's hooks: linux_absent, then pick in its not-judged mode. Both
    on this host's side (no `linux` tag), neither handed pull request content."""
    wrapper = _probe_wrapper()
    for hook in ("on_failure", "on_error"):
        tasks = [s.get("try", s).get("task") for s in _hook_steps(wrapper[hook])]
        assert tasks == ["linux-worker-absent", "pick"], (hook, tasks)
    for step in _not_judged_steps():
        assert "linux" not in (step.get("tags") or []), step.get("task")
        mapped = set((step.get("input_mapping") or {}).values())
        named = {i["name"] for i in (step.get("config") or {}).get("inputs") or []}
        assert not (mapped | named) & {"pr", "pr-tree", "source"}, step.get("task")
    picks = [s for s in _not_judged_steps() if s.get("task") == "pick"]
    assert len(picks) == 2
    for pick in picks:
        assert pick["tags"] == ["thehub"]
        assert pick["params"]["NOT_JUDGED"]
        assert pick["config"]["inputs"] == [{"name": "pr-tick", "optional": True}]
        assert not pick["config"].get("outputs"), "nothing it makes can reach a later step"
        assert not pick.get("image"), "the tools image pick runs in, not a get"


def test_the_not_judged_pick_holds_pick_credentials_and_no_new_one() -> None:
    """Same task, same cache (Concourse keys a task cache by job, step name,
    worker and path, so it reads and writes pick's own memo), same
    credentials: the deploy key for ls-remote and the ingestion token, with
    which MyKronos posts through its GitHub App."""
    plan_pick = next(s for s in flat(_job()["plan"]) if s.get("task") == "pick")
    for pick in (s for s in _not_judged_steps() if s.get("task") == "pick"):
        assert _vars(pick) == _vars(plan_pick)
        assert set(pick["params"]) == set(plan_pick["params"]) | {"NOT_JUDGED"}
        assert pick["config"]["caches"] == plan_pick["config"]["caches"] == [{"path": "memo"}]
        assert pick["config"]["run"] == plan_pick["config"]["run"]
        assert pick["config"]["image_resource"] == plan_pick["config"]["image_resource"]
        assert pick["timeout"] == plan_pick["timeout"]


def test_no_task_in_the_job_gains_a_credential() -> None:
    """Every var the job names, hooks included, pinned: a new one is a reviewed change."""
    assert _vars(_job()) == {
        "((mykronos-url))", "((thehub-ingestion-token))", "((source-deploy-key))",
        "((thehub-branch))", "((thehub-url))", "((hub-deploy-token))", "((registry))",
        "((.:built_sha))", "((mykronos-ref))",
        # [TheHub #63296] pick's list, loaded and run `across`: no credential.
        "((.:judge))",
        # TheHub #63313: not a credential. Concourse's own address, for the
        # job links in TheHub's reports, committed in vars/thehub.yml.
        "((concourse-url))",
    }


def _all_steps(node: Any) -> list[dict[str, Any]]:
    """Every step of the job, hooks included."""
    found: list[dict[str, Any]] = []
    if isinstance(node, list):
        for item in node:
            found.extend(_all_steps(item))
    elif isinstance(node, dict):
        if "task" in node:
            found.append(node)
        for key in ("plan", "do", "in_parallel", "try",
                    "on_success", "on_failure", "on_error", "on_abort", "ensure"):
            if key in node:
                found.extend(_all_steps(node[key]))
    return found


def test_only_linux_workers_are_handed_the_pull_requests_files() -> None:
    """`export-pr` makes the head's tree here, without history (it copies the
    files and runs none of them). Every task handed that tree as `pr` runs on
    a linux worker: node's fetch, the gates and the API inventory check. The
    linux-verdict steps read only `expect/.git/HEAD`, here."""
    handed = {s["task"]: s for s in _all_steps(_job())
              if (s.get("input_mapping") or {}).get("pr") == "pr-tree"}
    assert set(handed) == {"fetch-node", "gates", "api-inventory"}
    for step in handed.values():
        assert step["tags"] == ["linux"], step["task"]
    export = next(s for s in flat(_job()["plan"]) if s.get("task") == "export-pr")
    assert export["tags"] == ["thehub"]
    verdicts = [s for s in _all_steps(_job()) if s["task"] == "linux-verdict"]
    assert len(verdicts) == 2
    assert all(s["input_mapping"] == {"expect": "pr-tree"} and s["tags"] == ["thehub"]
               for s in verdicts)


def test_the_not_judged_mode_never_reaches_the_fetch() -> None:
    """Belt and braces beside the executed test: in the script, the PR fetch
    is behind the mode, not only behind an empty pick."""
    pick = next(s for s in flat(_job()["plan"]) if s.get("task") == "pick")
    script = pick["config"]["run"]["args"][-1]
    assert 'if [ -z "${NOT_JUDGED:-}" ] && [ -s /tmp/pick ]; then' in script
    assert script.count('git -C pr fetch -q --depth 1 "$REPO_URI" "$SHA"') == 1


# -- TheHub #62730: the claim two builds share ---------------------------------


def test_an_aborted_build_gives_its_claim_back(tmp_path: Path, mykronos: Any) -> None:
    """A deploy's CI pause aborts pr-gates' builds. The job's on_abort, run as
    Concourse runs it, releases the claim pick left beside the head, and the
    next tick resumes the head instead of waiting out the lease. The check
    itself stays in progress."""
    _needs_shells()
    url, server = mykronos
    caches = tmp_path / "caches"
    assert _plan_pick(caches / "pick" / "memo", url) == f"10 {OLDER_HEAD}\n"
    claim = server.claims[OLDER_HEAD]

    build = FakeBuild(tmp_path / "aborted", caches, url)
    pr = build.root / "artifacts" / "pr"
    (pr / ".git").mkdir(parents=True)
    (pr / ".git" / "HEAD").write_text(OLDER_HEAD + "\n", encoding="utf-8")
    (pr / ".git" / "pr-claim").write_text(claim + "\n", encoding="utf-8")
    build.artifacts["pr"] = pr
    build.run_hook(_job()["on_abort"])

    assert OLDER_HEAD not in server.claims, build.log()
    assert [p["phase"] for p in server.posted if p["commit_sha"] == OLDER_HEAD][-1] == "release"
    assert server.state[OLDER_HEAD]["status"] == "in_progress"
    assert _plan_pick(caches / "pick" / "memo", url) == f"10 {OLDER_HEAD}\n"


def test_an_abort_before_pick_has_nothing_to_release(tmp_path: Path, mykronos: Any) -> None:
    _needs_shells()
    url, server = mykronos
    build = FakeBuild(tmp_path / "early", tmp_path / "caches", url)
    build.run_hook(_job()["on_abort"])
    assert server.posted == [], build.log()
    assert "has no claim to release" in build.log()
