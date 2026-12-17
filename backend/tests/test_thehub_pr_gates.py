"""`pr-gates`: the deploy's own gates on every TheHub pull request (TheHub #61102).

Deploy 6722 failed at harden_pip_audit after merge and 6719 rolled back on the
pipeline-mirror tests. This job finds open pull request heads, runs TheHub's
scripts/pr_deploy_gates.sh on one per tick, and reports `Concourse / thehub` on
that head.

The pick script and the two report anchors are EXECUTED as they stand in the
pipeline, with the network stubbed, rather than grepped for words.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import find, flat, holder, job_hook, job_plan

PIPELINE = Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "thehub.yml"
JOB = "pr-gates"
DEVELOP_TIP = "d" * 40
OPEN_HEAD = "a" * 40
OLDER_HEAD = "b" * 40
FORK_HEAD = "f" * 40
CLOSED_HEAD = "c" * 40


def _doc() -> dict[str, Any]:
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))


def _job() -> dict[str, Any]:
    return next(j for j in _doc()["jobs"] if j["name"] == JOB)


def _step(task: str) -> dict[str, Any]:
    return find(job_plan(_job()), task)


def _hooks() -> list[dict[str, Any]]:
    job = _job()
    # A step inside `try:` is still the hook's step: unwrap it.
    return [s.get("try", s) for hook in ("on_success", "on_failure", "on_error", "on_abort")
            for s in (job_hook(job, hook) or {}).get("do", [])]


# -- shape ------------------------------------------------------------------


def test_it_runs_on_a_clock_because_no_resource_sees_a_pull_request() -> None:
    """[TheHub #62730] Every 2m30s, not 10m: test_thehub_pr_gates_throughput.py."""
    plan = job_plan(_job())
    assert plan[0] == {"get": "pr-tick", "trigger": True, "attempts": 3}
    timer = next(r for r in _doc()["resources"] if r["name"] == "pr-tick")
    assert timer["type"] == "time" and timer["source"]["interval"] == "2m30s"


def test_the_code_under_review_gets_no_credential() -> None:
    """The gates task runs the pull request's own code. It is handed nothing:
    no deploy key, no ingestion or Hub token, and since TheHub #61113 no pip
    cache either."""
    gates = _step("gates")
    assert not gates.get("params")
    assert "((" not in json.dumps(gates["config"])


def test_the_gates_are_thehubs_script_not_a_copy_here() -> None:
    """The policy lives beside the deploy that enforces it. This file only
    finds the head and reports, so it cannot drift from deploy.sh."""
    script = _step("gates")["config"]["run"]["args"][-1]
    # [TheHub #61113] The base branch's copy of it, not the head's.
    assert 'bash "$JUDGE/scripts/pr_deploy_gates.sh" --mykronos "$PWD/live-pipeline"' in script
    assert "pip-audit" not in script


def test_the_live_definition_is_not_named_pipelines() -> None:
    """hub_report reads an input called `pipelines` as "this job applied a
    pipeline" and files a self-contained run with a `finish` stage."""
    gets = [s for s in job_plan(_job()) if "get" in s]
    assert {"get": "live-pipeline", "resource": "pipelines", "attempts": 3} in gets
    assert not any(s["get"] == "pipelines" for s in gets)


def test_every_report_is_about_the_pull_request_head() -> None:
    reports = [s for s in _hooks() if s.get("task") in ("report-to-hub", "report-check-run")]
    # [TheHub #62730] Seven: on_abort's claim release is the seventh.
    assert len(reports) == 7
    for step in reports + [job_plan(_job())[-1]]:
        assert step.get("input_mapping") == {"source": "pr"}, step.get("task")


def test_hub_reports_say_pull_request_and_need_a_judged_commit() -> None:
    """Not `develop`/`prod`: a red PR must not read as a red develop lane."""
    hub = [s for s in _hooks() if s.get("task") == "report-to-hub"]
    assert {s["params"]["STATUS"] for s in hub} == {"success", "failed", "errored", "aborted"}
    for step in hub:
        assert step["params"]["STAGE"] == "pr_gates"
        assert step["params"]["TARGET_ENV"] == "pull-request"
        assert step["params"]["SCANNED_BRANCH"] == "pull-request"
        assert step["params"]["REQUIRE_SOURCE"] == "1"


def test_success_is_reported_last_and_only_for_a_judged_head() -> None:
    last = job_plan(_job())[-1]
    assert last["task"] == "report-check-run"
    assert last["params"]["PHASE"] == "end"
    assert last["params"]["CONCLUSION"] == "success"
    assert last["params"]["NO_COMMIT_OK"] == "1"
    for step in _hooks():
        assert "NO_COMMIT_OK" not in (step.get("params") or {}), "a failure must not be swallowed"


# -- the pick, executed ----------------------------------------------------


def _pick_script() -> str:
    script = _step("pick")["config"]["run"]["args"][-1]
    body = re.search(r"python3 - <<'PICK'\n(.*?)\nPICK\n", script, re.S)
    assert body, "the pick's python heredoc moved"
    return textwrap.dedent(body.group(1))


class _Mykronos(BaseHTTPRequestHandler):
    """`answers` per sha, and [TheHub #62730] MyKronos's claim: the first
    `claim` to start a sha holds it, any other is answered `held` and changes
    nothing, and a `release` by the holder gives it up. A sha whose answer is
    `completed` had an end, which gave any claim up. An answer that sets its
    own `claim` (a stale or live claim of a run not in this test) wins."""

    answers: dict[str, dict[str, Any]] = {}
    posted: list[dict[str, Any]] = []
    claims: dict[str, str] = {}

    def do_POST(self) -> None:  # noqa: N802 - http.server's name
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cls = type(self)
        cls.posted.append({"path": self.path, "auth": self.headers["Authorization"], **body})
        sha, claim = body["commit_sha"], body.get("claim")
        created = {"outcome": "created", "status": "in_progress", "conclusion": None}
        answer = dict(cls.answers.get(sha, created))
        if body["phase"] == "release":
            if cls.claims.get(sha) == claim:
                del cls.claims[sha]
        elif body["phase"] == "start" and claim is not None and "claim" not in answer:
            if answer.get("status") == "completed":
                cls.claims.pop(sha, None)
            holder = cls.claims.setdefault(sha, claim)
            answer["claim"] = "granted" if holder == claim else "held"
            if holder != claim:
                answer = {"outcome": "unchanged", "status": "in_progress",
                          "conclusion": None, "claim": "held"}
        data = json.dumps({"name": "Concourse / thehub", "check_run_id": "1", **answer}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def mykronos():
    _Mykronos.answers, _Mykronos.posted, _Mykronos.claims = {}, [], {}
    server = HTTPServer(("127.0.0.1", 0), _Mykronos)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", _Mykronos
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


REFS = "\n".join([
    f"{DEVELOP_TIP}\trefs/heads/develop",
    f"{OPEN_HEAD}\trefs/heads/feat/newer",
    f"{OLDER_HEAD}\trefs/heads/feat/older",
    f"{CLOSED_HEAD}\trefs/heads/feat/closed",
    f"{OLDER_HEAD}\trefs/pull/10/head", f"{'1' * 40}\trefs/pull/10/merge",
    f"{OPEN_HEAD}\trefs/pull/12/head", f"{'2' * 40}\trefs/pull/12/merge",
    f"{CLOSED_HEAD}\trefs/pull/13/head",
    f"{FORK_HEAD}\trefs/pull/14/head", f"{'4' * 40}\trefs/pull/14/merge",
    f"{DEVELOP_TIP}\trefs/pull/15/head", f"{'5' * 40}\trefs/pull/15/merge",
]) + "\n"


def _unchanged(status: str, conclusion: str | None) -> dict[str, Any]:
    """Mykronos's answer to a start on a head that already has a check run."""
    return {"outcome": "unchanged", "status": status, "conclusion": conclusion}


# [TheHub #62599] The heads' committer times, as the pick's "head times" block
# writes them. In the shared fixture #12's head is the older one: #10 was
# pushed to again after #12 was opened, so #12 has waited longer.
TIMES: dict[str, int] = {OPEN_HEAD: 1_764_000_000, OLDER_HEAD: 1_764_000_600}


def _pick(tmp_path: Path, url: str, times: dict[str, int] | None = TIMES,
          refs: str = REFS) -> tuple[str, str]:
    (tmp_path / "memo").mkdir(exist_ok=True)
    (tmp_path / "refs").write_text(refs, encoding="utf-8")
    (tmp_path / "times").unlink(missing_ok=True)
    if times is not None:
        (tmp_path / "times").write_text("".join(f"{s} {t}\n" for s, t in times.items()),
                                        encoding="utf-8")
    env = {**os.environ, "PR_REFS": str(tmp_path / "refs"), "PR_PICK": str(tmp_path / "pick"),
           "PR_TIMES": str(tmp_path / "times"), "PR_CLAIM": str(tmp_path / "claim"),
           "THEHUB_BRANCH": "develop", "MYKRONOS_URL": url, "MYKRONOS_TOKEN": "tok",
           "REPO_FULL_NAME": "ToddGBenson/TheHub"}
    r = subprocess.run([sys.executable, "-I", "-c", _pick_script()], env=env, cwd=tmp_path,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return (tmp_path / "pick").read_text(encoding="utf-8"), r.stdout


def test_the_longest_waiting_open_same_repo_head_is_judged_first(tmp_path, mykronos) -> None:
    url, server = mykronos
    pick, out = _pick(tmp_path, url)

    assert pick == f"12 {OPEN_HEAD}\n"
    assert [p["commit_sha"] for p in server.posted] == [OPEN_HEAD]
    # [TheHub #62730] The start claims the head, in the run's own name.
    claim = server.posted[0].pop("claim")
    assert re.fullmatch(r"pr-gates\.\d{8}T\d{6}Z\.[0-9a-f]{12}", claim)
    assert server.posted[0] == {
        "path": "/api/ingest/check-runs", "auth": "Bearer tok",
        "repo_full_name": "ToddGBenson/TheHub", "commit_sha": OPEN_HEAD,
        "job": "pr-gates", "phase": "start", "conclusion": None,
    }
    assert (tmp_path / "claim").read_text(encoding="utf-8") == claim + "\n"
    assert "#14" in out and "fork" in out


def test_a_fork_a_closed_pr_and_a_develop_commit_are_never_judged(tmp_path, mykronos) -> None:
    url, server = mykronos
    server.answers = {s: _unchanged("completed", "success") for s in (OPEN_HEAD, OLDER_HEAD)}
    pick, _ = _pick(tmp_path, url)

    assert pick == ""
    asked = {p["commit_sha"] for p in server.posted}
    assert asked == {OPEN_HEAD, OLDER_HEAD}
    assert not asked & {FORK_HEAD, CLOSED_HEAD, DEVELOP_TIP}


def test_a_judged_head_is_remembered_and_not_asked_again(tmp_path, mykronos) -> None:
    """[TheHub #63033] Judged by a run pick handed it to: a failure on a head
    pick never handed over is a not-judged report, and is judged
    (test_thehub_pr_gates_not_judged.py)."""
    url, server = mykronos
    pick, _ = _pick(tmp_path, url)
    assert pick == f"12 {OPEN_HEAD}\n"
    server.answers = {OPEN_HEAD: _unchanged("completed", "failure")}
    pick, _ = _pick(tmp_path, url)
    assert pick == f"10 {OLDER_HEAD}\n"

    server.posted.clear()
    pick, out = _pick(tmp_path, url)
    assert [p["commit_sha"] for p in server.posted] == [OLDER_HEAD]
    # [TheHub #62730] #10 is still in progress under the previous run's
    # claim, so this run leaves it to that one (test_a_stale_claim_is_resumed
    # covers a run that died).
    assert pick == "" and "being judged by another run" in out


def test_a_head_that_could_not_be_judged_is_judged_again(tmp_path, mykronos) -> None:
    """`cancelled` means the run never reached a verdict (#61007)."""
    url, server = mykronos
    server.answers = {OPEN_HEAD: _unchanged("completed", "cancelled")}
    pick, _ = _pick(tmp_path, url)
    assert pick == f"12 {OPEN_HEAD}\n"


def test_a_stale_claim_is_resumed(tmp_path, mykronos) -> None:
    """[TheHub #62730] A run that died mid-judgement left the check in progress
    and a claim older than the lease: MyKronos grants it to this run, which
    judges the head again."""
    url, server = mykronos
    server.answers = {OPEN_HEAD: {**_unchanged("in_progress", None), "claim": "granted"}}
    pick, _ = _pick(tmp_path, url)
    assert pick == f"12 {OPEN_HEAD}\n"


def test_a_live_claim_is_skipped(tmp_path, mykronos) -> None:
    """[TheHub #62730] The other build is judging #12: this one takes #10, and
    does not remember #12, so it is asked again if that build dies."""
    url, server = mykronos
    server.answers = {OPEN_HEAD: {**_unchanged("in_progress", None), "claim": "held"}}
    pick, out = _pick(tmp_path, url)
    assert pick == f"10 {OLDER_HEAD}\n"
    assert "being judged by another run" in out
    assert OPEN_HEAD not in (tmp_path / "memo" / "judged").read_text(encoding="utf-8")


def test_two_concurrent_picks_never_claim_the_same_head(tmp_path, mykronos) -> None:
    """[TheHub #62730] Two builds in flight, each with its own copy of the
    memo (a task cache is per build), pick at the same moment."""
    url, server = mykronos
    results: dict[str, str] = {}

    def run(name: str) -> None:
        (tmp_path / name).mkdir()
        results[name] = _pick(tmp_path / name, url)[0]

    threads = [threading.Thread(target=run, args=(n,)) for n in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=90)
    assert sorted(results.values()) == sorted([f"12 {OPEN_HEAD}\n", f"10 {OLDER_HEAD}\n"])


def test_a_granted_head_that_needs_no_judgement_is_released(tmp_path, mykronos) -> None:
    """[TheHub #62730] Granted, then found already judged: the claim goes
    back at once, so no other run waits out the lease on it."""
    url, server = mykronos
    server.answers = {OPEN_HEAD: _unchanged("completed", "success")}
    pick, _ = _pick(tmp_path, url)
    assert pick == f"10 {OLDER_HEAD}\n"
    released = [p for p in server.posted if p["phase"] == "release"]
    assert [p["commit_sha"] for p in released] == [OPEN_HEAD]
    assert OPEN_HEAD not in server.claims and server.claims[OLDER_HEAD] == released[0]["claim"]


def test_an_old_mykronos_that_refuses_the_claim_is_judged_unclaimed(tmp_path) -> None:
    """A MyKronos older than #62730 answers `claim` with a 422 (extra=forbid).
    The pick judges as a single build always did, rather than going red."""

    class Old(BaseHTTPRequestHandler):
        posted: list[dict[str, Any]] = []

        def do_POST(self) -> None:  # noqa: N802 - http.server's name
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            type(self).posted.append(body)
            code, answer = (422, {"detail": "extra"}) if "claim" in body else (
                200, {"name": "n", "check_run_id": "1", "outcome": "created",
                      "status": "in_progress", "conclusion": None})
            data = json.dumps(answer).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Old)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        pick, out = _pick(tmp_path, f"http://127.0.0.1:{server.server_port}")
    finally:
        server.shutdown()
        server.server_close()
    assert pick == f"12 {OPEN_HEAD}\n"
    assert "judges unclaimed" in out
    assert (tmp_path / "claim").read_text(encoding="utf-8") == ""


# -- oldest first (TheHub #62599) ---------------------------------------------


def test_an_older_head_is_judged_before_a_newer_higher_numbered_one(tmp_path, mykronos) -> None:
    """#A (#10) pushed first, then #B (#12): #A is judged first, and #B is not
    even asked about on this tick. Newest-number-first starved #830 and #835
    behind #836-#839 on 2026-11-30."""
    url, server = mykronos
    pick, _ = _pick(tmp_path, url, times={OLDER_HEAD: 1_764_000_000, OPEN_HEAD: 1_764_000_600})

    assert pick == f"10 {OLDER_HEAD}\n"
    assert [p["commit_sha"] for p in server.posted] == [OLDER_HEAD]


def test_without_commit_times_the_lowest_pull_request_number_goes_first(tmp_path, mykronos) -> None:
    """The heads' fetch is best effort; when it fails the order is by number, oldest first."""
    url, server = mykronos
    pick, out = _pick(tmp_path, url, times=None)

    assert pick == f"10 {OLDER_HEAD}\n"
    assert "judging by pull request number, oldest first" in out


def test_a_head_with_no_commit_time_waits_behind_the_dated_ones(tmp_path, mykronos) -> None:
    url, server = mykronos
    pick, out = _pick(tmp_path, url, times={OPEN_HEAD: 1_764_000_600})

    assert pick == f"12 {OPEN_HEAD}\n"
    assert "judging by pull request number" not in out


def test_a_parked_head_is_unparked_by_a_new_push(tmp_path, mykronos) -> None:
    """Twice cancelled parks a head; a new head on the same pull request is
    judged, oldest first, even though it is the newest commit."""
    url, server = mykronos
    server.answers = {OPEN_HEAD: _unchanged("completed", "cancelled"),
                      OLDER_HEAD: _unchanged("completed", "success")}
    _pick(tmp_path, url)
    pick, out = _pick(tmp_path, url)
    assert pick == "" and "cancelled 2 times" in out

    new_head = "e" * 40
    pushed = REFS
    for ref in ("refs/heads/feat/newer", "refs/pull/12/head"):
        pushed = pushed.replace(f"{OPEN_HEAD}\t{ref}", f"{new_head}\t{ref}")
    server.posted.clear()
    pick, _ = _pick(tmp_path, url, refs=pushed, times={**TIMES, new_head: 1_764_009_000})
    assert pick == f"12 {new_head}\n"
    assert [p["commit_sha"] for p in server.posted] == [new_head]


def _times_block() -> str:
    script = _step("pick")["config"]["run"]["args"][-1]
    body = re.search(r"\n([ \t]*# -- head times, begin\n.*?# -- head times, end)\n", script, re.S)
    assert body, "the pick's head-times block moved"
    return textwrap.dedent(body.group(1))


def test_the_head_times_block_reads_each_open_heads_committer_time(tmp_path) -> None:
    """The block as it stands, against a repository served over file:// the way
    GitHub serves TheHub: a depth-1, tree-less fetch of the open heads only."""
    git, bash = shutil.which("git"), shutil.which("bash")
    if not (git and bash):
        pytest.skip("git and bash are required")
    src = tmp_path / "src"

    def g(*args: str, when: str | None = None) -> str:
        env = {**os.environ}
        if when:
            env.update(GIT_COMMITTER_DATE=when, GIT_AUTHOR_DATE=when)
        return subprocess.run(["git", "-C", str(src), *args], capture_output=True, text=True,
                              check=True, env=env).stdout.strip()

    src.mkdir()
    g("init", "-q", "-b", "develop")
    g("config", "user.email", "b@example.test")
    g("config", "user.name", "b")
    g("config", "uploadpack.allowFilter", "true")
    g("config", "uploadpack.allowAnySHA1InWant", "true")
    g("commit", "-q", "--allow-empty", "-m", "base", when="@1764000000 +0000")
    g("checkout", "-q", "-b", "feat/older")
    g("commit", "-q", "--allow-empty", "-m", "older", when="@1764000100 +0000")
    older = g("rev-parse", "HEAD")
    g("checkout", "-q", "-b", "feat/newer", "develop")
    g("commit", "-q", "--allow-empty", "-m", "newer", when="@1764000700 +0000")
    newer = g("rev-parse", "HEAD")
    g("update-ref", "refs/pull/10/head", older)
    g("update-ref", "refs/pull/10/merge", older)
    g("update-ref", "refs/pull/12/head", newer)
    g("update-ref", "refs/pull/12/merge", newer)
    g("update-ref", "refs/pull/9/head", older)  # closed: no merge ref
    work = tmp_path / "work"
    work.mkdir()
    (work / "refs").write_text(g("show-ref").replace(" ", "\t") + "\n", encoding="utf-8")
    # A fork's head: a pull request whose head is no branch here.
    with open(work / "refs", "a", encoding="utf-8") as fh:
        fh.write(f"{FORK_HEAD}\trefs/pull/14/head\n{'4' * 40}\trefs/pull/14/merge\n")

    block = _times_block().replace("/tmp/", work.as_posix() + "/")
    env = {**os.environ, "REPO_URI": src.as_uri(), "ssh_cmd": ""}
    r = subprocess.run([bash, "-euo", "pipefail", "-c", block], env=env, cwd=work,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    times = dict(line.split() for line in (work / "times").read_text().splitlines())
    assert times == {older: "1764000100", newer: "1764000700"}
    assert FORK_HEAD not in (work / "open-heads").read_text()
    # [TheHub #62730] #9 is closed (no merge ref) though its head is a branch tip.
    assert "refs/pull/9/" not in (work / "open-heads").read_text()

    # A fetch that fails leaves no times and does not fail the pick.
    env["REPO_URI"] = (tmp_path / "missing").as_uri()
    r = subprocess.run([bash, "-euo", "pipefail", "-c", block], env=env, cwd=work,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (work / "times").read_text() == ""


def _times_harness(tmp_path: Path) -> tuple[Any, Path, Path, str, str]:
    """A TheHub-shaped repository served over file://: develop, two open pull
    requests (#10 on feat/older, #12 on feat/newer) and a work directory
    holding the pick's `ls-remote` snapshot of it."""
    src = tmp_path / "src"

    def g(*args: str, when: str | None = None) -> str:
        env = {**os.environ}
        if when:
            env.update(GIT_COMMITTER_DATE=when, GIT_AUTHOR_DATE=when)
        return subprocess.run(["git", "-C", str(src), *args], capture_output=True, text=True,
                              check=True, env=env).stdout.strip()

    src.mkdir()
    g("init", "-q", "-b", "develop")
    g("config", "user.email", "b@example.test")
    g("config", "user.name", "b")
    g("config", "uploadpack.allowFilter", "true")
    g("config", "uploadpack.allowAnySHA1InWant", "true")
    g("commit", "-q", "--allow-empty", "-m", "base", when="@1764000000 +0000")
    g("checkout", "-q", "-b", "feat/older")
    g("commit", "-q", "--allow-empty", "-m", "older", when="@1764000100 +0000")
    older = g("rev-parse", "HEAD")
    g("checkout", "-q", "-b", "feat/newer", "develop")
    g("commit", "-q", "--allow-empty", "-m", "newer", when="@1764000700 +0000")
    newer = g("rev-parse", "HEAD")
    for n, sha in ((10, older), (12, newer)):
        g("update-ref", f"refs/pull/{n}/head", sha)
        g("update-ref", f"refs/pull/{n}/merge", sha)
    work = tmp_path / "work"
    work.mkdir()
    (work / "refs").write_text(g("show-ref").replace(" ", "\t") + "\n", encoding="utf-8")
    return g, src, work, older, newer


def _run_times_block(src: Path, work: Path) -> subprocess.CompletedProcess[str]:
    block = _times_block().replace("/tmp/", work.as_posix() + "/")
    env = {**os.environ, "REPO_URI": src.as_uri(), "ssh_cmd": ""}
    return subprocess.run([shutil.which("bash") or "bash", "-euo", "pipefail", "-c", block],
                          env=env, cwd=work, capture_output=True, text=True, timeout=120)


def test_head_times_log_never_lazy_fetches(tmp_path) -> None:
    """[TheHub #62730, #1253 review] #10 is pushed to between `ls-remote` and
    the times fetch: the fetch brings the new commit, and the head the
    snapshot names is not in the scratch repository. `git log` must not fetch
    it from the promisor remote (no deploy key, outside the 120 s timeout): it
    has no time, and the pick orders it after the dated heads."""
    if not (shutil.which("git") and shutil.which("bash")):
        pytest.skip("git and bash are required")
    g, src, work, older, newer = _times_harness(tmp_path)
    g("checkout", "-q", "feat/older")
    g("update-ref", "refs/keep/older", older)  # still served, if anything asked
    g("commit", "-q", "--allow-empty", "-m", "pushed again", when="@1764000900 +0000")
    g("update-ref", "refs/pull/10/head", g("rev-parse", "HEAD"))

    r = _run_times_block(src, work)
    assert r.returncode == 0, r.stdout + r.stderr
    times = dict(line.split() for line in (work / "times").read_text().splitlines())
    assert times == {newer: "1764000700"}, "the moved head was lazily fetched"


def test_the_head_times_log_is_told_never_to_lazy_fetch() -> None:
    """The static twin: the variable on the very command, not the job."""
    assert 'GIT_NO_LAZY_FETCH=1 git -C /tmp/dates log -1 --format=%ct "$sha"' in _times_block()


def test_fetch_list_excludes_closed_prs(tmp_path) -> None:
    """[TheHub #62730, #1253 review] A closed pull request (no merge ref) whose
    head is still a branch tip is not fetched for a time: the `(m in merge)`
    half of the open-heads filter, which no test held."""
    if not (shutil.which("git") and shutil.which("bash")):
        pytest.skip("git and bash are required")
    g, src, work, older, newer = _times_harness(tmp_path)
    # #12 is closed: GitHub drops its merge ref; feat/newer stays a branch tip.
    g("update-ref", "-d", "refs/pull/12/merge")
    (work / "refs").write_text(g("show-ref").replace(" ", "\t") + "\n", encoding="utf-8")

    r = _run_times_block(src, work)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (work / "open-heads").read_text().split() == ["refs/pull/10/head", older]
    assert dict(line.split() for line in (work / "times").read_text().splitlines()) == {
        older: "1764000100"}


def test_the_fetch_is_by_the_sha_the_check_was_started_on() -> None:
    script = _step("pick")["config"]["run"]["args"][-1]
    assert 'git -C pr fetch -q --depth 1 "$REPO_URI" "$SHA"' in script
    assert 'test "$(git -C pr rev-parse HEAD)" = "$SHA"' in script


# -- the two anchor guards, executed --------------------------------------


def _anchor_script(task: str) -> str:
    step = next(s for s in _hooks() if s.get("task") == task)
    return step["config"]["run"]["args"][-1]


def test_a_tick_that_judged_nothing_reports_nothing_to_github(tmp_path) -> None:
    sh = shutil.which("sh")
    if not sh:
        pytest.skip("sh is required")
    stub = 'curl() { echo CURL >> "$CAPTURE"; }\n'
    env = {**os.environ, "CAPTURE": str(tmp_path / "c"), "MYKRONOS_URL": "http://x",
           "MYKRONOS_TOKEN": "t", "REPO_FULL_NAME": "ToddGBenson/TheHub",
           "JOB": JOB, "PHASE": "end", "CONCLUSION": "success"}
    script = stub + _anchor_script("report-check-run")

    quiet = subprocess.run([sh, "-s"], input=script, env={**env, "NO_COMMIT_OK": "1"},
                           cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert quiet.returncode == 0, quiet.stdout + quiet.stderr
    assert not (tmp_path / "c").exists()

    loud = subprocess.run([sh, "-s"], input=script, env=env,
                          cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert loud.returncode != 0, "without the flag, no commit is still a failure"


def test_a_tick_that_judged_nothing_files_nothing_in_thehub(tmp_path) -> None:
    """Without REQUIRE_SOURCE the anchor's no-`source` branch would file a
    pipeline-apply run with a `finish` stage, every ten minutes."""
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash is required")
    stubs = ('apt-get() { :; }\ngit() { return 1; }\n'
             'curl() { echo CURL >> "$CAPTURE"; }\njq() { echo "{}"; }\n')
    script = _anchor_script("report-to-hub").replace(
        "/etc/apt/apt.conf.d/99force-ipv4", (tmp_path / "apt.conf").as_posix())
    env = {**os.environ, "CAPTURE": str(tmp_path / "c"), "HUB_URL": "http://hub.test",
           "HUB_DEPLOY_TOKEN": "t", "STAGE": "pr_gates", "STATUS": "success",
           "SCANNED_BRANCH": "pull-request"}

    quiet = subprocess.run([bash, "-s"], input=stubs + script, env={**env, "REQUIRE_SOURCE": "1"},
                           cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert quiet.returncode == 0, quiet.stdout + quiet.stderr
    assert not (tmp_path / "c").exists(), quiet.stdout

    loud = subprocess.run([bash, "-s"], input=stubs + script, env=env,
                          cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert (tmp_path / "c").exists(), "the control: without the flag the anchor posts"
    assert loud.returncode == 0


# -- what stays from the integration tier's time (TheHub #61110, #61636) -----


def test_it_runs_two_builds_at_once_and_gate_smoke_keeps_the_pr_lane() -> None:
    """Since TheHub #61760 on the remote `linux` workers, holding no host lane.
    [TheHub #62730] Two builds in flight, not the `linux-pr` serial group
    (which forces one); gate-smoke keeps that lane to itself."""
    assert "serial_groups" not in _job()
    assert _job()["max_in_flight"] == 2
    smoke = next(j for j in _doc()["jobs"] if j["name"] == "gate-smoke")
    assert smoke["serial_groups"] == ["linux-pr"]


def test_the_report_hooks_downgrade_an_infra_marker() -> None:
    """The mapping the marker relies on: hub_report turns failed into errored,
    and the check run turns failure into cancelled, whenever infra/reason exists."""
    text = PIPELINE.read_text(encoding="utf-8")
    assert 'if [ "$STATUS" = "failed" ] && [ -s infra/reason ]' in text
    assert '[ "${CONCLUSION:-}" = "failure" ] && [ -s infra/reason ]' in text


def test_a_head_cancelled_twice_is_not_asked_again(tmp_path, mykronos) -> None:
    """A NO VERDICT that recurs must not run the same head every tick."""
    url, server = mykronos
    server.answers = {OPEN_HEAD: _unchanged("completed", "cancelled")}
    pick, _ = _pick(tmp_path, url)
    assert pick == f"12 {OPEN_HEAD}\n", "one cancelled run: asked again"
    pick, out = _pick(tmp_path, url)
    assert pick == f"10 {OLDER_HEAD}\n", "second cancelled: remembered, the next head is judged"
    assert "cancelled 2 times" in out
    server.posted.clear()
    _pick(tmp_path, url)
    assert OPEN_HEAD not in [p["commit_sha"] for p in server.posted]


# -- no integration tier on the pull request (TheHub #62416) -----------------
#
# Dev process v2 step 4 (epic 62412): integration, coverage and container tiers
# run after the merge only. From #61110 to #62416 an `integration` task ran
# TheHub's integration subset here, in the newest develop image: a 1.45 GB
# fetch on this host and 216 s of the median judged build (588 s). That tier
# now runs only in container-tiers, on every develop commit, gating the deploy.


def test_the_pull_request_runs_no_integration_tier() -> None:
    """Dev process v2 step 4 (#62416): integration, coverage and container
    tiers run after the merge only.

    [TheHub #62988] One narrow exception, approved by the operator on
    2026-12-06 (~14:15Z): ONE develop image, for the api-inventory task only,
    on a linux worker. test_thehub_pr_api_inventory.py pins that it is that
    single task; everything else here stands."""
    plan = job_plan(_job())
    tasks = {s.get("task") for s in flat(plan)}
    assert "integration" not in tasks
    pick = _step("pick")
    assert not pick["config"].get("inputs")
    assert pick["config"]["outputs"] == [{"name": "pr"}]
    script = json.dumps(_job())
    assert "container-tiers.sh" not in script
    assert "CONTAINER_TIERS_DISPOSABLE" not in script
    assert "coverage-gate" not in script
    # The whole job's text, as before the exception: thehub-image appears only
    # where test_thehub_pr_api_inventory.py pins it (Fable on #1285).
    assert script.count("thehub-image") == 7


def test_the_integration_tier_still_runs_on_every_develop_build() -> None:
    """Where it went: container-tiers, triggered by each develop commit that
    passed `build`, running deploy.sh's integration and unit tiers."""
    tiers = next(j for j in _doc()["jobs"] if j["name"] == "container-tiers")
    source = next(s for s in tiers["plan"] if s.get("get") == "source")
    assert source.get("trigger") is True and source.get("passed") == ["build"]
    script = find(tiers["plan"], "tiers")["config"]["run"]["args"][-1]
    assert "bash source/scripts/ci/container-tiers.sh source all" in script, (
        "both tiers, in full, on the commit's own checkout"
    )


def test_after_the_gates_only_their_verdict_and_the_check_remain() -> None:
    """The verdict on a judged head is the gates' and, since TheHub #62988, the
    API inventory check's: after the gates' linux-verdict come only the
    develop image's fetch, the check on a linux worker, its own
    linux-verdict, and the success check."""
    plan = job_plan(_job())
    gates = holder(plan, "gates")
    after = [s.get("task") or s.get("load_var") or (s.get("do") and s["do"][0].get("task"))
             for s in plan[gates + 1:]]
    assert after == ["linux-verdict", "built_sha", "fetch-image", "api-inventory",
                     "linux-verdict", "report-check-run"]
