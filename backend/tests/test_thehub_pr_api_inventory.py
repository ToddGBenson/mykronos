"""`pr-gates` runs TheHub's API inventory check on every pull request (TheHub #62988).

#893 changed an existing route's security (POST /api/dev/delivery/facts gained
HubScopedCredential and a 403) and nothing caught it before the merge: the
inventory check ran only after the merge, in the `api-inventory` job. Now
pr-gates checks the pull request's head MERGED with develop, in develop's
newest built image, and the verdict is part of "Concourse / thehub".

Dev process v2 step 4 (#62416) keeps develop images out of pull requests. The
operator approved one narrow exception on 2026-12-06 (~14:15Z): ONE develop
image, for the api-inventory task only, on a linux worker. These tests pin it
to that single task, with no credential, and pin that every case the check
cannot judge is NO VERDICT with its reason, never a pass.

The merge block of `pick` and the api-inventory task are EXECUTED as they stand
in the pipeline, against a repository served over file:// and a stub check.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import textwrap
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import find, flat, job_plan

PIPELINE = Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "thehub.yml"
JOB = "pr-gates"
TASK = "api-inventory"


def _doc() -> dict[str, Any]:
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))


def _job() -> dict[str, Any]:
    return next(j for j in _doc()["jobs"] if j["name"] == JOB)


def _wrapper() -> dict[str, Any]:
    """The top-level plan step that holds the api-inventory task."""
    (step,) = [s for s in job_plan(_job())
               if s.get("do") and any(t.get("task") == TASK for t in s["do"])]
    return step


def _task() -> dict[str, Any]:
    return find(_job()["plan"], TASK)


HOOKS = ("on_success", "on_failure", "on_error", "on_abort", "ensure")


def _walk(node: Any) -> Iterator[dict[str, Any]]:
    """Every step in a plan, hooks included (flat() does not walk hooks): a
    hook's task could run the develop image as well as a plan step's."""
    if isinstance(node, list):
        for item in node:
            yield from _walk(item)
    elif isinstance(node, dict):
        if "task" in node or "get" in node or "put" in node or "load_var" in node:
            yield node
        for key in ("do", "in_parallel", "aggregate", "try", "steps", *HOOKS):
            if key in node:
                yield from _walk(node[key])


def _all_steps() -> list[dict[str, Any]]:
    job = _job()
    return list(_walk(job["plan"])) + list(_walk([job.get(h) for h in HOOKS if job.get(h)]))


# -- the exception is ONE task ----------------------------------------------
def test_exactly_one_step_runs_a_develop_image_and_it_is_the_api_inventory_task() -> None:
    """The operator's exception, and nothing wider: one task runs in the
    develop image, it is api-inventory, and it runs on a linux worker. Hooks
    are walked too (Fable on #1285: an `ensure:` task in thehub-image passed)."""
    in_image = [s.get("task") for s in _all_steps() if s.get("image") == "thehub-image"]
    assert in_image == [TASK]
    assert _task()["tags"] == ["linux"]


def test_the_serialized_job_names_the_develop_image_exactly_where_pinned() -> None:
    """Pinned on the whole job's text, so no shape escapes the walk: a task
    whose image_resource names ((registry))/thehub at ((.:built_sha)) adds a
    second of each (Fable on #1285). thehub-image's 7 are fetch-image's output
    and the anchor's own mentions plus api-inventory's `image:`."""
    text = json.dumps(_job())
    assert text.count("((.:built_sha))") == 1
    assert text.count("((registry))/thehub") == 1
    assert text.count("thehub-image") == 7
    fetchers = [s.get("task") or s.get("get") for s in _all_steps()
                if s.get("image") == "image-fetcher" or s.get("get") == "image-fetcher"]
    assert sorted(fetchers) == ["fetch-image", "image-fetcher"]


def test_exactly_one_develop_image_is_named_and_fetched() -> None:
    plan = job_plan(_job())
    steps = flat(plan)
    assert [s.get("task") for s in steps if s.get("task") == "fetch-image"] == ["fetch-image"]
    builts = [s for s in plan if s.get("get") == "built"]
    assert len(builts) == 1
    (built,) = builts
    assert built["resource"] == "source"
    assert built["passed"] == ["build"], "develop's newest BUILT commit, so its image exists"
    assert not built.get("trigger"), "a develop build never triggers a pull request check"
    # Hooks included (Fable's delta on #1285: a load_var in a hook was caught
    # only by the registry count).
    # [TheHub #63296] Plus `judge`, pick's list the judging steps run across:
    # a file pick wrote, never an image.
    assert [s["load_var"] for s in _all_steps() if s.get("load_var")] == ["judge", "built_sha"]
    assert sum(1 for s in plan if s.get("get") == "image-fetcher") == 1


def test_the_image_is_fetched_only_when_there_is_a_merged_tree_to_check() -> None:
    """A tick that judged nothing, or a head pick refused (NO VERDICT), streams
    no 1.4 GB image to the worker: the fallback is the small python image."""
    fetch = find(_job()["plan"], "fetch-image")
    assert fetch["params"]["REPOSITORY"] == "((registry))/thehub"
    assert fetch["params"]["TAG"] == "((.:built_sha))"
    assert fetch["params"]["ONLY_IF"] == ".git/inventory/tree/scripts/ci/api-inventory-ephemeral.sh"
    assert fetch["input_mapping"] == {"when": "pr-tree", "fallback": "python313"}


def test_the_task_that_runs_the_pull_requests_code_gets_no_credential() -> None:
    task = _task()
    assert set(task["params"]) == {"API_INVENTORY_DISPOSABLE", "MEMORY_GUARD", "MEMORY_BUDGET_MB"}
    assert task["params"]["API_INVENTORY_DISPOSABLE"] == "1"
    assert task["params"]["MEMORY_BUDGET_MB"] == "1536"
    # A Concourse variable is ((name)) or ((source:name)); the memory guard's
    # Python has a "((" of its own (a tuple of tuples), which is not one.
    assert not re.findall(r"\(\([\w.:/-]+\)\)", json.dumps(task)), "no pipeline variable reaches it"
    assert task["config"]["inputs"] == [{"name": "pr"}]
    assert task["input_mapping"] == {"pr": "pr-tree"}


def test_the_image_fetch_holds_no_credential_either() -> None:
    """fetch_image pulls from the insecure local registry with no login: its
    params are the repository and the tag, and the one-off switch."""
    fetch = find(_job()["plan"], "fetch-image")
    assert set(fetch["params"]) == {"REPOSITORY", "TAG", "ONLY_IF"}


def test_the_remote_step_is_wrapped_like_the_gates() -> None:
    """A linux worker that never ran it is an outage, not a verdict
    (linux_absent), and this host checks what it wrote (linux-verdict)."""
    plan = job_plan(_job())
    wrapper = _wrapper()
    assert wrapper["on_failure"]["task"] == "linux-worker-absent"
    assert wrapper["on_error"]["task"] == "linux-worker-absent"
    assert wrapper["on_failure"]["params"]["LINUX_STEP"] == TASK
    at = plan.index(wrapper)
    verdict = plan[at + 1]
    assert verdict["task"] == "linux-verdict"
    assert verdict["params"] == {"EXPECT": ".git/HEAD", "LINUX_STEP": TASK}
    assert verdict["input_mapping"] == {"expect": "pr-tree"}


def test_the_merged_tree_is_exported_to_the_task() -> None:
    script = find(_job()["plan"], "export-pr")["config"]["run"]["args"][-1]
    assert re.search(r"for d in [^;]*\binventory\b[^;]*; do", script)


# -- pick makes the merged tree (executed) ----------------------------------
def _merge_block() -> str:
    script = find(_job()["plan"], "pick")["config"]["run"]["args"][-1]
    body = re.search(r"\n([ \t]*# -- api-inventory tree, begin\n.*?# -- api-inventory tree, end)\n",
                     script, re.S)
    assert body, "the pick's api-inventory block moved"
    return textwrap.dedent(body.group(1))


@pytest.fixture
def repo(tmp_path):
    git, bash = shutil.which("git"), shutil.which("bash")
    if not (git and bash):
        pytest.skip("git and bash are required")
    src = tmp_path / "src"
    src.mkdir()

    def g(*args: str) -> str:
        return subprocess.run(["git", "-C", str(src), *args], capture_output=True, text=True,
                              check=True).stdout.strip()

    def write(rel: str, text: str) -> None:
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    g("init", "-q", "-b", "develop")
    g("config", "user.email", "b@example.test")
    g("config", "user.name", "b")
    g("config", "uploadpack.allowAnySHA1InWant", "true")
    write("backend/app.py", "routes = ['a']\n")
    write("backend/requirements.txt", "fastapi\n")
    write("scripts/ci/api-inventory-ephemeral.sh", "exit 0\n")
    g("add", "-A")
    g("commit", "-q", "-m", "base")
    return src, g, write


def _run_block(tmp_path: Path, src: Path, g, head: str, base: str) -> subprocess.CompletedProcess:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    pr = work / "pr"
    if pr.exists():
        shutil.rmtree(pr)
    subprocess.run(["git", "init", "-q", str(pr)], check=True)
    for sha in (head, base):
        subprocess.run(["git", "-C", str(pr), "fetch", "-q", "--depth", "1", src.as_uri(), sha],
                       check=True, capture_output=True)
    pg = pr / ".git" / "process-gates"
    pg.mkdir(parents=True)
    changed = g("diff", "--name-only", base, head)
    (pg / "changed").write_text(changed + "\n" if changed else "", encoding="utf-8")
    env = {**os.environ, "REPO_URI": src.as_uri(), "ssh_cmd": "", "NUM": "7", "SHA": head,
           "BASE_SHA": base, "MERGE_BASE": g("merge-base", head, base), "THEHUB_BRANCH": "develop",
           "pg": "pr/.git/process-gates"}
    return subprocess.run(["bash", "-euo", "pipefail", "-c", _merge_block()], env=env, cwd=work,
                          capture_output=True, text=True, timeout=120)


def test_pick_merges_the_head_with_develops_tip(tmp_path, repo) -> None:
    src, g, write = repo
    g("checkout", "-q", "-b", "feat/x")
    write("backend/app.py", "routes = ['a', 'b']\n")
    g("commit", "-qam", "head")
    head = g("rev-parse", "HEAD")
    g("checkout", "-q", "develop")
    write("backend/other.py", "x = 1\n")
    g("add", "-A")
    g("commit", "-q", "-m", "develop moved on")
    base = g("rev-parse", "HEAD")

    r = _run_block(tmp_path, src, g, head, base)
    assert r.returncode == 0, r.stdout + r.stderr
    inv = tmp_path / "work" / "pr" / ".git" / "inventory"
    assert not (inv / "no-verdict").exists(), (inv / "no-verdict").read_text()
    tree = inv / "tree"
    assert (tree / "backend" / "app.py").read_text() == "routes = ['a', 'b']\n", "the head's change"
    assert (tree / "backend" / "other.py").read_text() == "x = 1\n", "and develop's"
    assert (tree / "scripts" / "ci" / "api-inventory-ephemeral.sh").is_file()


def test_a_dependency_change_is_not_judged_here(tmp_path, repo) -> None:
    """Not NO VERDICT: "Concourse / thehub" is required on develop (63016), and a
    cancelled check on every dependency PR would make them unmergeable. The
    post-merge api-inventory job judges them in their own image."""
    src, g, write = repo
    base = g("rev-parse", "HEAD")
    g("checkout", "-q", "-b", "feat/deps")
    write("backend/requirements.txt", "fastapi\nhttpx\n")
    g("commit", "-qam", "a new dependency")
    head = g("rev-parse", "HEAD")

    r = _run_block(tmp_path, src, g, head, base)
    assert r.returncode == 0, r.stdout + r.stderr
    inv = tmp_path / "work" / "pr" / ".git" / "inventory"
    note = (inv / "not-judged").read_text()
    assert "not judged" in note and "backend/requirements.txt" in note
    assert "post-merge api-inventory job judges" in note
    assert not (inv / "no-verdict").exists()
    assert not (inv / "tree").exists()


def test_a_dockerfile_change_is_not_judged_here(tmp_path, repo) -> None:
    src, g, write = repo
    base = g("rev-parse", "HEAD")
    g("checkout", "-q", "-b", "feat/docker")
    write("backend/Dockerfile", "FROM python:3.13\n")
    g("add", "-A")
    g("commit", "-q", "-m", "docker")
    head = g("rev-parse", "HEAD")

    r = _run_block(tmp_path, src, g, head, base)
    assert r.returncode == 0, r.stdout + r.stderr
    inv = tmp_path / "work" / "pr" / ".git" / "inventory"
    assert "backend/Dockerfile" in (inv / "not-judged").read_text()
    assert not (inv / "no-verdict").exists()


def test_a_merge_conflict_is_no_verdict(tmp_path, repo) -> None:
    src, g, write = repo
    g("checkout", "-q", "-b", "feat/conflict")
    write("backend/app.py", "routes = ['head']\n")
    g("commit", "-qam", "head")
    head = g("rev-parse", "HEAD")
    g("checkout", "-q", "develop")
    write("backend/app.py", "routes = ['develop']\n")
    g("commit", "-qam", "develop")
    base = g("rev-parse", "HEAD")

    r = _run_block(tmp_path, src, g, head, base)
    assert r.returncode == 0, r.stdout + r.stderr
    inv = tmp_path / "work" / "pr" / ".git" / "inventory"
    reason = (inv / "no-verdict").read_text()
    assert reason.startswith("NO VERDICT") and "does not merge cleanly" in reason
    assert not (inv / "tree").exists()


def test_the_prs_own_export_ignore_cannot_hide_a_file_from_the_check(tmp_path, repo) -> None:
    """Fable on #1285: `git archive` honours the tree's .gitattributes, so a
    PR marking its new route file export-ignore hid it from the check."""
    src, g, write = repo
    base = g("rev-parse", "HEAD")
    g("checkout", "-q", "-b", "feat/hide")
    write(".gitattributes", "backend/hidden_route.py export-ignore\n")
    write("backend/hidden_route.py", "routes = ['hidden']\n")
    g("add", "-A")
    g("commit", "-q", "-m", "a route the archive would drop")
    head = g("rev-parse", "HEAD")

    r = _run_block(tmp_path, src, g, head, base)
    assert r.returncode == 0, r.stdout + r.stderr
    tree = tmp_path / "work" / "pr" / ".git" / "inventory" / "tree"
    assert (tree / "backend" / "hidden_route.py").read_text() == "routes = ['hidden']\n"


# -- the task (executed, with a stub check) -----------------------------------
PASS_THROUGH_GUARD = "import os, sys\nos.execvp(sys.argv[1], sys.argv[1:])\n"
HEAD = "e" * 40


def _setup_task(tmp_path: Path, *, head: bool = True, tree_rc: int | None = 0,
                no_verdict: str | None = None, not_judged: str | None = None,
                stub: str | None = None,
                judge_rc: int | None = None) -> tuple[list[str], dict[str, str], Path]:
    bash, python = shutil.which("bash"), shutil.which("python") or shutil.which("python3")
    if not (bash and python):
        pytest.skip("bash and python are required")
    work = tmp_path / "task"
    (work / "pr" / ".git").mkdir(parents=True)
    (work / "ran").mkdir()
    (work / "memory-infra").mkdir()
    if head:
        (work / "pr" / ".git" / "HEAD").write_text(HEAD + "\n", encoding="utf-8")
    inv = work / "pr" / ".git" / "inventory"
    inv.mkdir()
    if no_verdict:
        (inv / "no-verdict").write_text(no_verdict + "\n", encoding="utf-8")
    if not_judged:
        (inv / "not-judged").write_text(not_judged + "\n", encoding="utf-8")
    if tree_rc is not None:
        script = inv / "tree" / "scripts" / "ci" / "api-inventory-ephemeral.sh"
        script.parent.mkdir(parents=True)
        script.write_text(stub or f'echo "checked $1"\nexit {tree_rc}\n', encoding="utf-8")
    if judge_rc is not None:
        judge = work / "pr" / ".git" / "judge" / "scripts" / "ci" / "api-inventory-ephemeral.sh"
        judge.parent.mkdir(parents=True)
        judge.write_text(f'echo "judge booted $1"\nexit {judge_rc}\n', encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    if not (bin_dir / "python").exists():
        (bin_dir / "python").symlink_to(python)
    env = {**os.environ, **{k: str(v) for k, v in _task()["params"].items() if k != "MEMORY_GUARD"},
           "MEMORY_GUARD": PASS_THROUGH_GUARD, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    script = _task()["config"]["run"]["args"][-1]
    return [bash, "-c", script], env, work


def _run_task(tmp_path: Path, **kw: Any) -> tuple[int, Path]:
    cmd, env, work = _setup_task(tmp_path, **kw)
    r = subprocess.run(cmd, env=env, cwd=work, capture_output=True, text=True, timeout=60)
    (work / "stdout.txt").write_text(r.stdout + r.stderr, encoding="utf-8")
    return r.returncode, work


def test_the_task_maps_its_outputs_for_the_host_check() -> None:
    outputs = _task()["config"]["outputs"]
    assert {"name": "ran"} in outputs
    assert {"name": "infra", "path": "memory-infra"} in outputs


def test_an_unchanged_api_passes(tmp_path) -> None:
    rc, work = _run_task(tmp_path, tree_rc=0)
    assert rc == 0
    assert (work / "ran" / "rc").read_text().strip() == "0"
    assert (work / "ran" / "commit").read_text().strip() == HEAD
    assert not (work / "memory-infra" / "reason").exists()


def test_a_drifted_api_fails_as_a_verdict_not_an_outage(tmp_path) -> None:
    rc, work = _run_task(tmp_path, tree_rc=1)
    assert rc == 1
    assert (work / "ran" / "rc").read_text().strip() == "1"
    assert not (work / "memory-infra" / "reason").exists(), "a drift is a red verdict"


@pytest.mark.parametrize("tree_rc", [2, 137])
def test_a_check_that_could_not_judge_is_no_verdict(tmp_path, tree_rc) -> None:
    rc, work = _run_task(tmp_path, tree_rc=tree_rc)
    assert rc == tree_rc
    assert (work / "memory-infra" / "reason").read_text().strip()


def test_picks_no_verdict_is_carried_never_a_pass(tmp_path) -> None:
    reason = "NO VERDICT: #7 changes backend/requirements.txt, so ..."
    rc, work = _run_task(tmp_path, tree_rc=None, no_verdict=reason)
    assert rc != 0
    assert (work / "memory-infra" / "reason").read_text().strip() == reason


def test_no_merged_tree_is_no_verdict(tmp_path) -> None:
    rc, work = _run_task(tmp_path, tree_rc=None)
    assert rc != 0
    assert "NO VERDICT" in (work / "memory-infra" / "reason").read_text()


def test_a_tick_that_judged_nothing_passes_with_nothing_to_check(tmp_path) -> None:
    rc, work = _run_task(tmp_path, head=False, tree_rc=None)
    assert rc == 0
    assert (work / "ran" / "commit").read_text() == ""


NOT_JUDGED = "api-inventory not judged"


def test_a_not_judged_head_leaves_the_gates_verdict_alone(tmp_path) -> None:
    """The step records why, and exits 0: no reason, so nothing reads as
    cancelled, and the job's verdict is the gates'. Not a pass of the
    inventory: the log says it was not judged."""
    note = ("api-inventory not judged: #7 changes backend/requirements.txt; "
            "the post-merge api-inventory job judges this")
    rc, work = _run_task(tmp_path, tree_rc=None, not_judged=note)
    assert rc == 0
    assert (work / "ran" / "rc").read_text().strip() == "0"
    assert not (work / "memory-infra" / "reason").exists()
    assert note in (work / "stdout.txt").read_text()


# 75: the ephemeral backend died before /health or took over 180 s. Fable's
# delta on #1285: as "not judged" a PR with an import error in main.py got a
# GREEN check (pr-gates runs no app tests). So develop's own tree (the gates'
# judge) is booted in the same image to tell the two causes apart.
@pytest.mark.parametrize("judge_rc", [0, 1])
def test_a_pr_backend_that_does_not_start_where_develops_does_fails(tmp_path, judge_rc) -> None:
    """Develop's tree boots (its check's own 0 or 1 does not matter): the
    pull request broke its backend. A red verdict, not an outage."""
    rc, work = _run_task(tmp_path, tree_rc=75, judge_rc=judge_rc)
    assert rc == 1
    assert (work / "ran" / "rc").read_text().strip() == "1"
    assert not (work / "memory-infra" / "reason").exists()
    assert "does not start" in (work / "stdout.txt").read_text()


def test_when_develops_tree_does_not_start_either_it_is_build_lag_not_judged(tmp_path) -> None:
    """Both fail to boot: develop's dependencies are newer than its newest
    built image. Not the PR's fault; the gates' verdict stands."""
    rc, work = _run_task(tmp_path, tree_rc=75, judge_rc=75)
    assert rc == 0
    assert not (work / "memory-infra" / "reason").exists()
    assert NOT_JUDGED in (work / "stdout.txt").read_text()


@pytest.mark.parametrize("judge_rc", [None, 2, 137])
def test_a_75_that_cannot_be_told_apart_is_cancelled(tmp_path, judge_rc) -> None:
    """No judge tree, or its boot could not answer: NO VERDICT, retryable."""
    rc, work = _run_task(tmp_path, tree_rc=75, judge_rc=judge_rc)
    assert rc != 0
    assert (work / "memory-infra" / "reason").read_text().strip()


def test_a_timeout_is_not_a_verdict(tmp_path) -> None:
    """Fable on #1285: the 25m wrapper SIGTERMs the task; with only the EXIT
    trap, ran/rc said 0 and the check read FAILURE. A signal is not an exit, as
    in the gates task: no ran/rc, so linux_absent reads it as an outage."""
    started = tmp_path / "started"
    stub = f'touch "{started}"\nsleep 30\nexit 0\n'
    cmd, env, work = _setup_task(tmp_path, tree_rc=0, stub=stub)
    proc = subprocess.Popen(cmd, env=env, cwd=work, start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 20
    while not started.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert started.exists(), "the stub check never started"
    os.killpg(proc.pid, signal.SIGTERM)
    rc = proc.wait(timeout=20)
    assert rc == 143
    assert not (work / "ran" / "rc").exists(), "a timeout must leave no exit code behind"
