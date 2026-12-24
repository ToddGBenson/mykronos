"""Do the Concourse pipelines still follow the pipeline standard? (D-078)

A standard nobody checks is a comment. `docs/pipeline-standard.md` exists
because thirty-eight hand-rolled jobs drifted apart in every way they could;
nothing stops the thirty-ninth from drifting the same way except this.

Deliberately structural rather than clever. Every rule below is checked by
asking a question about the parsed pipeline — does this job have a preflight
step, does that task carry a timeout — and each maps to one numbered rule with
the failure it prevents written out in the standard.

Eight of the twelve rules are machine-checkable and are checked here; PS-11 needs
a running Concourse, so it lives in check_applied_pipelines.py:

    PS-2   a job that talks to Mykronos probes it first
    PS-3   a scanner's exit code cannot skip the upload
    PS-4   scanning lanes wait for the quality gate, or scan every commit
           while the verdict waits for it
    PS-6   no lane names its own branch
    PS-7   every non-hook task has a timeout
    PS-8   no binary is fetched into a shell unverified
    PS-10  the notifier verifies delivery
    PS-12  every fetch retries, and nothing that can fail does
    (plus: every job appears in a group, or Concourse hides it)

PS-12 is the one that most needs a machine. `attempts:` on a scanner and
`attempts:` on a `get:` are one keystroke apart and read identically in a
diff, and the difference between them is a security gate that keeps its teeth
and one that can be retried until it goes green. That is not a distinction to
leave to review.

The other four are judgement — whether a stage reports the *right* capability
(PS-1), whether a granted capability has a lane (PS-5), whether a credential
belongs in Vault (PS-9), whether the taxonomy still describes the pipeline.
Those are reviewed against the standard by a person, and the conformance table
in the standard is where the answer is written down.

    python scripts/check_pipeline_conformance.py          # report + exit code
    python scripts/check_pipeline_conformance.py --quiet  # exit code only

`tests/test_pipeline_conformance.py` runs this over every pipeline in
`deploy/concourse/pipelines/`, so the `unit` lane is what actually enforces
it — which means a pipeline change that breaks the standard fails the quality
gate before it can reach a scanner.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

PIPELINE_DIR = REPO_ROOT / "deploy/concourse/pipelines"


def pipelines() -> list[Path]:
    """Every pipeline in the repository, found rather than listed (B-059).

    This was a two-entry tuple, and `personal-soc.yml` was not in it. The
    exemption was recorded as a comment saying the quality-gate and
    scan-then-upload rules do not describe a timer-driven pipeline -- which
    was true of some of its jobs and not of others, and in the meantime every
    one of its twelve tasks ran uncapped against the estate's single shared
    worker. PS-7's own rationale is that "a hook that hangs holds the single
    worker exactly as a scan does", so that was an availability property of
    the platform being carried as a tidiness exemption for one repository.

    A list also means a new pipeline is exempt until somebody remembers to add
    it, which is the failure mode that produced this one. Discovery makes
    coverage the default and exemption the thing you have to write down.
    """
    return sorted(PIPELINE_DIR.glob("*.yml"))


#: Violations that are known, recorded and not yet fixed, as
#: `pipeline:job RULE` -> why. Anything not in here fails the check.
#:
#: This is a baseline, not a pardon. Adding a pipeline to the standard the day
#: it conforms means never adding it; recording exactly what does not conform
#: means a *new* violation of the same rule in a new job still fails, which is
#: the property the check exists for. Each line is work, and B-059 carries the
#: order.
KNOWN_GAPS: dict[str, str] = {
    # The three personal-soc PS-2 gaps (secrets, iac, oracle) closed with D-151:
    # their check-run hooks talk to Mykronos, so they carry the `preflight`
    # anchor now.
    "personal-soc.yml:secrets PS-3": (
        "a failing gitleaks would skip its own upload, so a broken scan reports "
        "nothing rather than reporting that it broke"
    ),
    "personal-soc.yml:doc-drift PS-4": (
        "commit-triggered with no quality gate. The gate this pipeline has runs "
        "on the same commit, so this is an ordering fix rather than a new job"
    ),
    "personal-soc.yml PS-6": (
        "`--branch main` is named literally in one task. Harmless while the "
        "repository has one branch, and exactly the assumption B-045 cost "
        "sixteen days of scanning"
    ),
}

#: Steps that are hooks rather than work. They carry their timeout on the
#: shared anchor, so looking for one on the step would report every use of the
#: anchor as a violation.
HOOK_TASKS = frozenset({"preflight", "report-to-hub", "notify-slack"})

#: PS-12. The only *tasks* allowed to carry `attempts:`.
#:
#: `get:` steps qualify structurally and need no list: a fetch has no exit code,
#: so it can error and cannot fail, and a retry has no verdict to launder.
#: These two qualify by construction instead — both end `exit 0` unconditionally,
#: so their only route to a non-success is never having run. That premise is
#: asserted below rather than trusted, because the exemption is worth exactly
#: what that last line is worth.
#:
#: `preflight` is deliberately NOT here even though it is a hook. It *can* fail:
#: a rejected ingestion token is an answer, and PS-2 says a failure there is a
#: real failure. Its retry is inside its curl, where "could not ask" and "asked
#: and was refused" are still different things.
RETRYABLE_TASKS = frozenset({"report-to-hub", "notify-slack"})

#: A job with no `passed:` is conformant when it *is* the gate — which is
#: derived below from what other jobs depend on, rather than listed here, so
#: that adding a lane to the quality gate does not also mean editing this file.
#:
#: `pin-check` is the one standing exception and it is deliberate: D-074 gives
#: it no dependants on purpose, because a stale pin should be a loud red job
#: rather than a stopped fleet.
GATE_EXEMPT = frozenset({"pin-check"})

#: PS-4, amended 2026-10-21: lanes that scan EVERY commit instead of waiting
#: for the quality gate, per pipeline -- with the gate they no longer wait for
#: and the jobs whose verdict still must.
#:
#: Behind the gate, a red quality gate freezes every lane on the last commit
#: it passed, and each keeps showing that commit's green. TheHub's `unit` went
#: red on 2026-10-19 (pip "resolution too deep") and for two days no develop
#: commit was scanned while secrets, sast, dependencies, iac, ai-models and
#: prompt-evals all read green. A finding about a commit whose tests fail is
#: still a finding; a VERDICT on such a commit is what must not exist. So the
#: price is moved, not waived: each verdict job named here must list the
#: quality gate in its own `passed:` -- stated, not inherited through some
#: other lane -- and the checker fails the day it stops.
SCANS_EVERY_COMMIT: dict[str, dict[str, Any]] = {
    "thehub.yml": {
        "quality_gate": "unit",
        # A deliberate exception (TheHub #62433): container-tiers prints a
        # per-digest verdict and no longer waits for unit, not even through
        # build. It is not listed here because nothing deploys on it alone:
        # every deploy asks TheHub's release gates, where unit is gating.
        "verdicts": ("oracle-gate", "deploy-demo"),
        # post-merge (TheHub #62433): it grades develop's tip, and has done so
        # on every tip, behind no gate, since it was a half-hourly timer. Its
        # `source` now triggers too, so a merge is graded when it lands; the
        # verdicts below still wait for `unit`.
        "lanes": frozenset(
            {"secrets", "sast", "dependencies", "iac", "prompt-evals", "ai-models", "qa", "post-merge"}
        ),
    },
}


def _walk(node: Any, visit: Any) -> None:
    if isinstance(node, dict):
        visit(node)
        for value in node.values():
            _walk(value, visit)
    elif isinstance(node, list):
        for value in node:
            _walk(value, visit)


def _scripts(job: dict[str, Any]) -> str:
    """Every shell body in the job, concatenated.

    The block scalars are where all the interesting behaviour lives, and the
    length filter drops `-ec` and other argv noise.
    """
    found: list[str] = []

    def visit(node: dict[str, Any]) -> None:
        run = node.get("run")
        if isinstance(run, dict):
            found.extend(
                arg for arg in (run.get("args") or []) if isinstance(arg, str) and len(arg) > 40
            )

    _walk(job, visit)
    return "\n".join(found)


def _ends_in_exit_zero(node: dict[str, Any]) -> bool:
    """Does this task's script finish `exit 0` whatever happened?

    Judged on the last line, which is the whole of what a reader checks at a
    glance and the part a future edit is most likely to move. PS-12 exempts two
    hooks from the no-retry rule *because* they cannot fail; if one grows a path
    that exits non-zero, the exemption has to lapse with it rather than quietly
    outlive its reason.
    """
    run = node.get("config", {}).get("run", {})
    bodies = [arg for arg in (run.get("args") or []) if isinstance(arg, str) and len(arg) > 40]
    if not bodies:
        return False
    lines = [line.strip() for line in bodies[-1].strip().splitlines()]
    lines = [line for line in lines if line and not line.startswith("#")]
    return bool(lines) and lines[-1] == "exit 0"


def _step_label(node: dict[str, Any]) -> str:
    for kind in ("task", "get", "put"):
        if kind in node:
            return f"{kind}: {node[kind]}"
    return "step"


def _uncommented(raw: str) -> str:
    """The file with comment lines removed.

    Both pipelines describe the unsafe forms they replaced, in comments, so a
    naive grep reports the explanation as the violation. A rule that cannot be
    explained next to the code is a rule the next person deletes.
    """
    return "\n".join(line for line in raw.split("\n") if not line.lstrip().startswith("#"))


def _gap_key(problem: str) -> str:
    """`personal-soc.yml:secrets PS-2 reports ...` -> `personal-soc.yml:secrets PS-2`.

    Keyed on the pipeline, the job and the rule, and deliberately not on the
    message: the wording of a failure should be free to improve without
    silently un-recording the gap it describes.
    """
    parts = problem.split()
    return f"{parts[0]} {parts[1]}" if len(parts) > 1 else problem


def check_pipeline(path: Path) -> tuple[list[str], list[tuple[str, ...]]]:
    """Violations, and a row per job for the report."""
    raw = path.read_text(encoding="utf-8")
    document = yaml.safe_load(raw)
    name = path.name
    problems: list[str] = []
    rows: list[tuple[str, ...]] = []

    # The quality gate, derived: any job something else waits on. A lane with
    # no `passed:` that nothing depends on is a lane scanning ungated commits.
    depended_on: set[str] = set()

    def collect(node: Any) -> None:
        if isinstance(node, dict) and node.get("passed"):
            depended_on.update(node["passed"])

    _walk(document["jobs"], collect)

    every_commit_rule = SCANS_EVERY_COMMIT.get(name)
    if every_commit_rule:
        names = {job["name"] for job in document["jobs"]}
        for verdict in every_commit_rule["verdicts"]:
            if verdict not in names:
                problems.append(
                    f"{name}:{verdict} PS-4 is named as a verdict that waits for "
                    f"`{every_commit_rule['quality_gate']}` and does not exist"
                )

    for job in document["jobs"]:
        job_name = job["name"]
        body = _scripts(job)
        plan = job["plan"]

        talks = any(
            marker in body
            for marker in ("mykronos.upload", "/api/ingest/", "/api/oracle/", "/api/patchwork/")
        )
        # [TheHub #63296] Or first in the job's opening `do:`: pr-gates runs
        # its plan as two parts (choosing, then judging `across` pick's list),
        # and its preflight opens the first.
        opening = (plan[0].get("do") or []) if plan and isinstance(plan[0], dict) else []
        has_preflight = any(step.get("task") == "preflight" for step in [*plan, *opening])
        if talks and not has_preflight:
            problems.append(f"{name}:{job_name} PS-2 reports to Mykronos without a preflight probe")

        uploads = "mykronos.upload" in body
        # Any of these keeps the upload reachable past a failed scanner:
        # `|| rc=$?`, `<var>=${PIPESTATUS[0]}`, or an explicit `set +e` region.
        captures = bool(re.search(r"\|\| \w+=\$\?|\w+=\$\{PIPESTATUS|set \+e", body))
        ensured = any(isinstance(step.get("ensure"), dict) for step in plan)
        if uploads and not captures and not ensured:
            problems.append(
                f"{name}:{job_name} PS-3 a failing scanner would skip the upload — "
                f"capture the exit code, or move the upload into an `ensure:` hook"
            )

        # PS-3, the half `ensure:` does not give you for free. A task's output
        # volume exists only once the task starts; one that dies before that
        # (an undefined var at interpolation, a lost worker) leaves no output,
        # and a hook that *requires* it errors "missing inputs" rather than
        # reporting the failed scan. thehub/cloud-posture did exactly this for
        # three weeks. So a hook input that is the guarded task's output must
        # be `optional: true`; the uploader reports a missing path as a failed
        # scan (`adapters/registry.py`).
        def unguarded(node: dict[str, Any], job_name: str = job_name) -> None:
            hook = node.get("ensure")
            if not (isinstance(hook, dict) and isinstance(hook.get("config"), dict)):
                return
            produced = {
                output.get("name")
                for output in (node.get("config") or {}).get("outputs") or []
                if isinstance(output, dict)
            }
            for item in hook["config"].get("inputs") or []:
                if not isinstance(item, dict) or item.get("optional"):
                    continue
                if item.get("name") in produced:
                    problems.append(
                        f"{name}:{job_name} PS-3 the `ensure:` hook `{hook.get('task')}` "
                        f"requires `{item['name']}`, which `{node.get('task')}` only creates "
                        f"once it starts — mark it `optional: true` so a scanner that never "
                        f"started still reports"
                    )

        _walk(plan, unguarded)

        untimed: list[str] = []
        # [TheHub #61659] A `do:` or `try:` carrying `timeout:` times every
        # task inside it, and on a tagged task it is the only timeout that
        # also bounds the wait for a worker (Concourse 8.3.3 starts a task's
        # own timeout after the worker is chosen).
        wrapped: set[int] = set()

        def wrap(node: dict[str, Any], sink: set[int] = wrapped) -> None:
            # Only the `do:`/`try:` body: the wrapper's own hooks (`ensure`,
            # `on_*`) run outside its deadline, so they are not timed by it.
            # A null or empty timeout is no timeout.
            if node.get("timeout") and ("do" in node or "try" in node):
                for body in (node.get("do"), node.get("try")):
                    _walk(body, lambda inner: sink.add(id(inner)))

        _walk(plan, wrap)

        def visit(
            node: dict[str, Any], sink: list[str] = untimed, covered: set[int] = wrapped
        ) -> None:
            task = node.get("task")
            if (
                isinstance(task, str)
                and task not in HOOK_TASKS
                and not node.get("timeout")
                and id(node) not in covered
            ):
                sink.append(task)

        _walk(plan, visit)
        if untimed:
            problems.append(f"{name}:{job_name} PS-7 task(s) with no timeout: {sorted(untimed)}")

        # -- PS-12: retry the fetch, never the verdict ------------------------
        #
        # Walked over the whole job rather than its plan, because the two hooks
        # that are allowed to retry hang off the job and not off any step.
        retried_verdict: list[str] = []
        unretried_fetch: list[str] = []
        lapsed_exemption: list[str] = []

        def retry_visit(node: dict[str, Any]) -> None:
            if "get" in node:
                if "attempts" not in node:
                    unretried_fetch.append(str(node["get"]))
                return
            if "attempts" not in node:
                return
            task = node.get("task")
            if not isinstance(task, str) or task not in RETRYABLE_TASKS:
                retried_verdict.append(_step_label(node))
            elif not _ends_in_exit_zero(node):
                lapsed_exemption.append(task)

        _walk(job, retry_visit)

        if retried_verdict:
            problems.append(
                f"{name}:{job_name} PS-12 `attempts:` on a step that can fail rather than "
                f"merely error, so a real result would be retried until it changed: "
                f"{sorted(set(retried_verdict))}"
            )
        if unretried_fetch:
            problems.append(
                f"{name}:{job_name} PS-12 fetch with no `attempts:`, so one infrastructure "
                f"blip leaves this lane dark until a human reads it: {sorted(set(unretried_fetch))}"
            )
        if lapsed_exemption:
            problems.append(
                f"{name}:{job_name} PS-12 {sorted(set(lapsed_exemption))} carries `attempts:` "
                f"but no longer ends `exit 0`, so it can now fail and the exemption has lapsed"
            )

        triggered = any(step.get("get") == "source" and step.get("trigger") for step in plan)
        gated = bool(plan[0].get("passed"))
        every_commit = SCANS_EVERY_COMMIT.get(name, {})
        exempt = (
            job_name in GATE_EXEMPT
            or job_name in depended_on
            or job_name in every_commit.get("lanes", ())
        )
        if triggered and not gated and not exempt:
            problems.append(f"{name}:{job_name} PS-4 triggers on a commit with no quality gate")
        if job_name in every_commit.get("verdicts", ()):
            gate = every_commit["quality_gate"]
            waits_for = {
                upstream
                for step in plan
                if step.get("get") == "source"
                for upstream in step.get("passed") or []
            }
            if gate not in waits_for:
                problems.append(
                    f"{name}:{job_name} PS-4 renders a verdict without waiting for `{gate}`: "
                    f"its scanners run on every commit, so this `passed:` is the only "
                    f"thing keeping an untested commit from being judged"
                )

        capabilities = sorted(set(re.findall(r"--capability (\w+)", body)))
        rows.append(
            (
                job_name,
                "yes" if has_preflight else ("--" if not talks else "MISS"),
                "n/a" if not uploads else ("rc" if captures else "ensure"),
                "yes" if not untimed else "MISS",
                "yes" if not (retried_verdict or unretried_fetch or lapsed_exemption) else "MISS",
                ",".join(capabilities) or "-",
                "yes" if gated else "--",
            )
        )

    literal_branches = re.findall(r"--branch (?!\")\S+", raw)
    if literal_branches:
        problems.append(f"{name} PS-6 branch named literally: {sorted(set(literal_branches))}")

    code = _uncommented(raw)
    if re.search(r"curl[^\n]*\|\s*sh", code):
        problems.append(f"{name} PS-8 an installer is piped into a shell")
    downloads = len(re.findall(r"curl -sSfL -o \S+\n?\s*http|releases/download/", code))
    checksums = code.count("sha256sum -c -")
    if downloads and checksums < 3:
        problems.append(f"{name} PS-8 {checksums} checksum(s) for {downloads} download reference(s)")

    # A pipeline with no notifier has nothing to verify: since TheHub #61194
    # none of them posts to Slack, the backend's red-main poll does, and its
    # SlackNotifier reads the body (`notify._read_bot_response`).
    if "chat.postMessage" in raw and '"ok":true' not in raw:
        problems.append(f"{name} PS-10 the notifier does not check the response body")

    jobs = {job["name"] for job in document["jobs"]}
    grouped = {n for group in document.get("groups", []) for n in group["jobs"]}
    if jobs - grouped:
        problems.append(f"{name} jobs in no group, so Concourse hides them: {sorted(jobs - grouped)}")
    if grouped - jobs:
        problems.append(f"{name} groups name jobs that do not exist: {sorted(grouped - jobs)}")

    return problems, rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="check-pipeline-conformance", description=__doc__)
    parser.add_argument("--quiet", action="store_true", help="Exit code only, no table.")
    args = parser.parse_args(argv)

    all_problems: list[str] = []
    recorded: list[str] = []
    for path in pipelines():
        relative = path.relative_to(REPO_ROOT).as_posix()
        problems, rows = check_pipeline(path)
        for problem in problems:
            if _gap_key(problem) in KNOWN_GAPS:
                recorded.append(problem)
            else:
                all_problems.append(problem)
        if args.quiet:
            continue
        print("=" * 78)
        print(relative)
        print("=" * 78)
        header = ("job", "PS-2", "PS-3", "PS-7", "PS-12", "reports", "PS-4")
        print(
            f"{header[0]:<18}{header[1]:<6}{header[2]:<8}{header[3]:<6}"
            f"{header[4]:<7}{header[5]:<22}{header[6]}"
        )
        print("-" * 78)
        for row in rows:
            print(
                f"{row[0]:<18}{row[1]:<6}{row[2]:<8}{row[3]:<6}"
                f"{row[4]:<7}{row[5][:21]:<22}{row[6]}"
            )
        print()

    if recorded and not args.quiet:
        # Printed even when the check passes. A baseline nobody sees is a
        # baseline that grows.
        print(f"Known and not yet fixed ({len(recorded)}), tracked in B-059:")
        for problem in recorded:
            print(f"  - {problem}")
            print(f"      {KNOWN_GAPS[_gap_key(problem)]}")
        print()

    stale = sorted(set(KNOWN_GAPS) - {_gap_key(p) for p in recorded})
    if stale:
        # A recorded gap that no longer reproduces is a line that will outlive
        # the problem and start excusing a future one.
        print("These recorded gaps no longer reproduce. Delete them from KNOWN_GAPS:")
        for key in stale:
            print(f"  - {key}")
        return 1

    if all_problems:
        print("The pipelines do not follow docs/pipeline-standard.md:")
        for problem in all_problems:
            print(f"  - {problem}")
        return 1

    if recorded:
        print(
            f"All {len(pipelines())} pipelines follow docs/pipeline-standard.md, "
            f"apart from the {len(recorded)} gap(s) recorded above."
        )
    else:
        print(f"All {len(pipelines())} pipelines follow docs/pipeline-standard.md.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
