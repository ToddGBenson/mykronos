"""The promotion gate is asserted here, and the two drift detectors are run (#59999).

`scripts/check_pipeline_gates.py` (B-055) and `scripts/check_applied_pipelines.py`
(D-081) were both written for the defect they report, and until this file
existed **nothing called either of them**. Not a workflow, not a hook, not a
Makefile -- the repository has none. Their existing tests
(`test_pipeline_gates_check.py`, `test_applied_pipelines_check.py`) exercise the
pure comparison helpers against inline fixtures and never read
`deploy/concourse/pipelines/thehub.yml`, so the gate could regress in the file
with both test modules green. It did, twice.

`check-gha-enabled.sh` sat uncalled through a 34-day outage. A detector nobody
runs is not a control, and writing a second one does not help; calling them is
the whole fix.

Three layers, deliberately, because they fail for different reasons:

* **The gate itself** -- read straight out of the committed file, no network.
  This is the layer that cannot be skipped, and it is the one that would have
  caught both regressions. It states the security property twice: once as the
  exact `passed:` edges, and once as "what must transitively precede the
  deepest gate job", so a rename or a re-plumbing of the middle of the chain
  does not quietly drop a lane.

**The deepest gate job is `oracle-gate`, and it is no longer a promotion gate**
(operator decision 2026-09-18, #59990/#59999/#60063). `deploy-prod` is deleted:
it last ran 2026-08-19 and production ships through TheHub's own
`scripts/deploy.sh` from `develop` under ADR 0072 Path A. This file was written
one day earlier around the opposite decision, and reversing it needed care,
because the easy way to un-assert a property is to delete the test that held it
and be left with a file that passes by checking less. So the transitive layer
is repointed at `insider` rather than removed, and a new assertion takes the
place of the old one: **no job in this pipeline deploys production.** That is
strictly the stronger claim. The old test said "these lanes must gate the
production deploy"; the new one says "there is no production deploy here to
gate", and if one ever comes back it fails until somebody rebuilds the gate
deliberately.

It was `insider` until #60653 deleted that job (operator option A,
2026-10-11); the transitive layer moved one edge up to `oracle-gate`, and
`RETIRED_JOBS` keeps `insider` from returning half-wired.

**`oracle-gate` no longer waits for the demo deploy** (TheHub#349, operator
decision 2026-10-15: decouple and report). It gates on the six analysers
directly, the same list `deploy-demo` gates on, so the set that must pass is
unchanged; `deploy-demo`, `dast-demo` and `api-inventory` must now NOT precede
it, and the two demo lanes must stay behind `deploy-demo`.

* **The cross-repo check** -- our copy against the repository that owns it,
  over `gh`.

* **The applied check** -- the running pipeline against our copy, over `fly`.

The last two need a network and are skipped without one, which is the same
fail-soft the scripts themselves choose: "no network here" is not drift. The
first layer is what makes that acceptable, because the regression this story is
about is a change to the *file*, and the file is readable everywhere.

Every layer asserts a floor before it asserts a conclusion. A discovery step
that finds no pipelines, or a job map with no jobs, is a failure and not a
clean run -- a check that inspects nothing passes everything, which is the
failure mode this whole file exists to rule out.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import find

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
THEHUB = REPO_ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml"

#: Every pipeline the applied-drift check knows about must exist on disk. Named
#: here rather than globbed, so deleting a pipeline file fails this instead of
#: silently shrinking what is checked.
PIPELINE_FILES = (
    "deploy/concourse/pipelines/mykronos.yml",
    "deploy/concourse/pipelines/thehub.yml",
    "deploy/concourse/pipelines/personal-soc.yml",
)

#: The six static security lanes. `deploy-demo` gates on exactly these, so
#: anything gated on `deploy-demo` requires all six transitively.
ANALYSERS = ("containers", "dependencies", "iac", "prompt-evals", "sast", "secrets")

#: The promotion chain, as `job -> {resource: passed}`, exactly as
#: `check_pipeline_gates.gates()` reports it (sorted, by resource).
#:
#: Exact equality rather than "contains", in both directions. A narrowing is
#: the regression #55167 fixed and #59100 reintroduced. A *widening* nobody
#: wrote down is how the chain becomes something no one can reason about, and
#: it is equally worth a failed test and a sentence of explanation here.
#: `unit` beside the analysers since 2026-10-21: the analysers scan every
#: commit rather than wait for `unit` (a red `unit` froze them on an old
#: commit's green), so the verdict and the demo deploy state the wait
#: themselves. PS-4 in scripts/check_pipeline_conformance.py fails if they stop.
REQUIRED_GATE: dict[str, dict[str, list[str]]] = {
    "deploy-demo": {"source": sorted((*ANALYSERS, "unit"))},
    # The six lanes directly, beside `deploy-demo` and not behind it
    # (TheHub#349, operator decision 2026-10-15: decouple and report). It was
    # `["deploy-demo"]` from #59999; the set of analysers that must pass is
    # unchanged, and the demo deploy is no longer a precondition of a verdict.
    "oracle-gate": {"source": sorted((*ANALYSERS, "unit"))},
    # TheHub #62487: behind `build`, in the commit's own image, checking a
    # loopback backend of its own. It read the demo, which is off since 11-18.
    "api-inventory": {"source": ["build"]},
    "dast-demo": {"source": ["deploy-demo"]},
    "functional-demo": {"source": ["deploy-demo"]},
}

#: The deepest job in the promotion chain. Named once, because three tests
#: below depend on which job that is and a rename should move all of them
#: together.
#:
#: `oracle-gate` since #60653. It was `insider`, which sat one edge below it
#: with `passed: [oracle-gate]`; `insider` is deleted (see RETIRED_JOBS), so
#: the deepest job is the one it used to hang off. The transitive set below
#: loses only `oracle-gate` itself -- a job cannot precede itself -- and
#: keeps every analyser and `deploy-demo`.
DEEPEST_GATE = "oracle-gate"

#: Jobs deleted from thehub.yml by operator decision, with nothing allowed to
#: gate on them afterwards. `insider` (#60653, option A, 2026-10-11): for a
#: one-user Hub it models a threat that does not exist -- the one insider is
#: the operator -- and #60571 found it blind: its GitHub call 403'd, was read
#: as "no pull request", and it reported green while assessing nothing.
RETIRED_JOBS = ("insider",)

#: A job whose success would mean "production now runs this commit". None
#: exists, and `test_no_job_here_deploys_production` is what keeps it that way.
#: Production ships through TheHub's own `scripts/deploy.sh` from `develop`
#: (ADR 0072 Path A), out of band, with nothing in this pipeline observing it.
RETIRED_DEPLOY_JOBS = ("deploy-prod",)

#: Must have passed before `oracle-gate` can run. Asserted against the
#: transitive closure of `passed:` edges rather than against one job's list, so
#: the property survives the chain being re-plumbed.
#:
#: `api-inventory` and `dast-demo` are deliberately NOT here. They were, while
#: `deploy-prod` existed and `insider` gated it. They still run, still upload
#: and still go red; what they no longer do is block a promotion, because
#: nothing here promotes. If delivery ever returns to Concourse, #55167's
#: reasoning (recorded above `oracle-gate` in the pipeline file) is the
#: specification for rebuilding the gate.
#:
#: `deploy-demo` left this set with TheHub#349: the gate reads findings by
#: commit and nothing from a deployed demo, and the edge through it is what
#: took the gate dark for seven days when a CRLF broke the demo deploy.
#:
#: `unit` and `build` are here because the analysers no longer wait on
#: `unit` themselves (2026-10-21). A verdict on a commit whose own tests
#: failed is the thing PS-4 exists to prevent.
MUST_PRECEDE_THE_DEEPEST_GATE = frozenset({*ANALYSERS, "unit", "build"})

#: Must NOT precede `oracle-gate` (TheHub#349). The demo lanes need a running
#: demo; the gate does not, and a gate stuck behind a lane it reads nothing
#: from cannot render a verdict, silently. Asserted on the transitive closure
#: so the coupling cannot come back by a longer route either.
MUST_NOT_PRECEDE_THE_DEEPEST_GATE = frozenset(
    {"deploy-demo", "dast-demo", "api-inventory", "functional-demo"}
)

#: Differences between our copy and TheHub's that are deliberate, with the
#: reason. Anything NOT in here fails the cross-repo check, which is the point:
#: a new divergence is unexplained until somebody explains it here.
#:
#: Each key is matched as a SUBSTRING of a report line, so an entry is broader
#: than the divergence it was written for: `insider` here silences any future
#: `insider` difference too. That is a real cost and it is accepted rather than
#: overlooked -- the alternative, pinning whole report lines, breaks on
#: cosmetic changes to the reporter and gets deleted the first time it does.
#: `TestTheCommittedGate` is what stops this being load-bearing: the contents
#: of every gated edge are pinned exactly, offline, against the file itself.
EXPLAINED_DIVERGENCE = {
    # Keyed on the report text, not a job name, so it covers exactly the
    # lanes this decision ungated and not every future difference in them.
    "ours=(none) theirs=['unit']": (
        "ours scans every commit; TheHub's read-only mirror still gates "
        "secrets, sast, dependencies, iac, prompt-evals, ai-models and qa on "
        "`unit`. DECIDED 2026-10-21 (CI audit, Todd): behind `unit`, its red "
        "run from 2026-10-19 left every develop commit unscanned while those "
        "lanes kept showing an old commit's green. The verdict still waits: "
        "`oracle-gate` and `deploy-demo` list `unit` themselves. The mirror "
        "follows on the next export after set-pipeline"
    ),
    "deploy-demo: get source passed: ours=['containers', 'dependencies', "
    "'iac', 'prompt-evals', 'sast', 'secrets', 'unit'] theirs=['containers', "
    "'dependencies', 'iac', 'prompt-evals', 'sast', 'secrets']": (
        "ours names `unit` beside the six analysers, which no longer wait on "
        "it (2026-10-21, same decision as the entry above); the mirror "
        "follows on the next export after set-pipeline"
    ),
    "api-inventory: get source passed: ours=['build'] theirs=['deploy-demo']": (
        "ours since TheHub #62487: the job checks a loopback backend of its own "
        "in the commit's image instead of the demo, which is off. TheHub's "
        "read-only mirror follows on the next export after set-pipeline"
    ),
    "functional-demo": (
        "ours only, added 2026-10-17: TheHub's tests/functional suite against "
        "the running demo, behind `deploy-demo` like `api-inventory`. TheHub's "
        "read-only mirror gains it on the next export after set-pipeline"
    ),
    "container-tiers": (
        "ours only, added for TheHub #61321: deploy.sh's integration and unit "
        "tiers in the commit's own image, gating nothing in this file (TheHub's "
        "risk gate reads it, config/release-gates.yml). TheHub's read-only "
        "mirror gains it on the next export after set-pipeline"
    ),
    "pr-gates": (
        "ours only, added for TheHub #61102: the deploy's pip-audit gate and "
        "pipeline-shape tests on open pull request heads, gating nothing in "
        "this file. TheHub's read-only mirror gains it on the next export "
        "after set-pipeline"
    ),
    "gate-smoke": (
        "ours only, added for TheHub #61613: pr-gates' gates task nightly on "
        "the branch head, gating nothing in this file. TheHub's read-only "
        "mirror gains it on the next export after set-pipeline"
    ),
    "functional-dast": (
        "retired by #468 and deliberately left retired by #491 -- its only "
        "image resource (`playwright`) went with it and nothing else in the "
        "file runs a browser"
    ),
    "set-pipeline": (
        "ours only. It is the job that applies these pipelines, so it exists "
        "in the applying repository and has nothing to correspond to in the "
        "repository being applied"
    ),
    "dast-prod": (
        "our copy is time-triggered and ungated where TheHub's is gated on "
        "`deploy-prod`. DECIDED 2026-09-18 by the operator (#60063): ours "
        "stays. The gated form is how production went 29 days with no DAST at "
        "all -- `dast-prod` last ran 2026-08-19 because `deploy-prod` last ran "
        "2026-08-19 -- and gating a live scanner on a lane we have now deleted "
        "would make that permanent. This entry is NOT interim any more; it "
        "stands until TheHub's copy changes to match"
    ),
    "dast-edge": (
        "ours only, added by TheHub #60708 (D-154): production scanned through "
        "Cloudflare at the public hostname, beside `dast-prod` at the origin. "
        "Time-triggered and ungated for `dast-prod`'s reason. TheHub's copy "
        "predates it; this stands until that copy gains the job or is retired"
    ),
    "deploy-prod": (
        "ours deleted it; TheHub's copy still has it. DECIDED 2026-09-18 by "
        "the operator (#59990/#59999/#60063): the job last ran 2026-08-19 and "
        "production ships through TheHub's own `scripts/deploy.sh` from "
        "`develop` under ADR 0072 Path A, so there is no promotion for a "
        "Concourse job to perform. TheHub's copy should follow, and until it "
        "does this is the difference"
    ),
    "image-refresh": (
        "ours only: the daily rebuild of TheHub's patched third-party images. "
        "It gates nothing and is gated by nothing -- it is clock-triggered, "
        "publishes only on a strictly better Trivy verdict, and deploys "
        "nothing (TheHub #62399). TheHub's "
        "read-only mirror gains it on the next export after set-pipeline"
    ),
    "oracle-gate": (
        "ours gates on the six static lanes directly; TheHub's read-only mirror "
        "still reads `passed: [deploy-demo]`. DECIDED 2026-10-15 by the "
        "operator (TheHub#349, decouple and report): the gate reads findings by "
        "commit and nothing from a deployed demo, and behind `deploy-demo` it "
        "went dark for seven days. The mirror is re-exported after "
        "set-pipeline, so it follows on the next export; until then this is "
        "the difference"
    ),
    "insider": (
        "ours deleted it (#60653, operator option A, 2026-10-11): a one-user "
        "Hub has no second human for insider risk to model, and #60571 found "
        "the job blind -- its GitHub call 403'd and read as 'no pull "
        "request'. TheHub's `concourse/pipelines/thehub.yml` is a read-only "
        "mirror re-exported after set-pipeline, so it drops the job on the "
        "next export; until then this is the difference"
    ),
}


def _load(name: str) -> Any:
    """Import a `scripts/` checker by path, the way its own tests do."""
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # Registered before executing: `@dataclass` resolves annotations through
    # `sys.modules[cls.__module__]`.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gates_check = _load("check_pipeline_gates")
applied_check = _load("check_applied_pipelines")


def committed_gates() -> dict[str, dict[str, list[str]]]:
    config = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
    found = gates_check.gates(config)
    # The floor. `gates()` returns `{}` for a file with no `jobs:`, and every
    # assertion below would then pass vacuously.
    assert len(found) >= 20, (
        f"only {len(found)} jobs read from {THEHUB.name}; expected the full pipeline"
    )
    return found


def closure(gate: dict[str, dict[str, list[str]]], job: str) -> set[str]:
    """Every job that must have passed before `job` can run."""
    seen: set[str] = set()
    stack = [job]
    while stack:
        current = stack.pop()
        for upstream in sorted({p for passed in gate.get(current, {}).values() for p in passed}):
            if upstream not in seen:
                seen.add(upstream)
                stack.append(upstream)
    return seen


class TestTheCommittedGate:
    """No network. This is the layer that catches the regression."""

    def test_the_pipeline_file_is_there_and_is_a_pipeline(self) -> None:
        for relative in PIPELINE_FILES:
            path = REPO_ROOT / relative
            assert path.is_file(), f"{relative} is missing"
            config = yaml.safe_load(path.read_text(encoding="utf-8"))
            assert config.get("jobs"), f"{relative} declares no jobs"

    def test_every_gated_job_exists(self) -> None:
        gate = committed_gates()
        for job in REQUIRED_GATE:
            assert job in gate, f"`{job}` is not a job in {THEHUB.name}"

    @pytest.mark.parametrize("job", sorted(REQUIRED_GATE))
    def test_the_promotion_edge_is_exactly_what_was_agreed(self, job: str) -> None:
        gate = committed_gates()
        assert gate[job] == REQUIRED_GATE[job], (
            f"`{job}`'s promotion gate is not what this repository agreed to.\n"
            f"  committed: {gate.get(job)}\n"
            f"  required : {REQUIRED_GATE[job]}\n"
            "Narrowing it lets a version reach production having failed a lane "
            "that was supposed to stop it (#55167, #59999). Widening it is "
            "fine, and belongs in REQUIRED_GATE with a reason."
        )

    def test_nothing_reaches_the_deepest_gate_without_these(self) -> None:
        gate = committed_gates()
        behind = closure(gate, DEEPEST_GATE)
        assert behind, f"`{DEEPEST_GATE}` has no upstream at all -- it is ungated"
        missing = sorted(MUST_PRECEDE_THE_DEEPEST_GATE - behind)
        assert not missing, (
            f"these can no longer stop `{DEEPEST_GATE}`: {missing}. "
            "A security scan that cannot stop anything is advisory decoration."
        )

    def test_the_gate_does_not_wait_on_a_demo_deploy(self) -> None:
        """TheHub#349: decouple. `oracle-gate` consumes findings by commit sha
        and nothing a deployed demo produces; behind `deploy-demo` it went
        dark for seven days on a CRLF in an acknowledgement file."""
        behind = closure(committed_gates(), DEEPEST_GATE)
        coupled = sorted(MUST_NOT_PRECEDE_THE_DEEPEST_GATE & behind)
        assert not coupled, (
            f"`{DEEPEST_GATE}` waits on {coupled} again. The gate reads no demo "
            "state, so a broken demo deploy would silence it for nothing "
            "(TheHub#349). If it has started reading DAST, make it say "
            "'not measured' when DAST is absent rather than wait."
        )

    def test_the_demo_lanes_stay_behind_the_demo_deploy(self) -> None:
        """The other half of #349: these genuinely need a running demo.
        `api-inventory` left them with TheHub #62487: it checks a backend of
        its own, in the commit's image, behind `build`."""
        gate = committed_gates()
        for job in ("dast-demo", "functional-demo"):
            assert "deploy-demo" in closure(gate, job), f"`{job}` no longer waits for demo"

    def test_the_gate_says_what_it_did_not_measure(self) -> None:
        """Absence is not a pass. The gate's script prints, in every build,
        that demo DAST and the API inventory are not inputs to its verdict."""
        config = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
        job = next(j for j in config["jobs"] if j["name"] == DEEPEST_GATE)
        task = find(job["plan"], "evaluate")
        script = task["config"]["run"]["args"][-1]
        assert "Not measured by this verdict" in script
        assert "dast" in script and "api-inventory" in script
        assert "their absence is not a pass" in script

    def test_no_job_here_deploys_production(self) -> None:
        """What replaces "these lanes gate the production deploy" (#59990).

        The gate was reversed twice on unwritten premises, and the reason it
        could be is that the premise -- whether this pipeline delivers
        production at all -- lived in nobody's test. It lives here now.

        Deleting `deploy-prod` is only half the decision; the other half is
        that it does not quietly come back. A restored deploy job with no
        `passed:` list is the shape #59999 reported: defined, reachable,
        ungated and dormant. If one returns, this fails, and rebuilding the
        gate becomes a deliberate act with #55167's reasoning to follow.
        """
        config = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
        jobs = [job["name"] for job in config.get("jobs") or []]
        # The floor. An empty or unparseable file would otherwise satisfy
        # every assertion below by containing nothing.
        assert len(jobs) >= 20, f"only {len(jobs)} jobs read from {THEHUB.name}"

        present = sorted(set(jobs) & set(RETIRED_DEPLOY_JOBS))
        assert not present, (
            f"{present} is back in {THEHUB.name}. It was retired by operator "
            "decision on 2026-09-18 (#59990/#59999/#60063) because production "
            "ships through TheHub's own `scripts/deploy.sh` from `develop`. If "
            "delivery has genuinely returned to Concourse, rebuild the "
            "promotion gate in REQUIRED_GATE and MUST_PRECEDE_THE_DEEPEST_GATE "
            "in the same change -- do not just delete this assertion."
        )

        # And nothing may gate on it either. A `passed: [deploy-prod]` left
        # behind by a half-applied deletion makes the job that carries it
        # permanently unreachable, which is what happened to `thehub.yml` on
        # 2026-09-17 and took three red tests to notice.
        dangling = sorted(
            {
                job
                for job, resources in committed_gates().items()
                for upstreams in resources.values()
                if set(upstreams) & set(RETIRED_DEPLOY_JOBS)
            }
        )
        assert not dangling, (
            f"{dangling} still gate on a retired deploy job, so they can never "
            "run. Concourse does not report this: the job simply waits."
        )

    @pytest.mark.parametrize("job", RETIRED_JOBS)
    def test_a_retired_lane_stays_retired(self, job: str) -> None:
        """#60653: `insider` is gone, and so is everything that pointed at it.

        A half-applied deletion is the failure worth a test: a `passed:` entry
        naming a deleted job makes the job carrying it wait forever, and a
        `groups:` entry naming one is rejected by `fly set-pipeline`.
        """
        config = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
        jobs = [j["name"] for j in config.get("jobs") or []]
        assert len(jobs) >= 20, f"only {len(jobs)} jobs read from {THEHUB.name}"
        assert job not in jobs, f"`{job}` is back in {THEHUB.name} (#60653)"

        grouped = sorted(
            group["name"] for group in config.get("groups") or [] if job in group.get("jobs", [])
        )
        assert not grouped, f"groups {grouped} still list the retired `{job}`"

        dangling = sorted(
            name
            for name, resources in committed_gates().items()
            for upstreams in resources.values()
            if job in upstreams
        )
        assert not dangling, f"{dangling} still gate on the retired `{job}`"


class TestTheCrossRepoCheckRuns:
    """Our copy against the repository that owns it, over `gh` (B-055)."""

    @pytest.mark.parametrize("pipeline,source", sorted(gates_check.SOURCES.items()))
    def test_it_agrees_except_where_we_have_explained_why(
        self, pipeline: str, source: dict[str, Any]
    ) -> None:
        if not shutil.which("gh"):
            pytest.skip("`gh` is not on PATH; the committed-gate layer still ran")
        raw = gates_check.fetch(
            str(source["repo"]), str(source["path"]), str(source["gate_ref"])
        )
        if raw is None:
            pytest.skip("GitHub is not reachable; 'no network here' is not drift")

        theirs = yaml.safe_load(raw)
        assert len(gates_check.gates(theirs)) >= 20, "read a pipeline with almost no jobs"

        ours = yaml.safe_load((REPO_ROOT / str(source["ours"])).read_text(encoding="utf-8"))
        report = gates_check.compare(ours, theirs)

        unexplained = [
            line
            for line in [*report.missing_here, *report.missing_there, *report.gate]
            if not any(job in line for job in EXPLAINED_DIVERGENCE)
        ]
        assert not unexplained, (
            f"{pipeline} disagrees with {source['repo']}@{source['gate_ref']} about what "
            f"gates promotion, and the difference is not written down:\n  "
            + "\n  ".join(unexplained)
            + "\nAdd it to EXPLAINED_DIVERGENCE with the reason, or fix the file."
        )

    def test_the_explanations_are_still_needed(self) -> None:
        """An allowlist nobody prunes becomes the hole it was meant to document."""
        assert EXPLAINED_DIVERGENCE, "the allowlist is empty; delete it rather than keep it"
        for job, reason in EXPLAINED_DIVERGENCE.items():
            assert reason.strip(), f"`{job}` is allowlisted with no reason given"


class TestTheAppliedCheckRuns:
    """The running pipeline against our copy, over `fly` (D-081)."""

    def test_every_pipeline_it_checks_is_a_file_we_have(self) -> None:
        assert applied_check.PIPELINES, "the applied check knows about no pipelines"
        assert set(applied_check.PIPELINES.values()) == set(PIPELINE_FILES), (
            "the applied check and this test disagree about which pipelines exist"
        )
        for relative in applied_check.PIPELINES.values():
            assert (REPO_ROOT / relative).is_file(), f"{relative} is missing"

    def test_the_applied_gate_is_the_one_on_the_default_branch(self) -> None:
        """D-081's actual question: did somebody apply from a different checkout?

        Compared against `origin/main` rather than the working tree, and that
        distinction is the whole design of this test. A branch that changes the
        gate -- this one did -- differs from the server by construction until
        it merges and `set-pipeline` runs. Asserting the working tree here
        would make every such branch red for doing its job, and a check that is
        red for the expected case is one nobody reads.

        What it still catches is exactly what D-081 was written for: a hand
        edit to a live pipeline, or an apply from a stale checkout, both of
        which show up as the server disagreeing with the branch it was applied
        from (L0004). The *contents* of the gate are pinned offline against the
        working tree in `TestTheCommittedGate`, so the pair closes the loop:
        `main` must carry the right gate, and the server must be running
        `main`.
        """
        fly = applied_check.FLY
        if not (shutil.which(fly) or Path(fly).exists()):
            pytest.skip("`fly` is not available; the committed-gate layer still ran")

        merged = subprocess.run(
            ["git", "show", "origin/main:deploy/concourse/pipelines/thehub.yml"],
            capture_output=True, text=True, cwd=REPO_ROOT, check=False,
        )
        if merged.returncode != 0:
            pytest.skip("`origin/main` is not fetched here; nothing to compare the server to")

        live = applied_check.fetch("thehub")
        if live is None:
            pytest.skip("Concourse is not reachable; 'not running here' is not drift")

        applied = gates_check.gates(live)
        on_main = gates_check.gates(yaml.safe_load(merged.stdout))
        assert len(applied) >= 20, "read an applied pipeline with almost no jobs"
        assert len(on_main) >= 20, "read a pipeline from origin/main with almost no jobs"

        for job in sorted(set(applied) & set(on_main)):
            assert applied[job] == on_main[job], (
                f"the applied `{job}` is not what `origin/main` says it is.\n"
                f"  applied    : {applied[job]}\n"
                f"  origin/main: {on_main[job]}\n"
                "Re-apply from a checkout at that commit, or find out who applied "
                "from where -- the deployment checkout is not necessarily this one "
                "(L0004)."
            )


class TestTheDetectorsAreActuallyInvokable:
    """They were unrunnable for weeks behind a hardcoded path into another project (#368)."""

    @pytest.mark.parametrize("script", ["check_pipeline_gates.py", "check_applied_pipelines.py"])
    def test_it_runs_and_reports_rather_than_crashing(self, script: str) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / script), "--quiet"],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
            cwd=REPO_ROOT,
        )
        assert result.returncode in (0, 1), (
            f"{script} exited {result.returncode} rather than reporting.\n"
            "A drift check that crashes reports no drift, which is "
            f"indistinguishable from finding none.\n{result.stderr[-2000:]}"
        )


class TestFetchReadsLargeFiles:
    """2026-10-01: TheHub's `develop` pipeline crossed 1 MB. The contents API's
    JSON envelope carries no content above that size, the old fetch decoded an
    empty string, and the cross-repo check crashed on `None.get`. Offline:
    these pin the request shape, not GitHub."""

    def test_it_asks_for_the_raw_file(self, monkeypatch) -> None:
        seen: list[list[str]] = []

        def run(args, **kwargs):
            seen.append(args)
            assert kwargs.get("encoding") == "utf-8"
            return subprocess.CompletedProcess(args, 0, stdout="jobs: []", stderr="")

        monkeypatch.setattr(gates_check.subprocess, "run", run)

        assert gates_check.fetch("o/r", "p.yml", "develop") == "jobs: []"
        assert "Accept: application/vnd.github.raw" in seen[0]

    def test_an_empty_answer_is_unreadable_not_an_empty_pipeline(self, monkeypatch) -> None:
        monkeypatch.setattr(
            gates_check.subprocess,
            "run",
            lambda args, **kw: subprocess.CompletedProcess(args, 0, stdout="", stderr=""),
        )

        assert gates_check.fetch("o/r", "p.yml", "develop") is None



MYKRONOS = REPO_ROOT / "deploy" / "concourse" / "pipelines" / "mykronos.yml"


def _mykronos_passed(job_name: str) -> dict[str, list[str]]:
    document = yaml.safe_load(MYKRONOS.read_text(encoding="utf-8"))
    job = next(j for j in document["jobs"] if j["name"] == job_name)
    return {
        step["get"]: step.get("passed", [])
        for step in job["plan"]
        if isinstance(step, dict) and "get" in step
    }


def test_pin_check_waits_for_set_pipeline_and_oracle_gate_does_not_read_build() -> None:
    """TheHub #61608: pin-check ran 47 s before set-pipeline applied the vars.

    Pins both orders. `oracle-gate` takes no direct edge on `build` (the image
    reaches it only through `containers`, whose findings the score needs).
    """
    pin = _mykronos_passed("pin-check")
    assert pin.get("pipelines") == ["set-pipeline"]
    assert pin.get("source") == ["set-pipeline"], "the source-side edge closes the race"
    assert "source" in _mykronos_passed("set-pipeline"), "set-pipeline must get source"
    document = yaml.safe_load(MYKRONOS.read_text(encoding="utf-8"))
    job = next(j for j in document["jobs"] if j["name"] == "set-pipeline")
    applied = next(step for step in job["plan"] if "set_pipeline" in step)
    assert applied["file"].startswith("source/"), "apply the file of the commit pin-check judges"
    assert all(v.startswith("source/") for v in applied["var_files"])
    gate = _mykronos_passed("oracle-gate")["source"]
    assert "build" not in gate
    assert "containers" in gate

def test_gate_smoke_runs_the_pr_gates_task_nightly_on_a_clock() -> None:
    """TheHub #61613: the gate is exercised nightly, not only by real pull requests."""
    document = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
    jobs = {j["name"]: j for j in document["jobs"]}
    smoke = jobs["gate-smoke"]

    clock = next(
        s for s in smoke["plan"] if isinstance(s, dict) and s.get("get") == "nightly-gate-smoke"
    )
    assert clock["trigger"] is True
    resource = next(r for r in document["resources"] if r["name"] == "nightly-gate-smoke")
    assert resource["type"] == "time"
    assert resource["source"]["location"] == "((scan-timezone))"
    assert resource["source"]["start"] == "3:00 AM"

    def gates(job: dict) -> dict:
        return find(job["plan"], "gates")

    assert gates(smoke) == gates(jobs["pr-gates"]), "the smoke must run the SAME gates task"
    reporters = [s for s in smoke["on_failure"]["do"] if s.get("task") == "report-to-hub"]
    assert reporters, "a red smoke must reach the Hub through the shared reporter"
    verdict = next(s for s in smoke["on_failure"]["do"] if s.get("task") == "smoke-verdict")
    script = verdict["config"]["run"]["args"][-1]
    assert "GATE SMOKE" in script


def _verdict_report(
    log_lines: list[str], exit_code: str | None, infra: str | None = None,
) -> str:
    """Run the real smoke-verdict script and return what hub_report would send.
    `infra` is the reason linux_absent or linux-verdict left, if any, written
    byte for byte (a writer ends it with a newline)."""
    import shutil
    import subprocess
    import tempfile

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is needed to run the verdict script")
    document = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
    smoke = next(j for j in document["jobs"] if j["name"] == "gate-smoke")
    verdict = next(s for s in smoke["on_failure"]["do"] if s.get("task") == "smoke-verdict")
    with tempfile.TemporaryDirectory() as work:
        hub_log = Path(work) / "hub_log"
        hub_log.mkdir()
        (hub_log / "output.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        if exit_code is not None:
            (hub_log / "exit_code").write_text(exit_code + "\n", encoding="utf-8")
        if infra is not None:
            (Path(work) / "infra").mkdir()
            (Path(work) / "infra" / "reason").write_bytes(infra.encode("utf-8"))
        script = Path(work) / "step.sh"
        body = verdict["config"]["run"]["args"][-1]
        script.write_text(body + "\n", encoding="utf-8", newline="\n")
        subprocess.run([bash, "step.sh"], cwd=work, check=True, capture_output=True)
        text = (hub_log / "output.log").read_text(encoding="utf-8")
    # hub_report: `tail -n 60 hub_log/output.log`
    return "\n".join(text.splitlines()[-60:])


def test_the_gate_smoke_verdict_survives_hub_reports_sixty_line_tail() -> None:
    noise = [f"gates output line {n}" for n in range(200)]
    gate = _verdict_report(noise + ["Traceback (most recent call last):"], "1")
    assert "GATE SMOKE" in gate and "THE GATE ITSELF FAILED" in gate
    assert gate.splitlines()[-1].startswith("GATE SMOKE")

    finding = _verdict_report(noise + ["::error::pip-audit: a vulnerable dependency"], "1")
    assert "a real finding on the branch head" in finding.splitlines()[-1]
    assert "heuristic:" in finding.splitlines()[-1]

    crashed = _verdict_report(noise, "127")
    assert "THE GATE ITSELF FAILED" in crashed.splitlines()[-1]


_ABSENT = ("INFRASTRUCTURE, NOT A VERDICT: no linux worker finished gates within its "
           "wrapping timeout (the remote host was off, asleep or unreachable, or the "
           "step was interrupted), so nothing was judged.")


@pytest.mark.parametrize(("log", "exit_code"), [
    ([f"gates output line {n}" for n in range(200)], None),  # cut off mid-run (#62588)
    ([], None),  # no linux worker took it: no output at all
    (["::error::pip-audit: a vulnerable dependency"], "1"),  # a verdict linux-verdict refused
])
def test_an_unjudged_gate_smoke_says_no_verdict_not_a_finding(
    log: list[str], exit_code: str | None,
) -> None:
    """TheHub #62719 (review of mykronos #1251, C): with `infra/reason` the
    Hub row is `errored` (hub_report), so its last line must not say "a real
    finding on the branch head", nor blame the gate. It says nothing was
    judged, and why."""
    document = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
    smoke = next(j for j in document["jobs"] if j["name"] == "gate-smoke")
    verdict = next(s for s in smoke["on_failure"]["do"] if s.get("task") == "smoke-verdict")
    # An input Concourse does not mount is never read, whatever the script says.
    assert {"name": "infra", "optional": True} in verdict["config"]["inputs"]

    last = _verdict_report(log, exit_code, infra=_ABSENT + "\n").splitlines()[-1]
    assert last.startswith("GATE SMOKE: NO VERDICT. INFRASTRUCTURE, NOT A VERDICT:"), last
    assert "real finding" not in last and "THE GATE ITSELF FAILED" not in last, last
    # Review of mykronos #1256, N2: the reason proves only that nothing was
    # judged. A gates step cut off at its cap every night IS gate breakage,
    # and a result linux-verdict refused is not cured by a re-run.
    assert "Nothing was judged" in last, last
    assert "neither" not in last and "re-run" not in last, last


@pytest.mark.parametrize(("infra", "no_verdict"), [
    (None, False),  # no marker at all
    ("", False),  # an empty file: hub_report's `-s` is false, the row stays failed
    ("\n", True),  # a marker with no text: `-s` is true, the row is errored
    (" \t\n", True),
    (_ABSENT + "\n", True),
])
def test_smoke_verdict_and_hub_report_read_infra_reason_alike(
    infra: str | None, no_verdict: bool,
) -> None:
    """Review of mykronos #1256, N3: hub_report downgrades the row to
    `errored` when `infra/reason` is non-empty (`[ -s ... ]`), whatever its
    text. smoke-verdict says NO VERDICT on exactly the same test, so a row
    is never `errored` with a finding-or-gate last line, nor `failed` with
    NO VERDICT."""
    document = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
    smoke = next(j for j in document["jobs"] if j["name"] == "gate-smoke")
    report = smoke["on_failure"]["do"][-1]
    assert report["params"]["STATUS"] == "failed"
    assert '[ "$STATUS" = "failed" ] && [ -s infra/reason ]' in report["config"]["run"]["args"][-1]

    last = _verdict_report(["::error::pip-audit: a vulnerable dependency"], "1",
                           infra=infra).splitlines()[-1]
    assert last.startswith("GATE SMOKE: NO VERDICT.") is no_verdict, last
    if not no_verdict:
        assert "a real finding on the branch head" in last, last


def test_gate_smoke_reports_its_stage_on_all_four_terminal_states() -> None:
    """TheHub's shape rule (#61639): every stage a job reports reaches
    success, failed, errored and aborted, with the stage name the other jobs
    use. `gate-smoke` first shipped with failure and error only."""
    document = yaml.safe_load(THEHUB.read_text(encoding="utf-8"))
    smoke = next(j for j in document["jobs"] if j["name"] == "gate-smoke")

    def pairs(node, out):
        if isinstance(node, dict):
            if isinstance(node.get("STATUS"), str) and isinstance(node.get("STAGE"), str):
                out.append((node["STAGE"], node["STATUS"]))
            for v in node.values():
                pairs(v, out)
        elif isinstance(node, list):
            for v in node:
                pairs(v, out)
        return out

    seen: dict[str, set[str]] = {}
    for stage, status in pairs(smoke, []):
        seen.setdefault(stage, set()).add(status)
    assert seen == {"pr_gates": {"success", "failed", "errored", "aborted"}}
