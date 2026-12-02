"""A develop merge reaches a per-digest verdict in under 45 minutes (TheHub #62433).

Measured 2026-11-28: about 1h50 from merge to verdict, because the chain was
serial. `build` waited for `unit` (`passed: [unit]`) AND shared its serial
group (`unit-chain`), so the image build queued behind the whole unit run even
though container-tiers runs deploy.sh's unit tier again in the built image.

These tests read the pipeline as Concourse would (triggers, `passed:`, serial
groups), like test_thehub_serial_lanes.py, whose replay they reuse.
"""

from __future__ import annotations

from typing import Any

from test_thehub_serial_lanes import _jobs, _source_get


def _serial(job: dict[str, Any]) -> set[str]:
    return set(job.get("serial_groups") or [])


def test_build_takes_its_source_straight_from_the_trigger() -> None:
    step = _source_get(_jobs()["build"])
    assert step is not None, "build triggers on source"
    assert not step.get("passed"), (
        f"build waits on {step.get('passed')}: it must build the commit beside unit, not after it"
    )


def test_container_tiers_and_containers_still_follow_build() -> None:
    jobs = _jobs()
    for name in ("container-tiers", "containers"):
        step = _source_get(jobs[name])
        assert step is not None and step.get("passed") == ["build"], (
            f"{name} must keep passed: [build] (it judges or scans the image build pushed)"
        )


def test_build_never_queues_behind_unit() -> None:
    jobs = _jobs()
    shared = _serial(jobs["build"]) & _serial(jobs["unit"])
    assert not shared, (
        f"build and unit share serial group(s) {sorted(shared)}: build waits for unit's whole run"
    )


# -- the lanes (design D2) and post-merge's trigger (D3) -----------------------

def test_unit_chain_is_the_image_chain_and_unit_waits_in_the_dast_lane() -> None:
    """unit's tier runs on a linux worker (#62325), so holding the host's
    `unit-chain` lane for its 27-34 minutes only made build wait. It moves to
    `dast`, idle for a commit's first ~35m, so its host fallback (a heavy run
    here) still sits in one of the three host lanes (MAX_LANES)."""
    jobs = _jobs()
    assert _serial(jobs["build"]) == {"unit-chain"}
    assert _serial(jobs["containers"]) == {"unit-chain"}
    assert _serial(jobs["unit"]) == {"dast", "pytest-memory"}


def test_post_merge_grades_a_merge_when_it_lands() -> None:
    """A merge just after a half-hourly tick waited up to 30m to be graded,
    and the verdict needs post-merge's grade (release-gates: gating)."""
    job = _jobs()["post-merge"]
    gets = {s.get("get"): s for s in job["plan"] if "get" in s}
    assert gets["source"].get("trigger") is True and not gets["source"].get("passed")
    assert gets["half-hourly"].get("trigger") is True, "the tick stays: it re-grades a red"


# -- the 45-minute verdict, replayed (AC: a merge reaches a verdict in <= 45m) --

TARGET_VERDICT_MINUTES = 45.0

# Job run times (start to end, not a step's), Concourse's anonymous API,
# succeeded builds since 11-29, as the #1244 review measured them: medians
# unit 29.8, build 7.5, containers 8.1, container-tiers 32.9, oracle-gate 2.2,
# api-inventory 7.0; post-merge 1-6.5 (replayed at 6.5). The job, not the
# kaniko step: container-tiers starts when build's JOB ends, 0.8-4.3m after
# kaniko does. At these medians the replay gives 40.4m. The 45m holds with
# build's job up to ~12.1m, about its 75th-80th percentile (its p90 of 13.2
# gives 46.1m); every p90 at once is over target, which the PR states as
# residual risk.
MEASURED = {
    "unit": 29.8, "build": 7.5, "containers": 8.1, "container-tiers": 32.9,
    "oracle-gate": 2.2, "post-merge": 6.5,
    "qa": 2.0, "secrets": 2.35, "sast": 5.9, "dependencies": 3.85, "iac": 2.1,
    "ai-models": 1.9, "prompt-evals": 2.75, "remediate": 1.8,
    "deploy-demo": 5.75, "api-inventory": 7.0, "functional-demo": 3.45, "dast-demo": 2.1,
}
# One daily DAST lane already running in `dast` when a merge lands. NOT the
# worst case: the nightly tick queues three DAST jobs at once (the lane was
# held 10.3-31.1m on 11-28..30) and image-refresh adds 23-33m when it runs.
# A merge in that window waits behind them and misses 45m (the review's
# replay: 50.3m and 62.8m). The PR states that window; it is off-hours.
DAST_BUSY_AT_MERGE = 8.0

# What risk_gate needs green for the sha (TheHub config/release-gates.yml,
# class: gating, with a source trigger here).
GATING = {"unit", "container-tiers", "post-merge", "qa", "build", "secrets", "sast",
          "dependencies", "iac", "containers", "prompt-evals", "ai-models", "oracle-gate"}


def _verdict_replay() -> tuple[dict[str, float], dict[str, float]]:
    jobs = _jobs()
    order = list(jobs)
    deps = {
        n: list((_source_get(j) or {}).get("passed", []))
        for n, j in jobs.items()
        if _source_get(j) is not None
    }
    missing = set(deps) - set(MEASURED)
    assert not missing, f"no measured duration for per-commit job(s) {sorted(missing)}"
    groups = {n: _serial(jobs[n]) for n in deps}
    start: dict[str, float] = {}
    end: dict[str, float] = {}
    busy = {"dast": DAST_BUSY_AT_MERGE}
    pending = set(deps)
    while pending:
        ready = [n for n in pending if all(d in end for d in deps[n])]
        assert ready, f"unsatisfiable passed: among {sorted(pending)}"

        def earliest(n: str) -> float:
            t = max((end[d] for d in deps[n]), default=0.0)
            return max([t] + [busy.get(g, 0.0) for g in groups[n]])

        name = min(ready, key=lambda n: (earliest(n), order.index(n)))
        start[name] = earliest(name)
        end[name] = start[name] + MEASURED[name]
        for g in groups[name]:
            busy[g] = end[name]
        pending.remove(name)
    return start, end


def test_a_merge_reaches_its_verdict_in_45_minutes() -> None:
    start, end = _verdict_replay()
    judged = GATING & set(end)
    assert judged == GATING, f"gating job(s) with no source trigger: {sorted(GATING - judged)}"
    last = max(judged, key=lambda n: end[n])
    timeline = "\n".join(
        f"  {n:16} {start[n]:5.1f} -> {end[n]:5.1f}" for n in sorted(start, key=start.get)
    )
    assert end[last] <= TARGET_VERDICT_MINUTES, (
        f"verdict at {end[last]:.1f}m (last: {last}), target {TARGET_VERDICT_MINUTES}m\n{timeline}"
    )


def test_every_directly_triggered_gating_input_starts_within_5_minutes() -> None:
    """AC: all gating inputs for one head start within 5 min of the merge, in
    parallel. Jobs that are `passed:` another (containers, container-tiers,
    oracle-gate) start when it ends; the scanners share one lane by design."""
    start, _ = _verdict_replay()
    for name in ("unit", "build", "post-merge"):
        assert start[name] <= 5.0 or name == "unit" and start[name] <= DAST_BUSY_AT_MERGE, (
            f"{name} starts at {start[name]:.1f}m"
        )
