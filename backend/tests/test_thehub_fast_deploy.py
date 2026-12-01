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
    assert not shared, f"build and unit share serial group(s) {sorted(shared)}, so build waits for unit's whole run"
