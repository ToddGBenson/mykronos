"""`pr-gates` answers a burst of pushes within 20 minutes at p90 (TheHub #62730).

One build in flight (`serial_groups: [linux-pr]`), one head per build and a
ten-minute clock left the fifth head of the 2026-11-30 16:05Z burst (#813,
#835, #836, #839, #820) waiting 39 minutes in the replay below. The operator's
decision of 2026-12-06 set the bar: push-to-verdict p90 at or under 20 minutes,
proved by replaying real push arrivals through a pure discrete-event function
(`tests/pr_gates_replay.py`) at the pipeline's own settings, with measured
build times.

The settings are READ from thehub.yml: the clock's interval and the job's
`max_in_flight` (1 under a serial group). A change that slows either fails here
with the replayed minutes in the message.

The arrivals (`tests/data/concourse/pr_gates_arrivals.json`, sha and pull
request number only) are TheHub's same-repository pull request heads to
develop: each head's push time from GitHub's repository activity feed, or its
pull request's opening when that came later. Two sets of 50: the last 50 before
this change (2026-12-02 to 2026-12-09, a quiet week), and the 50 up to
2026-12-02 20:51Z that #1253 measured, which hold the burst above.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.pipeline_steps import job_plan
from tests.pr_gates_replay import Arrival, Replay, percentile, replay

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "deploy" / "concourse" / "pipelines" / "thehub.yml"
ARRIVALS = Path(__file__).resolve().parent / "data" / "concourse" / "pr_gates_arrivals.json"

TARGET_P90_MINUTES = 20.0

# Measured after #1285 (the API inventory check on the pull request): a build
# that judges a head takes about 10 minutes (#3872 9.8, #3875 10.8), and a
# build with nothing to judge 1.8 minutes at p50 (228 builds, #1253). So the
# fixed part of a build is 1.8 and a head adds 8.2. Re-read 2026-12-09 over
# builds #3963-#4262: those over 4 minutes p50 5.4, p90 8.7; the rest p50
# 1.1. 10 and 1.8 are the slower, so the bound is the safer for them.
EMPTY_BUILD = 1.8
JUDGED_BUILD = 10.0
PER_HEAD = JUDGED_BUILD - EMPTY_BUILD

# The pick hands one head to the gates per build (`pr_gates_pick`).
HEADS_PER_BUILD = 1

# The 2026-11-30 burst: five heads pushed between 16:05Z and 16:21Z.
BURST_OF_FIVE = ("0fadaf01", "9be7de3e", "60595a41", "b0e06ff9", "a594b3d9")


def _minutes(duration: str) -> float:
    """A Go duration as Concourse's time resource takes it: `10m`, `2m30s`."""
    parts = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", duration)
    assert parts and duration, f"not a duration this test reads: {duration!r}"
    h, m, s = (int(p or 0) for p in parts.groups())
    return h * 60 + m + s / 60


def _job() -> dict[str, Any]:
    doc = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return next(j for j in doc["jobs"] if j["name"] == "pr-gates")


def _pipeline_settings() -> tuple[float, int]:
    """(tick minutes, builds in flight), as thehub.yml sets them."""
    doc = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    job = next(j for j in doc["jobs"] if j["name"] == "pr-gates")
    trigger = next(s for s in job_plan(job) if s.get("trigger"))
    clock = next(r for r in doc["resources"] if r["name"] == trigger["get"])
    assert clock["type"] == "time"
    tick = _minutes(clock["source"]["interval"])
    # Concourse: a serial group, or `serial`, forces one build in flight.
    if job.get("serial_groups") or job.get("serial"):
        lanes = 1
    else:
        lanes = int(job.get("max_in_flight", 0))
        assert lanes >= 1, "pr-gates with no bound on builds in flight"
    return tick, lanes


def _arrivals(key: str) -> list[Arrival]:
    rows = json.loads(ARRIVALS.read_text(encoding="utf-8"))[key]
    return [
        Arrival(
            datetime.fromisoformat(r["pushed_at"].replace("Z", "+00:00")).timestamp() / 60,
            r["pr"],
            r["sha"],
        )
        for r in rows
    ]


def _replay(key: str, *, tick: float, lanes: int, heads: int = HEADS_PER_BUILD,
            phase: float = 0.0) -> Replay:
    return replay(_arrivals(key), tick=tick, lanes=lanes, heads_per_build=heads,
                  overhead=EMPTY_BUILD, per_head=PER_HEAD, phase=phase)


def _report(result: Replay) -> str:
    waits = list(result.waits.values())
    return (f"n={len(waits)} p50={percentile(waits, 50):.1f} p90={percentile(waits, 90):.1f} "
            f"max={max(waits):.1f} min, {sum(w > TARGET_P90_MINUTES for w in waits)} over "
            f"{TARGET_P90_MINUTES:g}")


# -- the fixture ------------------------------------------------------------


def test_the_fixture_is_fifty_real_arrivals_with_sha_and_number_only() -> None:
    doc = json.loads(ARRIVALS.read_text(encoding="utf-8"))
    for key in ("last_50", "burst_window"):
        rows = doc[key]
        assert len(rows) == 50
        for row in rows:
            assert set(row) == {"pushed_at", "pr", "sha"}
            assert re.fullmatch(r"[0-9a-f]{40}", row["sha"])
            assert isinstance(row["pr"], int) and row["pr"] > 0
        assert [r["pushed_at"] for r in rows] == sorted(r["pushed_at"] for r in rows)


# -- the replay against hand-computed cases ----------------------------------


def _one(minute: float, pr: int, sha: str) -> Arrival:
    return Arrival(minute, pr, sha)


def test_one_push_waits_for_the_next_tick_then_one_judgement() -> None:
    r = replay([_one(1.0, 1, "a")], tick=2.5, lanes=1, heads_per_build=1,
               overhead=1.8, per_head=8.2)
    assert r.waits == {"a": pytest.approx(11.5)}  # tick 2.5, verdict 12.5


def test_two_lanes_take_two_heads_on_successive_ticks() -> None:
    r = replay([_one(0.5, 1, "a"), _one(0.5, 2, "b")], tick=2.5, lanes=2,
               heads_per_build=1, overhead=1.8, per_head=8.2)
    # a: tick 2.5 -> 12.5; b: tick 5.0 on the second lane -> 15.0.
    assert r.waits == {"a": pytest.approx(12.0), "b": pytest.approx(14.5)}


def test_one_lane_makes_the_second_head_wait_a_whole_build() -> None:
    r = replay([_one(0.5, 1, "a"), _one(0.5, 2, "b")], tick=2.5, lanes=1,
               heads_per_build=1, overhead=1.8, per_head=8.2)
    # The ticks at 5, 7.5 and 10 make ONE pending build; it starts at 12.5.
    assert r.waits == {"a": pytest.approx(12.0), "b": pytest.approx(22.0)}


def test_two_heads_in_one_build_are_judged_one_after_the_other() -> None:
    r = replay([_one(0.5, 1, "a"), _one(0.5, 2, "b")], tick=2.5, lanes=1,
               heads_per_build=2, overhead=1.8, per_head=8.2)
    assert r.waits == {"a": pytest.approx(12.0), "b": pytest.approx(20.2)}


def test_an_empty_build_holds_its_lane() -> None:
    # The tick at 2.5 finds nothing (the push is at 2.6) and holds the lane to
    # 5.5; the tick at 5.0 waits for it, and its build ends at 5.5 + 3 + 5.
    r = replay([_one(2.6, 1, "a")], tick=2.5, lanes=1, heads_per_build=1,
               overhead=3.0, per_head=5.0)
    assert r.waits == {"a": pytest.approx(10.9)}


def test_a_head_replaced_before_any_build_took_it_gets_no_verdict() -> None:
    r = replay([_one(0.5, 1, "old"), _one(1.0, 1, "new")], tick=2.5, lanes=1,
               heads_per_build=1, overhead=1.8, per_head=8.2)
    assert r.waits == {"new": pytest.approx(11.5)}
    assert r.superseded == ("old",)


def test_no_head_is_taken_by_two_builds() -> None:
    burst = [_one(0.1, n, f"h{n}") for n in range(7)]
    r = replay(burst, tick=2.5, lanes=2, heads_per_build=2, overhead=1.8, per_head=8.2)
    assert sorted(r.waits) == sorted(a.sha for a in burst)


def test_the_percentile_is_nearest_rank() -> None:
    values = [float(v) for v in range(1, 11)]
    assert percentile(values, 90) == 9.0
    assert percentile(values, 50) == 5.0
    assert percentile([7.0], 90) == 7.0
    with pytest.raises(ValueError):
        percentile([], 90)


# -- the pipeline, replayed --------------------------------------------------


@pytest.mark.parametrize("key", ["last_50", "burst_window"])
def test_push_to_verdict_p90_is_at_most_20_minutes_at_the_pipelines_settings(key: str) -> None:
    """The AC (operator decision 2026-12-06), at every phase of the clock
    against the arrivals, in steps of half a minute."""
    tick, lanes = _pipeline_settings()
    worst = max(
        (_replay(key, tick=tick, lanes=lanes, phase=p / 2) for p in range(int(tick * 2) or 1)),
        key=lambda r: percentile(r.waits.values(), 90),
    )
    p90 = percentile(worst.waits.values(), 90)
    assert p90 <= TARGET_P90_MINUTES, (
        f"{key}, tick {tick:g} min, {lanes} build(s) in flight, {HEADS_PER_BUILD} head per "
        f"build: {_report(worst)}"
    )


def test_the_2026_11_30_burst_of_five_is_judged_within_20_minutes() -> None:
    """The burst the AC is about: its p90, nearest rank, is its slowest head."""
    tick, lanes = _pipeline_settings()
    r = _replay("burst_window", tick=tick, lanes=lanes)
    burst = {s[:8]: w for s, w in r.waits.items() if s[:8] in BURST_OF_FIVE}
    assert sorted(burst) == sorted(BURST_OF_FIVE)
    assert percentile(burst.values(), 90) <= TARGET_P90_MINUTES, burst


def test_one_head_per_build_is_the_faster_of_one_and_two_here() -> None:
    """Why each build still judges ONE head: at about 8 minutes a head against
    1.8 of fixed cost, a second head in the same build waits a whole
    judgement while the other lane may be idle. Two builds of one head beat
    two of two on the burst window."""
    one = _replay("burst_window", tick=2.5, lanes=2, heads=1)
    two = _replay("burst_window", tick=2.5, lanes=2, heads=2)
    assert percentile(one.waits.values(), 90) < percentile(two.waits.values(), 90), (
        f"one: {_report(one)}; two: {_report(two)}"
    )


def test_the_clock_ticks_at_most_every_two_and_a_half_minutes() -> None:
    tick, _ = _pipeline_settings()
    assert tick <= 2.5


def test_two_builds_run_at_once_and_no_more() -> None:
    """Two lanes, as the operator's scope says. More would put a third
    pull request's `gates` on the remote workers' 5g beside a suite."""
    job = _job()
    assert not job.get("serial_groups") and not job.get("serial")
    assert job["max_in_flight"] == 2
