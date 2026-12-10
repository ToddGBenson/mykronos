"""A pure discrete-event replay of TheHub's `pr-gates` (TheHub #62730).

Push arrivals go in; push-to-verdict minutes come out. No clock, no I/O and
no randomness: the same arrivals and settings give the same answer, so a test
can hold the pipeline's tick and lane count to a measured bound.

What it models, from `thehub.yml`:

* A clock ticks every `tick` minutes, on multiples of `tick` from `phase`.
  Each tick makes a build pending; Concourse keeps at most one pending build
  per job, and starts it as soon as fewer than `lanes` builds are in flight
  (`max_in_flight`, or 1 under a serial group).
* A build takes the oldest open heads nobody has taken, at most
  `heads_per_build`, at the moment it starts. Each head is claimed, so no two
  builds take one head (the claim in MyKronos, `ci_check_run`).
* It judges them one after another: `overhead` minutes for the build's fixed
  steps, then `per_head` minutes per head, and each head's verdict lands when
  its own judgement ends. A build with no head is `overhead` minutes long and
  still holds its lane.
* A push to a pull request replaces its head. A head replaced before any build
  took it never gets a verdict and is not counted (it is in `superseded`).
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Arrival:
    """A head becoming judgeable: its push, or its pull request's opening."""

    minute: float
    pr: int
    sha: str


@dataclass(frozen=True)
class Replay:
    #: sha -> minutes from its arrival to its verdict
    waits: dict[str, float]
    #: heads a newer push replaced before any build took them
    superseded: tuple[str, ...]


def percentile(values: Iterable[float], q: float) -> float:
    """The nearest-rank percentile: the smallest value with q% at or below it."""
    ordered = sorted(values)
    if not ordered:
        raise ValueError("no values")
    if not 0 < q <= 100:
        raise ValueError(f"q is {q}; it must be in (0, 100]")
    return ordered[math.ceil(q / 100 * len(ordered)) - 1]


def replay(
    arrivals: Iterable[Arrival],
    *,
    tick: float,
    lanes: int,
    heads_per_build: int,
    overhead: float,
    per_head: float,
    phase: float = 0.0,
) -> Replay:
    if tick <= 0 or lanes < 1 or heads_per_build < 1 or overhead < 0 or per_head <= 0:
        raise ValueError("tick and per_head must be positive, lanes and heads_per_build >= 1")
    pending_arrivals = sorted(arrivals, key=lambda a: (a.minute, a.pr, a.sha))
    if not pending_arrivals:
        return Replay({}, ())

    latest: dict[int, str] = {}
    arrived_at: dict[str, float] = {}
    queue: list[str] = []  # open heads no build has taken, oldest first
    superseded: list[str] = []
    waits: dict[str, float] = {}
    lane_free = [-math.inf] * lanes
    pending: float | None = None  # when the one pending build was made
    nxt = 0

    def admit(upto: float) -> None:
        nonlocal nxt
        while nxt < len(pending_arrivals) and pending_arrivals[nxt].minute <= upto:
            a = pending_arrivals[nxt]
            nxt += 1
            old = latest.get(a.pr)
            if old is not None and old in queue:
                queue.remove(old)
                superseded.append(old)
            latest[a.pr] = a.sha
            arrived_at[a.sha] = a.minute
            queue.append(a.sha)

    def start(at: float) -> float:
        """A build starts at `at`; returns when it ends."""
        admit(at)
        taken = queue[:heads_per_build]
        del queue[:heads_per_build]
        for k, sha in enumerate(taken, 1):
            waits[sha] = at + overhead + k * per_head - arrived_at[sha]
        return at + overhead + len(taken) * per_head

    first = pending_arrivals[0].minute
    t = phase + math.floor((first - phase) / tick) * tick
    while nxt < len(pending_arrivals) or queue:
        lane = min(range(lanes), key=lambda j: lane_free[j])
        if pending is not None and lane_free[lane] < t:
            # A lane frees before the next tick: the pending build starts.
            at = max(lane_free[lane], pending)
            pending = None
            lane_free[lane] = start(at)
            continue
        if lane_free[lane] <= t:
            pending = None
            lane_free[lane] = start(t)
        else:
            pending = t if pending is None else pending
        t += tick
    return Replay(waits, tuple(superseded))
