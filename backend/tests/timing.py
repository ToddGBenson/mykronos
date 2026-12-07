"""Wall-clock assertions that know when the clock is not worth reading.

TheHub #63042: coverage tracing runs the Python under test several times slower,
and the update path of the 10,000-finding rescan slower than its insert path,
so the rescan took 115 s against a 90 s budget on the coverage lane while the
same commit passed untraced. A budget compares a time with a number written for
untraced code; traced, it measures the tracer. The unit and bench lanes, which
run untraced, keep enforcing every budget.
"""

from __future__ import annotations

import os
import sys

import pytest


def under_coverage() -> bool:
    """True when something is tracing this process's Python: coverage's
    settrace or sys.monitoring tool, or pytest-cov's environment (set in this
    process and in every xdist worker it starts)."""
    if sys.gettrace() is not None:
        return True
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is not None and monitoring.get_tool(monitoring.COVERAGE_ID) is not None:
        return True
    return bool(os.environ.get("COV_CORE_SOURCE"))


def assert_within_budget(elapsed: float, budget: float, message: str) -> None:
    """Fail when `elapsed` is over `budget`, unless the run is traced.

    Traced, it skips with a reason: call it AFTER the assertions about what the
    code did (counts, contents), which have already run by then and are not
    about speed."""
    if under_coverage():
        pytest.skip(
            f"elapsed-time budget not asserted under coverage tracing (took {elapsed:.2f}s "
            f"against {budget:.2f}s); the checks before it passed (TheHub #63042)"
        )
    assert elapsed < budget, message
