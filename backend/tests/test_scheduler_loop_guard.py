"""Every scheduled job is classified for the event loop (TheHub #63373).

THE DEFECT THIS GUARDS. After #63346 moved five jobs off the loop, a sixth,
library-facts, still ran about 200 synchronous database sessions between its
awaits at every start. The boot burst held the loop, `/healthz` missed its
3 s healthcheck, and AutoDeploy's watch gave up on the new image. Nothing
listed the jobs, so nothing noticed the one that was missed.

WHAT THIS CAN AND CANNOT PROVE. Whether a coroutine blocks the loop depends on
what it calls, and no static check can prove a job never blocks. So this is a
ratchet, not a proof:

* it registers every job the scheduler can run (every optional job switched
  on) and fails on a job that is not named below, so a new job has to be
  classified by whoever adds it;
* a job classified WORKER must hand its work to a thread in its own closure
  (`_in_a_worker` or `to_thread`), and one classified otherwise must not, so
  the table cannot go stale when a job is moved;
* the per-job "leaves the loop free" proofs, with a blocked fake and a live
  `/healthz`, are in `test_scheduler_stalls.py`.

The reason beside each on-loop job says what was read, not what was assumed.
"UNAUDITED" means nobody has read it for synchronous database or lake work yet;
each is a follow-up, not a clearance.
"""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

import pytest

from mykronos import jobs, main
from mykronos.config import Settings
from mykronos.github.client import FakeGitHubClient
from mykronos.reviewer_key import REVIEWER_KEY_JOB
from mykronos.threat_intel import NVD_JOB

WORKER = "worker"
PARTIAL = "partial"  # a worker for the heavy part; the rest awaited on the loop

#: job name -> WORKER, or why it is not wholly in a worker.
CLASSIFICATION: dict[str, str] = {
    "absences": WORKER,
    "carry-forward": WORKER,
    "retention": WORKER,
    "auto-triage": WORKER,
    "shadow-reviews": WORKER,
    "environment": WORKER,
    "portfolio": WORKER,
    "pull-request-stamps": WORKER,
    jobs.DEPENDABOT_AUTOPILOT_JOB: WORKER,
    "library-checks": WORKER,
    "library-facts": WORKER,
    "stale-drafts": WORKER,
    NVD_JOB: WORKER,
    "acceptances": f"{PARTIAL}: the risk-acceptance and sampling sweeps are threaded; "
    "run_acceptance_sweep is awaited on the loop and is UNAUDITED",
    "threat-intel": f"{PARTIAL}: the refresh is threaded; premise_monitor.run_and_notify "
    "is awaited on the loop and is UNAUDITED",
    # Threaded inside the awaited function, pinned by test_scheduler_stalls.py.
    "fix-verification": "threaded inside verify_merged_fixes and rescan_fix_branches (#63280)",
    "deployment-probe": "async HTTP; lake and database work threaded in run_probe_sweep (#63280)",
    "digest": "send_all threads its lake queries and awaits the posts",
    # Not read for synchronous database or lake work.
    "rotation": "UNAUDITED: rotate_ingestion_tokens, database and Concourse",
    "installations": "UNAUDITED: reconcile_installations, database",
    "governance": "UNAUDITED: sweep_governance, HTTP-bound with database writes",
    "threat-model-sync": "UNAUDITED: threat_model_manifest.sweep, HTTP-bound with database writes",
    "threat-model-draft": "UNAUDITED: threat_model_pr.sweep, reads the lake",
    "exposure": "UNAUDITED: exposure.run_sweep",
    "timeout-audit": "UNAUDITED: audit_pipeline_timeouts, Concourse HTTP",
    "gate-liveness": "UNAUDITED: check_gate_liveness reads the lake through the oracle",
    jobs.DORMANT_LANES_JOB: "UNAUDITED: notify_dormant_lanes, Concourse HTTP and the database",
    jobs.RED_MAIN_JOB: "UNAUDITED: announce_red_main reads the lake for junit totals",
    jobs.CI_STALL_JOB: "UNAUDITED: notify_ci_stall, Concourse HTTP and the database",
    REVIEWER_KEY_JOB: "UNAUDITED: probe_reviewer_key, model HTTP and the database",
    jobs.BRIEFING_DM_JOB: "UNAUDITED: reads the briefing route in process",
    jobs.BRIEFING_FLASH_JOB: "UNAUDITED: reads the weekly route in process",
    jobs.BRIEFING_URGENT_JOB: "UNAUDITED: send_urgent_questions",
    jobs.SIGNAL_FILING_JOB: "UNAUDITED: reads the briefing route in process",
    jobs.CREDENTIAL_EXPIRY_INCIDENTS_JOB: "UNAUDITED: reads the calendar route in process",
    "premise-monitor": "UNAUDITED: premise_monitor.run_and_notify, lake and database",
}


class AnyInstallation:
    def for_installation(self, installation_id: int) -> FakeGitHubClient:
        return FakeGitHubClient()


async def _registered_jobs(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> dict[str, Any]:
    """Every job the scheduler registers with all of its options switched on."""
    captured: dict[str, Any] = {}

    async def record(name: str, interval: int, run: Any, db: Any = None) -> None:
        captured[name] = run

    monkeypatch.setattr(main, "_every", record)
    monkeypatch.setattr(main, "_build_github_factory", lambda _settings: AnyInstallation())
    app = main.create_app(
        settings.model_copy(
            update={
                "run_jobs_in_background": True,
                "dependabot_autopilot_mode": "dry-run",
                "digest_enabled": True,
                "threat_model_draft_prs_enabled": True,
                "concourse_url": "http://concourse.invalid:8080",
                "red_main_gating_lanes": {"pipeline": ["job"]},
            }
        )
    )
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0)  # each scheduler task hands `record` its job
    return captured


def _uses_a_worker(run: Any) -> bool:
    source = inspect.getsource(run)
    return "_in_a_worker(" in source or "to_thread(" in source


async def test_every_scheduled_job_is_classified(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    registered = await _registered_jobs(settings, monkeypatch)

    assert len(registered) > 30, "the scheduler registered almost nothing; the capture broke"
    assert sorted(set(registered) - set(CLASSIFICATION)) == [], (
        "A scheduled job has no entry in CLASSIFICATION. Read what it calls: "
        "synchronous database or lake work belongs in `_in_a_worker` or "
        "`to_thread`, and a test in test_scheduler_stalls.py should pin it."
    )
    assert sorted(set(CLASSIFICATION) - set(registered)) == [], (
        "CLASSIFICATION names a job the scheduler no longer registers."
    )


async def test_the_classification_matches_what_each_closure_does(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    registered = await _registered_jobs(settings, monkeypatch)

    wrong: list[str] = []
    for name, run in sorted(registered.items()):
        kind = CLASSIFICATION[name]
        threaded = _uses_a_worker(run)
        if (kind == WORKER or kind.startswith(PARTIAL)) and not threaded:
            wrong.append(f"{name}: classified {kind.split(':')[0]} but its closure has no worker")
        if kind not in (WORKER,) and not kind.startswith(PARTIAL) and threaded:
            wrong.append(f"{name}: now uses a worker; update its classification ({kind})")
    assert wrong == []
