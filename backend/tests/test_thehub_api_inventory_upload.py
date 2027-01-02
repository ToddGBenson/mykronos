"""api-inventory's upload, repaired as unit's was: nothing installed, no image
or tree streamed, and an inventory that matched but is not on record is an
outage, not a drift (TheHub #63493).

Build 203.1 (2027-01-02): `check-inventory` exited 0, then `report-inventory`
was cut off at its 10m cap. Concourse's event times, in seconds, beside two
green builds of the step as it was:

                                         203.1    202   201
    python image, worker-1 to worker-2     205     66     8
    apt-get (to its last line), for git     81     58     6
    pip, for the uploader                  314+   265    63
    report and upload                        -      7     1
    in all                                 601    396    78

So it runs untagged on `ci-scan`, where that image already is, and takes only
the two small artifacts it reads, `commit` and `checked`. Not the checkout: the
junit adapter never opens the workspace, and `tree` is made on the other worker,
so it would be streamed here instead. In 203.1 a volume of that kind (`infra`,
for the report hook) took 9 s from worker-2 to worker-1. containers' `upload`
has this shape, and took 47 s in all the same night (328.1).

test_ci_scan_image.py holds the image, the check of its uploader and the
absence of installs, for every task of this job.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.test_ci_scan_image import RESOURCE
from tests.test_hub_failure_reports_carry_reason import _hook
from tests.test_hub_failure_reports_carry_reason import _run as _run_hub_report
from tests.test_thehub_api_inventory_target import _job, _task
from tests.test_thehub_unit_on_linux import HOST, _concourse, _script
from tests.test_thehub_unit_upload import STAMP, _bash, _code, _seconds

HOOK = "inventory-not-on-record"
BACKEND = Path(__file__).resolve().parents[1]


def _report() -> dict[str, Any]:
    return _task("report-inventory")


# -- where it runs and what it is given --------------------------------------


def test_the_report_runs_where_its_image_already_is() -> None:
    get = next((s for s in _job()["plan"] if s.get("get") == RESOURCE), None)
    assert get is not None, f"api-inventory never gets {RESOURCE}"
    assert get.get("attempts") and not get.get("tags"), get
    assert not _report().get("tags"), "its image is streamed to another worker"


def test_the_report_is_given_no_checkout() -> None:
    """Neither `tree`, which the other worker holds, nor `source` with its
    history beside the ingestion token."""
    step = _report()
    assert {i["name"] for i in step["config"]["inputs"]} == {"commit", "checked"}
    assert not step.get("input_mapping")


def test_the_phases_fit_inside_the_steps_own_cap() -> None:
    limits = [int(n) for n in re.findall(r"(?m)^\s*phase \S+ (\d+) ", _code(_report()))]
    assert len(limits) == 3, limits
    assert sum(limits) + 3 * 30 + 120 <= _seconds(_report()["timeout"])


# -- the script, executed ----------------------------------------------------

#: `python`, with the real report writer and a stand-in for the upload.
_STUB = """#!/bin/sh
case "$*" in
  *mykronos.upload*)
    echo "UPLOADING job=$MYKRONOS_JOB"
    cat results/api-inventory.xml; echo
    [ -n "$STUB_HANG" ] && exec sleep 30
    exit "${STUB_UPLOAD_RC:-0}" ;;
esac
exec "$REAL_PYTHON" "$@"
"""


def _run_report(
    tmp_path: Path, *, rc: str | None = "0", check: str = "exit 0", limit: int | None = None,
    **env: str,
) -> subprocess.CompletedProcess[str]:
    for name in ("checked", "commit", "results", "bin"):
        (tmp_path / name).mkdir()
    (tmp_path / "commit" / "sha").write_text(HOST + "\n", encoding="ascii")
    (tmp_path / "checked" / "rc").write_text("" if rc is None else rc + "\n", encoding="ascii")
    (tmp_path / "checked" / "inventory.txt").write_text("the checker's own words\n")
    (tmp_path / "bin" / "python").write_text(_STUB, encoding="ascii", newline="\n")
    (tmp_path / "bin" / "python").chmod(0o755)
    script = _script(_report())
    if limit is not None:
        script, n = re.subn(r"(?m)^(\s*phase upload )\d+ ", rf"\g<1>{limit} ", script)
        assert n == 1
    return subprocess.run(
        [_bash(), "-ec", script], cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{(tmp_path / 'bin').as_posix()}{os.pathsep}{os.environ.get('PATH', '')}",
            "REAL_PYTHON": Path(sys.executable).as_posix(), "PYTHONPATH": str(BACKEND),
            "MYKRONOS_CHECK_BAKED_UPLOADER": check, "MYKRONOS_URL": "http://mykronos.test",
            "MYKRONOS_TOKEN": "tok", "SCANNED_BRANCH": "develop", "STUB_HANG": "", **env,
        },
        capture_output=True, text=True, timeout=60,
    )


def test_a_match_is_reported_and_each_phase_says_when_it_starts_and_ends(tmp_path: Path) -> None:
    r = _run_report(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    for name in ("check-uploader", "make-report", "upload"):
        assert re.search(rf"(?m)^report-inventory: {name} starts {STAMP} ", r.stdout), r.stdout
        ends = rf"(?m)^report-inventory: {name} ends {STAMP} \(exit 0\)$"
        assert re.search(ends, r.stdout), r.stdout
    assert "UPLOADING job=api-inventory" in r.stdout
    assert 'tests="1" failures="0"' in r.stdout, r.stdout


@pytest.mark.parametrize("upload_rc", ["0", "1"])
def test_a_drift_is_reported_and_then_fails_the_step(tmp_path: Path, upload_rc: str) -> None:
    r = _run_report(tmp_path, rc="1", STUB_UPLOAD_RC=upload_rc)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "UPLOADING job=api-inventory" in r.stdout
    assert "the checker&apos;s own words" in r.stdout or "the checker's own words" in r.stdout


def test_an_upload_that_hangs_is_cut_off_and_named(tmp_path: Path) -> None:
    r = _run_report(tmp_path, limit=1, STUB_HANG="1")
    assert r.returncode in (124, 137), r.stdout + r.stderr  # 137: CI's `timeout`
    ends = rf"(?m)^report-inventory: upload ends {STAMP} \(exit {r.returncode}\)$"
    assert re.search(ends, r.stdout), r.stdout
    assert "NOT on record" in r.stdout


def test_an_upload_that_is_refused_fails_the_step(tmp_path: Path) -> None:
    r = _run_report(tmp_path, STUB_UPLOAD_RC="3")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "NOT on record" in r.stdout


def test_a_stale_image_uploads_nothing(tmp_path: Path) -> None:
    r = _run_report(tmp_path, check="exit 75")
    assert r.returncode == 75, r.stdout + r.stderr
    assert "UPLOADING" not in r.stdout


def test_a_check_that_left_no_exit_code_is_not_a_pass(tmp_path: Path) -> None:
    r = _run_report(tmp_path, rc=None)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "UPLOADING" not in r.stdout


# -- a match that is not on record -------------------------------------------


def test_the_note_hangs_off_the_report_on_a_failure_and_on_an_error() -> None:
    step = _report()
    hook = step.get("on_failure")
    assert hook is not None and hook.get("task") == HOOK
    assert step.get("on_error") == hook, "a lost worker errors the step instead of failing it"
    assert hook.get("timeout") and not hook.get("tags") and not hook.get("params")
    assert [o["name"] for o in hook["config"]["outputs"]] == ["infra"]


@pytest.mark.parametrize("outcome", [(False, False), (False, True)], ids=["failed", "errored"])
def test_the_job_is_never_green_without_its_record(outcome: tuple[bool, bool]) -> None:
    ran: list[str] = []
    ok, _err = _concourse(_report(), {"report-inventory": outcome, HOOK: (True, False)}, ran)
    assert not ok
    assert ran == ["report-inventory", HOOK]


def _note(tmp_path: Path, rc: str | None, before: str | None = None) -> tuple[str, str]:
    for name in ("checked", "commit", "infra"):
        (tmp_path / name).mkdir()
    (tmp_path / "commit" / "sha").write_text(HOST + "\n", encoding="ascii")
    if rc is not None:
        (tmp_path / "checked" / "rc").write_text(rc + "\n", encoding="ascii")
    reason = tmp_path / "infra" / "reason"
    if before is not None:
        reason.write_text(before, encoding="utf-8")
    run = _report()["on_failure"]["config"]["run"]
    r = subprocess.run(
        [_bash(), *run["args"]], cwd=tmp_path, capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return (reason.read_text(encoding="utf-8") if reason.exists() else ""), r.stdout


def test_a_match_says_it_matched_and_is_not_on_record(tmp_path: Path) -> None:
    reason, out = _note(tmp_path, "0")
    # One line, with the prefix TheHub's risk gate reads at column 0.
    assert reason.startswith("INFRASTRUCTURE, NOT A VERDICT:") and reason.count("\n") == 1
    assert "matches" in reason and HOST in reason and "NOT on record" in reason
    assert f"\n::error:: {reason}" in f"\n{out}"


@pytest.mark.parametrize("rc", ["1", "75", "00", "x", "", None])
def test_anything_but_a_match_keeps_its_own_verdict(tmp_path: Path, rc: str | None) -> None:
    assert _note(tmp_path, rc)[0] == ""


def test_a_reason_that_is_already_there_is_carried_through(tmp_path: Path) -> None:
    kept = "INFRASTRUCTURE, NOT A VERDICT: killed: out of memory\n"
    assert _note(tmp_path, "1", before=kept)[0] == kept


def test_thehub_hears_errored_and_the_reason(tmp_path: Path) -> None:
    reason, _ = _note(tmp_path, "0")
    (body,) = _run_hub_report(tmp_path, _hook("api-inventory", "failed"))
    assert body["status"] == "errored", json.dumps(body)
    assert body["log_tail"].startswith(reason.strip())


def test_a_drift_is_still_failed_when_its_upload_is_lost_too(tmp_path: Path) -> None:
    _note(tmp_path, "1")
    (body,) = _run_hub_report(tmp_path, _hook("api-inventory", "failed"))
    assert body["status"] == "failed", json.dumps(body)
