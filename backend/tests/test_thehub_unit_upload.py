"""unit's upload: nothing streamed, nothing installed, and a green suite whose
results never arrived is an outage, not a failed test (TheHub #63493).

Seven `thehub/unit` builds between 2026-12-14 and 2027-01-02 (555, 558, 568,
573, 577, 582, 582.1) ran every test green and then lost `upload-unit` to its
15m cap. Concourse's event times say where the 900 s went. In 582.1:

    72 s   streaming the python image to worker-2 (the `get` is on worker-1)
   166 s   streaming TheHub's checkout, `ran` and the results to worker-2
    64 s   apt-get, for git
   596 s   pip, for the uploader and its dependencies
     2 s   left, when the cap cut it off

On 2026-12-28, with the host at full speed, the same step took 72 s in all, and
in every build that reached it the upload itself took 2 to 44 s. So nothing
hung: the step carried a fixed amount of work that had nothing to do with
uploading, and the host's speed decided whether it fitted.

So the step now runs beside the volumes it reads (untagged, where the gets
are) on `ci-scan`, which carries git and the uploader, as containers' and
sast's uploads do. `ci-scan` with the old `thehub` tag would have been slower:
sast streams that image to worker-2, and it took 402 s the same night.

And when it still fails, `unit-not-on-record` says what is true: every test
passed and the run is not on record. `hub_report` then sends `errored`, the
check says `cancelled`, and the job stays red.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.test_ci_scan_image import CHECK, INSTALL, RESOURCE
from tests.test_hub_failure_reports_carry_reason import _hook
from tests.test_hub_failure_reports_carry_reason import _run as _run_hub_report
from tests.test_thehub_unit_on_linux import HOST, _concourse, _script, _steps, _unit
from tests.test_uploader_install_retry import _run_check

HOOK = "unit-not-on-record"
OTHER = "f" * 40


def _code(step: dict[str, Any]) -> str:
    return "\n".join(
        ln for ln in _script(step).splitlines() if not ln.lstrip().startswith("#")
    )


def _named(name: str) -> dict[str, Any]:
    found = list({id(s): s for s in _steps(_unit()["plan"]) if s.get("task") == name}.values())
    assert len(found) == 1, f"unit/{name}: {len(found)} tasks by that name"
    return found[0]


def _upload() -> dict[str, Any]:
    return _named("upload-unit")


def _bash() -> str:
    found = shutil.which("bash")
    if found is None:
        pytest.skip("no bash on this host")
    return found


# -- nothing installed, nothing large streamed -------------------------------


def test_the_upload_installs_nothing_at_run_time() -> None:
    found = INSTALL.search(_code(_upload()))
    assert not found, f"upload-unit installs at run time: {found.group(0)!r}"


def test_the_upload_runs_on_the_pinned_image_that_carries_the_uploader() -> None:
    step = _upload()
    assert step.get("image") == RESOURCE
    gets = [s for s in _unit()["plan"] if s.get("get") == RESOURCE]
    assert len(gets) == 1 and gets[0].get("attempts"), gets
    code = _code(step)
    assert -1 < code.find(CHECK) < code.find("python -m mykronos.upload"), (
        "a stale image must be refused before its uploader runs"
    )


def test_the_upload_runs_where_its_image_and_checkout_already_are() -> None:
    """The gets are untagged, so their volumes are on the untagged worker. Any
    tag on this step streams both to another worker inside its own `timeout:`."""
    plan = _unit()["plan"]
    for name in ("source", RESOURCE):
        get = next(s for s in plan if s.get("get") == name)
        assert not get.get("tags"), f"get: {name} left the untagged worker"
    assert not _upload().get("tags"), "upload-unit runs away from the volumes it reads"


def test_linux_finished_streams_no_image() -> None:
    """It reads one file inside a 5m cap, and the python image took 227 s of
    it to arrive in build 582 (288 s in all). Past the cap it fails, and this
    host then runs the whole suite a second time."""
    step = _named("linux-finished")
    assert "image" not in step, "linux-finished's image is streamed from another worker"
    source = step["config"]["image_resource"]["source"]
    assert source == {"repository": "curlimages/curl", "tag": "8.11.1"}


# -- each phase is bounded and says so ---------------------------------------


def _seconds(limit: str) -> int:
    found = re.fullmatch(r"(\d+)m", limit)
    assert found, limit
    return int(found.group(1)) * 60


def test_the_phases_fit_inside_the_steps_own_cap() -> None:
    """The cap is the backstop. A phase that used up its limit must still be
    able to say so before Concourse kills the step."""
    limits = [int(n) for n in re.findall(r"(?m)^\s*phase \S+ (\d+) ", _code(_upload()))]
    assert len(limits) == 2, limits
    assert sum(limits) + 2 * 30 + 120 <= _seconds(_upload()["timeout"])


_STUB = """#!/bin/sh
case "$*" in
  *mykronos.upload*)
    echo "UPLOADING job=$MYKRONOS_JOB"
    [ -n "$STUB_HANG" ] && exec sleep 30
    exit "${STUB_UPLOAD_RC:-0}" ;;
esac
exit 0
"""


def _run_upload(
    tmp_path: Path, *, rc: str = "0", check: str = "exit 0", limit: int | None = None,
    report: bool = True, **env: str,
) -> subprocess.CompletedProcess[str]:
    """The whole upload-unit script, with python and git stubbed."""
    for name in ("ran", "commit", "results", "source/backend", "bin"):
        (tmp_path / name).mkdir(parents=True)
    (tmp_path / "commit" / "sha").write_text(HOST + "\n", encoding="ascii")
    (tmp_path / "ran" / "commit").write_text(HOST + "\n", encoding="ascii")
    (tmp_path / "ran" / "rc").write_text(rc + "\n", encoding="ascii")
    if report:
        (tmp_path / "results" / "unit.xml").write_text("<testsuites/>\n", encoding="ascii")
    for name, body in {"python": _STUB, "git": f"#!/bin/sh\necho {HOST}\n"}.items():
        (tmp_path / "bin" / name).write_text(body, encoding="ascii", newline="\n")
        (tmp_path / "bin" / name).chmod(0o755)
    script = _script(_upload())
    if limit is not None:
        script, n = re.subn(r"(?m)^(\s*phase upload )\d+ ", rf"\g<1>{limit} ", script)
        assert n == 1
    return subprocess.run(
        [_bash(), "-ec", script], cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{(tmp_path / 'bin').as_posix()}{os.pathsep}{os.environ.get('PATH', '')}",
            "MYKRONOS_CHECK_BAKED_UPLOADER": check, "MYKRONOS_URL": "http://mykronos.test",
            "MYKRONOS_TOKEN": "tok", "SCANNED_BRANCH": "develop", "STUB_HANG": "", **env,
        },
        capture_output=True, text=True, timeout=60,
    )


STAMP = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"


def test_each_phase_says_when_it_starts_and_ends(tmp_path: Path) -> None:
    r = _run_upload(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    for name in ("check-uploader", "upload"):
        assert re.search(rf"(?m)^upload-unit: {name} starts {STAMP} ", r.stdout), r.stdout
        assert re.search(rf"(?m)^upload-unit: {name} ends {STAMP} \(exit 0\)$", r.stdout), r.stdout
    assert "UPLOADING job=unit" in r.stdout


def test_an_upload_that_hangs_is_cut_off_and_named(tmp_path: Path) -> None:
    """124 from GNU `timeout`, which the image's Debian has. The CI runner's
    Ubuntu 26.04 has another `timeout`, which answered 137 after the same
    second: cut off and named all the same."""
    r = _run_upload(tmp_path, limit=1, STUB_HANG="1")
    assert r.returncode in (124, 137), r.stdout + r.stderr
    ends = rf"(?m)^upload-unit: upload ends {STAMP} \(exit {r.returncode}\)$"
    assert re.search(ends, r.stdout), r.stdout
    assert "NOT on record" in r.stdout


def test_an_upload_that_is_refused_fails_the_step(tmp_path: Path) -> None:
    r = _run_upload(tmp_path, STUB_UPLOAD_RC="1")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "NOT on record" in r.stdout


def test_a_stale_image_uploads_nothing(tmp_path: Path) -> None:
    r = _run_upload(tmp_path, check="exit 75")
    assert r.returncode == 75, r.stdout + r.stderr
    assert "UPLOADING" not in r.stdout


def test_a_green_suite_with_no_report_fails_the_step(tmp_path: Path) -> None:
    """Nothing was sent and nothing else in the job would say so."""
    r = _run_upload(tmp_path, report=False)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "Not uploaded" in r.stdout and "UPLOADING" not in r.stdout


def test_a_suite_that_failed_before_its_report_adds_no_second_failure(tmp_path: Path) -> None:
    r = _run_upload(tmp_path, rc="1", report=False)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Not uploaded" in r.stdout and "UPLOADING" not in r.stdout


# -- a green suite that is not on record -------------------------------------


def test_the_note_hangs_off_the_upload_on_a_failure_and_on_an_error() -> None:
    step = _upload()
    hook = step.get("on_failure")
    assert hook is not None and hook.get("task") == HOOK
    assert step.get("on_error") == hook, "a lost worker errors the step instead of failing it"
    assert hook.get("timeout")
    # Reads and writes artifacts only.
    assert not hook.get("params")
    assert [o["name"] for o in hook["config"]["outputs"]] == ["infra"]


@pytest.mark.parametrize("upload", ["failed", "errored"])
def test_the_job_is_never_green_without_its_record(upload: str) -> None:
    """Concourse's `ensure`: both the step and its hook must succeed."""
    outcome = {"failed": (False, False), "errored": (False, True)}[upload]
    ran: list[str] = []
    ok, _err = _concourse(_upload(), {"upload-unit": outcome, HOOK: (True, False)}, ran)
    assert not ok
    assert ran == ["upload-unit", HOOK]


def test_an_upload_that_worked_leaves_no_note() -> None:
    ran: list[str] = []
    assert _concourse(_upload(), {"upload-unit": (True, False)}, ran) == (True, False)
    assert ran == ["upload-unit"]


def _note(
    tmp_path: Path, rc: str | None, commit: str = HOST, before: str | None = None
) -> tuple[str, str]:
    for name in ("ran", "commit", "infra"):
        (tmp_path / name).mkdir()
    (tmp_path / "commit" / "sha").write_text(HOST + "\n", encoding="ascii")
    (tmp_path / "ran" / "commit").write_text(commit + "\n", encoding="ascii")
    if rc is not None:
        (tmp_path / "ran" / "rc").write_text(rc + "\n", encoding="ascii")
    reason = tmp_path / "infra" / "reason"
    if before is not None:
        reason.write_text(before, encoding="utf-8")
    sh = shutil.which("sh")
    if not sh:
        pytest.skip("sh is required to execute the hook")
    hook = _upload()["on_failure"]
    r = subprocess.run(
        [sh, *hook["config"]["run"]["args"]], cwd=tmp_path,
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return (reason.read_text(encoding="utf-8") if reason.exists() else ""), r.stdout


def test_a_green_suite_says_it_passed_and_is_not_on_record(tmp_path: Path) -> None:
    reason, out = _note(tmp_path, "0")
    # One line, with the prefix TheHub's risk gate reads at column 0.
    assert reason.startswith("INFRASTRUCTURE, NOT A VERDICT:") and reason.count("\n") == 1
    assert "every test passed" in reason and HOST in reason and "NOT on record" in reason
    assert f"\n::error:: {reason}" in f"\n{out}"


@pytest.mark.parametrize(
    ("rc", "commit"),
    [
        ("1", HOST),  # a test failed: that is the verdict
        ("124", HOST),  # the soft timeout: partial results
        ("137", HOST),  # killed for memory: the task's own reason covers it
        ("0", OTHER),  # green, for a commit this host did not hand out
        (None, HOST),  # nothing finished
        ("", HOST),
        ("x", HOST),
    ],
)
def test_anything_but_a_green_suite_keeps_its_own_verdict(
    tmp_path: Path, rc: str | None, commit: str
) -> None:
    assert _note(tmp_path, rc, commit)[0] == ""


def test_a_reason_that_is_already_there_is_carried_through(tmp_path: Path) -> None:
    kept = "INFRASTRUCTURE, NOT A VERDICT: killed: out of memory\n"
    assert _note(tmp_path, "137", before=kept)[0] == kept


# -- what TheHub and the check then hear, from the hooks as they stand -------


def test_thehub_hears_errored_and_the_reason(tmp_path: Path) -> None:
    reason, _ = _note(tmp_path, "0")
    (body,) = _run_hub_report(tmp_path, _hook("unit", "failed"))
    assert body["status"] == "errored", json.dumps(body)
    assert body["exit_code"] == 75
    assert body["log_tail"].startswith(reason.strip())


def test_the_check_says_cancelled_not_failure(tmp_path: Path) -> None:
    _note(tmp_path, "0")
    r, bodies = _run_check(tmp_path, JOB="unit")
    assert r.returncode == 0, r.stdout + r.stderr
    assert [b["conclusion"] for b in bodies] == ["cancelled"]


def test_a_failed_test_is_still_failed_when_its_upload_is_lost_too(tmp_path: Path) -> None:
    _note(tmp_path, "1")
    (body,) = _run_hub_report(tmp_path, _hook("unit", "failed"))
    assert body["status"] == "failed", json.dumps(body)
    r, bodies = _run_check(tmp_path, JOB="unit")
    assert r.returncode == 0, r.stdout + r.stderr
    assert [b["conclusion"] for b in bodies] == ["failure"]
