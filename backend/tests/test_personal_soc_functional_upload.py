"""personal-soc's `functional` lane reports what it ran (PS-1, D-046).

The job executed real assertions against Compare-Assessment and Find-DocDrift
on every commit and uploaded nothing, so `functional` for personal-soc read in
the lake exactly like a capability nobody runs: green in Concourse, blind in
Mykronos. These pin the reporting half.

Three properties, each a way the report could lie:

* the result is uploaded as `--capability functional --tool junit`, from an
  `ensure:` hook, so a failing suite still reports (PS-3);
* the hook's `results` input is optional, so a task that never started still
  reaches the uploader, which reports a missing path as a failed scan;
* a FAILING report is on disk before anything runs, so a task that dies part
  way can never leave behind something that reads as a pass.

The PowerShell harness is EXECUTED where `pwsh` is available, against stub
scripts, rather than grepped for words: the report it writes is parsed by the
adapter the platform uses.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
import yaml

from mykronos.adapters.base import ScanContext
from mykronos.adapters.tests_junit import normalize
from mykronos.schemas import ScanStatus

PIPELINE = (
    Path(__file__).resolve().parents[2] / "deploy" / "concourse" / "pipelines" / "personal-soc.yml"
)
JOB = "functional"
TASK = "run-tests"
REPORT = "results/functional.xml"


def _job() -> dict[str, Any]:
    document = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return next(job for job in document["jobs"] if job["name"] == JOB)


def _task() -> dict[str, Any]:
    return next(step for step in _job()["plan"] if step.get("task") == TASK)


def _script(step: dict[str, Any]) -> str:
    return str(step["config"]["run"]["args"][-1])


def _hook() -> dict[str, Any]:
    hook = _task().get("ensure")
    assert isinstance(hook, dict), f"`{TASK}` has no `ensure:` hook, so nothing uploads its result"
    return hook


def _context() -> ScanContext:
    return ScanContext(
        repo_full_name="ToddGBenson/personal-soc",
        capability="functional",
        tool_name="junit",
        tool_version="",
        commit_sha="0" * 40,
        branch="main",
    )


def _marker() -> str:
    match = re.search(
        r"cat > results/functional\.xml <<'XML'\n(.*?)\nXML\n", _script(_task()), re.DOTALL
    )
    assert match, f"`{TASK}` writes no placeholder report before it runs"
    return match.group(1)


def _harness() -> str:
    match = re.search(r"cat > tests\.ps1 <<'PS'\n(.*?)\nPS\n", _script(_task()), re.DOTALL)
    assert match, "the PowerShell harness is no longer a `tests.ps1` heredoc"
    return match.group(1)


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------


def test_the_result_is_uploaded_as_functional_junit() -> None:
    hook = _hook()
    assert hook["task"] == "upload"
    assert hook.get("timeout"), "a hook with no timeout can hold the single worker (PS-7)"
    body = " ".join(_script(hook).split())
    assert "python -m mykronos.upload" in body
    assert "--capability functional --tool junit" in body
    assert "--repo ToddGBenson/personal-soc" in body
    assert "--results-path ../results" in body
    assert "((personal-soc-ingestion-token))" in str(hook["params"]["MYKRONOS_TOKEN"])


def test_the_uploader_has_its_image_and_the_job_probes_mykronos_first() -> None:
    plan = _job()["plan"]
    # `checkov` since TheHub #62389: it carries git and pip, so the upload
    # installs no package before the uploader.
    assert any(step.get("get") == "checkov" for step in plan), "the upload runs in `checkov`"
    assert _hook()["image"] == "checkov"
    assert any(step.get("task") == "preflight" for step in plan), "PS-2"


def test_an_upload_survives_a_suite_that_never_started() -> None:
    """The task's `results` volume exists only once it runs; the hook must not
    require it, or a task that dies at start errors instead of reporting."""
    outputs = {o["name"] for o in _task()["config"]["outputs"]}
    assert "results" in outputs
    inputs = {i["name"]: i for i in _hook()["config"]["inputs"]}
    assert "source" in inputs
    assert inputs["results"].get("optional") is True


def test_a_missing_report_is_not_skipped_as_if_nothing_happened() -> None:
    """The uploader reports a missing or empty results path as a failed scan.
    A hook that checks for the file and quietly exits 0 throws that away."""
    body = _script(_hook())
    assert "-s results" not in body and "-f results" not in body


def test_a_failing_report_is_written_before_anything_runs() -> None:
    script = _script(_task())
    marker_at = script.index("cat > results/functional.xml")
    # TheHub #62389: no apt any more; the first thing that can fail is the
    # check that the image carries git and pwsh.
    for later in ("command -v", "pwsh -NonInteractive"):
        assert marker_at < script.index(later), f"the placeholder is written after `{later}`"

    result = normalize(_marker().encode(), _context())
    assert result.scan_status is ScanStatus.FAILURE, result.warnings


def test_the_conformance_checker_passes_the_job() -> None:
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "scripts" / "check_pipeline_conformance.py"
    spec = importlib.util.spec_from_file_location("check_pipeline_conformance", path)
    assert spec and spec.loader
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    problems, _ = checker.check_pipeline(PIPELINE)
    assert not [p for p in problems if f":{JOB} " in p], problems


# ---------------------------------------------------------------------------
# The harness, executed
# ---------------------------------------------------------------------------

PWSH = shutil.which("pwsh")
needs_pwsh = pytest.mark.skipif(PWSH is None, reason="pwsh is not installed here")

#: Stands in for Compare-Assessment.ps1: writes the numbers the harness expects
#: for each fixture directory, keyed by the directory's name.
COMPARE_STUB = r"""
param([string]$Baseline, [string]$Current)
$name = Split-Path $Current -Leaf
$s = @{ score_baseline=100; score_current=100; score_delta=0; resolved=0; new=0;
         band_current='Excellent'; severity_changed=0 }
if ($name -like 'cur*') {
  $s.score_baseline = 93; $s.score_current = 84; $s.score_delta = -9; $s.band_current = 'Good'
}
if ($name -eq 'cur')  { $s.resolved = 1; $s.new = 1 }
if ($name -eq 'cur2') { $s.severity_changed = 1 }
$s | ConvertTo-Json | Set-Content (Join-Path $Current 'change-summary.json')
"""

#: Stands in for Find-DocDrift.ps1, through Write-Host as the real one reports.
DRIFT_STUB = r"""
param([string]$Doc, [string[]]$Paths)
if ((git log -1 --format=%s) -eq 'initial') { Write-Host 'README.md is likely current' }
else { Write-Host 'drift: src/a.ps1' }
"""


#: Stand in for personal-soc's own skills/*/tests/Test-*.ps1 (#359, TheHub
#: #60939): the harness runs each with `pwsh -File` and reads its exit code.
REPO_TEST_PASS = "Write-Host '  3 passed, 0 failed'; exit 0\n"
REPO_TEST_FAIL = "Write-Host '  [FAIL] the stub'; Write-Host '  0 passed, 1 failed'; exit 1\n"
SKILLS = "source/skills"
REPO_TESTS = f"{SKILLS}/network-assessment/tests"


def _run(
    tmp_path: Path, *, stubs: bool, repo_tests: dict[str, str] | None = None
) -> tuple[int, str, ET.Element]:
    (tmp_path / "results").mkdir()
    (tmp_path / REPORT).write_text(_marker(), encoding="utf-8")
    if stubs:
        compare = tmp_path / "source/skills/network-assessment/scripts/Compare-Assessment.ps1"
        drift = tmp_path / "source/skills/update-docs/scripts/Find-DocDrift.ps1"
        for path, body in ((compare, COMPARE_STUB), (drift, DRIFT_STUB)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
    if repo_tests is None:
        repo_tests = (
            {"Test-Alpha.ps1": REPO_TEST_PASS, "Test-Beta.ps1": REPO_TEST_PASS} if stubs else {}
        )
    # A bare file name is a network-assessment test; "<skill>/tests/<file>"
    # puts it under another skill.
    for name, body in repo_tests.items():
        path = tmp_path / (f"{SKILLS}/{name}" if "/" in name else f"{REPO_TESTS}/{name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    (tmp_path / "tests.ps1").write_text(_harness(), encoding="utf-8")
    proc = subprocess.run(
        [str(PWSH), "-NonInteractive", "-NoProfile", "-File", "tests.ps1"],
        cwd=tmp_path, capture_output=True, text=True, timeout=300, check=False,
    )
    raw = (tmp_path / REPORT).read_bytes()
    return proc.returncode, raw.decode("utf-8", errors="replace"), ET.fromstring(raw)


@needs_pwsh
def test_a_passing_suite_reports_every_assertion(tmp_path: Path) -> None:
    rc, raw, root = _run(tmp_path, stubs=True)
    assert rc == 0, raw
    result = normalize(raw.encode(), _context())
    assert result.scan_status is ScanStatus.SUCCESS, result.warnings

    cases = list(root.iter("testcase"))
    ran = [c for c in cases if c.find("skipped") is None]
    # 1 "the tests directory has tests" + 2 repo test files (#359), then what
    # has no repo equivalent: 2 Compare-Assessment + 2 severity-changed +
    # 3 Find-DocDrift assertions.
    assert len(ran) == 10, [c.get("name") for c in cases]
    assert all(c.find("failure") is None for c in cases)
    names = {c.get("name") for c in ran}
    assert {
        "skills/network-assessment/tests/Test-Alpha.ps1",
        "skills/network-assessment/tests/Test-Beta.ps1",
    } <= names
    # Restated inline before #359; Test-CompareAssessment.ps1 owns them now.
    assert not names & {"baseline score", "current score", "score delta"}
    # What is not covered is named in the report, not only in the log.
    skipped = [c for c in cases if c.find("skipped") is not None]
    assert any("Invoke-BreachCheck" in (c.get("name") or "") for c in skipped)


@needs_pwsh
def test_a_suite_that_dies_reports_failure_not_silence(tmp_path: Path) -> None:
    """No scripts to test: the first call throws. The report must say the suite
    aborted, and must not be the bare placeholder either."""
    rc, raw, root = _run(tmp_path, stubs=False)
    assert rc != 0
    result = normalize(raw.encode(), _context())
    assert result.scan_status is ScanStatus.FAILURE, result.warnings
    failed = [c.get("name") or "" for c in root.iter("testcase") if c.find("failure") is not None]
    assert any("aborted" in name for name in failed), failed


@needs_pwsh
def test_a_failing_repo_test_fails_the_suite_and_is_named(tmp_path: Path) -> None:
    """[#359] personal-soc's own tests decide the verdict, by exit code, and the
    rest of the suite still runs and reports after one fails."""
    rc, raw, root = _run(
        tmp_path,
        stubs=True,
        repo_tests={"Test-Good.ps1": REPO_TEST_PASS, "Test-Broken.ps1": REPO_TEST_FAIL},
    )
    assert rc != 0
    assert normalize(raw.encode(), _context()).scan_status is ScanStatus.FAILURE
    failed = {c.get("name"): c for c in root.iter("testcase") if c.find("failure") is not None}
    broken = "skills/network-assessment/tests/Test-Broken.ps1"
    assert set(failed) == {broken}, set(failed)
    message = failed[broken].find("failure").get("message")
    assert "exited 1" in message and "[FAIL] the stub" in message
    names = {c.get("name") for c in root.iter("testcase")}
    assert "changed source file is listed as drift" in names


@needs_pwsh
def test_no_repo_tests_is_a_failure_not_an_empty_pass(tmp_path: Path) -> None:
    """A moved or deleted tests directory must not read as "all passed"."""
    rc, _raw, root = _run(tmp_path, stubs=True, repo_tests={})
    assert rc != 0
    failed = [c.get("name") for c in root.iter("testcase") if c.find("failure") is not None]
    assert failed == ["skills/*/tests has Test-*.ps1 files"], failed


@needs_pwsh
def test_every_skills_tests_run_not_only_network_assessments(tmp_path: Path) -> None:
    """[TheHub #60939] The glob read skills/network-assessment/tests only, so
    personal-soc's breach-check and doc-drift tests never ran here. Every
    skill's tests run, each named after its own skill, and a failure in any of
    them fails the suite."""
    rc, raw, root = _run(
        tmp_path,
        stubs=True,
        repo_tests={
            "Test-Alpha.ps1": REPO_TEST_PASS,
            "update-docs/tests/Test-DocDrift.ps1": REPO_TEST_PASS,
            "personal-threat-monitor/tests/Test-BreachCheck.ps1": REPO_TEST_FAIL,
        },
    )
    assert rc != 0, raw
    assert normalize(raw.encode(), _context()).scan_status is ScanStatus.FAILURE
    cases = {c.get("name"): c for c in root.iter("testcase")}
    assert {
        "skills/network-assessment/tests/Test-Alpha.ps1",
        "skills/update-docs/tests/Test-DocDrift.ps1",
        "skills/personal-threat-monitor/tests/Test-BreachCheck.ps1",
    } <= set(cases), set(cases)
    failed = {n for n, c in cases.items() if c.find("failure") is not None}
    assert failed == {"skills/personal-threat-monitor/tests/Test-BreachCheck.ps1"}, failed


@needs_pwsh
def test_a_skill_other_than_network_assessment_is_enough(tmp_path: Path) -> None:
    """The "has tests" assertion counts every skill, so tests living only
    outside network-assessment are not reported as missing."""
    rc, raw, root = _run(
        tmp_path, stubs=True, repo_tests={"update-docs/tests/Test-DocDrift.ps1": REPO_TEST_PASS}
    )
    assert rc == 0, raw
    assert all(c.find("failure") is None for c in root.iter("testcase"))


@needs_pwsh
def test_breach_check_is_reported_as_uncovered_only_without_its_test(tmp_path: Path) -> None:
    """[TheHub #60939] With Test-BreachCheck.ps1 in the checkout, the skipped
    case names only the live lookup; without it, the old "not covered anywhere"
    case stays, so the report never claims coverage the checkout lacks."""
    without = tmp_path / "without"
    with_test = tmp_path / "with"
    without.mkdir()
    with_test.mkdir()

    def skipped(root: ET.Element) -> dict[str, str]:
        out = {}
        for c in root.iter("testcase"):
            s = c.find("skipped")
            if s is not None and "Invoke-BreachCheck" in (c.get("name") or ""):
                out[c.get("name") or ""] = s.get("message") or ""
        return out

    rc, raw, root = _run(without, stubs=True)
    assert rc == 0, raw
    assert list(skipped(root)) == ["Invoke-BreachCheck.ps1"]
    assert "not covered anywhere" in skipped(root)["Invoke-BreachCheck.ps1"]

    rc, raw, root = _run(
        with_test,
        stubs=True,
        repo_tests={
            "Test-Alpha.ps1": REPO_TEST_PASS,
            "personal-threat-monitor/tests/Test-BreachCheck.ps1": REPO_TEST_PASS,
        },
    )
    assert rc == 0, raw
    got = skipped(root)
    assert list(got) == ["Invoke-BreachCheck.ps1 (live lookup)"], got
    assert "Test-BreachCheck.ps1" in got["Invoke-BreachCheck.ps1 (live lookup)"]
    assert "not covered anywhere" not in got["Invoke-BreachCheck.ps1 (live lookup)"]
