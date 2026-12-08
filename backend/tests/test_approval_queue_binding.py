"""The approval queue merges only on a binding that matches the live pull
request (TheHub #62418, B2 of the #1319 review).

`scripts/approval-queue.ps1` merged on the request's `repo#n@sha` and the
newest `independent-review` conclusion on that sha. Neither names the base
or the merge base, so an approval of another base or merge base passed.
Before `gh pr merge` the queue now reads the binding block from that check
run and compares it with the record it approved and with the live pull
request's number, head, base ref and merge base; anything missing or
different refuses.

The comparison is `approval_queue.binding_refusal`, a copy of the platform's
`binding_mismatch` that runs without the backend installed. The parity test
keeps the two in step on the block the platform actually writes. The
PowerShell side runs here against a fake `gh`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mykronos.approvals import pull_requests

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "approval-queue.ps1"
sys.path.insert(0, str(ROOT / "scripts"))

import approval_queue as q  # noqa: E402

REPO = "acme/app"
HEAD, MERGE_BASE, MOVED = "a" * 40, "2" * 40, "7" * 40
LIVE: dict[str, Any] = {
    "repo": REPO, "number": 7, "head_sha": HEAD, "base_ref": "main", "merge_base_sha": MERGE_BASE,
}


def _summary(**binding: Any) -> str:
    """An `independent-review` summary as the platform writes it, for record r1."""
    evidence = {
        "repo": REPO, "number": 7, "head_sha": HEAD, "base_branch": "main",
        "merge_base_sha": MERGE_BASE,
    }
    state = binding.pop("state", "approved")
    block = {**pull_requests.binding_of("r1", evidence, state), **binding}
    return "**Approval record** `r1` - approved." + pull_requests.binding_block(block)


#: (what differs, in the block, in the live pull request)
CASES: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
    ("nothing", {}, {}),
    ("the repository's case", {}, {"repo": "ACME/App"}),
    ("the pull request", {}, {"number": 8}),
    ("the base", {}, {"base_ref": "feat/stack"}),
    ("the merge base", {}, {"merge_base_sha": MOVED}),
    ("a short merge base", {"merge_base_sha": MERGE_BASE[:12]}, {}),
    ("the head", {}, {"head_sha": "b" * 40}),
    ("the repository", {}, {"repo": "someone/else"}),
    ("the state", {"state": "superseded"}, {}),
    ("a held approval", {"state": "held"}, {}),
]


class TestTheQueueComparesAsThePlatformDoes:
    def test_it_reads_the_block_the_platform_writes(self) -> None:
        summary = _summary()

        assert q.read_binding(summary) == pull_requests.read_binding(summary)
        assert q.read_binding(summary)["request_id"] == "r1"

    @pytest.mark.parametrize(("what", "block", "live"), CASES, ids=[c[0] for c in CASES])
    def test_each_difference_refuses_where_the_platform_refuses(
        self, what: str, block: dict[str, Any], live: dict[str, Any]
    ) -> None:
        summary = _summary(**block)
        now = {**LIVE, **live}

        platform = pull_requests.binding_mismatch(pull_requests.read_binding(summary), **now)
        queue = q.binding_refusal(summary, request_id="r1", **now)

        assert (queue is None) == (platform is None), (what, queue, platform)
        assert (queue is None) == (what in {"nothing", "the repository's case"}), (what, queue)

    def test_a_check_without_a_block_refuses(self) -> None:
        assert q.binding_refusal("Approved by someone", request_id="r1", **LIVE)

    def test_another_records_approval_refuses(self) -> None:
        """The block must name the record the queue approved, not any record."""
        reason = q.binding_refusal(_summary(), request_id="r2", **LIVE)

        assert reason is not None and "r2" in reason


# -- The script: what it asks GitHub, and that it asks before it merges -----------


needs_pwsh = pytest.mark.skipif(shutil.which("pwsh") is None, reason="needs pwsh on PATH")


def _refusal(
    tmp_path: Path, summary: str | None, merge_base: str, request_id: str = "r1"
) -> tuple[str, list[str]]:
    """Get-MergeRefusal, extracted from the script, for #7 at HEAD into main:
    (its answer, the `gh` calls it made)."""
    run = {"id": 2, "status": "completed", "conclusion": "success", "output": {"summary": summary}}
    runs = tmp_path / "runs.json"
    runs.write_text(json.dumps({"check_runs": [] if summary is None else [run]}), encoding="utf-8")
    calls = tmp_path / "calls.txt"
    program = f"""
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{SCRIPT}', [ref]$null, [ref]$null)
$wanted = 'Invoke-Helper', 'Get-MergeRefusal'
$isFn = {{ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }}
foreach ($fn in $ast.FindAll($isFn, $true) | Where-Object Name -in $wanted) {{
  . ([scriptblock]::Create($fn.Extent.Text))
}}
$Repo = '{REPO}'
$Python = '{sys.executable}'
$script:Helper = '{ROOT / "scripts" / "approval_queue.py"}'
function gh {{
  Add-Content -LiteralPath '{calls}' -Value "$args" -Encoding utf8
  $global:LASTEXITCODE = 0
  if ("$args" -match 'check-runs') {{ return (Get-Content -Raw -LiteralPath '{runs}') }}
  if ("$args" -match '/compare/') {{ return '{merge_base}' }}
  $global:LASTEXITCODE = 1
}}
$p = [pscustomobject]@{{ number = 7; baseRefName = 'main' }}
$r = Get-MergeRefusal -Pr $p -Sha '{HEAD}' -RequestId '{request_id}'
"[[$r]]"
"""
    out = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", program],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    answer = out.stdout.strip().splitlines()[-1]
    assert answer.startswith("[[") and answer.endswith("]]"), out.stdout
    return answer[2:-2], calls.read_text(encoding="utf-8").splitlines()


@needs_pwsh
class TestTheScriptRefusesBeforeItMerges:
    def test_the_live_binding_lets_it_merge(self, tmp_path: Path) -> None:
        refusal, calls = _refusal(tmp_path, _summary(), MERGE_BASE)

        assert refusal == ""
        assert any(f"repos/{REPO}/compare/main...{HEAD}" in c for c in calls), calls

    def test_a_moved_merge_base_refuses(self, tmp_path: Path) -> None:
        refusal, _ = _refusal(tmp_path, _summary(), MOVED)

        assert "merge base" in refusal

    def test_a_check_without_a_binding_refuses(self, tmp_path: Path) -> None:
        refusal, _ = _refusal(tmp_path, "Approved by someone", MERGE_BASE)

        assert refusal

    def test_no_check_at_all_refuses(self, tmp_path: Path) -> None:
        refusal, _ = _refusal(tmp_path, None, MERGE_BASE)

        assert refusal

    def test_another_records_approval_refuses(self, tmp_path: Path) -> None:
        refusal, _ = _refusal(tmp_path, _summary(), MERGE_BASE, request_id="r2")

        assert "r2" in refusal


def test_the_merge_step_compares_the_binding_between_the_wait_and_the_merge() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    wait = script.index("$c = Wait-IndependentReview $sha")
    compare = script.index(
        "$why = Get-MergeRefusal -Pr $p -Sha $sha -RequestId ($reqs[$n].id)", wait
    )
    refuse = script.index("if ($why) { Drop $n", compare)
    merge = script.index("gh pr merge $n", refuse)

    assert wait < compare < refuse < merge
    assert script.count("gh pr merge $n") == 1, "a second merge that skips the comparison"
