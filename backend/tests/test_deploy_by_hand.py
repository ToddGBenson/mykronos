"""Deploy-ByHand.ps1 (TheHub #63619): a person deploys, forces or goes back on
the stack-deploy target. The unattended caller can do none of the three.

The whole of Deploy-ByHand.ps1 and deploy.ps1 runs here, through the harness
of test_deploy_fast_path.py, with `ssh` played by StackDeployStub.ps1. No
real host, token or key: `Read-Host` answers from a list, and what it was
asked is kept.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.test_deploy_fast_path import (
    ALLOW,
    BACK,
    CALLER,
    FRONT,
    LEDGER_KEY,
    OTHER,
    PREV_BACK,
    PREV_FRONT,
    RUNNING,
    SHA,
    ratchet,
    result_lines,
    world,
)
from tests.test_deploy_stack_target import commands, deploys, hexof, on_stack, stack

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not on PATH")

TOKEN = "admin-not-a-real-token"
PERIMETER = "perimeter-not-a-real-token"
WHY = "the scanner feed moved, not this code"
RAISED = {**ratchet(False, "score_raised"), "baseline_score": 40.0, "candidate_score": 40.6,
          "score_delta": 0.6}


def hand(tmp_path: Path, cli: str, *says: str, w: dict[str, Any] | None = None,
         prelude: str = "", ask: bool = True, **kw: Any) -> dict[str, Any]:
    """Run Deploy-ByHand.ps1. `says` answers each visible prompt in turn; a
    hidden prompt gets TOKEN. `ask=False` leaves the real Read-Host, in a
    session that cannot be asked."""
    typed = tmp_path / "typed.txt"
    typed.unlink(missing_ok=True)
    answers = ",".join(f"'{s}'" for s in says)
    stand_in = f"""
$global:Says = [Collections.Queue]::new(@({answers}))
function global:Read-Host {{ param($Prompt, [switch]$AsSecureString)
  Add-Content -LiteralPath '{typed}' -Value "$AsSecureString $Prompt"
  if ($AsSecureString) {{ return (ConvertTo-SecureString '{TOKEN}' -AsPlainText -Force) }}
  return $global:Says.Dequeue()
}}
""" if ask else ""
    secure = f"$pt = ConvertTo-SecureString '{PERIMETER}' -AsPlainText -Force\n"
    r = on_stack(tmp_path, w if w is not None else world(), by_hand=cli,
                 prelude=stand_in + secure + prelude, **kw)
    r["typed"] = typed.read_text(encoding="utf-8").splitlines() if typed.exists() else []
    r["lock_left"] = (tmp_path / "deploy.lock").exists()
    everything = r["output"] + json.dumps(r["ledger"]) + json.dumps(r["stack"])
    for secret in (TOKEN, PERIMETER, LEDGER_KEY):
        assert secret not in everything
    return r


def events(r: dict[str, Any], name: str) -> list[dict[str, Any]]:
    return [e for e in r["ledger"] if e.get("event") == name]


def recorder(tmp_path: Path) -> tuple[Path, str]:
    told = tmp_path / "told.txt"
    script = tmp_path / "recorder.ps1"
    script.write_text(f"Set-Content -LiteralPath '{told}' -Value "
                      "\"$args|$env:MYKRONOS_DEPLOY_DETAIL\"\n", encoding="utf-8")
    return told, f"{CALLER}MYKRONOS_DEPLOY_RECORDER={script}\n"


class TestDeploy:
    def test_it_records_the_question_asks_and_deploys_both(self, tmp_path: Path) -> None:
        told, caller = recorder(tmp_path)
        rise = {**ALLOW, "baseline_score": 40.0, "candidate_score": 40.3, "score_delta": 0.3}
        r = hand(tmp_path, f"-Action Deploy -Tag {SHA} -PerimeterToken $pt", "y",
                 answers=[rise], caller=caller)

        assert r["code"] == 0, r["output"]
        # The recorded question, with the person's token: an allowed rise ships.
        assert r["asked_how"] == [f"Post Bearer {TOKEN}"]
        assert "Score 40 -> 40.3 (rise 0.3" in r["output"]
        assert "[not_raised] because not_raised" in r["output"]
        assert [t.split()[0] for t in r["typed"]] == ["True", "False"]
        assert deploys(r)[-2:] == [f"deploy mykronos-backend {hexof(BACK)} {SHA}",
                                   f"deploy mykronos-frontend {hexof(FRONT)} {SHA}"]
        assert r["notes"] == [f"{SHA} {RUNNING}"]
        assert "-Action Back" in r["output"] and RUNNING in r["output"]
        assert not r["lock_left"]
        said, detail = told.read_text(encoding="utf-8").strip().split("|", 1)
        assert f"--sha {SHA}" in said
        assert json.loads(detail)["backend_digest"] == BACK
        assert json.loads(detail)["forced"] is False

    @pytest.mark.parametrize("answer", ["n", "Y", ""])
    def test_anything_but_y_deploys_nothing(self, tmp_path: Path, answer: str) -> None:
        r = hand(tmp_path, f"-Action Deploy -Tag {SHA}", answer)

        assert r["code"] == 3, r["output"]
        assert "kind=declined" in r["output"]
        assert deploys(r) == [] and not events(r, "deploying")
        assert not r["lock_left"]

    def test_a_y_about_another_running_commit_deploys_nothing(self, tmp_path: Path) -> None:
        r = hand(tmp_path, f"-Action Deploy -Tag {SHA}", "y",
                 answers=[{**ALLOW, "deployed_sha": OTHER}])

        assert r["code"] == 3, r["output"]
        assert "kind=running_moved" in r["output"]
        assert deploys(r) == []

    def test_a_missing_tool_is_said_before_the_token_is_asked_for(self, tmp_path: Path) -> None:
        r = hand(tmp_path, f"-Action Deploy -Tag {SHA}",
                 stack=stack({"status mykronos-backend": [{"unsent": True}]}))

        assert r["code"] == 3, r["output"]
        assert "installed at that host's own console" in r["output"]
        assert r["typed"] == [] and r["asked"] == []

    def test_a_lock_left_behind_refuses_before_anything(self, tmp_path: Path) -> None:
        (tmp_path / "deploy.lock").mkdir()
        r = hand(tmp_path, f"-Action Deploy -Tag {SHA} -Force -Reason '{WHY}'")

        assert r["code"] == 75, r["output"]
        assert commands(r) == [] and r["asked"] == [] and r["typed"] == []
        assert r["lock_left"]


class TestForce:
    CLI = f"-Action Deploy -Tag {SHA} -Force -Reason '{WHY}'"

    def test_a_raised_score_ships_after_a_second_y_and_is_recorded(self, tmp_path: Path) -> None:
        told, caller = recorder(tmp_path)
        r = hand(tmp_path, self.CLI, "y", "y", answers=[RAISED], caller=caller)

        assert r["code"] == 0, r["output"]
        assert len([t for t in r["typed"] if t.startswith("False")]) == 2
        line = events(r, "override")[0]
        assert (line["reason"], line["tag"], line["baseline_score"], line["candidate_score"]) == (
            WHY, SHA, 40.0, 40.6)
        assert result_lines(r["output"])[0]["outcome"] == "held"
        detail = json.loads(told.read_text(encoding="utf-8").strip().split("|", 1)[1])
        assert (detail["forced"], detail["reason"], detail["candidate_score"]) == (True, WHY, 40.6)

    def test_without_the_second_y_nothing_is_overridden(self, tmp_path: Path) -> None:
        r = hand(tmp_path, self.CLI, "y", "n", answers=[RAISED])

        assert r["code"] == 3, r["output"]
        assert deploys(r) == [] and not events(r, "override")

    def test_a_refusal_without_force_stays_a_refusal(self, tmp_path: Path) -> None:
        r = hand(tmp_path, f"-Action Deploy -Tag {SHA}", answers=[RAISED])

        assert r["code"] == 3, r["output"]
        assert "kind=risk_refused" in r["output"]
        assert deploys(r) == []

    @pytest.mark.parametrize(("answer", "world_change", "says"), [
        (ratchet(False, "introduced_blocking", "score_raised"), {}, "introduced_blocking"),
        ({**RAISED, "introduced_blocking_ids": ["f-1"]}, {}, "introduces a critical or high"),
        ({k: v for k, v in RAISED.items() if k != "introduced_blocking_ids"}, {},
         "does not say whether"),
        (ratchet(False, "evaluation_failed"), {}, "evaluation_failed"),
        (ratchet(False, "no_decision"), {}, "no verdict (unjudged)"),
        ({"error": "a proxy's page"}, {}, "no verdict (unasked)"),
        (ratchet(False), {}, "names no reason"),
        (RAISED, {"mykronos_frontend": {"sha": OTHER}}, "different commits"),
        ({**RAISED, "deployed_sha": OTHER}, {}, "judged against"),
    ], ids=["introduced", "blocking-ids", "ids-missing", "evaluation-failed", "unscored",
            "unread", "no-reason", "split", "other-baseline"])
    def test_it_never_passes_anything_else(
        self, tmp_path: Path, answer: dict[str, Any], world_change: dict[str, Any], says: str,
    ) -> None:
        r = hand(tmp_path, self.CLI, "y", "y", answers=[answer], stack=stack(**world_change))

        assert r["code"] == 3, r["output"]
        assert "kind=force_refused" in r["output"]
        assert says in r["output"]
        assert deploys(r) == [] and not events(r, "override")

    def test_its_token_is_typed_never_passed(self, tmp_path: Path) -> None:
        r = hand(tmp_path, f"{self.CLI} -AdminToken $pt", "y", "y", answers=[RAISED])

        assert r["code"] == 3, r["output"]
        assert "takes no token from a caller" in r["output"]
        assert r["asked"] == []


class TestTheUnattendedCallerCannotForce:
    def test_force_without_a_persons_token_refuses_before_asking(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world(), "-Force", "-ForceReason", WHY, answers=[RAISED])

        assert r["code"] == 3, r["output"]
        assert "kind=usage" in r["output"] and "An unattended run cannot force" in r["output"]
        assert r["asked"] == [] and deploys(r) == []
        assert not events(r, "override")

    def test_a_token_as_text_is_not_one(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world(), "-AdminToken", "some-text", "-Force", "-ForceReason", WHY,
                     answers=[RAISED])

        assert r["code"] == 3
        assert "AdminToken" in r["output"]
        assert r["asked"] == [] and commands(r) == []

    @pytest.mark.parametrize("cli", [
        f"-Action Deploy -Tag {SHA} -Force -Reason '{WHY}'",
        f"-Action Deploy -Tag {SHA} -AdminToken $pt",
    ])
    def test_a_session_that_cannot_be_asked_deploys_nothing(
        self, tmp_path: Path, cli: str,
    ) -> None:
        # The harness runs pwsh -NonInteractive, as the task runs its child.
        r = hand(tmp_path, cli, ask=False)

        assert r["code"] != 0, r["output"]
        assert deploys(r) == []
        assert not events(r, "deploying") and not events(r, "override")
        assert not r["lock_left"]


def shipped(tag: str = SHA, previous: str = RUNNING, at: str = "2026-12-30T10:00:00Z",
            sign: bool = True) -> dict[str, Any]:
    """The ledger line of a deploy by hand of `tag` over `previous`."""
    nonce = tag[:8] + "nonce"
    text = f"pair|{tag}|{previous}|{PREV_BACK}|{PREV_FRONT}|{nonce}"
    mac = hmac.new(LEDGER_KEY.encode(), text.encode(), hashlib.sha256).hexdigest()
    return {"event": "deploying", "tag": tag, "previous": previous, "nonce": nonce, "at": at,
            "switch_back_backend": PREV_BACK, "switch_back_frontend": PREV_FRONT,
            "pair_mac": mac if sign else "0" * 64}


def after(tag: str = SHA, script: dict[str, Any] | None = None, **change: Any) -> dict[str, Any]:
    """The stack host once `tag` was deployed with BACK and FRONT."""
    new = {"sha": tag}
    s = stack(script, mykronos_backend={"pinned": hexof(BACK), "running": hexof(BACK), **new},
              mykronos_frontend={"pinned": hexof(FRONT), "running": hexof(FRONT), **new})
    for svc, fields in change.items():
        s["services"][svc.replace("_", "-")].update(fields)
    return s


ON_PREVIOUS = {"pinned": hexof(PREV_BACK), "running": hexof(PREV_BACK), "sha": RUNNING}


class TestBack:
    CLI = f"-Action Back -Reason '{WHY}'"

    def test_it_puts_the_pair_back_while_mykronos_and_concourse_are_down(
        self, tmp_path: Path,
    ) -> None:
        told, caller = recorder(tmp_path)
        r = hand(tmp_path, self.CLI, "y", w=world(down=True), stack=after(),
                 ledger_lines=[shipped()], caller=caller,
                 prelude="function Invoke-WebRequest { throw 'no route to host' }")

        assert r["code"] == 0, r["output"]
        assert r["asked"] == [], "BACK asks MyKronos nothing"
        assert deploys(r)[-2:] == [f"deploy mykronos-backend {hexof(PREV_BACK)} {RUNNING}",
                                   f"deploy mykronos-frontend {hexof(PREV_FRONT)} {RUNNING}"]
        assert "the public health URL does not answer" in r["output"]
        line = events(r, "back")[0]
        assert (line["tag"], line["previous"], line["reason"]) == (RUNNING, SHA, WHY)
        assert events(r, "back_result")[0]["outcome"] == "held"
        assert json.loads(told.read_text(encoding="utf-8").split("|", 1)[1])["reason"] == WHY
        assert [t.split()[0] for t in r["typed"]] == ["False"], "no token is asked for"
        assert not r["lock_left"]

    def test_a_deploy_by_hand_leaves_a_line_it_can_go_back_by(self, tmp_path: Path) -> None:
        for name in ("a", "b"):
            (tmp_path / name).mkdir()
        first = hand(tmp_path / "a", f"-Action Deploy -Tag {SHA}", "y")
        r = hand(tmp_path / "b", self.CLI, "y", w=world(down=True), stack=after(),
                 ledger_lines=first["ledger"])

        assert r["code"] == 0, r["output"]
        assert "signed ledger line" in r["output"]
        assert r["stack"]["services"]["mykronos-backend"]["sha"] == RUNNING

    def test_the_tasks_newer_deploy_goes_back_by_the_publish_record(self, tmp_path: Path) -> None:
        state = tmp_path / "attempts.json"
        state.write_text(json.dumps([{"sha": OTHER, "previous": SHA, "attempted": True,
                                      "result": "ok", "at": "2026-12-30T12:00:00Z"}]))
        r = hand(tmp_path, f"{self.CLI} -TaskState '{state}'", "y", stack=after(
            OTHER, mykronos_backend={"pinned": "7" * 64, "running": "7" * 64},
            mykronos_frontend={"pinned": "8" * 64, "running": "8" * 64}),
            ledger_lines=[shipped()])

        assert r["code"] == 0, r["output"]
        assert "CI's publish record" in r["output"]
        assert deploys(r)[-2:] == [f"deploy mykronos-backend {hexof(BACK)} {SHA}",
                                   f"deploy mykronos-frontend {hexof(FRONT)} {SHA}"]

    def test_a_back_stopped_halfway_can_be_finished(self, tmp_path: Path) -> None:
        r = hand(tmp_path, self.CLI, "y", stack=after(mykronos_backend=ON_PREVIOUS),
                 ledger_lines=[shipped(), {"event": "back", "tag": RUNNING, "previous": SHA,
                                           "at": "2026-12-30T11:00:00Z"}])

        assert r["code"] == 0, r["output"]
        assert {s["sha"] for s in r["stack"]["services"].values()} == {RUNNING}

    def test_a_failed_frontend_is_reported_and_not_called_done(self, tmp_path: Path) -> None:
        r = hand(tmp_path, self.CLI, "y", ledger_lines=[shipped()],
                 stack=after(script={"deploy mykronos-frontend": [{"outcome": "rolled_back"}]}))

        assert r["code"] == 1, r["output"]
        assert events(r, "back_result")[0]["outcome"] == "switched_back"

    @pytest.mark.parametrize(("lines", "now", "cli", "prelude", "says"), [
        ([], {}, "", "", "no deploy on record"),
        ([shipped(sign=False)], {}, "", "", "no signed ledger line"),
        ([shipped(), {"event": "back", "tag": SHA, "previous": OTHER,
                      "at": "2026-12-30T11:00:00Z"}], {}, "", "", "goes back once"),
        ([shipped()], {"mykronos_frontend": {"sha": OTHER}}, "", "", "neither shipped"),
        ([shipped()], {"mykronos_frontend": {"running": "7" * 64}}, "", "", "drift"),
        ([shipped()], {}, "-TaskState .", "", "cannot be read"),
        ([shipped()], {}, "", "function Add-Content { throw 'disk full' }", "could not be written"),
    ], ids=["no-record", "unsigned", "a-back-goes-back-once", "a-third-commit", "drift",
            "task-record-unreadable", "reason-not-recorded"])
    def test_it_refuses_and_moves_nothing(
        self, tmp_path: Path, lines: list[dict[str, Any]], now: dict[str, Any], cli: str,
        prelude: str, says: str,
    ) -> None:
        # Typed prompts are not kept once Add-Content is broken; the ssh calls are.
        stub = "function global:Read-Host { return 'y' }\n" + prelude if prelude else ""
        r = hand(tmp_path, f"{self.CLI} {cli}", "y", w=world(down=True), stack=after(**now),
                 ledger_lines=lines, prelude=stub)

        assert r["code"] == 3, r["output"]
        assert says in r["output"]
        assert deploys(r) == []
        assert not r["lock_left"]


class TestItContactsNothingWhenAskedNotTo:
    @pytest.mark.parametrize("cli", [
        "-Action Check", f"-Action Deploy -Tag {SHA}",
        f"-Action Deploy -Tag {SHA} -Force", "-Action Back",
    ])
    def test_a_dry_run(self, tmp_path: Path, cli: str) -> None:
        r = hand(tmp_path, f"{cli} -DryRun", ledger_lines=[shipped()])

        assert r["code"] == 0, r["output"]
        assert commands(r) == [] and r["asked"] == [] and r["reads"] == [] and r["web"] == []
        assert r["typed"] == [] and r["ledger"] == [shipped()]
        assert not r["lock_left"]

    def test_the_check_reads_status_only(self, tmp_path: Path) -> None:
        r = hand(tmp_path, "-Action Check", stack=after(), ledger_lines=[shipped()])

        assert r["code"] == 0, r["output"]
        assert f"BACK goes to {RUNNING}" in r["output"]
        assert deploys(r) == [] and r["typed"] == [] and r["ledger"] == [shipped()]


def test_ctrl_c_at_the_question_releases_the_lock_and_moves_nothing(tmp_path: Path) -> None:
    """Ctrl+C stops the pipeline, as PowerShell.Stop() does here."""
    hand(tmp_path, f"-Action Deploy -Tag {SHA} -DryRun")  # leaves the scratch tree
    at_prompt = tmp_path / "at-prompt.txt"
    script = tmp_path / "tree" / "deploy" / "mykronos" / "Deploy-ByHand.ps1"
    answer = json.dumps(ALLOW)
    lock = tmp_path / "deploy.lock"
    said = tmp_path / "said.txt"
    program = f"""
$p = [powershell]::Create()
$null = $p.AddScript(@'
function Invoke-RestMethod {{ return ('{answer}' | ConvertFrom-Json) }}
function git {{  # a forward deploy, as the harness's own stand-in answers it
  $all = $args -join ' '; $global:LASTEXITCODE = 1
  if ($all -match 'rev-parse --verify --quiet ([0-9a-f]+)') {{
    $global:LASTEXITCODE = 0; return $Matches[1] }}
  if ($all -match 'is-ancestor [0-9a-f]+ {SHA}') {{ $global:LASTEXITCODE = 0 }}
}}
function Read-Host {{ param($Prompt, [switch]$AsSecureString)
  if ($AsSecureString) {{ return (ConvertTo-SecureString '{TOKEN}' -AsPlainText -Force) }}
  Set-Content '{at_prompt}' "$(Test-Path '{lock}')"; Start-Sleep 60
  return 'y' }}
& '{script}' -Action Deploy -Tag {SHA} *>&1 | Add-Content '{said}'
'@)
$h = $p.BeginInvoke()
for ($i = 0; $i -lt 300 -and -not (Test-Path '{at_prompt}'); $i++) {{
  Start-Sleep -Milliseconds 200 }}
$p.Stop()
"lock $(Test-Path '{lock}') token [$env:MYKRONOS_DEPLOY_LOCK_TOKEN]"
"""
    env = {**os.environ, "MYKRONOS_DEPLOY_LOCK_DIR": str(lock),
           "MYKRONOS_OPERATOR_CONFIG": str(tmp_path / "endpoints.psd1"),
           "STACK_DEPLOY_STUB_STATE": str(tmp_path / "stack-world.json")}
    out = subprocess.run(["pwsh", "-NoProfile", "-Command", program], env=env,
                         capture_output=True, text=True, encoding="utf-8", timeout=200)

    assert at_prompt.exists(), out.stdout + out.stderr + said.read_text(encoding="utf-8")
    assert at_prompt.read_text().strip() == "True", "the lock is held while it asks"
    assert "lock False token []" in out.stdout, out.stdout + out.stderr
    calls = json.loads((tmp_path / "stack-world.json").read_text(encoding="utf-8-sig"))["calls"]
    assert calls and all(c[-1].startswith("status ") for c in calls)
