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
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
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
from tests.test_deploy_stack_target import (
    a_run,
    commands,
    deploys,
    hexof,
    last,
    on_stack,
    promoted_world,
    stack,
)

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not on PATH")

TOKEN = "admin-not-a-real-token"
PERIMETER = "perimeter-not-a-real-token"
WHY = "the scanner feed moved, not this code"
RAISED = {**ratchet(False, "score_raised"), "baseline_score": 40.0, "candidate_score": 40.6,
          "score_delta": 0.6}


def hand(tmp_path: Path, cli: str, *says: str, w: dict[str, Any] | None = None,
         prelude: str = "", ask: bool = True, **kw: Any) -> dict[str, Any]:
    """Run Deploy-ByHand.ps1. `says` answers each visible prompt in turn; a
    hidden prompt gets TOKEN. `ask=False` leaves the real Read-Host and the
    real test for a person, in a session that cannot be asked."""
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
                 prelude=stand_in + secure + prelude, person=ask, **kw)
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
        (tmp_path / "deploy.lock" / "owner.json").write_text(json.dumps(
            {"pid": 63619, "holder": "x", "started_at": "2026-12-30T00:00:00Z", "token": "t"}))
        r = hand(tmp_path, f"-Action Deploy -Tag {SHA} -Force -Reason '{WHY}'")

        assert r["code"] == 75, r["output"]
        assert commands(r) == [] and r["asked"] == [] and r["typed"] == []
        assert r["lock_left"]
        assert "Get-Process -Id 63619" in r["output"] and "-Action Check" in r["output"]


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
        said = result_lines(r["output"])[0]
        assert said["outcome"] == "held"
        # What `Past` plays is what a real run writes, for the task to keep.
        as_played = Past()
        as_played.ship(SHA, task=True)
        played = as_played.tried[0]["releases"][0]
        assert [s.keys() for s in said["steps"]] == [s.keys() for s in played["steps"]]
        assert said["before"] == played["before"]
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
        assert "-Force -Reason" not in r["output"] and "-Action Back" in r["output"]

    @pytest.mark.parametrize(("answer", "says", "force"), [
        (RAISED, f"-Action Deploy -Tag {SHA} -Force -Reason", True),
        (ratchet(False, "evaluation_failed"), "the reset in D-183 point 15", False),
        (ratchet(False, "introduced_blocking"), "Ship a commit that the ratchet allows", False),
        ({"error": "a proxy's page"}, "Run this again once the platform answers", False),
        ({**ALLOW, "baseline_score": 40.0, "candidate_score": 40.3},
         f"without -Force: .\\Deploy-ByHand.ps1 -Action Deploy -Tag {SHA}", False),
    ], ids=["raised", "evaluation-failed", "introduced", "unread", "the-tasks-rise"])
    def test_a_refusal_names_a_step_that_works(
        self, tmp_path: Path, answer: dict[str, Any], says: str, force: bool,
    ) -> None:
        # The last one is the unattended caller's own refusal.
        by_task = says.startswith("without")
        r = (on_stack(tmp_path, world(), answers=[answer]) if by_task else
             hand(tmp_path, f"-Action Deploy -Tag {SHA}", answers=[answer]))

        assert r["code"] == 3, r["output"]
        assert says in r["output"], r["output"]
        assert ("-Force -Reason" in r["output"]) is force
        assert "deploy the fix with" not in r["output"]
        assert "-Action Back" in r["output"] and "own console" in r["output"]

    def test_an_older_commit_is_sent_to_back(self, tmp_path: Path) -> None:
        older = """
function git {
  $all = $args -join ' '; $global:LASTEXITCODE = 0
  if ($all -match 'rev-parse --verify --quiet ([0-9a-f]+)') { return $Matches[1] }
  if ($all -match 'rev-list --count') { return 3 }
}
"""
        r = hand(tmp_path, f"-Action Deploy -Tag {SHA}", prelude=older)

        assert r["code"] == 3, r["output"]
        assert "kind=downgrade_refused" in r["output"]
        assert "-Action Back" in r["output"] and "-Restore" not in r["output"]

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

    @pytest.mark.parametrize("cli", ["-AdminToken $pt", "", "-AdminToken $pt -PerimeterToken $pt"])
    def test_a_piped_y_does_not_force(self, tmp_path: Path, cli: str) -> None:
        """A session that is NOT started with -NonInteractive, its input piped:
        a token by parameter, by environment or by that input, and every y."""
        secure = f"$pt = ConvertTo-SecureString '{TOKEN}' -AsPlainText -Force\n"
        env = f"$env:MYKRONOS_ADMIN_TOKEN = '{TOKEN}'\n"
        typed = "y\ny\n" if cli else f"{TOKEN}\ny\ny\n"
        r = on_stack(tmp_path, world(), "-Force", "-ForceReason", WHY, *cli.split(),
                     answers=[RAISED], prelude=secure + env, stdin=typed)

        assert r["code"] == 3, r["output"]
        assert deploys(r) == [] and not events(r, "override")
        assert "kind=usage" in r["output"] and r["asked"] == []

    @pytest.mark.parametrize("cli", [
        f"-Action Deploy -Tag {SHA} -AdminToken $pt",
        f"-Action Deploy -Tag {SHA} -Force -Reason '{WHY}'",
        f"-Action Back -Reason '{WHY}'",
    ])
    def test_a_piped_y_is_nobodys_y(self, tmp_path: Path, cli: str) -> None:
        past = ran() if "Back" in cli else Past()
        r = hand(tmp_path, cli, ask=False, answers=[RAISED if "Force" in cli else ALLOW],
                 stdin="y\ny\ny\n", stack=past.host, ledger_lines=past.ledger)

        assert r["code"] == 3, r["output"]
        assert "input is redirected" in r["output"]
        assert deploys(r) == [] and not r["lock_left"]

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


X, A, B, C, D = RUNNING, SHA, OTHER, "c" * 40, "d" * 40
SERVICES = ("mykronos-backend", "mykronos-frontend")
PAIR = {X: (PREV_BACK, PREV_FRONT), A: (BACK, FRONT)} | {
    tag: tuple(f"sha256:{hashlib.sha256((tag + svc).encode()).hexdigest()}" for svc in SERVICES)
    for tag in (B, C, D)}


class Past:
    """What was done to the stack host, in order, with the deploy tool's own
    `last` after each call, and what this PC (`ledger`) and the Auto Deploy
    task (`tried`) wrote down of it. X ran first."""

    def __init__(self) -> None:
        self.host = stack()
        self.ledger: list[dict[str, Any]] = []
        self.tried: list[dict[str, Any]] = []
        self.clock = datetime(2026, 12, 30, 1, tzinfo=UTC)

    def now(self) -> str:
        return f"{self.clock:%Y-%m-%dT%H:%M:%SZ}"

    def call(self, svc: str, verb: str, tag: str, outcome: str = "ok",
             late: int = 0) -> dict[str, Any]:
        """One call to the tool, whoever makes it."""
        self.clock += timedelta(minutes=16)
        sent = self.now()
        self.clock += timedelta(minutes=late)
        s = self.host["services"][svc]
        digest, prior = hexof(PAIR[tag][SERVICES.index(svc)]), s["pinned"]
        if (verb, outcome) == ("deploy", "ok"):
            s.update(pinned=digest, running=digest, sha=tag)
        ident = f"{self.clock:%Y%m%dT%H%M%SZ}-0a1b2c"
        s["last"] = last(outcome, digest, tag, verb) | {"id": ident}
        return {"sent_at": sent, "verb": verb, "svc": svc, "digest": digest, "outcome": outcome,
                "kind": None, "step": None, "id": ident, "exit": 0, "prior": prior}

    def console(self, tag: str) -> None:
        """Somebody deploys at the stack host's own console."""
        for svc in SERVICES:
            self.call(svc, "deploy", tag)

    def ship(self, tag: str, back: bool = False, task: bool = False, refused: bool = False,
             cut: int | None = None, late: int = 0, sign: bool = True,
             between: Callable[[], Any] | None = None) -> None:
        """A deploy or a BACK from this PC, or the task's deploy. `refused`: at
        the first check. `cut`: this call was sent and the window closed; the
        host finished it, `late` minutes after it was sent. `between` happens
        just before the frontend's deploy."""
        was = {svc: dict(self.host["services"][svc]) for svc in SERVICES}
        before = {svc: {"digest": s["pinned"], "sha": s["sha"],
                        "last": {k: s["last"][k] for k in ("id", "verb", "digest")}}
                  for svc, s in was.items()}
        previous, nonce = was[SERVICES[0]]["sha"], f"{len(self.ledger):032x}"
        old = [f"sha256:{was[svc]['pinned']}" for svc in SERVICES]
        text = f"pair|{tag}|{previous}|{old[0]}|{old[1]}|{nonce}"
        mac = hmac.new(LEDGER_KEY.encode(), text.encode(), hashlib.sha256).hexdigest()
        lines = [{"event": "back" if back else "deploying", "target": "stack-deploy", "tag": tag,
                  "previous": previous, "nonce": nonce, "at": self.now(), "before": before,
                  "switch_back_backend": old[0], "switch_back_frontend": old[1],
                  "pair_mac": mac if sign else "0" * 64}]
        steps = []
        for n, (verb, svc) in enumerate((v, s) for v in ("check", "deploy") for s in SERVICES):
            if n == 3 and between:
                between()
            step = {"n": n, **self.call(svc, verb, tag, "refused" if refused else "ok",
                                        late if n == cut else 0)}
            line = {"event": "stack_call", "nonce": nonce, "tag": tag}
            lines.append({**line, **step, "outcome": "sent", "id": None, "prior": None})
            if n == cut:
                break
            lines.append({**line, **step})
            steps.append(step)
            if refused:
                break
        if not task:
            self.ledger += lines
            return
        kept = [e for e in self.tried if e["sha"] == tag]
        self.tried = [e for e in self.tried if e["sha"] != tag] + [{
            "sha": tag, "previous": previous, "attempted": not refused, "at": self.now(),
            "result": "not_attempted" if refused else "success",
            "releases": [r for e in kept for r in e["releases"]]
            + [{"before": before, "steps": steps}]}]


def ran(tag: str = SHA, **kw: Any) -> Past:
    """`tag` over X, by hand, and nothing since."""
    past = Past()
    past.ship(tag, **kw)
    return past


def drift(p: Past) -> None:
    """The console's break-glass: a pin edited by hand, which no call records."""
    p.host["services"][SERVICES[1]].update(pinned="7" * 64, running="7" * 64)


class TestBack:
    CLI = f"-Action Back -Reason '{WHY}'"

    def test_it_puts_the_pair_back_while_mykronos_and_concourse_are_down(
        self, tmp_path: Path,
    ) -> None:
        told, caller = recorder(tmp_path)
        past = ran()
        r = hand(tmp_path, self.CLI, "y", w=world(down=True), stack=past.host,
                 ledger_lines=past.ledger, caller=caller,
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
        r = hand(tmp_path / "b", self.CLI, "y", w=world(down=True), stack=first["stack"],
                 ledger_lines=first["ledger"])

        assert r["code"] == 0, r["output"]
        assert "signed ledger line" in r["output"]
        assert r["stack"]["services"]["mykronos-backend"]["sha"] == RUNNING
        # And its own lines are read by the next one: it goes back once.
        (tmp_path / "c").mkdir()
        r = hand(tmp_path / "c", self.CLI, "y", stack=r["stack"], ledger_lines=r["ledger"])
        assert r["code"] == 3 and "goes back once" in r["output"], r["output"]

    def test_a_deploy_whose_answer_was_lost_still_has_its_way_back(self, tmp_path: Path) -> None:
        for name in ("a", "b"):
            (tmp_path / name).mkdir()
        first = hand(tmp_path / "a", f"-Action Deploy -Tag {SHA}", "y", stack=stack(
            {"deploy mykronos-frontend": [{"outcome": "ok", "drop": True}]}))
        assert first["code"] == 0, first["output"]
        r = hand(tmp_path / "b", "-Action Check", stack=first["stack"],
                 ledger_lines=first["ledger"])

        assert f"BACK goes to {RUNNING}" in r["output"], r["output"]

    def test_the_tasks_newer_deploy_goes_back_by_the_publish_record(self, tmp_path: Path) -> None:
        state = tmp_path / "attempts.json"
        past = ran()
        past.ship(OTHER, task=True)
        state.write_text(json.dumps(past.tried))
        r = hand(tmp_path, f"{self.CLI} -TaskState '{state}'", "y", stack=past.host,
                 ledger_lines=past.ledger)

        assert r["code"] == 0, r["output"]
        assert "CI's publish record" in r["output"]
        assert deploys(r)[-2:] == [f"deploy mykronos-backend {hexof(BACK)} {SHA}",
                                   f"deploy mykronos-frontend {hexof(FRONT)} {SHA}"]

    def test_a_back_stopped_halfway_can_be_finished(self, tmp_path: Path) -> None:
        past = ran()
        past.ship(RUNNING, back=True, cut=2)
        r = hand(tmp_path, self.CLI, "y", stack=past.host, ledger_lines=past.ledger)

        assert r["code"] == 0, r["output"]
        assert {s["sha"] for s in r["stack"]["services"].values()} == {RUNNING}

    def test_a_failed_frontend_is_reported_and_not_called_done(self, tmp_path: Path) -> None:
        past = ran()
        past.host["script"] = {"deploy mykronos-frontend": [{"outcome": "rolled_back"}]}
        r = hand(tmp_path, self.CLI, "y", ledger_lines=past.ledger, stack=past.host)

        assert r["code"] == 1, r["output"]
        assert events(r, "back_result")[0]["outcome"] == "switched_back"

    @pytest.mark.parametrize(("sign", "running", "cli", "prelude", "says"), [
        (False, {}, "", "", "neither a signed line of this host nor CI's publish record"),
        (True, {"running": "7" * 64}, "", "", "drift"),
        (True, {}, "-TaskState .", "", "cannot be read"),
        (True, {}, "", "function Add-Content { throw 'disk full' }", "could not be written"),
    ], ids=["unsigned", "drift", "task-record-unreadable", "reason-not-recorded"])
    def test_it_refuses_and_moves_nothing(
        self, tmp_path: Path, sign: bool, running: dict[str, Any], cli: str, prelude: str,
        says: str,
    ) -> None:
        # Typed prompts are not kept once Add-Content is broken; the ssh calls are.
        stub = "function global:Read-Host { return 'y' }\n" + prelude if prelude else ""
        past = ran(sign=sign)
        past.host["services"]["mykronos-frontend"].update(running)
        r = hand(tmp_path, f"{self.CLI} {cli}", "y", w=world(down=True), stack=past.host,
                 ledger_lines=past.ledger, prelude=stub)

        assert r["code"] == 3, r["output"]
        assert says in r["output"]
        assert deploys(r) == []
        assert not r["lock_left"]

    @pytest.mark.parametrize(("past", "to"), [
        # What the review showed going to the wrong commit (its cases 2, 3 and 9).
        (lambda p: (p.ship(A), p.console(B), p.console(A)), None),
        (lambda p: (p.ship(C), p.ship(B, refused=True), p.ship(D), p.console(B)), None),
        (lambda p: (p.ship(A), p.ship(B, task=True), p.ship(C, task=True), p.console(A)), None),
        # Its others: these were right and stay right.
        (lambda p: (p.ship(A), p.console(B)), None),
        (lambda p: (p.ship(C), p.ship(B, refused=True), p.ship(D)), C),
        (lambda p: (p.ship(A), p.ship(X, back=True)), "goes back once"),
        (lambda p: (p.ship(A), p.ship(X, back=True, refused=True)), X),
        (lambda p: (p.ship(A), p.ship(X, back=True, cut=2)), X),
        (lambda p: (p.ship(A), p.ship(B, cut=2)), A),
        (lambda p: (p.ship(A), p.ship(B, cut=3)), A),
        # The first BACK on a new host: nothing on record was sent to it.
        (lambda p: p.console(A), None),
        (lambda p: (p.ship(A), [e.pop("target", None) for e in p.ledger]), None),
        # The tool keeps its newest call only, so a check hides what it covers.
        (lambda p: (p.ship(A), p.call(SERVICES[1], "check", D)), None),
        (lambda p: (p.ship(A), drift(p)), "changed by hand"),
        (lambda p: p.ship(A, between=lambda: p.call(SERVICES[1], "deploy", D)), "something else"),
        (lambda p: p.ship(A, cut=3, late=60), None),
        # A deploy over two different commits replaced no pair.
        (lambda p: (p.call(SERVICES[0], "deploy", B), p.ship(A)), "two different commits"),
    ], ids=["console-away-and-back", "held-then-console", "task-unread-then-console",
            "console-over-it", "a-refused-one-between", "back-once", "back-moved-nothing",
            "back-halfway", "deploy-halfway", "deploy-cut-at-its-end", "nothing-on-record",
            "another-targets-ledger", "a-check-at-the-console", "break-glass",
            "something-in-between", "a-late-call", "over-a-split"])
    def test_it_offers_only_what_really_ran_before(
        self, tmp_path: Path, past: Callable[[Past], Any], to: str | None,
    ) -> None:
        p = Past()
        past(p)
        r = hand(tmp_path, "-Action Check", w=world(down=True), stack=p.host,
                 ledger_lines=p.ledger)

        assert r["code"] == 0, r["output"]
        if to in PAIR:
            assert f"BACK goes to {to}" in r["output"], r["output"]
            return
        assert "BACK goes to" not in r["output"], r["output"]
        assert f"BACK would refuse: {'' if to else 'the newest call'}" in r["output"]
        assert to is None or to in r["output"], r["output"]
        assert "-Action Deploy" in r["output"] and "own console" in r["output"], "the ways out"

    def test_the_watcher_keeps_what_its_deploy_sent(self, tmp_path: Path) -> None:
        past = Past()
        past.ship(SHA, task=True)
        sent = past.tried[0]["releases"][0]
        r = on_stack(tmp_path, promoted_world(), live_run=a_run(SERVICES, 0, "held", sent=sent))
        memo = tmp_path / "watch" / "attempts.json"

        kept = json.loads(memo.read_text(encoding="utf-8"))[0].get("releases")
        assert kept == [sent], r["output"]
        r = hand(tmp_path, f"-Action Check -TaskState '{memo}'", stack=past.host)
        assert "BACK would refuse" in r["output"] and "publish record" in r["output"], r["output"]

    def test_the_tasks_refused_tries_do_not_hide_what_ran_before(self, tmp_path: Path) -> None:
        past = ran()
        past.ship(B, task=True, refused=True)
        past.ship(B, task=True, refused=True)
        state = tmp_path / "attempts.json"
        state.write_text(json.dumps(past.tried))
        r = hand(tmp_path, f"-Action Check -TaskState '{state}'", stack=past.host,
                 ledger_lines=past.ledger)

        assert f"BACK goes to {RUNNING}" in r["output"], r["output"]

    def test_a_deploy_that_lands_while_it_asks_stops_it(self, tmp_path: Path) -> None:
        """Someone at the console, there and back again, while the y is waited for."""
        past = ran()
        world_file = tmp_path / "stack-world.json"
        later = f"""
function global:Read-Host {{
  $w = Get-Content -Raw '{world_file}' | ConvertFrom-Json -AsHashtable
  $w['services']['mykronos-backend']['last']['id'] = '20261230T235900Z-ffffff'
  $w | ConvertTo-Json -Depth 8 | Set-Content '{world_file}'; return 'y' }}
"""
        r = hand(tmp_path, self.CLI, stack=past.host, ledger_lines=past.ledger, prelude=later)

        assert r["code"] == 3, r["output"]
        assert "while you were asked" in r["output"]
        assert deploys(r) == [] and not events(r, "back")


class TestItContactsNothingWhenAskedNotTo:
    @pytest.mark.parametrize("cli", [
        "-Action Check", f"-Action Deploy -Tag {SHA}",
        f"-Action Deploy -Tag {SHA} -Force", "-Action Back",
    ])
    def test_a_dry_run(self, tmp_path: Path, cli: str) -> None:
        ledger = ran().ledger
        r = hand(tmp_path, f"{cli} -DryRun", ledger_lines=ledger)

        assert r["code"] == 0, r["output"]
        assert commands(r) == [] and r["asked"] == [] and r["reads"] == [] and r["web"] == []
        assert r["typed"] == [] and r["ledger"] == ledger
        assert not r["lock_left"]

    def test_the_check_reads_status_only(self, tmp_path: Path) -> None:
        past = ran()
        r = hand(tmp_path, "-Action Check", stack=past.host, ledger_lines=past.ledger)

        assert r["code"] == 0, r["output"]
        assert f"BACK goes to {RUNNING}" in r["output"]
        assert deploys(r) == [] and r["typed"] == [] and r["ledger"] == past.ledger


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
