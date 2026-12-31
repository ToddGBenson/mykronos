"""deploy.ps1 -Fast with the stack-deploy target (TheHub #63477, G9e).

When the operator's private config sets `MykronosDeployTarget = 'stack-deploy'`
MyKronos production runs on the stack host, and deploy.ps1 deploys there by
asking the host's deploy tool over an ssh alias. Acceptance criteria this
file carries (the parse and every release branch are in
deploy/mykronos/tests/StackDeployClient.Tests.ps1):

1. Given a GO verdict, deploy.ps1 calls `check` then `deploy` for
   mykronos-backend and then mykronos-frontend, by the digests the verdict
   recorded, and nothing on this host is pulled, tagged or started. If the
   frontend fails, the backend is redeployed at its prior pair and deploy.ps1's
   own DEPLOY-RESULT says `switched_back`; any other non-ok result fails
   closed.
2. The caller never names thehub-backend.
3. Health is read at the public https name for the stack-deploy target; the
   local target still reads 127.0.0.1:8100 (every other deploy.ps1 test runs
   the local target, with the operator config pinned to a missing file).

And what the move of MyKronos off this host changed: there is no backend/.env
and no container here any more. Every run below on the stack-deploy target has
no backend/.env, a docker that fails every call, and must not call it once
(`on_stack`); its few values come from a file of its own.

Runs the whole of deploy.ps1 (and once the whole of Watch-AutoDeploy.ps1)
through test_deploy_fast_path.py's harness, with `ssh` played by
deploy/mykronos/tests/StackDeployStub.ps1, which answers in the tool's real
DEPLOY-RESULT / STACK-STATUS shapes.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.test_deploy_fast_path import (
    ALLOW,
    BACK,
    CALLER,
    FRONT,
    LEDGER_KEY,
    PREV_BACK,
    PREV_FRONT,
    ROOT,
    RUNNING,
    SHA,
    VIEWER,
    deploy,
    result_lines,
    world,
)

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not on PATH")

HUB = "https://mykronos.toddbenson.net"


def hexof(digest: str) -> str:
    return digest.split(":", 1)[1]


def last(outcome: str, digest: str, sha: str, verb: str = "deploy") -> dict[str, Any]:
    return {"id": "20261229T000000Z-0a1b2c", "verb": verb, "outcome": outcome,
            "digest": digest, "sha": sha, "step": None, "kind": None,
            "at": "2026-12-29T00:00:00Z"}


def stack(script: dict[str, list[dict[str, Any]]] | None = None, busy: bool = False,
          **change: dict[str, Any]) -> dict[str, Any]:
    """The stack host before the deploy: each service on its previous pair."""
    services: dict[str, dict[str, Any]] = {
        svc: {"pinned": hexof(digest), "running": hexof(digest), "sha": RUNNING,
              "health": "healthy", "last": last("ok", hexof(digest), RUNNING)}
        for svc, digest in (("mykronos-backend", PREV_BACK), ("mykronos-frontend", PREV_FRONT))
    }
    for svc, fields in change.items():
        services[svc.replace("_", "-")].update(fields)
    return {"alias": "stack-test", "services": services, "busy": busy, "in_progress": None,
            "script": script or {}, "calls": []}


def on_stack(tmp_path: Path, *args: Any, **kw: Any) -> dict[str, Any]:
    """A run on the stack-deploy target: no backend/.env exists and docker
    answers nothing, because MyKronos's containers left this host. No path
    through the run may call docker even once, whatever it ends as."""
    kw.setdefault("stack", stack())
    r = deploy(tmp_path, *args, **kw)
    assert not (tmp_path / "tree" / "backend" / ".env").exists()
    assert r["docker"] == [], r["output"]
    return r


def commands(r: dict[str, Any]) -> list[str]:
    """The command string of every ssh call, in order."""
    return [call[-1] for call in r["stack"]["calls"]]


def deploys(r: dict[str, Any]) -> list[str]:
    return [c for c in commands(r) if not c.startswith("status ")]


class TestTheStackTargetDeploysThroughTheTool:
    def test_it_checks_then_deploys_backend_then_frontend_and_holds(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world())

        assert r["code"] == 0, r["output"]
        assert deploys(r) == [
            f"check mykronos-backend {hexof(BACK)} {SHA}",
            f"check mykronos-frontend {hexof(FRONT)} {SHA}",
            f"deploy mykronos-backend {hexof(BACK)} {SHA}",
            f"deploy mykronos-frontend {hexof(FRONT)} {SHA}",
        ]
        results = result_lines(r["output"])
        assert len(results) == 1
        assert results[0]["outcome"] == "held"
        assert results[0]["target"] == "stack-deploy"
        assert results[0]["running_sha"] == SHA
        assert results[0]["frontend_sha"] == SHA
        assert [s["outcome"] for s in results[0]["steps"]] == ["ok", "ok", "ok", "ok"]
        after = r["stack"]["services"]
        assert after["mykronos-backend"]["pinned"] == hexof(BACK)
        assert after["mykronos-frontend"]["pinned"] == hexof(FRONT)
        confirmed = [e for e in r["ledger"] if e.get("event") == "confirmed"]
        assert [e.get("target") for e in confirmed] == ["stack-deploy"]

    def test_the_caller_never_names_thehub_backend(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world())

        assert r["code"] == 0, r["output"]
        assert commands(r)
        assert not [c for c in commands(r) if "thehub" in c]
        for call in r["stack"]["calls"]:
            assert call[-2] == "stack-test"
            assert "BatchMode=yes" in call and "StrictHostKeyChecking=yes" in call

    def test_health_and_the_ratchet_are_read_at_the_public_name(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world())

        assert r["code"] == 0, r["output"]
        healthz = [u for u in r["web"] if u.endswith("/healthz")]
        assert healthz and set(healthz) == {f"{HUB}/healthz"}
        gate = f"{HUB}/api/oracle/deploy-gate?"
        assert r["asked"] and all(u.startswith(gate) for u in r["asked"])
        ledger_asked = {e.get("asked") for e in r["ledger"] if e.get("asked")}
        assert ledger_asked == {HUB}

    def test_the_local_target_still_reads_the_loopback_backend(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world())

        assert r["code"] == 0, r["output"]
        assert r["stack"] is None
        assert r["asked"] and all(u.startswith("http://127.0.0.1:8100/") for u in r["asked"])
        assert "https://" not in " ".join(r["web"])
        assert result_lines(r["output"])[0].get("target") is None


class TestAFailedFrontendSwitchesTheBackendBack:
    def test_the_backend_is_redeployed_at_its_prior_pair(self, tmp_path: Path) -> None:
        s = stack({"deploy mykronos-frontend": [{"outcome": "rolled_back", "step": "watch"}]})
        r = on_stack(tmp_path, world(), stack=s)

        assert r["code"] == 3, r["output"]
        assert deploys(r)[-2:] == [
            f"deploy mykronos-frontend {hexof(FRONT)} {SHA}",
            f"deploy mykronos-backend {hexof(PREV_BACK)} {RUNNING}",
        ]
        results = result_lines(r["output"])
        assert len(results) == 1
        assert results[0]["outcome"] == "switched_back"
        assert results[0]["switch_back_ok"] is True
        assert results[0]["running_sha"] == RUNNING
        assert results[0]["kind"] == "frontend:watch"
        switch = [e for e in r["ledger"] if e.get("event") == "switch_back"]
        assert [(e["target"], e["ok"]) for e in switch] == [("stack-deploy", True)]
        assert not [e for e in r["ledger"] if e.get("event") == "confirmed"]

    def test_a_compensation_that_fails_is_switch_back_failed(self, tmp_path: Path) -> None:
        s = stack({
            "deploy mykronos-frontend": [{"outcome": "rolled_back"}],
            "deploy mykronos-backend": [{"outcome": "ok"}, {"outcome": "rollback_failed"}],
        })
        r = on_stack(tmp_path, world(), stack=s)

        assert r["code"] == 3, r["output"]
        results = result_lines(r["output"])
        assert len(results) == 1
        assert results[0]["outcome"] == "switch_back_failed"
        assert results[0]["switch_back_ok"] is False
        assert "A person is needed" in r["output"]


class TestAnyOtherNonOkFailsClosed:
    @pytest.mark.parametrize(("script", "kind"), [
        ({"check mykronos-frontend": [{"outcome": "refused", "kind": "not_in_registry"}]},
         "stack_refused"),
        ({"check mykronos-backend": [{"outcome": "busy"}]}, "stack_busy"),
        ({"check mykronos-backend": [{"wrapper": "no_pin"}]}, "stack_unreachable"),
        ({"check mykronos-backend": [{"ssh": "key_scope", "outcome": "refused"}]},
         "stack_refused"),
        ({"deploy mykronos-backend": [{"unsent": True}]}, "stack_unreachable"),
        ({"check mykronos-backend": [{"outcome": "ok", "lines": ["garbage"]}]},
         "stack_unreachable"),
        ({"deploy mykronos-backend": [{"outcome": "refused", "kind": "drift"}]},
         "stack_refused"),
    ])
    def test_a_refusal_before_anything_moved_is_a_pre_move_refusal(
        self, tmp_path: Path, script: dict[str, list[dict[str, Any]]], kind: str,
    ) -> None:
        r = on_stack(tmp_path, world(), stack=stack(script))

        assert r["code"] == 3, r["output"]
        assert f"DEPLOY-PRE-MOVE-REFUSAL kind={kind}" in r["output"]
        assert not [c for c in deploys(r) if c.startswith("deploy mykronos-frontend")]
        results = result_lines(r["output"])
        assert len(results) == 1 and results[0]["outcome"] == "refused"
        assert results[0]["kind"] == kind
        assert r["stack"]["services"]["mykronos-backend"]["pinned"] == hexof(PREV_BACK)

    def test_drift_on_the_stack_host_is_no_way_back(self, tmp_path: Path) -> None:
        s = stack(mykronos_frontend={"running": "7" * 64})
        r = on_stack(tmp_path, world(), stack=s)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=no_way_back" in r["output"]
        # The reason is the stack host's, not this host's containers'.
        refused = [e for e in r["ledger"] if e.get("kind") == "no_way_back"]
        assert "drift" in refused[0]["reason"]
        assert deploys(r) == []

    def test_a_digest_that_is_not_the_pin_is_no_way_back_whatever_drift_says(
        self, tmp_path: Path,
    ) -> None:
        s = stack(mykronos_frontend={"running": "7" * 64, "drift": False})
        r = on_stack(tmp_path, world(), stack=s)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=no_way_back" in r["output"]
        assert deploys(r) == []

    @pytest.mark.parametrize("says", ["ok", "rolled_back"])
    @pytest.mark.parametrize("svc", ["mykronos-backend", "mykronos-frontend"])
    def test_a_lost_answer_counts_only_where_the_service_is_what_it_says(
        self, tmp_path: Path, svc: str, says: str,
    ) -> None:
        """The session dropped, the host's `last` is this deploy and says how
        it ended, but something else runs by now: neither held nor back."""
        s = stack({f"deploy {svc}": [{"outcome": says, "drop": True, "then_runs": "8" * 64}]})
        r = on_stack(tmp_path, world(), stack=s)

        assert r["code"] == 3, r["output"]
        results = result_lines(r["output"])
        assert [x["outcome"] for x in results] == ["switch_back_failed"], r["output"]
        assert results[0]["kind"] == f"{svc.removeprefix('mykronos-')}:unknown"
        assert deploys(r)[-1].startswith(f"deploy {svc} "), "nothing moves on a guess"

    def test_a_busy_stack_host_is_stack_busy_not_drift(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world(), stack=stack(busy=True))

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=stack_busy" in r["output"]
        assert deploys(r) == []

    def test_someone_elses_digest_mid_watch_is_superseded(self, tmp_path: Path) -> None:
        s = stack({"deploy mykronos-backend": [
            {"outcome": "error", "step": "watch", "kind": "superseded",
             "superseded_by": "8" * 64}]})
        r = on_stack(tmp_path, world(), stack=s)

        assert r["code"] == 3, r["output"]
        results = result_lines(r["output"])
        assert [x["outcome"] for x in results] == ["superseded"]
        assert results[0]["switch_back_ok"] is None
        assert [e["event"] for e in r["ledger"]][-1] == "superseded"
        assert len([c for c in deploys(r) if c.startswith("deploy ")]) == 1

    def test_a_tool_killed_mid_watch_is_not_called_switched_back(self, tmp_path: Path) -> None:
        s = stack({"deploy mykronos-frontend": [{"killed": True}]})
        r = on_stack(tmp_path, world(), stack=s)

        assert r["code"] == 3, r["output"]
        results = result_lines(r["output"])
        assert [x["outcome"] for x in results] == ["switch_back_failed"]
        assert results[0]["switch_back_ok"] is False
        # What runs is said as it is: the new frontend, unwatched.
        assert results[0]["frontend_sha"] == SHA
        assert "A person is needed" in r["output"]
        assert "-AllowDowngrade" in r["output"]

    @pytest.mark.parametrize("extra", [("-NoStart",), ("-Restore",)])
    def test_only_fast_deploys_to_the_stack_host(
        self, tmp_path: Path, extra: tuple[str, ...],
    ) -> None:
        start = "-NoStart" not in extra
        args = tuple(a for a in extra if a != "-NoStart")
        r = on_stack(tmp_path, world(), *args, start=start)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        # Only `status`, for the DEPLOY-RESULT line's stamps.
        assert deploys(r) == []

    def test_without_fast_nothing_runs(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world(), fast=False)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert commands(r) == []

    def test_the_loopback_ratchet_is_refused_for_the_stack_host(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world(), platform_url="http://127.0.0.1:8100")

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert r["asked"] == []

    def test_the_public_ratchet_is_refused_for_the_local_target(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), platform_url=HUB)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert r["asked"] == []

    @pytest.mark.parametrize("change", [{"alias": "deploy@somewhere"}, {"target": "Stack-Deploy"}],
                             ids=["not-an-alias", "a-target-it-does-not-know"])
    def test_a_target_that_cannot_be_read_refuses(
        self, tmp_path: Path, change: dict[str, str],
    ) -> None:
        r = on_stack(tmp_path, world(), stack={**stack(), **change})

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=target_invalid" in r["output"]
        assert commands(r) == []


class TestTheCallersOwnFile:
    """backend/.env left with the backend. On the stack-deploy target the few
    values a run needs are in a file the operator's config names, and it holds
    the least credential each call needs: the viewer token, never the admin."""

    def test_it_reads_the_ratchet_with_the_viewer_token_and_writes_nothing(
        self, tmp_path: Path,
    ) -> None:
        r = on_stack(tmp_path, world())

        assert r["code"] == 0, r["output"]
        assert r["asked_how"] == [f"Get Bearer {VIEWER}"]
        # POST /api/releases takes the admin token only: said, not tried.
        assert r["notes"] == []
        assert "Release notes: not written from here" in r["output"]
        assert VIEWER not in r["output"] and LEDGER_KEY not in r["output"]

    def test_the_local_target_still_asks_with_a_post(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world())

        assert r["code"] == 0, r["output"]
        assert r["asked_how"] == ["Post Bearer t"]

    def test_the_ledger_line_is_signed_with_the_callers_key(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, world())

        line = next(e for e in r["ledger"] if e["event"] == "deploying")
        text = f"deploying|{SHA}|{RUNNING}|{line['nonce']}"
        want = hmac.new(LEDGER_KEY.encode(), text.encode(), hashlib.sha256).hexdigest()
        assert line["mac"] == want
        assert line["target"] == "stack-deploy"
        assert line["previous"] == RUNNING

    def test_the_recorder_it_names_is_told_what_shipped(self, tmp_path: Path) -> None:
        told = tmp_path / "told.txt"
        recorder = tmp_path / "recorder.ps1"
        recorder.write_text(f"Set-Content -LiteralPath '{told}' -Value ($args -join ' ')\n",
                            encoding="utf-8")
        r = on_stack(tmp_path, world(), caller=f"{CALLER}MYKRONOS_DEPLOY_RECORDER={recorder}\n")

        assert r["code"] == 0, r["output"]
        said = told.read_text(encoding="utf-8")
        assert f"--sha {SHA}" in said and f"--since {RUNNING}" in said

    def test_a_stack_line_is_never_restored_by_the_local_target(self, tmp_path: Path) -> None:
        """The two targets sign with different keys, so a `-Restore` after the
        target went back to `local` cannot act on what the stack host did."""
        lines = [e for e in on_stack(tmp_path / "a", world())["ledger"]
                 if e["event"] == "deploying"]
        (tmp_path / "b").mkdir()
        r = deploy(tmp_path / "b", world(), "-Restore", fast=False, tag=RUNNING,
                   ledger_lines=lines)

        assert r["code"] == 3, r["output"]
        assert "does not verify" in r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=restore_refused" in r["output"]

    @pytest.mark.parametrize("caller", [
        None,
        "",
        f"MYKRONOS_VIEWER_TOKEN={VIEWER}\n",
        f"MYKRONOS_LEDGER_KEY={LEDGER_KEY}\n",
        f"MYKRONOS_VIEWER_TOKEN=\nMYKRONOS_LEDGER_KEY={LEDGER_KEY}\n",
        f"MYKRONOS_VIEWER_TOKEN={VIEWER}\nMYKRONOS_LEDGER_KEY=s3cret\n",
        f"{CALLER}MYKRONOS_ADMIN_TOKEN=s3cret-admin\n",
        f"{CALLER}MYKRONOS_VIEWER_TOKEN=s3cret-two\n",
        f"{CALLER}s3cret with no name\n",
        f"{CALLER}{'S3CRET' * 4}====\n",
    ], ids=["not-configured", "empty", "no-ledger-key", "no-viewer-token", "blank-viewer-token",
            "short-ledger-key", "holds-the-admin-token", "a-value-twice", "not-key-value",
            "a-padded-secret-alone"])
    def test_a_file_that_is_missing_or_wrong_refuses_before_anything_is_asked(
        self, tmp_path: Path, caller: str | None,
    ) -> None:
        r = on_stack(tmp_path, world(), caller=caller)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=caller_file" in r["output"]
        assert r["asked"] == []
        assert deploys(r) == []
        assert "s3cret" not in r["output"].lower() and VIEWER not in r["output"]
        assert LEDGER_KEY not in r["output"]
        if caller and "s3cret" in caller.lower() and caller.startswith(CALLER):
            # The line is named by its number: the third, after the two good ones.
            assert "twice" in r["output"] or "Line 3 of the caller's own file" in r["output"]


class TestTheRatchetIsReadNotRecorded:
    """D-185: the admin token's POST records an allowed rise in the creep
    ledger, and only it does. A caller that cannot record one spends none: a
    deploy that raises the score at all is refused here, so this target is
    never looser than the POST."""

    def test_an_allowed_rise_is_refused_because_nothing_records_it(self, tmp_path: Path) -> None:
        rise = {**ALLOW, "baseline_score": 40.0, "candidate_score": 40.3, "score_delta": 0.3}
        r = on_stack(tmp_path, world(), answers=[rise])

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=risk_refused" in r["output"]
        assert "rise_unrecorded" in r["output"]
        assert deploys(r) == []
        assert "rise_unrecorded" in next(e for e in r["ledger"] if e["event"] == "refused")["codes"]

    @pytest.mark.parametrize("missing", ["candidate_score", "baseline_score"])
    def test_an_allow_whose_scores_cannot_be_read_is_refused(
        self, tmp_path: Path, missing: str,
    ) -> None:
        r = on_stack(tmp_path, world(), answers=[{**ALLOW, missing: None}])

        assert r["code"] == 3, r["output"]
        assert "rise_unrecorded" in r["output"]
        assert deploys(r) == []

    def test_the_local_target_still_spends_the_tolerance(self, tmp_path: Path) -> None:
        rise = {**ALLOW, "baseline_score": 40.0, "candidate_score": 40.3, "score_delta": 0.3}
        r = deploy(tmp_path, world(), answers=[rise])

        assert r["code"] == 0, r["output"]


def promoted_world() -> dict[str, Any]:
    """SHA's green promote, also as the watcher finds it: the newest build."""
    w = world()
    w["json"]["/api/v1/teams/main/pipelines/mykronos/jobs/promote/builds?limit=25"] = [
        {"id": 30, "name": "228", "status": "succeeded"}]
    w["json"]["/api/v1/builds/30/resources"] = {
        "inputs": [{"name": "source", "version": {"ref": SHA}}]}
    return w


class TestTheWatcherOnTheStackTarget:
    """The whole of Watch-AutoDeploy.ps1, a dry run, on a host with no
    MyKronos container, no Vault and no backend/.env."""

    def test_it_collects_everything_from_the_stack_host_and_the_platform(
        self, tmp_path: Path,
    ) -> None:
        r = on_stack(tmp_path, promoted_world(), watch=True)

        decision = [d for d in r["decisions"] if d["event"] == "decision"][-1]
        seen = decision["inputs"]
        assert seen["target"] == "stack-deploy"
        assert seen["promoted_sha"] == SHA and seen["running_sha"] == RUNNING
        assert seen["running_frontend_sha"] == RUNNING
        assert seen["ratchet_allow"] is True and seen["way_back"] is True
        assert seen["rollback_available"] is True
        assert seen["vault_sealed"] is None and seen["vm_free_mb"] is None
        assert r["asked_how"] == [f"Get Bearer {VIEWER}"]
        assert all(u.startswith(f"{HUB}/") for u in r["asked"])
        # Only this host's own memory or the clock may still hold it back.
        assert set(decision["reasons"]) <= {
            "windows_memory_low", "windows_memory_unread", "quiet_hours", "ready"}, decision

    def test_a_caller_file_it_cannot_use_is_a_recorded_skip(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, promoted_world(), watch=True, caller=None)

        decision = [d for d in r["decisions"] if d["event"] == "decision"][-1]
        assert decision["reason"] == "caller_file"
        assert "MykronosStackDeployCallerFile" in decision["detail"]
        assert r["asked"] == [] and commands(r) == []

    def test_it_does_not_start_a_deploy_that_would_refuse_the_rise(self, tmp_path: Path) -> None:
        rise = {**ALLOW, "baseline_score": 40.0, "candidate_score": 40.3, "score_delta": 0.3}
        r = on_stack(tmp_path, promoted_world(), watch=True, answers=[rise])

        decision = [d for d in r["decisions"] if d["event"] == "decision"][-1]
        assert "ratchet_refused" in decision["reasons"]
        assert decision["inputs"]["ratchet_codes"][-1] == "rise_unrecorded"


def a_run(moved: tuple[str, ...], code: int, said: str | None = None,
          unread: str | None = None, sent: dict[str, Any] | None = None) -> str:
    """A deploy.ps1 for the watcher to start: the services in `moved` are on
    the new commit when it ends, with this exit code and result line. `unread`
    is a service that reports no commit from then on. `sent` goes into the
    result line: what was there before, and every call."""
    digests = {"mykronos-backend": hexof(BACK), "mykronos-frontend": hexof(FRONT)}
    lines = ["param([string]$Tag, [string]$Registry, [switch]$Fast)",
             "$p = $env:STACK_DEPLOY_STUB_STATE",
             "$w = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json -AsHashtable"]
    lines += [f"foreach ($k in 'pinned', 'running') {{ $w.services['{s}'][$k] = '{digests[s]}' }}; "
              f"$w.services['{s}'].sha = $Tag" for s in moved]
    if unread:
        lines.append(f"$w.services['{unread}'].sha = $null")
    lines.append("$w | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $p -Encoding utf8")
    if said:
        line = json.dumps({"outcome": said, "tag": SHA, "kind": None, "target": "stack-deploy",
                           **(sent or {})})
        lines.append(f"Write-Host 'DEPLOY-RESULT {line}'")
    return "\n".join([*lines, f"exit {code}", ""])


NEVER = "throw 'the watcher started a deploy'"


class TestTheWatcherWhenTheTwoServicesAreApart:
    """A release on the stack host is two calls, the backend's and then the
    frontend's. What runs there is both commits, and a run that ended or was
    cut off between them is a split: never a success, never already there,
    and an incident that names both. Watch-AutoDeploy.ps1 runs Live."""

    def event(self, r: dict[str, Any], name: str) -> dict[str, Any]:
        found = [d for d in r["decisions"] if d["event"] == name]
        assert len(found) == 1, r["output"]
        return found[0]

    def incidents(self, r: dict[str, Any]) -> list[dict[str, Any]]:
        return [h["body"] for h in r["hub"] if h["path"].endswith("/api/incidents")]

    def apart(self, backend: str = SHA, frontend: str = RUNNING, **kw: Any) -> dict[str, Any]:
        return stack(mykronos_backend={"sha": backend}, mykronos_frontend={"sha": frontend}, **kw)

    def test_a_release_that_moved_both_is_a_success(self, tmp_path: Path) -> None:
        both = ("mykronos-backend", "mykronos-frontend")
        r = on_stack(tmp_path, promoted_world(), live_run=a_run(both, 0, "held"))

        done = self.event(r, "deploy")
        assert done["result"] == "success", r["output"]
        # Judged by the stack host's own state, not by this host's docker.
        assert done["backend"] == "healthy" and done["frontend"] == "healthy"
        assert done["running_after"] == SHA and done["frontend_running_after"] == SHA
        assert self.incidents(r) == []

    @pytest.mark.parametrize(("code", "said"), [(1, None), (1, "error"), (0, "held")],
                             ids=["no-result-line", "error", "even-if-it-said-held"])
    def test_a_run_that_moved_the_backend_alone_is_never_a_success(
        self, tmp_path: Path, code: int, said: str | None,
    ) -> None:
        r = on_stack(tmp_path, promoted_world(), live_run=a_run(("mykronos-backend",), code, said))

        done = self.event(r, "deploy")
        assert (done["result"], done["reason"]) == ("failed", "split_release"), r["output"]
        assert done["running_after"] == SHA and done["frontend_running_after"] == RUNNING
        assert "a person" in done["rollback"]
        opened = self.incidents(r)
        assert len(opened) == 1
        assert SHA in opened[0]["detail"] and RUNNING in opened[0]["detail"]
        assert SHA[:12] in opened[0]["title"] and RUNNING[:12] in opened[0]["title"]
        assert [h["body"]["ok"] for h in r["hub"] if "/host-jobs/" in h["path"]] == [False]
        # The one attempt is spent: the next tick has nothing to repeat.
        memo = json.loads((tmp_path / "watch" / "attempts.json").read_text(encoding="utf-8"))
        assert [(m["sha"], m["result"], m["attempted"]) for m in memo] == [(SHA, "failed", True)]

    @pytest.mark.parametrize(("moved", "never"), [
        (("mykronos-backend",), "healthy on the new sha"),
        ((), "still healthy on the previous sha"),
    ], ids=["the-backend-moved", "nothing-moved"])
    def test_a_run_that_leaves_the_frontends_commit_unread_proves_nothing(
        self, tmp_path: Path, moved: tuple[str, ...], never: str,
    ) -> None:
        """Both are healthy and the backend's commit is known. That says
        nothing about which commit the frontend serves."""
        run = a_run(moved, 1, unread="mykronos-frontend")
        r = on_stack(tmp_path, promoted_world(), live_run=run)

        done = self.event(r, "deploy")
        assert done["backend"] == "healthy" and done["frontend"] == "healthy"
        assert done["frontend_running_after"] is None
        assert done["result"] == "failed", r["output"]
        assert f"are {never}" not in done["why"] and f"is {never}" not in done["why"]
        assert "a person is needed" in done["why"]
        assert [h["body"]["ok"] for h in r["hub"] if "/host-jobs/" in h["path"]] == [False]
        assert len(self.incidents(r)) == 1

    def test_switched_back_is_not_believed_over_a_split(self, tmp_path: Path) -> None:
        run = a_run(("mykronos-backend",), 1, "switched_back")
        r = on_stack(tmp_path, promoted_world(), live_run=run)

        done = self.event(r, "deploy")
        assert (done["result"], done["reason"]) == ("failed", "split_release"), r["output"]
        # The record must not say that the way back is done: it is not.
        assert "done by deploy.ps1" not in done["rollback"]
        assert "a person" in done["rollback"]

    @pytest.mark.parametrize("locked", [False, True], ids=["lock-cleared", "its-lock-still-held"])
    def test_a_run_cut_off_between_the_two_is_found_by_the_next_tick(
        self, tmp_path: Path, locked: bool,
    ) -> None:
        (tmp_path / "watch").mkdir()
        (tmp_path / "watch" / "attempts.json").write_text(
            json.dumps([{"sha": SHA, "result": "started", "attempted": True,
                         "at": "2026-12-30T00:00:00Z"}]), encoding="utf-8")
        if locked:
            (tmp_path / "deploy.lock").mkdir()
        r = on_stack(tmp_path, promoted_world(), stack=self.apart(), live_run=NEVER)

        decision = self.event(r, "decision")
        assert decision["reason"] == "split_release", r["output"]
        assert "already_running" not in decision["reasons"]
        opened = self.incidents(r)
        assert len(opened) == 1
        assert SHA in opened[0]["detail"] and RUNNING in opened[0]["detail"]
        assert ("A deploy lock is held here" in opened[0]["detail"]) is locked

        # Every later tick skips too, and does not file it again.
        again = on_stack(tmp_path, promoted_world(), stack=self.apart(), live_run=NEVER)
        assert self.event(again, "decision")["reason"] == "split_release"
        assert "already open" in self.event(again, "split")["incident"]
        assert len(self.incidents(again)) == 1
        assert not [d for d in again["decisions"] if d["event"].startswith("deploy")]

    def test_a_newer_commit_is_not_deployed_over_a_split(self, tmp_path: Path) -> None:
        older = "ab" * 20
        r = on_stack(tmp_path, promoted_world(), stack=self.apart(backend=older), live_run=NEVER)

        decision = self.event(r, "decision")
        assert (decision["action"], decision["reason"]) == ("Skip", "split_release"), r["output"]
        assert older in decision["detail"] and RUNNING in decision["detail"]
        assert len(self.incidents(r)) == 1

    def test_a_split_while_the_host_runs_a_call_is_not_reported_yet(self, tmp_path: Path) -> None:
        r = on_stack(tmp_path, promoted_world(), stack=self.apart(busy=True), live_run=NEVER)

        assert self.event(r, "decision")["reason"] == "split_release"
        assert "running a call" in self.event(r, "split")["incident"]
        assert self.incidents(r) == []

    def test_a_split_that_never_settles_reaches_the_stuck_alert(self, tmp_path: Path) -> None:
        (tmp_path / "watch").mkdir()
        (tmp_path / "watch" / "streak.json").write_text(
            '{"Reason":"split_release","Count":5,"Alerted":false}', encoding="utf-8")
        r = on_stack(tmp_path, promoted_world(), stack=self.apart(busy=True), live_run=NEVER)

        assert self.event(r, "stuck")["ticks"] == 6
        opened = self.incidents(r)
        assert len(opened) == 1
        assert "two commits" in opened[0]["title"], "the split's own, so a later tick adds none"
        assert SHA in opened[0]["detail"] and RUNNING in opened[0]["detail"]

    def test_a_frontend_whose_commit_is_not_known_is_not_already_there(
        self, tmp_path: Path,
    ) -> None:
        s = stack(mykronos_backend={"sha": SHA}, mykronos_frontend={"sha": None})
        r = on_stack(tmp_path, promoted_world(), stack=s, live_run=NEVER)

        decision = self.event(r, "decision")
        assert decision["reason"] == "running_unread", r["output"]
        assert "mykronos-frontend" in decision["detail"]


def flat(text: str) -> str:
    return " ".join(text.split())


class TestHowAPersonEndsASplit:
    """Nothing deploys over a split, so these words are the only way out of
    one. The tool pulls the digest it is given from the service's OWN image
    repository (deploy-tool/stack_deploy.py, `ref_for`), so the other
    service's digest is refused as `not_in_registry`: what a person needs is
    the service's own digest for the commit, and where to read it."""

    @staticmethod
    def places(tmp_path: Path) -> dict[str, str]:
        r = on_stack(tmp_path, promoted_world(), live_run=a_run(("mykronos-backend",), 1))
        opened = [h["body"]["detail"] for h in r["hub"] if h["path"].endswith("/api/incidents")]
        assert len(opened) == 1, r["output"]
        doc = (ROOT / "docs" / "OPERATOR-TASKS.md").read_text(encoding="utf-8")
        doc = doc.split("### On the stack host: when the two services run different commits", 1)[1]
        head = (ROOT / "deploy" / "mykronos" / "AutoDeploy.ps1").read_text(encoding="utf-8")
        head = head.split("TWO COMMITS (split_release).", 1)[1]
        return {"incident": flat(opened[0]), "doc": flat(doc.split("\n### ", 1)[0]),
                "header": flat(head.split("PRE-MOVE REFUSAL VS ATTEMPT", 1)[0])}

    def test_every_place_names_the_services_own_digest(self, tmp_path: Path) -> None:
        places = self.places(tmp_path)
        silent = [w for w, text in places.items()
                  if not re.search(r"its own digest for that commit", text, re.I)]
        assert silent == []
        # "The other's pair", "the other's digest and sha": as it was put before.
        wrong = [w for w, text in places.items()
                 if re.search(r"(other|older|newer)('s| one's) (digest|pair)", text)]
        assert wrong == []
        # A service off its pin is refused (`drift`) whatever the digest.
        assert [w for w, text in places.items() if "drift" not in text] == []

    def test_the_incident_and_the_doc_say_where_to_read_it(self, tmp_path: Path) -> None:
        places = self.places(tmp_path)
        for where in ("incident", "doc"):
            text = places[where].replace("`", "")
            # status, but only an answer about that commit that was not refused:
            # a wrong digest someone tried is in `last` too, under the right sha.
            assert re.search(r"last\.digest\b.*\blast\.sha\b.*\blast\.outcome\b", text), where
            assert re.search(r"not refused or error", text), where
            # and where it is when no call ever reached that service.
            assert re.search(r"otherwise.*\bConcourse\b.*\bpublish\b", text, re.I), where

    def test_a_service_left_behind_holds_its_own_digest_in_last(self, tmp_path: Path) -> None:
        """What the words rest on: deploy.ps1 checks both services before it
        deploys either. The backend moves, the frontend's deploy never reaches
        the tool, and the backend's way back is refused."""
        r = on_stack(tmp_path, world(), stack=stack({
            "deploy mykronos-frontend": [{"wrapper": "no_pin"}],
            "deploy mykronos-backend": [
                {"outcome": "ok"}, {"outcome": "refused", "kind": "pull_failed"}],
        }))

        assert result_lines(r["output"])[0]["outcome"] == "switch_back_failed", r["output"]
        back, front = (r["stack"]["services"][s] for s in ("mykronos-backend", "mykronos-frontend"))
        assert (back["sha"], front["sha"]) == (SHA, RUNNING)
        assert (front["last"]["digest"], front["last"]["sha"]) == (hexof(FRONT), SHA)
        assert front["last"]["outcome"] == "ok"
        assert front["last"]["digest"] != back["running"]
