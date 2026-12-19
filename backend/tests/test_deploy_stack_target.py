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

Runs the whole of deploy.ps1 through test_deploy_fast_path.py's harness, with
`ssh` played by deploy/mykronos/tests/StackDeployStub.ps1, which keeps the
tool's grammar and its DEPLOY-RESULT / STACK-STATUS contract.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.test_deploy_fast_path import (
    BACK,
    FRONT,
    PREV_BACK,
    PREV_FRONT,
    RUNNING,
    SHA,
    deploy,
    moved,
    result_lines,
    world,
)

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not on PATH")

HUB = "https://mykronos.toddbenson.net"


def hexof(digest: str) -> str:
    return digest.split(":", 1)[1]


def stack(script: dict[str, list[dict[str, Any]]] | None = None,
          **change: dict[str, Any]) -> dict[str, Any]:
    """The stack host before the deploy: each service on its previous pair."""
    services: dict[str, dict[str, Any]] = {
        "mykronos-backend": {"pinned": hexof(PREV_BACK), "running": hexof(PREV_BACK),
                             "sha": RUNNING, "health": "healthy", "busy": False,
                             "last_id": "a", "last_outcome": "ok"},
        "mykronos-frontend": {"pinned": hexof(PREV_FRONT), "running": hexof(PREV_FRONT),
                              "sha": RUNNING, "health": "healthy", "busy": False,
                              "last_id": "b", "last_outcome": "ok"},
    }
    for svc, fields in change.items():
        services[svc.replace("_", "-")].update(fields)
    return {"alias": "stack-test", "services": services, "script": script or {}, "calls": []}


def commands(r: dict[str, Any]) -> list[str]:
    """The command string of every ssh call, in order."""
    return [call[-1] for call in r["stack"]["calls"]]


def deploys(r: dict[str, Any]) -> list[str]:
    return [c for c in commands(r) if not c.startswith("status ")]


class TestTheStackTargetDeploysThroughTheTool:
    def test_it_checks_then_deploys_backend_then_frontend_and_holds(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), stack=stack())

        assert r["code"] == 0, r["output"]
        assert deploys(r) == [
            f"check mykronos-backend {hexof(BACK)} {SHA}",
            f"check mykronos-frontend {hexof(FRONT)} {SHA}",
            f"deploy mykronos-backend {hexof(BACK)} {SHA}",
            f"deploy mykronos-frontend {hexof(FRONT)} {SHA}",
        ]
        # Nothing on this host moves, or is even asked.
        assert moved(r["docker"]) == []
        assert not [c for c in r["docker"] if c.startswith(("pull", "compose", "exec"))]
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
        r = deploy(tmp_path, world(), stack=stack())

        assert r["code"] == 0, r["output"]
        assert commands(r)
        assert not [c for c in commands(r) if "thehub" in c]
        for call in r["stack"]["calls"]:
            assert call[-2] == "stack-test"
            assert "BatchMode=yes" in call and "StrictHostKeyChecking=yes" in call

    def test_health_and_the_ratchet_are_read_at_the_public_name(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), stack=stack())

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
        r = deploy(tmp_path, world(), stack=s)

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
        assert moved(r["docker"]) == []

    def test_a_compensation_that_fails_is_switch_back_failed(self, tmp_path: Path) -> None:
        s = stack({
            "deploy mykronos-frontend": [{"outcome": "rolled_back"}],
            "deploy mykronos-backend": [{"outcome": "ok"}, {"outcome": "rollback_failed"}],
        })
        r = deploy(tmp_path, world(), stack=s)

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
        ({"check mykronos-backend": [{"outcome": "ok", "lines": ["garbage"]}]},
         "stack_unreachable"),
        ({"deploy mykronos-backend": [{"outcome": "refused", "kind": "drift"}]},
         "stack_refused"),
    ])
    def test_a_refusal_before_anything_moved_is_a_pre_move_refusal(
        self, tmp_path: Path, script: dict[str, list[dict[str, Any]]], kind: str,
    ) -> None:
        r = deploy(tmp_path, world(), stack=stack(script))

        assert r["code"] == 3, r["output"]
        assert f"DEPLOY-PRE-MOVE-REFUSAL kind={kind}" in r["output"]
        assert not [c for c in deploys(r) if c.startswith("deploy mykronos-frontend")]
        results = result_lines(r["output"])
        assert len(results) == 1 and results[0]["outcome"] == "refused"
        assert results[0]["kind"] == kind
        assert r["stack"]["services"]["mykronos-backend"]["pinned"] == hexof(PREV_BACK)

    def test_drift_on_the_stack_host_is_no_way_back(self, tmp_path: Path) -> None:
        s = stack(mykronos_frontend={"running": "7" * 64})
        r = deploy(tmp_path, world(), stack=s)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=no_way_back" in r["output"]
        assert deploys(r) == []

    @pytest.mark.parametrize("extra", [("-NoStart",), ("-Restore",)])
    def test_only_fast_deploys_to_the_stack_host(
        self, tmp_path: Path, extra: tuple[str, ...],
    ) -> None:
        start = "-NoStart" not in extra
        args = tuple(a for a in extra if a != "-NoStart")
        r = deploy(tmp_path, world(), *args, stack=stack(), start=start)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        # Only `status`, for the DEPLOY-RESULT line's stamps.
        assert deploys(r) == []
        assert r["docker"] == []

    def test_without_fast_nothing_runs(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), stack=stack(), fast=False)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert commands(r) == []

    def test_the_loopback_ratchet_is_refused_for_the_stack_host(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), stack=stack(), platform_url="http://127.0.0.1:8100")

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert r["asked"] == []

    def test_the_public_ratchet_is_refused_for_the_local_target(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), platform_url=HUB)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert r["asked"] == []

    def test_a_target_that_cannot_be_read_refuses(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), stack={**stack(), "alias": "deploy@somewhere"})

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=target_invalid" in r["output"]
        assert commands(r) == []
        assert moved(r["docker"]) == []
