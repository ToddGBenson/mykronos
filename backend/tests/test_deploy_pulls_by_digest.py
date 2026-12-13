"""Every deploy.ps1 path pulls by the digest recorded at publish, never by tag
(TheHub #62970, acceptance criterion 3, the MyKronos half).

The LAN registry takes anonymous pushes, so `mykronos-backend:<sha>` names
whatever was pushed under it LAST. The fast path (-Fast, TheHub #62424)
already pulled the digests promote's verdict names. The path without -Fast
and -Restore pulled the tag; they now pull the digests publish-backend and
publish-frontend's kaniko steps printed for the commit
(`Get-PublishedDigest`, DeployVerdict.ps1), and refuse before anything moves
when there is none to read.

One test per path proves a tag moved after publish does not change what
deploys: the harness's registry hands an image stamped OTHER to a pull by
tag (`tag_moved`), and the run must end on SHA.

Runs the whole of deploy.ps1 through test_deploy_fast_path.py's harness:
Concourse is a fixture world, docker and the network are stand-ins.
"""

from __future__ import annotations

import hashlib
import hmac
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.test_deploy_fast_path import (
    API,
    BACK,
    FRONT,
    OTHER,
    RUNNING,
    SHA,
    deploy,
    moved,
    ratchet,
    world,
)

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not on PATH")

BY_DIGEST = [
    f"pull localhost:5000/mykronos-backend@{BACK}",
    f"pull localhost:5000/mykronos-frontend@{FRONT}",
]


def pulls(r: dict[str, Any]) -> list[str]:
    return [c for c in r["docker"] if c.startswith("pull ")]


def no_publish(w: dict[str, Any], *, status: str | None = None) -> dict[str, Any]:
    """The world with publish-backend's build gone (status None) or in `status`."""
    builds = w["json"][f"{API}/7/input_to"]
    if status is None:
        w["json"][f"{API}/7/input_to"] = [b for b in builds if b["job_name"] != "publish-backend"]
    else:
        for b in builds:
            if b["job_name"] == "publish-backend":
                b["status"] = status
    return w


def no_version(w: dict[str, Any]) -> dict[str, Any]:
    w["json"][f"{API}?filter=ref:{SHA}"] = []
    return w


def failed_deploy_line() -> dict[str, Any]:
    """The signed ledger line of the deploy of RUNNING that replaced SHA: the
    one a -Restore of SHA is bound to (the harness's token is `t`)."""
    nonce = "a" * 32
    mac = hmac.new(b"t", f"deploying|{RUNNING}|{SHA}|{nonce}".encode(), hashlib.sha256).hexdigest()
    return {"event": "deploying", "tag": RUNNING, "previous": SHA, "nonce": nonce, "mac": mac}


class TestATagMovedAfterPublishChangesNothing:
    """One test per path. Each would ship OTHER if it pulled the tag."""

    def test_the_path_without_fast(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), fast=False, tag_moved=True)

        assert r["code"] == 0, r["output"]
        assert pulls(r) == BY_DIGEST
        assert f"tag localhost:5000/mykronos-backend@{BACK} mykronos-backend:latest" in r["docker"]
        assert r["running_after"] == SHA
        deploying = [e for e in r["ledger"] if e.get("event") == "deploying"]
        assert [(e["backend_digest"], e["frontend_digest"]) for e in deploying] == [(BACK, FRONT)]
        assert "publish-backend #312" in deploying[0]["publish_build"]

    def test_the_fast_path(self, tmp_path: Path) -> None:
        """Already by digest since TheHub #62424; held here with the rest."""
        r = deploy(tmp_path, world(), tag_moved=True)

        assert r["code"] == 0, r["output"]
        assert pulls(r) == BY_DIGEST
        assert r["running_after"] == SHA

    def test_the_restore(self, tmp_path: Path) -> None:
        """By a prefix, as a hand deploy's tag may be: the record is looked up
        for the full sha the ledger line names."""
        r = deploy(tmp_path, world(), "-Restore", fast=False, tag=SHA[:12], tag_moved=True,
                   answers=[], ledger_lines=[failed_deploy_line()])

        assert r["code"] == 0, r["output"]
        assert r["asked"] == [], "a restore does not ask the ratchet"
        assert pulls(r) == BY_DIGEST
        assert r["running_after"] == SHA
        restore = [e for e in r["ledger"] if e.get("event") == "restore"]
        assert [(e["restores"], e["backend_digest"], e["frontend_digest"]) for e in restore] == [
            (SHA, BACK, FRONT)]

    def test_the_local_tags_it_leaves_point_at_the_digests(self, tmp_path: Path) -> None:
        """compose runs `:latest`; the watcher's rollback supply looks for the
        sha's tag. Both are this host's own pointers, set from the digest."""
        r = deploy(tmp_path, world(), fast=False, start=False, tag_moved=True)

        assert r["code"] == 0, r["output"]
        tags = [c for c in r["docker"] if c.startswith("tag ")]
        assert tags == [
            f"tag localhost:5000/mykronos-backend@{BACK} mykronos-backend:latest",
            f"tag localhost:5000/mykronos-backend@{BACK} localhost:5000/mykronos-backend:{SHA}",
            f"tag localhost:5000/mykronos-frontend@{FRONT} mykronos-frontend:latest",
            f"tag localhost:5000/mykronos-frontend@{FRONT} localhost:5000/mykronos-frontend:{SHA}",
        ]


class TestNoRecordRefusesBeforeAnythingMoves:

    @pytest.mark.parametrize(
        ("w", "kind"),
        [
            (no_publish(world()), "not-built-by-ci"),
            (no_publish(world(), status="started"), "running"),
            (no_version(world()), "missing"),
            (world(down=True), "unreadable"),
        ],
        ids=["no-publish-build", "publish-still-running", "no-source-version", "concourse-down"],
    )
    def test_without_fast(self, tmp_path: Path, w: dict[str, Any], kind: str) -> None:
        r = deploy(tmp_path, w, fast=False, tag_moved=True)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=digest_unverified" in r["output"]
        assert kind in r["output"]
        assert moved(r["docker"]) == [], r["docker"]
        assert r["running_after"] == RUNNING
        refused = [e for e in r["ledger"] if e.get("event") == "refused"]
        assert [(e["kind"], e["path"], e["publish_kind"]) for e in refused] == [
            ("digest_unverified", "tag", kind)]
        assert not [e for e in r["ledger"] if e.get("event") == "deploying"]

    def test_force_does_not_pass_it(self, tmp_path: Path) -> None:
        """-Force overrides the ratchet's judgement of a commit, not which
        bytes ship as that commit."""
        r = deploy(tmp_path, world(down=True), "-Force", "-ForceReason",
                   "the score rose and this must ship", fast=False, tag_moved=True,
                   answers=[ratchet(False, "score_raised")])

        assert r["code"] == 3, r["output"]
        assert "OVERRIDDEN" in r["output"], "the ratchet refused and -Force overrode it"
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=digest_unverified" in r["output"]
        assert moved(r["docker"]) == []

    def test_the_restore(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(down=True), "-Restore", fast=False, tag=SHA, tag_moved=True,
                   answers=[], ledger_lines=[failed_deploy_line()])

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=digest_unverified" in r["output"]
        assert moved(r["docker"]) == []
        assert r["running_after"] == RUNNING
        assert not [e for e in r["ledger"] if e.get("event") == "restore"], (
            "no restore line for a restore that did not happen")
        refused = [e for e in r["ledger"] if e.get("event") == "refused"]
        assert [(e["kind"], e["path"]) for e in refused] == [("digest_unverified", "restore")]

    def test_a_short_tag_without_fast_is_refused_before_the_gate(self, tmp_path: Path) -> None:
        """A record names one commit, so a forward deploy names it in full;
        refused before the risk gate's wait, with nothing read or moved."""
        r = deploy(tmp_path, world(), fast=False, tag=SHA[:12])

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert "40-character" in r["output"]
        assert r["asked"] == [] and r["reads"] == [] and moved(r["docker"]) == []


def test_other_is_not_sha() -> None:
    """The harness's moved tag carries another commit, or the tests above
    would pass whatever was pulled."""
    assert OTHER != SHA
