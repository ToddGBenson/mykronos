"""`hub-lan` in a threat-model address selector (TheHub #63037).

This repository is public, so `.sdlc/threat-model.yaml` no longer names the
hub host's LAN address. It writes `hub-lan:<port>`, and the threat-model sync
stores `MYKRONOS_HUB_LAN_ADDRESS` in its place, so a LAN finding on that host
still lands in the surface it always did. Unconfigured, the selector is stored
as written and matches nothing: no guess.

The addresses here are synthetic (10.0.0.0/16, the test range the private
address check allows in tests).
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select

from mykronos import surface_match
from mykronos import threat_model_manifest as tmm
from mykronos.config import Settings
from mykronos.db.models import RepoSurface
from tests.conftest import REPO

THREAT_MODEL = Path(__file__).resolve().parents[2] / ".sdlc" / "threat-model.yaml"

MANIFEST = """\
version: 1
assets:
  - id: registry
    name: Registry
    exposure: internal
    selectors:
      addresses: ["127.0.0.1:5000", "hub-lan:5000"]
"""


def test_an_aliased_host_becomes_the_configured_address() -> None:
    out = tmm.expand_host_aliases(
        {"paths": ["x/**"], "addresses": ["127.0.0.1:5000", "hub-lan:5000", "*:22"]},
        {"hub-lan": "10.0.0.14"},
    )
    assert out == {"paths": ["x/**"], "addresses": ["127.0.0.1:5000", "10.0.0.14:5000", "*:22"]}


def test_an_ipv6_address_is_bracketed() -> None:
    out = tmm.expand_host_aliases({"addresses": ["hub-lan:5000"]}, {"hub-lan": "fd00::14"})
    assert out["addresses"] == ["[fd00::14]:5000"]


def test_without_a_value_the_selector_is_kept_as_written() -> None:
    selectors = {"addresses": ["hub-lan:5000"]}
    assert tmm.expand_host_aliases(selectors, {}) == selectors


def test_an_unexpanded_alias_matches_no_finding() -> None:
    class Surface:
        id, kind, name = "s", "asset", "Registry"
        selectors = {"addresses": ["hub-lan:5000"]}

    finding = {"capability": "network", "address": "10.0.0.14", "port": 5000}
    assert surface_match.surface_for(finding, [Surface()]) is None


def test_the_sync_stores_the_configured_address(client: TestClient) -> None:
    with client.app.state.db.session() as session:  # type: ignore[attr-defined]
        aliases = {"hub-lan": "10.0.0.14"}
        tmm.apply(session, REPO, tmm.parse_manifest(MANIFEST), host_aliases=aliases)
        row = session.scalars(
            select(RepoSurface).where(RepoSurface.manifest_key == "registry")
        ).one()
        assert row.selectors["addresses"] == ["127.0.0.1:5000", "10.0.0.14:5000"]

        finding = {"capability": "network", "address": "10.0.0.14", "port": 5000}
        assert surface_match.surface_for(finding, [row]) is row


def test_the_sync_reads_the_setting_by_default(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tmm, "configured_host_aliases", lambda: {"hub-lan": "10.0.0.15"})
    with client.app.state.db.session() as session:  # type: ignore[attr-defined]
        tmm.apply(session, REPO, tmm.parse_manifest(MANIFEST))
        row = session.scalars(
            select(RepoSurface).where(RepoSurface.manifest_key == "registry")
        ).one()
        assert "10.0.0.15:5000" in row.selectors["addresses"]


def test_the_setting_must_be_an_ip_address() -> None:
    assert Settings(hub_lan_address=" 10.0.0.14 ").hub_lan_address == "10.0.0.14"
    assert Settings(hub_lan_address="").hub_lan_address == ""
    with pytest.raises(ValidationError):
        Settings(hub_lan_address="hub.example")


def test_this_repositorys_threat_model_names_the_hub_by_alias() -> None:
    """The three hub-host surfaces keep their LAN selector, as `hub-lan`."""
    state = tmm.parse_manifest(THREAT_MODEL.read_text(encoding="utf-8"))
    assert state.state == "valid", state.error
    doc = yaml.safe_load(THREAT_MODEL.read_text(encoding="utf-8"))
    by_id = {a["id"]: a for a in doc["assets"] + doc.get("entry_points", [])}
    for key, port in (("platform-api", "8100"), ("registry", "5000"), ("minio-api", "9000")):
        assert f"hub-lan:{port}" in by_id[key]["selectors"]["addresses"], key
