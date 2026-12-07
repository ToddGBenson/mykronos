"""The hub host's LAN address comes from the operator's private config, and a
script without it fails closed (TheHub #63037).

This repository is public. `deploy/OperatorEndpoint.ps1` reads the real
address from `MYKRONOS_HUB_LAN_ADDRESS` or from the operator's config file
(`MYKRONOS_OPERATOR_CONFIG`, else `endpoints.psd1` in the private
mykronos-operator folder). With neither, or with a documentation-range
placeholder, it throws: nothing falls back to a default against production.

`Install-DeployKey.ps1` is the one script that acts on the address (it pins
the deploy target's host key), so it is run here without a config, and must
stop before it writes a key.

Every address below is synthetic: RFC 5737 placeholders, and 10.0.0.0/16, the
test range scripts/private-address-allowlist.toml allows in tests.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "deploy" / "OperatorEndpoint.ps1"
EXAMPLE = ROOT / "deploy" / "operator-endpoints.example.psd1"
INSTALL_DEPLOY_KEY = ROOT / "deploy" / "thehub" / "Install-DeployKey.ps1"

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not on PATH")


def _env(config: Path, address: str | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("MYKRONOS_")}
    env["MYKRONOS_OPERATOR_CONFIG"] = str(config)
    if address is not None:
        env["MYKRONOS_HUB_LAN_ADDRESS"] = address
    return env


def resolve(
    config: Path, address: str | None = None, *, optional: bool = False
) -> subprocess.CompletedProcess[str]:
    flag = " -Optional" if optional else ""
    program = (
        f". '{HELPER}'\n"
        f"$v = Get-OperatorEndpoint -Name HubLanAddress{flag}\n"
        "if ($null -eq $v) { 'VALUE=<null>' } else { \"VALUE=$v\" }\n"
    )
    return subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", program],
        capture_output=True,
        text=True,
        env=_env(config, address),
        timeout=120,
    )


def test_the_value_comes_from_the_config_file(tmp_path: Path) -> None:
    config = tmp_path / "endpoints.psd1"
    config.write_text("@{ HubLanAddress = '10.0.0.7' }\n", encoding="utf-8")
    result = resolve(config)
    assert result.returncode == 0, result.stderr
    assert "VALUE=10.0.0.7" in result.stdout


def test_the_environment_wins_over_the_file(tmp_path: Path) -> None:
    config = tmp_path / "endpoints.psd1"
    config.write_text("@{ HubLanAddress = '10.0.0.7' }\n", encoding="utf-8")
    result = resolve(config, "10.0.0.8")
    assert result.returncode == 0, result.stderr
    assert "VALUE=10.0.0.8" in result.stdout


def test_no_config_fails_closed_and_says_where_to_put_it(tmp_path: Path) -> None:
    missing = tmp_path / "endpoints.psd1"
    result = resolve(missing)
    assert result.returncode != 0
    assert "VALUE=" not in result.stdout
    message = " ".join((result.stdout + result.stderr).split())
    assert "HubLanAddress is not configured" in message
    assert "MYKRONOS_HUB_LAN_ADDRESS" in message
    assert "operator-endpoints.example.psd1" in message


def test_optional_returns_nothing_rather_than_a_placeholder(tmp_path: Path) -> None:
    result = resolve(tmp_path / "endpoints.psd1", optional=True)
    assert result.returncode == 0, result.stderr
    assert "VALUE=<null>" in result.stdout
    assert "192.0.2" not in result.stdout


@pytest.mark.parametrize(
    "value", ["192.0.2.10", "198.51.100.4", "203.0.113.9", "<hub-lan-address>"]
)
def test_a_placeholder_is_refused_even_when_optional(tmp_path: Path, value: str) -> None:
    result = resolve(tmp_path / "missing.psd1", value, optional=True)
    assert result.returncode != 0
    assert "VALUE=" not in result.stdout
    assert "placeholder" in " ".join((result.stdout + result.stderr).split())


def test_the_example_file_as_it_stands_is_refused(tmp_path: Path) -> None:
    """A copy of the template used unedited must not point a script at nobody."""
    config = tmp_path / "endpoints.psd1"
    shutil.copy(EXAMPLE, config)
    result = resolve(config)
    assert result.returncode != 0
    assert "placeholder" in " ".join((result.stdout + result.stderr).split())


def test_an_unreadable_file_is_an_error_not_an_absence(tmp_path: Path) -> None:
    config = tmp_path / "endpoints.psd1"
    config.write_text("this is not a data file {\n", encoding="utf-8")
    result = resolve(config, optional=True)
    assert result.returncode != 0
    assert "cannot be read" in " ".join((result.stdout + result.stderr).split())


def test_install_deploy_key_stops_before_writing_a_key_without_the_config(tmp_path: Path) -> None:
    keys = tmp_path / "keys"
    result = subprocess.run(
        [
            "pwsh", "-NoProfile", "-NonInteractive", "-File", str(INSTALL_DEPLOY_KEY),
            "-KeyDirectory", str(keys),
        ],
        capture_output=True,
        text=True,
        env=_env(tmp_path / "endpoints.psd1"),
        timeout=120,
    )
    assert result.returncode != 0
    assert "HubLanAddress is not configured" in " ".join((result.stdout + result.stderr).split())
    assert not keys.exists(), "a key directory was created before the deploy host was known"


def test_install_deploy_key_names_no_default_host() -> None:
    text = INSTALL_DEPLOY_KEY.read_text(encoding="utf-8")
    assert "Get-OperatorEndpoint -Name HubLanAddress" in text
    assert '[string]$DeployHost = ""' in text or "[string]$DeployHost," in text
